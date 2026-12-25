"""Tests for the workflow pieces: source adapters, fix-by SLA, the remediation agent (DeepSeek
or a local LLM), the demo data generator and the admin endpoints that wire sources, remediation
and ticket closing together."""
import csv
import http.client
import io
import json
import shutil
import threading
import urllib.error

import pytest

from vulnremediation import demo, remediate
from vulnremediation.admin import AdminApp, analyze, make_server
from vulnremediation.demo import MAX_DEMO, dummy_dataset
from vulnremediation.ingest import parse_findings
from vulnremediation.remediate import (DeepSeekClient, DeepSeekError, LocalLLMClient, SimulatedRunner,
                                       default_agent_client, local_llm_status, pick_local_model, run_agent)
from vulnremediation.sources import (MicrosoftPatchClient, QualysClient, SourceError, asset_row,
                                     assets_from_findings, rows_from_text)
from vulnremediation.store import ROOT, AdminStore
from vulnremediation.tickets import SLA_DAYS, build_ticket, fix_by

FINDING = {"id": "SCAN-001", "title": "Outdated OpenSSL package", "description": "Needs an upgrade",
           "cvss": 9.8, "internet_facing": True, "exploit_available": True, "asset_criticality": 5,
           "asset": "web-01"}
ENV_NAMES = ("ADMIN_PASSWORD", "ANTHROPIC_API_KEY", "LLM_MODEL", "SNOW_URL", "SNOW_USER", "SNOW_PASSWORD",
             "DEEPSEEK_API_KEY", "DEEPSEEK_MODEL", "DEEPSEEK_BASE_URL", "QUALYS_URL", "QUALYS_USER",
             "QUALYS_PASSWORD", "MS_DEFENDER_TOKEN", "MS_DEFENDER_URL", "LOCAL_LLM_URL", "LOCAL_LLM_MODEL",
             "LOCAL_LLM_API_KEY")
# Nothing listens on the discard port, so the local LLM probe fails fast and never sees a real server.
DEAD_LOCAL_URL = "http://127.0.0.1:9/v1"


def http_error(code):
    return urllib.error.HTTPError("https://example.test", code, "boom", {}, None)


def opener_for(routes):
    """Fake urlopen: match a URL substring to a payload (or an exception to raise)."""
    seen = []

    def opener(request, timeout):
        headers = {key.lower(): value for key, value in request.header_items()}
        seen.append({"url": request.full_url, "headers": headers, "body": request.data})
        for needle, payload in routes.items():
            if needle in request.full_url:
                if isinstance(payload, Exception):
                    raise payload
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                return io.BytesIO(data)
        raise AssertionError(f"unexpected URL {request.full_url}")

    return opener, seen


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LOCAL_LLM_URL", DEAD_LOCAL_URL)
    remediate._probe_cache.update({"key": None, "at": 0.0, "value": None})


@pytest.fixture
def store(tmp_path):
    knowledge = tmp_path / "knowledge"
    shutil.copytree(ROOT / "data" / "knowledge", knowledge)
    return AdminStore(tmp_path / "state.json", knowledge_dir=knowledge,
                      seed_findings=ROOT / "data" / "findings.json")


# --- fix-by SLA ---------------------------------------------------------
def test_fix_by_follows_the_priority():
    assert SLA_DAYS == {"1": 7, "2": 30, "3": 90}
    assert fix_by("1", "2026-01-01") == "2026-01-08"
    assert fix_by("2", "2026-01-01") == "2026-01-31"
    assert fix_by("3", "2026-01-01") == "2026-04-01"
    finding = parse_findings([FINDING])[0]
    ticket = build_ticket(finding, "patching", 0.9, 85, "text", ["patching.md"])
    assert ticket["urgency"] == "1"
    assert ticket["sla_days"] == 7
    assert ticket["fix_by"] == fix_by("1")


def test_pipeline_tickets_get_fix_dates(store):
    analyze(store)
    tickets = {ticket["correlation_id"]: ticket for ticket in store.tickets()}
    assert tickets["SYN-001"]["fix_by"] == fix_by("1")
    assert tickets["SYN-006"]["fix_by"] == fix_by(tickets["SYN-006"]["urgency"])
    assert all(ticket["remediation"] is None for ticket in tickets.values())
    assert store.stats()["overdue"] == 0


def test_priority_change_moves_the_fix_date_and_a_manual_date_sticks(store):
    analyze(store)
    changed = store.update_ticket("SYN-006", "admin", {"priority": "1"})
    assert changed["urgency"] == "1"
    assert changed["sla_days"] == 7
    assert changed["fix_by"] == fix_by("1")
    assert "fix by" in changed["history"][-1]["detail"]
    with pytest.raises(ValueError):
        store.update_ticket("SYN-006", "admin", {"fix_by": "next tuesday"})
    manual = store.update_ticket("SYN-006", "admin", {"fix_by": "2030-01-15"})
    assert manual["fix_by"] == "2030-01-15"
    assert manual["manual_due"] is True
    moved = store.update_ticket("SYN-006", "admin", {"priority": "3"})
    assert moved["fix_by"] == "2030-01-15"
    assert moved["sla_days"] == 90
    assert moved["manual_due"] is True
    rerun = analyze(store)
    assert rerun["tickets"] == 6
    kept = store.ticket("SYN-006")
    assert kept["fix_by"] == "2030-01-15"
    assert kept["urgency"] == "3"


def test_overdue_counts_open_tickets_past_their_fix_date(store):
    analyze(store)
    store.update_ticket("SYN-002", "admin", {"fix_by": "2020-01-01"})
    assert store.stats()["overdue"] == 1
    store.update_ticket("SYN-002", "admin", {"status": "closed"})
    assert store.stats()["overdue"] == 0


# --- sources ------------------------------------------------------------
QUALYS_HOSTS = b"""<HOST_LIST_OUTPUT><RESPONSE><HOST_LIST><HOST>
  <ID>101</ID><DNS>web-01</DNS><OS>Linux 5.15</OS><IP>192.0.2.10</IP>
  <CRITICALITY>5</CRITICALITY>
  <TAGS><TAG><TAG_NAME>internet-facing</TAG_NAME></TAG></TAGS>
</HOST></HOST_LIST></RESPONSE></HOST_LIST_OUTPUT>"""

QUALYS_DETECTIONS = b"""<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST>
  <ID>101</ID><DNS>web-01</DNS><DETECTION_LIST><DETECTION>
    <QID>38739</QID><SEVERITY>4</SEVERITY><STATUS>Active</STATUS>
    <RESULTS>The remote host is missing a security update.</RESULTS>
    <EXPLOIT_AVAILABLE>1</EXPLOIT_AVAILABLE>
    <VULN_INFO_LIST><VULN_INFO><TITLE>OpenSSL security update</TITLE><CVSS_BASE>9.8</CVSS_BASE>
      <CVE_ID_LIST><CVE_ID><ID>CVE-2021-3711</ID></CVE_ID></CVE_ID_LIST>
    </VULN_INFO></VULN_INFO_LIST>
  </DETECTION></DETECTION_LIST>
</HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"""


def test_qualys_client_maps_hosts_and_detections():
    opener, seen = opener_for({"host/vm/detection": QUALYS_DETECTIONS, "asset/host/?": QUALYS_HOSTS})
    pulled = QualysClient("https://qualysapi.example.test", "user", "secret", opener=opener).fetch()
    assert len(seen) == 2
    assert seen[0]["headers"]["authorization"].startswith("Basic ")
    assert seen[0]["headers"]["x-requested-with"] == "VulnRemediation"
    assert len(parse_findings(pulled["findings"])) == 1
    finding = pulled["findings"][0]
    assert finding["id"] == "QID-38739-H101"
    assert finding["title"] == "OpenSSL security update"
    assert finding["asset"] == "web-01"
    assert finding["cvss"] == 9.8
    assert finding["exploit_available"] is True
    assert finding["internet_facing"] is True
    assert finding["asset_criticality"] == 5
    assert "CVE-2021-3711" in finding["description"]
    assets = {asset["name"]: asset for asset in pulled["assets"]}
    assert assets["web-01"]["os"].startswith("Linux")
    assert assets["web-01"]["ip"] == "192.0.2.10"
    assert assets["web-01"]["source"] == "qualys"
    assert assets["web-01"]["details"]["qualys_host_id"] == "101"
    assert "internet-facing" in assets["web-01"]["details"]["tags"]


def test_qualys_client_reports_failures():
    with pytest.raises(ValueError):
        QualysClient("http://qualysapi.example.test", "user", "secret")
    opener, _ = opener_for({"": http_error(401)})
    with pytest.raises(SourceError) as error:
        QualysClient("https://qualysapi.example.test", "u", "p", opener=opener).fetch()
    assert "HTTP 401" in str(error.value)
    opener, _ = opener_for({"": b"not xml at all"})
    with pytest.raises(SourceError) as error:
        QualysClient("https://qualysapi.example.test", "u", "p", opener=opener).hosts()
    assert "XML" in str(error.value)


MACHINES = {"value": [{
    "id": "9f1c2b3d-aaaa-bbbb-cccc-000000000001", "computerDnsName": "win-01",
    "osPlatform": "Windows11", "osVersion": "10.0.22631", "exposureLevel": "High", "riskScore": "High",
    "healthStatus": "Active", "ipAddresses": ["192.0.2.20"], "lastSeen": "2026-01-01T00:00:00Z"}]}
VULNERABILITIES = {"value": [
    {"id": "CVE-2024-21412", "name": "Windows Internet Shortcut Files Security Feature Bypass",
     "description": "Missing the February 2024 security update.", "severity": "Important", "cvssV3": 8.1,
     "exploitabilityLevel": "ExploitIsPublic", "publishedOn": "2024-02-13T00:00:00Z"},
    {"id": "CVE-2024-0001", "name": "Informational issue", "description": "", "severity": "Low",
     "cvssV3": 2.1, "exploitabilityLevel": "NoExploit"}]}


def test_microsoft_client_maps_machines_and_vulnerabilities():
    opener, seen = opener_for({"/vulnerabilities": VULNERABILITIES, "/api/machines": MACHINES})
    pulled = MicrosoftPatchClient("token-123", opener=opener).fetch()
    assert len(seen) == 2
    assert seen[0]["headers"]["authorization"] == "Bearer token-123"
    assert len(parse_findings(pulled["findings"])) == 2
    top = pulled["findings"][0]
    assert top["id"] == "MS-C2024-21412-9f1c2b3d"
    assert top["cvss"] == 8.1
    assert top["exploit_available"] is True
    assert top["internet_facing"] is True
    assert top["asset"] == "win-01"
    assert top["asset_criticality"] == 5
    assert "CVE-2024-21412" in top["description"]
    assert pulled["findings"][1]["exploit_available"] is False
    asset = pulled["assets"][0]
    assert asset["os"] == "Windows11 10.0.22631"
    assert asset["ip"] == "192.0.2.20"
    assert asset["details"]["machine_id"].startswith("9f1c2b3d")
    assert asset["details"]["exposure"] == "high"


def test_microsoft_client_rejects_bad_input():
    with pytest.raises(ValueError):
        MicrosoftPatchClient("token", base_url="http://api.example.test")
    with pytest.raises(ValueError):
        MicrosoftPatchClient("")
    opener, _ = opener_for({"/api/machines": {"value": "nope"}})
    with pytest.raises(SourceError) as error:
        MicrosoftPatchClient("token", opener=opener).fetch()
    assert "value" in str(error.value)
    opener, _ = opener_for({"/api/machines": http_error(403)})
    with pytest.raises(SourceError) as error:
        MicrosoftPatchClient("token", opener=opener).fetch()
    assert "HTTP 403" in str(error.value)


def test_rows_from_text_and_asset_records():
    assert rows_from_text(json.dumps([FINDING])) == [FINDING]
    text = ("id,title,description,cvss,internet_facing,exploit_available,asset_criticality,asset\n"
            'CSV-1,Old TLS,"TLS 1.0 enabled",7.4,true,false,3,edge-01\n')
    rows = rows_from_text(text)
    assert rows[0]["id"] == "CSV-1" and rows[0]["asset"] == "edge-01"
    with pytest.raises(ValueError):
        rows_from_text("   ")
    assets = assets_from_findings([dict(FINDING), {**FINDING, "id": "SCAN-002", "asset_criticality": 2,
                                                   "internet_facing": False}], source="file")
    assert len(assets) == 1
    assert assets[0]["name"] == "web-01"
    assert assets[0]["criticality"] == 5
    assert assets[0]["internet_facing"] is True
    assert assets[0]["details"]["findings"] == 2
    with pytest.raises(ValueError):
        asset_row({"name": "  "})
    with pytest.raises(ValueError):
        asset_row({"name": "web-01", "criticality": 9})


def test_store_merges_assets_by_name(store):
    first = store.merge_assets([asset_row({"name": "web-01", "os": "Linux", "criticality": 5})], source="qualys")
    assert [asset["name"] for asset in first] == ["web-01"]
    assert first[0]["source"] == "qualys"
    updated = store.merge_assets([asset_row({"name": "web-01", "os": "Linux 6.1", "source": "qualys"}),
                                  asset_row({"name": "db-03", "source": "qualys"})])
    assert [asset["name"] for asset in updated] == ["db-03", "web-01"]
    assert store.asset("web-01")["os"] == "Linux 6.1"
    assert store.asset("nope") is None
    assert store.stats()["assets"] == 2
    with pytest.raises(ValueError):
        store.merge_assets(["not a dict"])


# --- DeepSeek client and the remediation agent ---------------------------
def tool_call(name, arguments, call_id="call_1"):
    raw = arguments if isinstance(arguments, str) else json.dumps(arguments)
    return {"role": "assistant", "content": None, "tool_calls": [{
        "id": call_id, "type": "function", "function": {"name": name, "arguments": raw}}]}


FULL_SCRIPT = [
    tool_call("inspect_asset", {}, "c1"),
    tool_call("check_prerequisites", {}, "c2"),
    tool_call("apply_fix", {"action": "patch", "target": "openssl",
                            "command": "apt-get install --only-upgrade openssl"}, "c3"),
    tool_call("verify_fix", {"check": "openssl version"}, "c4"),
    tool_call("finish", {"summary": "Upgraded OpenSSL and verified.", "success": True}, "c5"),
]


class FakeDeepSeek:
    """Scripted DeepSeek stand-in: returns the prepared messages in order."""

    def __init__(self, script, model="deepseek-chat"):
        self.script = list(script)
        self.model = model
        self.calls = []
        self.usage = {"prompt_tokens": 0, "completion_tokens": 0}

    def chat(self, messages, tools=None, **kwargs):
        self.calls.append({"messages": [dict(message) for message in messages], "tools": tools})
        self.usage["prompt_tokens"] += 11
        self.usage["completion_tokens"] += 7
        if not self.script:
            raise DeepSeekError("script exhausted")
        return self.script.pop(0)


def ticket_row():
    return {"correlation_id": "SYN-001", "short_description": "Outdated OpenSSL package on web-01",
            "description": "Risk score: 92/100\nSuggested remediation (verify first):\npatching.md",
            "urgency": "1", "category": "patching", "risk_score": 92, "fix_by": "2027-01-01"}


def asset_record():
    return asset_row({"name": "web-01", "os": "Linux 5.15", "ip": "192.0.2.10", "owner": "platform",
                      "environment": "prod", "criticality": 5, "internet_facing": True, "source": "qualys",
                      "details": {"qualys_host_id": "101"}})


def test_deepseek_client_posts_openai_compatible_payload():
    reply = {"choices": [{"message": {"role": "assistant", "content": "hello"}}],
             "usage": {"prompt_tokens": 30, "completion_tokens": 5}}
    opener, seen = opener_for({"/chat/completions": reply})
    client = DeepSeekClient("key-1", opener=opener)
    message = client.chat([{"role": "user", "content": "hi"}], tools=[{"type": "function"}])
    assert message["content"] == "hello"
    assert seen[0]["url"] == "https://api.deepseek.com/chat/completions"
    assert seen[0]["headers"]["authorization"] == "Bearer key-1"
    body = json.loads(seen[0]["body"])
    assert body["model"] == "deepseek-chat"
    assert body["messages"] == [{"role": "user", "content": "hi"}]
    assert body["tools"] == [{"type": "function"}]
    assert body["stream"] is False
    assert client.usage == {"prompt_tokens": 30, "completion_tokens": 5}
    with pytest.raises(ValueError):
        DeepSeekClient("key-1", base_url="http://api.deepseek.com")


def test_deepseek_client_reports_bad_replies():
    opener, _ = opener_for({"/chat/completions": http_error(401)})
    with pytest.raises(DeepSeekError) as error:
        DeepSeekClient("bad-key", opener=opener).chat([{"role": "user", "content": "hi"}])
    assert "HTTP 401" in str(error.value)
    opener, _ = opener_for({"/chat/completions": {"choices": []}})
    with pytest.raises(DeepSeekError) as error:
        DeepSeekClient("key", opener=opener).chat([{"role": "user", "content": "hi"}])
    assert "choices" in str(error.value)
    opener, _ = opener_for({"/chat/completions": {"choices": [{"message": "nope"}]}})
    with pytest.raises(DeepSeekError) as error:
        DeepSeekClient("key", opener=opener).chat([{"role": "user", "content": "hi"}])
    assert "message" in str(error.value)


def test_agent_runs_tools_then_verifies_and_completes():
    client = FakeDeepSeek(FULL_SCRIPT)
    runner = SimulatedRunner(asset_record(), "SYN-001")
    record = run_agent(client, ticket_row(), asset_record(), runner=runner, guidance="patching.md")
    assert record["status"] == "completed"
    assert record["engine"] == "deepseek"
    assert record["model"] == "deepseek-chat"
    assert record["verified"] is True
    assert record["summary"] == "Upgraded OpenSSL and verified."
    assert [step["tool"] for step in record["steps"]] == [
        "inspect_asset", "check_prerequisites", "apply_fix", "verify_fix", "finish"]
    assert runner.actions == [{"action": "patch", "target": "openssl",
                               "command": "apt-get install --only-upgrade openssl"}]
    assert record["usage"] == {"prompt_tokens": 55, "completion_tokens": 35}
    assert record["error"] is None
    first = client.calls[0]
    assert first["tools"][0]["function"]["name"] == "inspect_asset"
    assert "SYN-001" in first["messages"][1]["content"]
    assert "web-01" in first["messages"][1]["content"]
    assert "untrusted" in first["messages"][0]["content"]
    second = client.calls[1]["messages"]
    assert any(message.get("role") == "tool" and message.get("tool_call_id") == "c1" for message in second)


def test_agent_without_a_client_runs_the_scripted_simulation():
    runner = SimulatedRunner(asset_record(), "SYN-001")
    record = run_agent(None, ticket_row(), asset_record(), runner=runner)
    assert record["engine"] == "simulated"
    assert record["status"] == "completed"
    assert record["verified"] is True
    assert [step["tool"] for step in record["steps"]] == [
        "inspect_asset", "check_prerequisites", "apply_fix", "verify_fix", "finish"]
    assert runner.actions and runner.actions[0]["action"] == "patch"
    assert "no LLM configured" in record["summary"]


def test_agent_refuses_when_verification_fails():
    script = [
        tool_call("inspect_asset", {}, "c1"),
        tool_call("apply_fix", {"action": "patch", "target": "openssl", "command": "upgrade"}, "c2"),
        tool_call("verify_fix", {"check": "openssl version"}, "c3"),
        tool_call("finish", {"summary": "Tried the upgrade but the scan still reports it.", "success": True}, "c4"),
    ]

    class FailingRunner(SimulatedRunner):
        def verify(self, arguments):
            return {"passed": False, "evidence": "re-scan still reports the finding"}

    record = run_agent(FakeDeepSeek(script), ticket_row(), asset_record(),
                       runner=FailingRunner(asset_record(), "SYN-001"))
    assert record["verified"] is False
    assert record["status"] == "failed"
    assert record["summary"].startswith("Tried the upgrade")


def test_agent_stops_at_the_step_limit():
    script = [tool_call("apply_fix", {"action": "patch", "target": "openssl", "command": "retry"}, f"c{n}")
              for n in range(6)]
    record = run_agent(FakeDeepSeek(script), ticket_row(), asset_record(), max_steps=3)
    assert record["status"] == "max_steps"
    assert len(record["steps"]) == 3
    assert "without calling finish" in record["summary"]


def test_agent_reports_bad_tool_calls_to_the_model():
    script = [
        tool_call("apply_fix", "{not json", "c1"),
        tool_call("delete_everything", {}, "c2"),
        tool_call("verify_fix", {"check": "openssl version"}, "c3"),
        tool_call("finish", {"summary": "Done after fixing the arguments.", "success": True}, "c4"),
    ]
    record = run_agent(FakeDeepSeek(script), ticket_row(), asset_record())
    assert record["status"] == "completed"
    assert record["verified"] is True
    assert "not valid JSON" in record["steps"][0]["result"]["error"]
    assert "unknown tool" in record["steps"][1]["result"]["error"]


def test_agent_turns_deepseek_errors_into_a_failed_record():
    record = run_agent(FakeDeepSeek([]), ticket_row(), asset_record())
    assert record["status"] == "error"
    assert record["error"] == "script exhausted"
    assert record["verified"] is False


def test_agent_handles_a_prose_reply_without_tool_calls():
    class Prose(FakeDeepSeek):
        def chat(self, messages, tools=None, **kwargs):
            return {"role": "assistant", "content": "I would upgrade OpenSSL."}

    record = run_agent(Prose([]), ticket_row(), asset_record())
    assert record["status"] == "incomplete"
    assert record["summary"] == "I would upgrade OpenSSL."


# --- local LLM ------------------------------------------------------------
LOCAL_MODELS = {"data": [{"id": "nomic-embed-text:latest"}, {"id": "qwen2.5:7b-instruct"}]}


def test_local_llm_client_posts_to_the_local_endpoint():
    reply = {"choices": [{"message": {"role": "assistant", "content": "hi there"}}],
             "usage": {"prompt_tokens": 12, "completion_tokens": 3}}
    opener, seen = opener_for({"/chat/completions": reply})
    client = LocalLLMClient("http://127.0.0.1:11434/v1", "qwen2.5:7b-instruct", opener=opener)
    message = client.chat([{"role": "user", "content": "hello"}], tools=[{"type": "function"}])
    assert message["content"] == "hi there"
    assert seen[0]["url"] == "http://127.0.0.1:11434/v1/chat/completions"
    assert "authorization" not in seen[0]["headers"]
    body = json.loads(seen[0]["body"])
    assert body["model"] == "qwen2.5:7b-instruct"
    assert body["tools"] == [{"type": "function"}]
    assert body["stream"] is False
    assert client.engine == "local" and client.label == "local LLM"
    assert client.usage == {"prompt_tokens": 12, "completion_tokens": 3}
    opener, seen = opener_for({"/chat/completions": reply})
    LocalLLMClient("http://192.168.1.50:8000/v1", "llama3.1", api_key="secret", opener=opener).chat([])
    assert seen[0]["headers"]["authorization"] == "Bearer secret"
    with pytest.raises(ValueError):
        LocalLLMClient("ftp://127.0.0.1:11434/v1", "qwen2.5")
    with pytest.raises(ValueError):
        LocalLLMClient("", "qwen2.5")


def test_local_llm_client_reports_errors_with_its_own_name():
    opener, _ = opener_for({"/chat/completions": http_error(500)})
    with pytest.raises(DeepSeekError) as error:
        LocalLLMClient("http://127.0.0.1:11434/v1", "qwen2.5", opener=opener).chat([])
    assert str(error.value) == "local LLM returned HTTP 500"
    opener, _ = opener_for({"/chat/completions": {"choices": []}})
    with pytest.raises(DeepSeekError) as error:
        LocalLLMClient("http://127.0.0.1:11434/v1", "qwen2.5", opener=opener).chat([])
    assert str(error.value) == "local LLM replied without any choices"


def test_local_llm_status_detects_a_reachable_server(monkeypatch):
    monkeypatch.delenv("LOCAL_LLM_URL")
    opener, seen = opener_for({"/models": LOCAL_MODELS})
    status = local_llm_status(opener=opener, cache=False)
    assert seen[0]["url"] == "http://127.0.0.1:11434/v1/models"
    assert status == {"configured": True, "url": "http://127.0.0.1:11434/v1", "model": "qwen2.5:7b-instruct",
                      "reachable": True, "models": ["nomic-embed-text:latest", "qwen2.5:7b-instruct"]}
    assert pick_local_model([]) == ""
    assert pick_local_model(["nomic-embed-text", "llama3.1:8b"]) == "llama3.1:8b"
    assert pick_local_model(["nomic-embed-text"]) == "nomic-embed-text"
    assert pick_local_model(["qwen2.5:7b", "llama3.1:8b"], preferred="llama3.1:8b") == "llama3.1:8b"


def test_local_llm_status_honours_the_environment(monkeypatch):
    monkeypatch.setenv("LOCAL_LLM_URL", "http://10.0.0.5:1234/v1/")
    monkeypatch.setenv("LOCAL_LLM_MODEL", "llama3.2:3b")
    opener, seen = opener_for({"/models": LOCAL_MODELS})
    status = local_llm_status(opener=opener, cache=False)
    assert seen[0]["url"] == "http://10.0.0.5:1234/v1/models"
    assert status["url"] == "http://10.0.0.5:1234/v1"
    assert status["model"] == "llama3.2:3b"
    assert status["configured"] is True


def test_local_llm_status_reports_an_unreachable_server(monkeypatch):
    monkeypatch.setenv("LOCAL_LLM_MODEL", "llama3.1")
    opener, _ = opener_for({"": OSError("connection refused")})
    status = local_llm_status(opener=opener, cache=False)
    assert status == {"configured": False, "url": DEAD_LOCAL_URL, "model": "llama3.1",
                      "reachable": False, "models": []}
    opener, _ = opener_for({"/models": {"nope": True}})
    assert local_llm_status(opener=opener, cache=False)["reachable"] is False


def test_default_agent_client_prefers_a_local_llm(monkeypatch):
    monkeypatch.setattr(remediate, "local_llm_status", lambda *args, **kwargs: {
        "configured": True, "url": "http://127.0.0.1:11434/v1", "model": "qwen2.5:7b-instruct",
        "reachable": True, "models": ["qwen2.5:7b-instruct"]})
    client = default_agent_client()
    assert isinstance(client, LocalLLMClient) and client.engine == "local"
    assert client.url == "http://127.0.0.1:11434/v1/chat/completions"
    assert client.model == "qwen2.5:7b-instruct"
    monkeypatch.setenv("LOCAL_LLM_API_KEY", "lan-secret")
    assert default_agent_client().api_key == "lan-secret"


def test_default_agent_client_falls_back_to_deepseek_then_nothing(monkeypatch):
    monkeypatch.setattr(remediate, "local_llm_status", lambda *args, **kwargs: {
        "configured": False, "url": DEAD_LOCAL_URL, "model": "", "reachable": False, "models": []})
    assert default_agent_client() is None
    monkeypatch.setenv("DEEPSEEK_API_KEY", "key-9")
    client = default_agent_client()
    assert isinstance(client, DeepSeekClient) and client.engine == "deepseek"


def test_agent_uses_a_local_llm_and_records_its_engine():
    replies = [{"choices": [{"message": message}]} for message in FULL_SCRIPT]

    def opener(request, timeout):
        assert request.full_url == "http://127.0.0.1:11434/v1/chat/completions"
        return io.BytesIO(json.dumps(replies.pop(0)).encode())

    client = LocalLLMClient("http://127.0.0.1:11434/v1", "qwen2.5:7b-instruct", opener=opener)
    runner = SimulatedRunner(asset_record(), "SYN-001")
    record = run_agent(client, ticket_row(), asset_record(), runner=runner, guidance="patching.md")
    assert record["status"] == "completed"
    assert record["engine"] == "local"
    assert record["model"] == "qwen2.5:7b-instruct"
    assert record["verified"] is True
    assert runner.actions == [{"action": "patch", "target": "openssl",
                               "command": "apt-get install --only-upgrade openssl"}]
    assert [step["tool"] for step in record["steps"]] == [
        "inspect_asset", "check_prerequisites", "apply_fix", "verify_fix", "finish"]


def test_agent_reports_a_local_llm_that_is_down():
    def opener(request, timeout):
        raise OSError("connection refused")

    record = run_agent(LocalLLMClient("http://127.0.0.1:11434/v1", "qwen2.5", opener=opener),
                       ticket_row(), asset_record())
    assert record["status"] == "error"
    assert record["engine"] == "local"
    assert "local LLM request failed" in record["error"]


# --- demo data ------------------------------------------------------------
def test_demo_dataset_is_a_thousand_assets_and_findings():
    dataset = dummy_dataset()
    assert MAX_DEMO == 1000
    assert len(dataset["assets"]) == 1000 and len(dataset["findings"]) == 1000
    findings = parse_findings(dataset["findings"])
    names = {row["name"] for row in dataset["assets"]}
    assert len(names) == 1000
    assert {finding.asset for finding in findings} == names
    assert len({row["ip"] for row in dataset["assets"]}) == 1000
    assert all(row["source"] == "demo" for row in dataset["assets"])
    first = dataset["findings"][0]
    assert first["id"] == "DEMO-0001" and first["asset"] == dataset["assets"][0]["name"]
    assert first["asset_criticality"] == dataset["assets"][0]["criticality"]
    assert first["internet_facing"] == dataset["assets"][0]["internet_facing"]
    assert dummy_dataset() == dataset
    assert dummy_dataset(5)["findings"][-1]["id"] == "DEMO-0005"
    assert dummy_dataset(5) != dummy_dataset(5, seed=1)
    for bad in (0, -1, MAX_DEMO + 1, True, "10", None):
        with pytest.raises(ValueError):
            dummy_dataset(bad)


def test_demo_cli_writes_json_files(tmp_path):
    assert demo.main(["--count", "12", "--out", str(tmp_path / "demo")]) == 0
    rows = json.loads((tmp_path / "demo" / "findings.json").read_text(encoding="utf-8"))
    assets = json.loads((tmp_path / "demo" / "assets.json").read_text(encoding="utf-8"))
    assert len(parse_findings(rows)) == 12 and len(assets) == 12
    assert rows[0]["id"] == "DEMO-0001" and rows[0]["asset"] == assets[0]["name"]


# --- workflow endpoints --------------------------------------------------
class Result:
    def __init__(self, status, data, raw, headers):
        self.status = status
        self.data = data
        self.raw = raw
        self.headers = headers


class Client:
    """Tiny HTTP client that keeps the session cookie between requests."""

    def __init__(self, port):
        self.port = port
        self.cookie = None

    def call(self, method, path, body=None):
        headers = {}
        if self.cookie:
            headers["Cookie"] = self.cookie
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
        if method in ("POST", "DELETE"):
            headers["Content-Type"] = "application/json"
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            raw = response.read()
            collected = {key.lower(): value for key, value in response.getheaders()}
        finally:
            connection.close()
        if "set-cookie" in collected:
            self.cookie = collected["set-cookie"].split(";")[0]
        data = None
        if raw and "application/json" in collected.get("content-type", ""):
            data = json.loads(raw.decode("utf-8"))
        return Result(response.status, data, raw, collected)


@pytest.fixture
def server():
    """Start an AdminApp on a free port and return a logged-in Client plus the app."""
    running = []

    def start(application):
        httpd = make_server(application, "127.0.0.1", 0)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        running.append((httpd, thread))
        client = Client(httpd.server_address[1])
        assert client.call("POST", "/api/login", {"password": "test-password"}).status == 200
        return client, application

    yield start
    for httpd, thread in running:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=10)


def build_app(tmp_path, **kwargs):
    knowledge = tmp_path / "knowledge"
    shutil.copytree(ROOT / "data" / "knowledge", knowledge)
    store = AdminStore(tmp_path / "state.json", knowledge_dir=knowledge,
                       seed_findings=ROOT / "data" / "findings.json")
    return AdminApp(store, password="test-password", **kwargs)


def test_overview_reports_agent_and_source_config(tmp_path, server):
    client, _ = server(build_app(tmp_path))
    data = client.call("GET", "/api/overview").data
    assert data["config"]["deepseek"] is False
    assert data["config"]["local_llm"] == {"configured": False, "url": DEAD_LOCAL_URL, "model": "",
                                           "reachable": False, "models": []}
    assert data["config"]["sources"] == {"qualys": False, "microsoft": False, "file": True, "demo": True}
    assert data["enums"]["sla_days"] == {"1": 7, "2": 30, "3": 90}
    assert data["stats"]["assets"] == 0


def test_file_source_imports_findings_and_builds_assets(tmp_path, server):
    client, _ = server(build_app(tmp_path))
    result = client.call("POST", "/api/sources/fetch", {"source": "file", "text": json.dumps([FINDING])})
    assert result.status == 200
    assert result.data["source"] == "file"
    assert result.data["count"] == 1
    assert result.data["findings"][0]["id"] == "SCAN-001"
    assets = result.data["assets"]
    assert [asset["name"] for asset in assets] == ["web-01"]
    assert assets[0]["source"] == "file"
    assert assets[0]["criticality"] == 5
    assert client.call("GET", "/api/assets").data["assets"][0]["name"] == "web-01"
    audit = client.call("GET", "/api/audit?limit=1").data["audit"][0]
    assert audit["action"] == "source.fetch" and audit["target"] == "file"
    assert client.call("POST", "/api/sources/fetch", {"source": "nope", "text": "x"}).status == 400
    assert client.call("POST", "/api/sources/fetch", {"source": "file", "text": "  "}).status == 400
    assert client.call("POST", "/api/sources/fetch", {"source": "file", "text": "[]"}).status == 400


def test_configured_sources_are_pulled_through_their_clients(tmp_path, server):
    class FakeSource:
        def __init__(self, pulled):
            self.pulled = pulled
            self.calls = 0

        def fetch(self):
            self.calls += 1
            return self.pulled

    qualys = FakeSource({"findings": [dict(FINDING)], "assets": [
        asset_row({"name": "web-01", "os": "Linux 5.15", "source": "qualys"})]})
    client, _ = server(build_app(tmp_path, source_factories={"qualys": lambda: qualys}))
    pulled = client.call("POST", "/api/sources/fetch", {"source": "qualys"})
    assert pulled.status == 200
    assert qualys.calls == 1
    assert pulled.data["assets"][0]["os"] == "Linux 5.15"
    missing = client.call("POST", "/api/sources/fetch", {"source": "microsoft"})
    assert missing.status == 409
    assert "microsoft is not configured" in missing.data["error"]


def test_source_errors_are_reported(tmp_path, server):
    class Broken:
        def fetch(self):
            raise SourceError("Qualys returned HTTP 500 for /api/2.0/fo/asset/host/")

    class Empty:
        def fetch(self):
            return {"findings": [], "assets": []}

    class Weird:
        def fetch(self):
            return {"findings": "nope"}

    client, _ = server(build_app(tmp_path, source_factories={"qualys": Broken, "microsoft": Empty}))
    broken = client.call("POST", "/api/sources/fetch", {"source": "qualys"})
    assert broken.status == 502
    assert "HTTP 500" in broken.data["error"]
    empty = client.call("POST", "/api/sources/fetch", {"source": "microsoft"})
    assert empty.status == 422
    assert "no findings" in empty.data["error"]
    other, _ = server(build_app(tmp_path / "second", source_factories={"qualys": Weird}))
    weird = other.call("POST", "/api/sources/fetch", {"source": "qualys"})
    assert weird.status == 502
    assert "unexpected result" in weird.data["error"]


def test_ticket_detail_includes_the_stored_asset(tmp_path, server):
    client, _ = server(build_app(tmp_path))
    assert client.call("POST", "/api/sources/fetch", {"source": "file", "text": json.dumps([FINDING])}).status == 200
    client.call("POST", "/api/analyze", {})
    detail = client.call("GET", "/api/tickets/SCAN-001").data
    assert detail["asset"]["name"] == "web-01"
    assert detail["asset"]["source"] == "file"


def test_workflow_endpoints_need_a_session(tmp_path, server):
    client, _ = server(build_app(tmp_path))
    anonymous = Client(client.port)
    assert anonymous.call("GET", "/api/assets").status == 401
    assert anonymous.call("POST", "/api/sources/fetch", {"source": "file", "text": "[]"}).status == 401
    assert anonymous.call("POST", "/api/tickets/SYN-001/remediate", {}).status == 401


def test_remediate_runs_the_agent_and_closes_the_ticket(tmp_path, server):
    app = build_app(tmp_path, agent_factory=lambda: FakeDeepSeek(FULL_SCRIPT))
    client, _ = server(app)
    client.call("POST", "/api/analyze", {})
    result = client.call("POST", "/api/tickets/SYN-001/remediate", {"engine": "deepseek"})
    assert result.status == 200
    assert result.data["closed"] is True
    assert result.data["remediation"]["status"] == "completed"
    assert result.data["remediation"]["engine"] == "deepseek"
    assert result.data["remediation"]["id"] == 1
    assert result.data["asset"]["name"] == "web-01"
    ticket = result.data["ticket"]
    assert ticket["status"] == "closed"
    assert ticket["closed_at"]
    assert [entry["action"] for entry in ticket["history"]][-2:] == ["remediated", "closed"]
    detail = client.call("GET", "/api/tickets/SYN-001").data["ticket"]
    assert detail["remediation"]["verified"] is True
    assert client.call("GET", "/api/overview").data["stats"]["closed"] == 1
    audit = client.call("GET", "/api/audit?limit=1").data["audit"][0]
    assert audit["action"] == "ticket.remediate" and audit["target"] == "SYN-001"
    again = client.call("POST", "/api/tickets/SYN-001/remediate", {})
    assert again.status == 409
    assert "already closed" in again.data["error"]


def test_remediate_engine_choice(tmp_path, server):
    client, _ = server(build_app(tmp_path))
    client.call("POST", "/api/analyze", {})
    missing = client.call("POST", "/api/tickets/SYN-002/remediate", {"engine": "deepseek"})
    assert missing.status == 409
    assert "DEEPSEEK_API_KEY" in missing.data["error"]
    simulated = client.call("POST", "/api/tickets/SYN-002/remediate", {"engine": "auto"})
    assert simulated.status == 200
    assert simulated.data["remediation"]["engine"] == "simulated"
    assert simulated.data["closed"] is True
    assert client.call("POST", "/api/tickets/NOPE-9/remediate", {}).status == 404
    assert client.call("POST", "/api/tickets/SYN-002/remediate", {"engine": "magic"}).status == 400


def test_failed_remediation_leaves_the_ticket_open(tmp_path, server):
    class FailingRunner(SimulatedRunner):
        def verify(self, arguments):
            return {"passed": False, "evidence": "re-scan still reports the finding"}

    script = [
        tool_call("inspect_asset", {}, "c1"),
        tool_call("apply_fix", {"action": "patch", "target": "openssl", "command": "upgrade"}, "c2"),
        tool_call("verify_fix", {"check": "openssl version"}, "c3"),
        tool_call("finish", {"summary": "Upgrade did not clear the finding.", "success": True}, "c4"),
    ]
    app = build_app(tmp_path, agent_factory=lambda: FakeDeepSeek(script),
                    runner_factory=lambda asset, ticket: FailingRunner(asset, "SYN-001"))
    client, _ = server(app)
    client.call("POST", "/api/analyze", {})
    result = client.call("POST", "/api/tickets/SYN-001/remediate", {"engine": "deepseek"})
    assert result.status == 200
    assert result.data["closed"] is False
    assert result.data["remediation"]["status"] == "failed"
    assert result.data["ticket"]["status"] != "closed"
    assert result.data["ticket"]["history"][-1]["action"] == "remediation.failed"
    assert client.call("GET", "/api/overview").data["stats"]["closed"] == 0


def test_deepseek_errors_are_returned_as_502_and_recorded(tmp_path, server):
    client, _ = server(build_app(tmp_path, agent_factory=lambda: FakeDeepSeek([])))
    client.call("POST", "/api/analyze", {})
    result = client.call("POST", "/api/tickets/SYN-001/remediate", {"engine": "deepseek"})
    assert result.status == 502
    assert "script exhausted" in result.data["error"]
    ticket = client.call("GET", "/api/tickets/SYN-001").data["ticket"]
    assert ticket["remediation"]["status"] == "error"
    assert ticket["status"] != "closed"


def test_csv_export_includes_the_fix_date(tmp_path, server):
    client, _ = server(build_app(tmp_path))
    client.call("POST", "/api/analyze", {})
    export = client.call("GET", "/api/tickets/export?format=csv")
    rows = list(csv.DictReader(io.StringIO(export.raw.decode("utf-8"))))
    assert len(rows) == 6
    assert all(row["fix_by"] for row in rows)


def test_remediate_with_the_local_engine(tmp_path, server):
    class FakeLocal(FakeDeepSeek):
        engine = "local"

        def __init__(self, script):
            super().__init__(script, model="qwen2.5:7b-instruct")

    app = build_app(tmp_path, local_factory=lambda: FakeLocal(FULL_SCRIPT))
    client, _ = server(app)
    client.call("POST", "/api/analyze", {})
    result = client.call("POST", "/api/tickets/SYN-001/remediate", {"engine": "local"})
    assert result.status == 200
    assert result.data["closed"] is True
    assert result.data["remediation"]["engine"] == "local"
    assert result.data["remediation"]["model"] == "qwen2.5:7b-instruct"
    assert result.data["remediation"]["verified"] is True
    audit = client.call("GET", "/api/audit?limit=1").data["audit"][0]
    assert audit["target"] == "SYN-001" and "local: completed" in audit["detail"]


def test_deepseek_and_local_engines_use_their_own_factories(tmp_path, server):
    class FakeLocal(FakeDeepSeek):
        engine = "local"

    app = build_app(tmp_path, deepseek_factory=lambda: FakeDeepSeek(FULL_SCRIPT),
                    local_factory=lambda: FakeLocal(FULL_SCRIPT))
    client, _ = server(app)
    client.call("POST", "/api/analyze", {})
    remote = client.call("POST", "/api/tickets/SYN-001/remediate", {"engine": "deepseek"})
    assert remote.status == 200
    assert remote.data["remediation"]["engine"] == "deepseek"
    local = client.call("POST", "/api/tickets/SYN-002/remediate", {"engine": "local"})
    assert local.status == 200
    assert local.data["remediation"]["engine"] == "local"


def test_local_engine_without_a_server_is_reported(tmp_path, server):
    client, _ = server(build_app(tmp_path))
    client.call("POST", "/api/analyze", {})
    missing = client.call("POST", "/api/tickets/SYN-002/remediate", {"engine": "local"})
    assert missing.status == 409
    assert missing.data["error"] == ("no local LLM is reachable at " + DEAD_LOCAL_URL + ": start Ollama or set "
                                     "LOCAL_LLM_URL and LOCAL_LLM_MODEL, then restart the panel")
    auto = client.call("POST", "/api/tickets/SYN-002/remediate", {})
    assert auto.status == 200
    assert auto.data["remediation"]["engine"] == "simulated"


def test_demo_source_loads_a_thousand_assets_and_findings(tmp_path, server):
    client, _ = server(build_app(tmp_path))
    pulled = client.call("POST", "/api/sources/fetch", {"source": "demo"})
    assert pulled.status == 200
    assert pulled.data["source"] == "demo"
    assert pulled.data["count"] == 1000 == len(pulled.data["findings"])
    assets = client.call("GET", "/api/assets").data["assets"]
    assert len(assets) == 1000 and assets[0]["source"] == "demo"
    audit = client.call("GET", "/api/audit?limit=1").data["audit"][0]
    assert audit["action"] == "source.fetch" and audit["target"] == "demo"
    assert "1000 finding(s), 1000 asset(s)" == audit["detail"]
    small = client.call("POST", "/api/sources/fetch", {"source": "demo", "count": 25})
    assert small.status == 200 and small.data["count"] == 25
    assert len(client.call("GET", "/api/findings").data["findings"]) == 25
    for bad in (0, -5, MAX_DEMO + 1, "lots", True):
        assert client.call("POST", "/api/sources/fetch", {"source": "demo", "count": bad}).status == 400


def test_pipeline_turns_a_thousand_demo_findings_into_tickets(tmp_path, server):
    client, _ = server(build_app(tmp_path))
    assert client.call("POST", "/api/sources/fetch", {"source": "demo"}).status == 200
    result = client.call("POST", "/api/analyze", {})
    assert result.status == 200
    assert result.data["run"]["tickets"] == 1000
    stats = result.data["stats"]
    assert stats["findings"] == 1000 and stats["assets"] == 1000 and stats["tickets"] == 1000
    tickets = client.call("GET", "/api/tickets").data["tickets"]
    assert len(tickets) == 1000
    assert all(ticket["fix_by"] for ticket in tickets)
    assert {ticket["urgency"] for ticket in tickets} <= {"1", "2", "3"}
    detail = client.call("GET", "/api/tickets/DEMO-0001").data
    assert detail["asset"]["name"] == detail["ticket"]["asset"]
    assert detail["asset"]["source"] == "demo"
    closed = client.call("POST", "/api/tickets/DEMO-0001/remediate", {"engine": "simulated"})
    assert closed.status == 200 and closed.data["closed"] is True
    assert client.call("GET", "/api/overview").data["stats"]["closed"] == 1
