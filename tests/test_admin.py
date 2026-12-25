"""Tests for the admin panel: sessions, ticket review, findings, knowledge and settings."""
import csv
import http.client
import io
import json
import shutil
import threading

import pytest

from vulnremediation.admin import AdminApp, make_server
from vulnremediation.store import ROOT, AdminStore


class FakeSnow:
    """Stand-in for ServiceNowClient. Records the tickets it created and can be told to fail."""

    def __init__(self):
        self.created = []
        self.fail = False

    def create(self, ticket):
        if self.fail:
            raise RuntimeError("ServiceNow is unreachable")
        self.created.append(ticket["correlation_id"])
        return {"number": f"INC{len(self.created):04d}"}


class Result:
    def __init__(self, status, data, raw, headers):
        self.status = status
        self.data = data
        self.raw = raw
        self.headers = headers

    @property
    def text(self):
        return self.raw.decode("utf-8")


class Client:
    """Tiny HTTP client that keeps the session cookie between requests."""

    def __init__(self, port):
        self.port = port
        self.cookie = None

    def call(self, method, path, body=None, content_type="application/json"):
        headers = {}
        if self.cookie:
            headers["Cookie"] = self.cookie
        payload = None
        if body is not None:
            payload = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
        if method in ("POST", "DELETE") and content_type:
            headers["Content-Type"] = content_type
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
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


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    """Keep credential-dependent behaviour predictable no matter what the developer exported."""
    for name in ("ADMIN_PASSWORD", "ANTHROPIC_API_KEY", "LLM_MODEL", "SNOW_URL", "SNOW_USER", "SNOW_PASSWORD",
                 "DEEPSEEK_API_KEY", "DEEPSEEK_MODEL", "DEEPSEEK_BASE_URL", "QUALYS_URL", "QUALYS_USER",
                 "QUALYS_PASSWORD", "MS_DEFENDER_TOKEN", "MS_DEFENDER_URL", "LOCAL_LLM_URL", "LOCAL_LLM_MODEL",
                 "LOCAL_LLM_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    # Nothing listens on the discard port, so a local LLM running on the developer's machine is never used.
    monkeypatch.setenv("LOCAL_LLM_URL", "http://127.0.0.1:9/v1")


def build_app(tmp_path, password="test-password", knowledge=True):
    folder = tmp_path / "knowledge"
    if knowledge:
        shutil.copytree(ROOT / "data" / "knowledge", folder)
    store = AdminStore(tmp_path / "state.json", knowledge_dir=folder,
                       seed_findings=ROOT / "data" / "findings.json")
    snow = FakeSnow()
    application = AdminApp(store, password=password, snow_factory=lambda: snow)
    application.snow = snow
    return application


@pytest.fixture
def app(tmp_path):
    return build_app(tmp_path)


@pytest.fixture
def serve():
    """Start a server for an AdminApp on a free port and return a Client for it."""
    running = []

    def start(application):
        httpd = make_server(application, "127.0.0.1", 0)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        running.append((httpd, thread))
        return Client(httpd.server_address[1])

    yield start
    for httpd, thread in running:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=10)


@pytest.fixture
def client(app, serve):
    return serve(app)


@pytest.fixture
def admin(client):
    result = client.call("POST", "/api/login", {"password": "test-password"})
    assert result.status == 200, result.data
    return client


# --- page and sessions --------------------------------------------------
def test_page_and_session_are_public(client):
    page = client.call("GET", "/")
    assert page.status == 200
    assert page.headers["content-type"].startswith("text/html")
    assert "VulnRemediation" in page.text
    assert page.headers["x-frame-options"] == "DENY"
    session = client.call("GET", "/api/session")
    assert session.status == 200
    assert session.data == {"authenticated": False, "default_password": False}


def test_api_needs_a_session(client):
    for method, path in [("GET", "/api/overview"), ("GET", "/api/tickets"), ("GET", "/api/audit"),
                         ("POST", "/api/analyze"), ("POST", "/api/settings"), ("POST", "/api/tickets/send"),
                         ("DELETE", "/api/knowledge/tls.md")]:
        body = None if method == "GET" else {}
        result = client.call(method, path, body)
        assert result.status == 401, f"{method} {path}"
        assert "Sign in" in result.data["error"]


def test_writes_must_be_json(client):
    result = client.call("POST", "/api/login", "password=test-password",
                         content_type="application/x-www-form-urlencoded")
    assert result.status == 415
    assert "Content-Type" in result.data["error"]


def test_wrong_password_then_login(client, app):
    wrong = client.call("POST", "/api/login", {"password": "nope"})
    assert wrong.status == 401
    assert wrong.data["error"] == "Incorrect password."
    assert client.cookie is None
    assert client.call("GET", "/api/session").data["authenticated"] is False
    assert len(app.store.audit(10)) == 1
    assert app.store.audit(1)[0]["action"] == "login.failed"

    good = client.call("POST", "/api/login", {"password": "test-password"})
    assert good.status == 200
    assert good.data == {"ok": True}
    assert good.headers["set-cookie"].startswith("vg_session=")
    assert "HttpOnly" in good.headers["set-cookie"]
    assert "SameSite=Strict" in good.headers["set-cookie"]
    assert client.call("GET", "/api/session").data["authenticated"] is True
    assert client.call("GET", "/api/overview").status == 200
    assert app.store.audit(1)[0]["action"] == "login"


def test_non_string_password_is_rejected(client):
    result = client.call("POST", "/api/login", {"password": 12345})
    assert result.status == 401
    assert client.cookie is None


def test_login_is_throttled(client):
    for _ in range(5):
        assert client.call("POST", "/api/login", {"password": "nope"}).status == 401
    locked = client.call("POST", "/api/login", {"password": "test-password"})
    assert locked.status == 429
    assert "Too many failed attempts" in locked.data["error"]
    assert client.cookie is None


def test_logout_drops_the_session(admin):
    assert admin.call("GET", "/api/overview").status == 200
    assert admin.call("POST", "/api/logout", {}).status == 200
    assert admin.call("GET", "/api/overview").status == 401
    assert admin.call("GET", "/api/session").data["authenticated"] is False


def test_unknown_routes_are_404(admin):
    assert admin.call("GET", "/nope").status == 404
    assert admin.call("GET", "/api/nope").data["error"] == "Not found"


def test_development_password_is_flagged(tmp_path, serve):
    client = serve(build_app(tmp_path, password=None))
    assert client.call("GET", "/api/session").data == {"authenticated": False, "default_password": True}
    assert client.call("POST", "/api/login", {"password": "admin"}).status == 200
    overview = client.call("GET", "/api/overview").data
    assert overview["config"]["default_password"] is True
    assert overview["config"]["llm"] is False
    assert overview["config"]["servicenow"] is False


# --- overview and pipeline ----------------------------------------------
def test_overview_reports_stats_and_enums(admin):
    data = admin.call("GET", "/api/overview").data
    assert data["stats"]["findings"] == 6
    assert data["stats"]["tickets"] == 0
    assert data["stats"]["knowledge_notes"] >= 1
    assert data["enums"]["statuses"] == ["new", "in_review", "approved", "sent", "closed"]
    assert data["enums"]["priorities"] == ["1", "2", "3"]
    assert "Infrastructure" in data["enums"]["groups"]
    assert data["enums"]["flow"]["new"] == ["approved", "closed", "in_review"]
    assert data["enums"]["flow"]["closed"] == ["new"]
    assert data["settings"] == {"review_confidence": 0.6, "high_risk": 70, "medium_risk": 40}
    assert data["runs"] == []
    assert data["audit"][0]["action"] == "login"


def test_analyze_builds_the_same_tickets_as_the_cli(admin):
    result = admin.call("POST", "/api/analyze", {})
    assert result.status == 200
    assert result.data["run"]["tickets"] == 6
    assert result.data["run"]["findings"] == 6
    assert result.data["run"]["trigger"] == "panel"
    assert result.data["stats"]["tickets"] == 6
    tickets = {ticket["correlation_id"]: ticket for ticket in result.data["tickets"]}
    assert len(tickets) == 6
    assert tickets["SYN-001"]["urgency"] == "1"
    assert tickets["SYN-001"]["assignment_group"] == "Infrastructure"
    assert tickets["SYN-006"]["assignment_group"] == "Security Triage"
    assert all(ticket["status"] == "new" for ticket in tickets.values())
    assert all(ticket["history"][-1]["action"] == "analyzed" for ticket in tickets.values())


def test_llm_analysis_needs_credentials(admin):
    result = admin.call("POST", "/api/analyze", {"llm": True})
    assert result.status == 409
    assert "ANTHROPIC_API_KEY" in result.data["error"]
    assert admin.call("GET", "/api/tickets").data["count"] == 0


def test_ticket_filters(admin):
    admin.call("POST", "/api/analyze", {})
    assert admin.call("GET", "/api/tickets").data["count"] == 6
    top = admin.call("GET", "/api/tickets?priority=1").data["tickets"]
    assert top and all(ticket["urgency"] == "1" for ticket in top)
    triage = admin.call("GET", "/api/tickets?group=Security+Triage").data["tickets"]
    assert [ticket["correlation_id"] for ticket in triage] == ["SYN-006"]
    queue = admin.call("GET", "/api/tickets?review=1").data["tickets"]
    assert queue and all(ticket["review_required"] for ticket in queue)
    search = admin.call("GET", "/api/tickets?q=syn-006").data["tickets"]
    assert [ticket["correlation_id"] for ticket in search] == ["SYN-006"]
    assert admin.call("GET", "/api/tickets?status=approved").data["count"] == 0


def test_ticket_detail_and_missing_ticket(admin):
    admin.call("POST", "/api/analyze", {})
    detail = admin.call("GET", "/api/tickets/SYN-001").data["ticket"]
    assert detail["correlation_id"] == "SYN-001"
    assert detail["sources"]
    assert admin.call("GET", "/api/tickets/NOPE-1").status == 404


# --- review workflow ----------------------------------------------------
def test_status_transitions_follow_the_flow(admin):
    admin.call("POST", "/api/analyze", {})
    direct = admin.call("POST", "/api/tickets/SYN-001", {"status": "sent"})
    assert direct.status == 400
    assert "send action" in direct.data["error"]
    assert admin.call("POST", "/api/tickets/SYN-001", {"status": "bogus"}).status == 400
    assert admin.call("POST", "/api/tickets/SYN-001", {"priority": "9"}).status == 400
    assert admin.call("POST", "/api/tickets/SYN-001", {"assignment_group": "Nobody"}).status == 400
    assert admin.call("POST", "/api/tickets/SYN-001", {"nothing": 1}).status == 400
    assert admin.call("POST", "/api/tickets/NOPE-1", {"status": "approved"}).status == 404

    review = admin.call("POST", "/api/tickets/SYN-001", {"status": "in_review"}).data["ticket"]
    assert review["status"] == "in_review"
    approved = admin.call("POST", "/api/tickets/SYN-001", {"status": "approved"}).data["ticket"]
    assert approved["status"] == "approved"
    closed = admin.call("POST", "/api/tickets/SYN-001", {"status": "closed"}).data["ticket"]
    assert closed["status"] == "closed"
    blocked = admin.call("POST", "/api/tickets/SYN-001", {"status": "approved"})
    assert blocked.status == 400
    assert blocked.data["error"] == "cannot move a ticket from closed to approved"
    reopened = admin.call("POST", "/api/tickets/SYN-001", {"status": "new"}).data["ticket"]
    assert reopened["status"] == "new"
    unchanged = admin.call("POST", "/api/tickets/SYN-001", {"status": "new"})
    assert unchanged.status == 200 and unchanged.data["ticket"]["status"] == "new"


def test_manual_assignment_survives_a_rerun(admin):
    admin.call("POST", "/api/analyze", {})
    changed = admin.call("POST", "/api/tickets/SYN-001", {
        "assignment_group": "Application Security", "priority": "3", "assignee": "ada@example.com"}).data["ticket"]
    assert changed["assignment_group"] == "Application Security"
    assert changed["urgency"] == "3"
    assert changed["impact"] == "3"
    assert changed["assignee"] == "ada@example.com"
    assert changed["manual_assignment"] is True

    admin.call("POST", "/api/analyze", {})
    rerun = admin.call("GET", "/api/tickets/SYN-001").data["ticket"]
    assert rerun["assignment_group"] == "Application Security"
    assert rerun["urgency"] == "3"
    assert rerun["assignee"] == "ada@example.com"
    assert sum(1 for entry in rerun["history"] if entry["action"] == "analyzed") == 2


def test_reviewer_note_is_recorded(admin):
    admin.call("POST", "/api/analyze", {})
    ticket = admin.call("POST", "/api/tickets/SYN-002", {"note": "Owned by the platform team."}).data["ticket"]
    assert [note["text"] for note in ticket["notes"]] == ["Owned by the platform team."]
    assert ticket["notes"][0]["actor"] == "admin"
    assert "note added" in ticket["history"][-1]["detail"]
    audit = admin.call("GET", "/api/audit?limit=5").data["audit"]
    assert audit[0]["action"] == "ticket.update"
    assert audit[0]["target"] == "SYN-002"


# --- sending to ServiceNow ----------------------------------------------
def test_send_requires_approval_and_records_the_incident(admin, app):
    admin.call("POST", "/api/analyze", {})
    early = admin.call("POST", "/api/tickets/send", {"ids": ["SYN-001"]}).data
    assert early["sent"] == 0
    assert early["results"] == [{"id": "SYN-001", "outcome": "skipped",
                                 "detail": "approve the ticket before sending"}]
    assert app.snow.created == []

    admin.call("POST", "/api/tickets/SYN-001", {"status": "approved"})
    sent = admin.call("POST", "/api/tickets/send", {"ids": ["SYN-001"]}).data
    assert sent["sent"] == 1
    assert sent["results"] == [{"id": "SYN-001", "outcome": "sent", "number": "INC0001"}]
    assert app.snow.created == ["SYN-001"]
    ticket = admin.call("GET", "/api/tickets/SYN-001").data["ticket"]
    assert ticket["status"] == "sent"
    assert ticket["snow_number"] == "INC0001"

    again = admin.call("POST", "/api/tickets/send", {"ids": ["SYN-001"]}).data
    assert again["sent"] == 0
    assert again["results"][0]["outcome"] == "skipped"
    assert "already sent as INC0001" in again["results"][0]["detail"]
    assert admin.call("GET", "/api/audit?limit=1").data["audit"][0]["action"] == "ticket.send"


def test_send_reports_unknown_ids_and_client_errors(admin, app):
    admin.call("POST", "/api/analyze", {})
    admin.call("POST", "/api/tickets/SYN-002", {"status": "approved"})
    app.snow.fail = True
    data = admin.call("POST", "/api/tickets/send", {"ids": ["SYN-002", "NOPE-9"]}).data
    outcomes = {entry["id"]: entry for entry in data["results"]}
    assert outcomes["SYN-002"]["outcome"] == "error"
    assert outcomes["SYN-002"]["detail"] == "RuntimeError: ServiceNow is unreachable"
    assert outcomes["NOPE-9"] == {"id": "NOPE-9", "outcome": "error", "detail": "unknown ticket"}
    assert data["sent"] == 0
    assert admin.call("GET", "/api/tickets/SYN-002").data["ticket"]["status"] == "approved"
    assert admin.call("POST", "/api/tickets/send", {"ids": []}).status == 400
    assert admin.call("POST", "/api/tickets/send", {"ids": "SYN-002"}).status == 400


def test_send_without_servicenow_settings(tmp_path, serve):
    store = AdminStore(tmp_path / "state.json", knowledge_dir=tmp_path / "knowledge",
                       seed_findings=ROOT / "data" / "findings.json")
    client = serve(AdminApp(store, password="test-password"))
    assert client.call("POST", "/api/login", {"password": "test-password"}).status == 200
    result = client.call("POST", "/api/tickets/send", {"ids": ["SYN-001"]})
    assert result.status == 409
    assert "SNOW_URL" in result.data["error"]


def test_export_csv_and_json(admin):
    admin.call("POST", "/api/analyze", {})
    csv_export = admin.call("GET", "/api/tickets/export?format=csv")
    assert csv_export.status == 200
    assert csv_export.headers["content-type"].startswith("text/csv")
    assert csv_export.headers["content-disposition"].startswith("attachment; filename=")
    assert csv_export.headers["content-disposition"].endswith('.csv"')
    rows = list(csv.DictReader(io.StringIO(csv_export.text)))
    assert len(rows) == 6
    assert {row["correlation_id"] for row in rows} >= {"SYN-001", "SYN-006"}
    json_export = admin.call("GET", "/api/tickets/export")
    assert json_export.headers["content-type"].startswith("application/json")
    assert len(json.loads(json_export.text)) == 6


# --- findings -----------------------------------------------------------
NEW_FINDING = {"id": "SCAN-007", "title": "Exposed admin interface",
               "description": "An admin console is reachable from the internet.",
               "cvss": 9.1, "internet_facing": True, "exploit_available": False,
               "asset_criticality": 4, "asset": "portal.example.com"}


def test_findings_crud(admin):
    listed = admin.call("GET", "/api/findings").data["findings"]
    assert len(listed) == 6
    assert {finding["id"] for finding in listed} >= {"SYN-001", "SYN-006"}

    created = admin.call("POST", "/api/findings", NEW_FINDING)
    assert created.status == 200
    assert created.data["finding"]["id"] == "SCAN-007"
    assert created.data["finding"]["cvss"] == 9.1
    assert len(created.data["findings"]) == 7

    edited = admin.call("POST", "/api/findings", {**NEW_FINDING, "cvss": 9.8, "exploit_available": "true"})
    assert edited.status == 200
    assert len(edited.data["findings"]) == 7
    stored = {finding["id"]: finding for finding in edited.data["findings"]}["SCAN-007"]
    assert stored["cvss"] == 9.8
    assert stored["exploit_available"] is True

    bad = {**NEW_FINDING, "id": "SCAN-008", "cvss": 11}
    rejected = admin.call("POST", "/api/findings", bad)
    assert rejected.status == 400
    assert admin.call("POST", "/api/findings", {**NEW_FINDING, "id": "has space"}).status == 400
    assert admin.call("POST", "/api/findings", {**NEW_FINDING, "title": "  "}).status == 400
    assert admin.call("POST", "/api/findings", {**NEW_FINDING, "asset_criticality": 2.5}).status == 400

    deleted = admin.call("DELETE", "/api/findings/SCAN-007")
    assert deleted.status == 200
    assert deleted.data["deleted"] == "SCAN-007"
    assert len(deleted.data["findings"]) == 6
    assert admin.call("DELETE", "/api/findings/SCAN-007").status == 404
    audit = [entry["action"] for entry in admin.call("GET", "/api/audit?limit=10").data["audit"]]
    assert "finding.save" in audit and "finding.delete" in audit


def test_findings_import_json_and_csv(admin):
    imported = admin.call("POST", "/api/findings/import", {"text": json.dumps([NEW_FINDING])})
    assert imported.status == 200
    assert imported.data["count"] == 1
    assert imported.data["findings"][0]["asset"] == "portal.example.com"

    csv_text = ("id,title,description,cvss,internet_facing,exploit_available,asset_criticality,asset\n"
                'IMP-2,Unpatched TLS,"Old TLS versions are enabled.",7.4,true,false,3,edge.example.com\n'
                'IMP-3,Verbose errors,"Stack traces reach users.",4.3,false,false,2,api.example.com\n')
    from_csv = admin.call("POST", "/api/findings/import", {"text": csv_text})
    assert from_csv.status == 200
    assert [finding["id"] for finding in from_csv.data["findings"]] == ["IMP-2", "IMP-3"]
    assert from_csv.data["findings"][0]["internet_facing"] is True
    assert from_csv.data["findings"][0]["cvss"] == 7.4

    assert admin.call("POST", "/api/findings/import", {"text": "   "}).status == 400
    assert admin.call("POST", "/api/findings/import", {"text": "[]"}).status == 400
    assert admin.call("POST", "/api/findings/import", {"text": '[{"id": "BROKEN"'}).status == 400
    assert admin.call("POST", "/api/findings/import", {"text": "not a finding"}).status == 400
    assert admin.call("POST", "/api/findings/import", {"text": json.dumps([NEW_FINDING, NEW_FINDING])}).status == 400
    # Failed imports leave the store untouched.
    assert len(admin.call("GET", "/api/findings").data["findings"]) == 2

    reset = admin.call("POST", "/api/findings/reset", {})
    assert reset.status == 200
    assert reset.data["count"] == 6
    assert {finding["id"] for finding in reset.data["findings"]} >= {"SYN-001", "SYN-006"}


# --- knowledge base -----------------------------------------------------
def test_knowledge_crud_and_search(admin, app):
    notes = admin.call("GET", "/api/knowledge").data["notes"]
    assert sorted(note["name"] for note in notes) == ["credentials.md", "injection.md", "patching.md", "tls.md"]
    assert all(note["size"] > 0 for note in notes)

    content = "# Quarantine runbook\n\nRotate API keys quarterly and quarantine the flux capacitor."
    saved = admin.call("POST", "/api/knowledge", {"name": "quarantine.md", "content": content})
    assert saved.status == 200
    assert saved.data["note"]["name"] == "quarantine.md"
    assert saved.data["note"]["size"] >= len(content)
    assert "quarantine.md" in [note["name"] for note in saved.data["notes"]]

    loaded = admin.call("GET", "/api/knowledge/quarantine.md")
    assert loaded.status == 200
    assert loaded.data["name"] == "quarantine.md"
    assert loaded.data["content"].startswith("# Quarantine runbook")

    found = admin.call("POST", "/api/knowledge/search", {"query": "quarantine the flux capacitor", "limit": 3})
    assert found.status == 200
    assert found.data["results"][0]["source"] == "quarantine.md"
    assert found.data["results"][0]["score"] > 0
    assert "flux capacitor" in found.data["results"][0]["excerpt"]
    assert admin.call("POST", "/api/knowledge/search", {"query": "   "}).status == 400
    assert admin.call("POST", "/api/knowledge/search", {"query": "tls", "limit": "abc"}).status == 400

    deleted = admin.call("DELETE", "/api/knowledge/quarantine.md")
    assert deleted.status == 200
    assert deleted.data["deleted"] == "quarantine.md"
    assert "quarantine.md" not in [note["name"] for note in deleted.data["notes"]]
    assert not (app.store.knowledge_dir / "quarantine.md").exists()
    assert admin.call("GET", "/api/knowledge/quarantine.md").status == 404
    assert admin.call("DELETE", "/api/knowledge/quarantine.md").status == 404


def test_knowledge_rejects_unsafe_names(admin, app):
    traversal = admin.call("GET", "/api/knowledge/..%2F..%2Fsecret.md")
    assert traversal.status == 400
    assert "notes must live in the knowledge folder" in traversal.data["error"] or "note names" in traversal.data["error"]
    assert admin.call("DELETE", "/api/knowledge/..%2Fevil.md").status == 400
    for name in ("../evil.md", "sub/evil.md", "UPPER.md", "no-extension", "spaces here.md", "", 5, None):
        result = admin.call("POST", "/api/knowledge", {"name": name, "content": "# note"})
        assert result.status == 400, name
    assert admin.call("POST", "/api/knowledge", {"name": "empty.md", "content": "   "}).status == 400
    assert admin.call("POST", "/api/knowledge", {"name": "huge.md", "content": "x" * 20001}).status == 400
    assert list(app.store.knowledge_dir.parent.glob("*.md")) == []
    assert sorted(path.name for path in app.store.knowledge_dir.glob("*.md")) == [
        "credentials.md", "injection.md", "patching.md", "tls.md"]


# --- settings and audit -------------------------------------------------
def test_settings_validation(admin):
    saved = admin.call("POST", "/api/settings", {"review_confidence": 0.5, "high_risk": 85, "medium_risk": 45})
    assert saved.status == 200
    assert saved.data["settings"] == {"review_confidence": 0.5, "high_risk": 85, "medium_risk": 45}
    assert admin.call("GET", "/api/overview").data["settings"] == saved.data["settings"]

    assert admin.call("POST", "/api/settings", {"review_confidence": 1.5}).status == 400
    assert admin.call("POST", "/api/settings", {"high_risk": 101}).status == 400
    assert admin.call("POST", "/api/settings", {"medium_risk": 90}).data["error"] == "medium_risk cannot be above high_risk"
    assert admin.call("POST", "/api/settings", {"high_risk": 10, "medium_risk": 20}).status == 400
    assert admin.call("POST", "/api/settings", {"theme": "dark"}).data["error"] == "unknown setting 'theme'"
    assert admin.call("POST", "/api/settings", {"high_risk": "steep"}).status == 400
    # Rejected updates never change what is stored.
    assert admin.call("GET", "/api/overview").data["settings"] == saved.data["settings"]


def test_settings_change_the_next_analysis(admin):
    admin.call("POST", "/api/settings", {"high_risk": 0, "medium_risk": 0})
    tickets = admin.call("POST", "/api/analyze", {}).data["tickets"]
    assert len(tickets) == 6
    assert {ticket["urgency"] for ticket in tickets} == {"1"}
    assert admin.call("GET", "/api/overview").data["stats"]["high_risk"] == 6


def test_audit_log_is_newest_first_and_bounded(admin):
    for step in range(3):
        admin.call("POST", "/api/settings", {"high_risk": 70 + step, "medium_risk": 40})
    audit = admin.call("GET", "/api/audit?limit=4").data["audit"]
    assert len(audit) == 4
    assert audit[0]["action"] == "settings.update"
    assert audit[1]["action"] == "settings.update"
    assert audit[0]["target"] == '{"high_risk": 72, "medium_risk": 40, "review_confidence": 0.6}'
    assert audit[-1]["action"] == "login"
    assert all({"at", "actor", "action", "target", "detail"} <= set(entry) for entry in audit)
    assert admin.call("GET", "/api/audit?limit=0").data["audit"]
    assert len(admin.call("GET", "/api/audit?limit=9999").data["audit"]) <= 1000
    assert admin.call("GET", "/api/audit?limit=nope").status == 400







