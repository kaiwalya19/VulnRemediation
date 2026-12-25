import io
import json
import urllib.error

import pytest

from vulnremediation.ingest import Finding, load_findings
from vulnremediation.pipeline import ROOT, run
from vulnremediation.tickets import ServiceNowClient, ServiceNowError


@pytest.fixture(scope="module")
def tickets():
    return {item["correlation_id"]: item for item in run(ROOT / "data" / "findings.json")}


def test_each_finding_gets_a_ticket(tickets):
    assert len(tickets) == 6


def test_critical_exposed_finding_is_top_priority(tickets):
    assert tickets["SYN-001"]["urgency"] == "1"
    assert tickets["SYN-001"]["assignment_group"] == "Infrastructure"


def test_uncovered_finding_goes_to_triage(tickets):
    assert tickets["SYN-006"]["assignment_group"] == "Security Triage"


@pytest.mark.parametrize("overrides", [
    {"cvss": 11}, {"cvss": True}, {"asset_criticality": 0},
    {"asset_criticality": True}, {"internet_facing": "false"},
    {"exploit_available": 0}, {"title": ""}, {"asset": ""},
])
def test_invalid_finding_is_rejected(overrides):
    values = dict(id="x", title="title", description="desc", cvss=5.0,
                  internet_facing=False, exploit_available=False,
                  asset_criticality=1, asset="host")
    values.update(overrides)
    with pytest.raises(ValueError):
        Finding(**values)


def test_ingest_rejects_duplicate_ids(tmp_path):
    row = dict(id="same", title="t", description="d", cvss=1,
               internet_facing=False, exploit_available=False,
               asset_criticality=1, asset="a")
    source = tmp_path / "findings.json"
    source.write_text(json.dumps([row, row]), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_findings(source)


def test_ingest_rejects_unknown_fields(tmp_path):
    row = dict(id="x", title="t", description="d", cvss=1,
               internet_facing=False, exploit_available=False,
               asset_criticality=1, asset="a", unexpected=True)
    source = tmp_path / "findings.json"
    source.write_text(json.dumps([row]), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown"):
        load_findings(source)


def test_plain_http_is_refused():
    with pytest.raises(ValueError):
        ServiceNowClient("http://example.com", "u", "p")


def test_empty_credentials_are_refused():
    with pytest.raises(ValueError):
        ServiceNowClient("https://example.com", "", "p")


def test_existing_incident_prevents_duplicate_create():
    calls = []

    def fake(request, timeout):
        calls.append(request)
        return io.BytesIO(json.dumps({"result": [{"number": "INC42", "sys_id": "abc"}]}).encode())

    client = ServiceNowClient("https://example.service-now.com", "u", "p", opener=fake)
    result = client.create({"correlation_id": "F-1", "short_description": "x"})
    assert result["number"] == "INC42"
    assert result["existing"] is True
    assert len(calls) == 1
    assert calls[0].get_method() == "GET"


def test_missing_correlation_allows_create():
    calls = []

    def fake(request, timeout):
        calls.append(request)
        data = {"result": []} if request.get_method() == "GET" else {"result": {"number": "INC1"}}
        return io.BytesIO(json.dumps(data).encode())

    client = ServiceNowClient("https://example.service-now.com", "u", "p", opener=fake)
    result = client.create({"correlation_id": "F-2", "short_description": "x"})
    assert result["number"] == "INC1"
    assert [request.get_method() for request in calls] == ["GET", "POST"]


def test_lookup_failure_fails_closed():
    def fake(request, timeout):
        raise urllib.error.URLError("offline")

    client = ServiceNowClient("https://example.service-now.com", "u", "p",
                              opener=fake, retries=0, sleep=lambda _: None)
    with pytest.raises(ServiceNowError, match="duplicate check failed"):
        client.create({"correlation_id": "F-3"})


def test_dry_run_never_calls_remote():
    def fail(*args, **kwargs):
        raise AssertionError("network must not be called")

    client = ServiceNowClient("https://example.service-now.com", "u", "p", opener=fail)
    assert client.create({"correlation_id": "F-4"}, dry_run=True)["dry_run"] is True
