import io
import json

import pytest

from vulnremediation.ingest import Finding
from vulnremediation.pipeline import ROOT, run
from vulnremediation.tickets import ServiceNowClient


@pytest.fixture(scope="module")
def tickets():
    return {t["correlation_id"]: t for t in run(ROOT / "data" / "findings.json")}


def test_every_finding_gets_a_ticket(tickets):
    assert len(tickets) == 6


def test_critical_exposed_finding_is_top_priority(tickets):
    assert tickets["SYN-001"]["urgency"] == "1"
    assert tickets["SYN-001"]["assignment_group"] == "Infrastructure"


def test_uncovered_finding_goes_to_triage(tickets):
    assert tickets["SYN-006"]["assignment_group"] == "Security Triage"


def test_invalid_cvss_is_rejected():
    with pytest.raises(ValueError):
        Finding("x", "t", "d", 11, False, False, 1, "a")


def test_servicenow_request():
    seen = {}

    def fake(request, timeout):
        seen["url"] = request.full_url
        return io.BytesIO(json.dumps({"result": {"number": "INC1"}}).encode())

    client = ServiceNowClient("https://example.service-now.com", "u", "p", opener=fake)
    assert client.create({})["number"] == "INC1"
    assert seen["url"].endswith("/api/now/table/incident")


def test_plain_http_is_refused():
    with pytest.raises(ValueError):
        ServiceNowClient("http://example.com", "u", "p")
