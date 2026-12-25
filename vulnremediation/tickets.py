"""ServiceNow integration with explicit opt-in and duplicate reconciliation."""
import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

TEAMS = {"patching": "Infrastructure", "configuration": "Platform Operations", "application": "Application Security"}


def build_ticket(finding, category, confidence, risk, text, sources):
    needs_review = confidence < 0.6 or not sources
    priority = "1" if risk >= 70 else "2" if risk >= 40 else "3"
    return {
        "correlation_id": finding.id,
        "short_description": f"[{finding.id}] {finding.title} on {finding.asset}",
        "description": (
            f"Risk indicator: {risk}/100 (synthetic demo model; not calibrated)\n"
            f"Category: {category} ({confidence:.0%})\n"
            f"Sources: {', '.join(sources) or 'none'}\n\n"
            f"Suggested remediation (verify first):\n{text}"
        ),
        "assignment_group": "Security Triage" if needs_review else TEAMS[category],
        "urgency": priority,
        "impact": priority,
    }


class ServiceNowError(RuntimeError):
    """ServiceNow request failed or returned an invalid response."""


class ServiceNowClient:
    """Small Table API client. Configure a unique indexed correlation field."""

    def __init__(self, base_url, user, password, opener=urllib.request.urlopen,
                 timeout=15, retries=2, correlation_field="correlation_id", sleep=time.sleep):
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
            raise ValueError("base_url must be an HTTPS origin without embedded credentials")
        if not user or not password:
            raise ValueError("ServiceNow credentials must not be empty")
        if timeout <= 0 or retries < 0 or retries > 5:
            raise ValueError("invalid timeout/retry configuration")
        if not correlation_field.replace("_", "").isalnum():
            raise ValueError("invalid correlation field")
        self.url = base_url.rstrip("/") + "/api/now/table/incident"
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.opener, self.timeout, self.retries = opener, timeout, retries
        self.correlation_field, self.sleep = correlation_field, sleep

    @classmethod
    def from_env(cls, opener=urllib.request.urlopen):
        required = ("SNOW_URL", "SNOW_USER", "SNOW_PASSWORD")
        missing = [key for key in required if not os.getenv(key)]
        if missing:
            raise ValueError("missing ServiceNow settings: " + ", ".join(missing))
        return cls(
            os.environ["SNOW_URL"], os.environ["SNOW_USER"], os.environ["SNOW_PASSWORD"],
            opener=opener, timeout=float(os.getenv("SNOW_TIMEOUT_SECONDS", "15")),
            retries=int(os.getenv("SNOW_RETRIES", "2")),
            correlation_field=os.getenv("SNOW_CORRELATION_FIELD", "correlation_id"),
        )

    def find_by_correlation(self, finding_id):
        query = urllib.parse.urlencode({
            "sysparm_query": f"{self.correlation_field}={finding_id}",
            "sysparm_limit": "1", "sysparm_fields": "sys_id,number",
        })
        request = urllib.request.Request(
            self.url + "?" + query,
            headers={"Authorization": self.auth, "Accept": "application/json"},
        )
        last_error = None
        for attempt in range(self.retries + 1):
            try:
                with self.opener(request, timeout=self.timeout) as response:
                    payload = json.load(response)
                if not isinstance(payload, dict) or not isinstance(payload.get("result"), list):
                    raise ServiceNowError("unexpected ServiceNow lookup response")
                return payload["result"][0] if payload["result"] else None
            except urllib.error.HTTPError as exc:
                if exc.code < 500 and exc.code != 429:
                    raise ServiceNowError(f"ServiceNow lookup rejected (HTTP {exc.code})") from exc
                last_error = exc
            except (TimeoutError, urllib.error.URLError, json.JSONDecodeError) as exc:
                last_error = exc
            if attempt < self.retries:
                self.sleep(min(2 ** attempt, 4))
        raise ServiceNowError("duplicate check failed; refusing to create incident") from last_error

    def create(self, ticket, dry_run=False):
        if dry_run:
            return {"number": "DRY-RUN", "dry_run": True}
        finding_id = str(ticket.get("correlation_id", "")).strip()
        if not finding_id:
            raise ValueError("ticket must contain correlation_id")
        existing = self.find_by_correlation(finding_id)
        if existing:
            return {**existing, "existing": True}
        payload = dict(ticket)
        payload[self.correlation_field] = finding_id
        request = urllib.request.Request(
            self.url, data=json.dumps(payload).encode(), method="POST",
            headers={"Authorization": self.auth, "Content-Type": "application/json", "Accept": "application/json"},
        )
        # A POST timeout is ambiguous; do not blindly retry a non-idempotent create.
        try:
            with self.opener(request, timeout=self.timeout) as response:
                result = json.load(response).get("result")
            if not isinstance(result, dict):
                raise ServiceNowError("unexpected ServiceNow create response")
            return result
        except (TimeoutError, urllib.error.URLError) as exc:
            existing = self.find_by_correlation(finding_id)
            if existing:
                return {**existing, "existing": True}
            raise ServiceNowError(
                "create outcome is unknown; verify the correlation field before retrying"
            ) from exc
