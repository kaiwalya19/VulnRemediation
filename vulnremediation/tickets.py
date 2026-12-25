import base64
import json
import urllib.request
from datetime import datetime, timedelta, timezone

TEAMS = {"patching": "Infrastructure", "configuration": "Platform Operations", "application": "Application Security"}
DEFAULT_THRESHOLDS = {"review_confidence": 0.6, "high_risk": 70, "medium_risk": 40}
# Fields this demo writes to the ServiceNow incident table. The admin panel stores more
# metadata on each ticket, so the client filters it out before calling the Table API.
INCIDENT_FIELDS = ("correlation_id", "short_description", "description", "assignment_group", "urgency", "impact")
# How many days a ticket of each priority has before its fix date. Kept separate from the
# settings object so the stored settings shape stays the three risk thresholds.
SLA_DAYS = {"1": 7, "2": 30, "3": 90}


def fix_by(priority, start=None):
    """Return the date a ticket of this priority should be fixed by, as YYYY-MM-DD."""
    base = start or datetime.now(timezone.utc)
    if isinstance(base, str):
        base = datetime.strptime(base[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    days = SLA_DAYS.get(str(priority), SLA_DAYS["3"])
    return (base + timedelta(days=days)).strftime("%Y-%m-%d")


def build_ticket(finding, category, confidence, risk, text, sources, thresholds=None):
    limits = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    needs_review = confidence < limits["review_confidence"] or not sources
    priority = "1" if risk >= limits["high_risk"] else "2" if risk >= limits["medium_risk"] else "3"
    return {
        "fix_by": fix_by(priority),
        "sla_days": SLA_DAYS[priority],
        "correlation_id": finding.id,
        "short_description": f"[{finding.id}] {finding.title} on {finding.asset}",
        "description": f"Risk score: {risk}/100\nCategory: {category} ({confidence:.0%})\n"
                       f"Sources: {', '.join(sources) or 'none'}\n\nSuggested remediation (verify first):\n{text}",
        "assignment_group": "Security Triage" if needs_review else TEAMS[category],
        "urgency": priority,
        "impact": priority,
        # Structured fields let the admin panel sort, filter and review without parsing the description.
        "category": category,
        "confidence": round(float(confidence), 4),
        "risk_score": int(risk),
        "review_required": needs_review,
        "sources": list(sources),
        "asset": finding.asset,
        "cvss": float(finding.cvss),
        "internet_facing": finding.internet_facing,
        "exploit_available": finding.exploit_available,
        "asset_criticality": finding.asset_criticality,
    }


class ServiceNowClient:
    """Minimal Table API client. Tested with a fake opener, not a live instance."""

    def __init__(self, base_url, user, password, opener=urllib.request.urlopen):
        if not base_url.startswith("https://"):
            raise ValueError("base_url must use https")
        self.url = base_url.rstrip("/") + "/api/now/table/incident"
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.opener = opener

    def create(self, ticket):
        payload = {name: ticket[name] for name in INCIDENT_FIELDS if name in ticket}
        request = urllib.request.Request(
            self.url, data=json.dumps(payload).encode(), method="POST",
            headers={"Authorization": self.auth, "Content-Type": "application/json", "Accept": "application/json"})
        with self.opener(request, timeout=30) as response:
            return json.load(response)["result"]
