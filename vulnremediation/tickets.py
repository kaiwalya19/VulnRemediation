import base64
import json
import urllib.request

TEAMS = {"patching": "Infrastructure", "configuration": "Platform Operations", "application": "Application Security"}


def build_ticket(finding, category, confidence, risk, text, sources):
    needs_review = confidence < 0.6 or not sources
    priority = "1" if risk >= 70 else "2" if risk >= 40 else "3"
    return {
        "correlation_id": finding.id,
        "short_description": f"[{finding.id}] {finding.title} on {finding.asset}",
        "description": f"Risk score: {risk}/100\nCategory: {category} ({confidence:.0%})\n"
                       f"Sources: {', '.join(sources) or 'none'}\n\nSuggested remediation (verify first):\n{text}",
        "assignment_group": "Security Triage" if needs_review else TEAMS[category],
        "urgency": priority,
        "impact": priority,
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
        request = urllib.request.Request(
            self.url, data=json.dumps(ticket).encode(), method="POST",
            headers={"Authorization": self.auth, "Content-Type": "application/json", "Accept": "application/json"})
        with self.opener(request, timeout=30) as response:
            return json.load(response)["result"]
