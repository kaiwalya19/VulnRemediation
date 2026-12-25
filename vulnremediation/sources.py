"""Input adapters: asset details and findings from Qualys, Microsoft Defender or JSON/CSV files.

Every adapter returns the same two lists:

- findings: rows shaped like ``data/findings.json`` (our eight fields), ready for the store
- assets: rows with the asset details the remediation agent needs (name, os, ip, owner,
  environment, criticality, internet_facing, details)

``demo.py`` produces the same two lists from a local generator (1,000 of each) for demos and
load tests. The API clients are tested with fake connections, like the ServiceNow client;
neither has been run against a live tenant.
"""
from __future__ import annotations

import base64
import csv
import io
import json
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from .ingest import Finding, finding_row

SOURCE_NAMES = ("qualys", "microsoft", "file", "demo")
MAX_ROWS = 500
# Qualys reports severity 1-5 and not a CVSS base score; this is the usual rough mapping.
QUALYS_SEVERITY_CVSS = {1: 2.5, 2: 5.0, 3: 7.0, 4: 8.5, 5: 9.8}
INTERNET_TAGS = {"internet-facing", "internet_facing", "external", "public", "dmz"}
TRUTHY = {"1", "true", "yes", "y", "on"}
ASSET_FIELDS = ("name", "os", "ip", "owner", "environment", "criticality", "internet_facing", "source", "details")


class SourceError(RuntimeError):
    """A source returned something unusable or could not be reached."""


def rows_from_text(text):
    """Parse a pasted JSON array or CSV export into finding rows (raw dicts)."""
    stripped = text.strip()
    if stripped.startswith("["):
        try:
            rows = json.loads(stripped)
        except json.JSONDecodeError as error:
            raise ValueError(f"invalid JSON: {error.msg}") from None
    else:
        rows = [dict(row) for row in csv.DictReader(io.StringIO(stripped))]
    if not isinstance(rows, list) or not rows:
        raise ValueError("no findings found in the pasted text")
    return rows


def asset_row(values):
    """Validate one asset record and return a plain dict with bounded text fields."""
    if not isinstance(values, dict):
        raise ValueError("an asset must be an object")
    name = values.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("asset name is required")
    criticality = values.get("criticality", 3)
    if isinstance(criticality, bool) or not isinstance(criticality, (int, float)) or int(criticality) != criticality:
        raise ValueError("asset criticality must be a whole number from 1 to 5")
    criticality = int(criticality)
    if not 1 <= criticality <= 5:
        raise ValueError("asset criticality must be a whole number from 1 to 5")
    details, raw_details = {}, values.get("details") or {}
    if not isinstance(raw_details, dict):
        raise ValueError("asset details must be an object")
    for key, value in list(raw_details.items())[:20]:
        if value is None:
            continue
        details[str(key).strip()[:40]] = str(value).strip()[:200]
    return {
        "name": name.strip()[:120],
        "os": str(values.get("os") or "").strip()[:120],
        "ip": str(values.get("ip") or "").strip()[:60],
        "owner": str(values.get("owner") or "").strip()[:80],
        "environment": str(values.get("environment") or "").strip()[:60],
        "criticality": criticality,
        "internet_facing": bool(values.get("internet_facing")),
        "source": str(values.get("source") or "").strip()[:20],
        "details": details,
    }


def assets_from_findings(rows, source="file"):
    """Build minimal asset records from finding rows (for CSV/JSON input without an asset export)."""
    assets = {}
    for row in rows:
        name = str(row.get("asset") or "").strip()
        if not name:
            continue
        criticality = max(1, min(5, int(float(row.get("asset_criticality") or 3))))
        current = assets.get(name)
        if current is None:
            assets[name] = asset_row({
                "name": name, "criticality": criticality,
                "internet_facing": bool(row.get("internet_facing")), "source": source,
                "details": {"findings": 1},
            })
        else:
            current["criticality"] = max(current["criticality"], criticality)
            current["internet_facing"] = current["internet_facing"] or bool(row.get("internet_facing"))
            current["details"]["findings"] = int(current["details"].get("findings", 0)) + 1
    return list(assets.values())


def _text(element, tag, default=""):
    """First non-empty text for a tag anywhere under element (Qualys nests fields in VULN_INFO)."""
    for child in element.iter(tag):
        if child.text and child.text.strip():
            return child.text.strip()
    return default


def _any_text(element, *tags):
    for tag in tags:
        value = _text(element, tag)
        if value:
            return value
    return ""


def _number(value, default=None):
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return default
    return number if number == number else default


class QualysClient:
    """Minimal Qualys VM/Asset API (XML v2) reader: host list plus active detections.

    Auth is HTTP Basic with a Qualys user and password. Tested with a fake opener, so the
    element names follow the published XML responses but have not been checked live.
    """

    def __init__(self, base_url, username, password, opener=urllib.request.urlopen, limit=MAX_ROWS):
        if not isinstance(base_url, str) or not base_url.startswith("https://"):
            raise ValueError("base_url must use https")
        self.base = base_url.rstrip("/")
        self.auth = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
        self.opener = opener
        self.limit = max(1, min(int(limit), MAX_ROWS))

    def _get(self, path, params):
        url = f"{self.base}{path}?{urllib.parse.urlencode(params)}"
        request = urllib.request.Request(url, headers={
            "Authorization": self.auth, "Accept": "application/xml", "X-Requested-With": "VulnRemediation"})
        try:
            with self.opener(request, timeout=60) as response:
                payload = response.read()
        except urllib.error.HTTPError as error:
            raise SourceError(f"Qualys returned HTTP {error.code} for {path}") from None
        except OSError as error:
            raise SourceError(f"Qualys request failed: {type(error).__name__}: {error}") from None
        try:
            return ET.fromstring(payload)
        except ET.ParseError:
            raise SourceError("Qualys returned XML that could not be parsed") from None

    @staticmethod
    def _host_key(host):
        return _any_text(host, "ID", "ASSET_ID")

    def _asset_from_host(self, host):
        host_id = self._host_key(host)
        name = _any_text(host, "DNS", "NETBIOS") or (f"qualys-host-{host_id}" if host_id else "")
        if not name:
            return None
        tags = sorted({element.text.strip().lower() for element in host.iter("TAG_NAME") if element.text})
        criticality = _number(_any_text(host, "CRITICALITY"), 3)
        criticality = int(criticality) if criticality in (1, 2, 3, 4, 5) else 3
        internet = _any_text(host, "INTERNET_FACING").lower() in TRUTHY or bool(INTERNET_TAGS & set(tags))
        try:
            return asset_row({
                "name": name, "os": _any_text(host, "OS"), "ip": _any_text(host, "ADDRESS", "IP"),
                "owner": _any_text(host, "OWNER"), "environment": _any_text(host, "ENVIRONMENT"),
                "criticality": criticality, "internet_facing": internet, "source": "qualys",
                "details": {"qualys_host_id": host_id, "tags": ", ".join(tags)[:200]},
            })
        except ValueError:
            return None

    def hosts(self):
        """Return {host id: asset row} from the Asset Inventory host list."""
        root = self._get("/api/2.0/fo/asset/host/", {
            "action": "list", "details": "All", "show_asset_id": 1, "truncation_limit": self.limit})
        hosts = {}
        for host in root.iter("HOST"):
            row = self._asset_from_host(host)
            if row:
                hosts[self._host_key(host)] = row
        return hosts

    def _finding_from_detection(self, detection, host_id, asset):
        qid = _any_text(detection, "QID")
        if not qid:
            return None
        severity = int(_number(_any_text(detection, "SEVERITY"), 3))
        cvss = _number(_any_text(detection, "CVSS_BASE"))
        if cvss is None or not 0 <= cvss <= 10:
            cvss = QUALYS_SEVERITY_CVSS.get(severity, 5.0)
        cves = sorted({element.text.strip() for element in detection.iter("ID")
                       if element.text and element.text.strip().upper().startswith("CVE-")})
        title = _any_text(detection, "TITLE", "QID_TITLE") or f"Qualys detection QID {qid}"
        detail = _any_text(detection, "RESULTS", "DIAGNOSIS", "THREAT") or title
        if cves:
            detail = f"{', '.join(cves[:10])}: {detail}"
        exploit = (_any_text(detection, "EXPLOIT_AVAILABLE").lower() in TRUTHY
                   or "exploit" in asset["details"].get("tags", ""))
        try:
            finding = Finding(
                id=f"QID-{qid}-H{host_id}"[:40], title=title[:200], description=detail[:2000],
                cvss=round(min(10.0, max(0.0, cvss)), 1), internet_facing=asset["internet_facing"],
                exploit_available=exploit, asset_criticality=asset["criticality"], asset=asset["name"])
        except ValueError:
            return None
        return finding_row(finding)

    def fetch(self):
        """Return {'findings': [...], 'assets': [...]} for the configured Qualys account."""
        hosts = self.hosts()
        root = self._get("/api/2.0/fo/asset/host/vm/detection/", {
            "action": "list", "show_results": 1, "status": "Active,New", "truncation_limit": self.limit})
        catalogue = {row["name"]: row for row in hosts.values()}
        findings = []
        for host in root.iter("HOST"):
            host_id = self._host_key(host)
            asset = hosts.get(host_id) or self._asset_from_host(host)
            if asset is None:
                continue
            catalogue[asset["name"]] = asset
            for detection in host.iter("DETECTION"):
                if len(findings) >= self.limit:
                    break
                row = self._finding_from_detection(detection, host_id, asset)
                if row:
                    findings.append(row)
        return {"findings": findings, "assets": list(catalogue.values())}


MICROSOFT_SEVERITY_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5}
MICROSOFT_RISK_CRITICALITY = {"high": 5, "medium": 3, "low": 2, "none": 1, "informational": 1}
COMPROMISED_EXPLOIT_LEVELS = {"exploitispublic", "exploitisverified", "exploitisinkit"}


class MicrosoftPatchClient:
    """Microsoft Defender for Endpoint vulnerability (missing patch) data through its REST API.

    Send a bearer token from an app registration that has Machine.Read.All and
    Vulnerability.Read.All. Tested with a fake opener, not a live tenant.
    """

    def __init__(self, token, base_url="https://api.security.microsoft.com",
                 opener=urllib.request.urlopen, limit=MAX_ROWS):
        if not isinstance(base_url, str) or not base_url.startswith("https://"):
            raise ValueError("base_url must use https")
        if not token:
            raise ValueError("a bearer token is required")
        self.base = base_url.rstrip("/")
        self.token = token
        self.opener = opener
        self.limit = max(1, min(int(limit), MAX_ROWS))

    def _get(self, path, params=None):
        url = f"{self.base}{path}" + (f"?{urllib.parse.urlencode(params)}" if params else "")
        request = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {self.token}", "Accept": "application/json"})
        try:
            with self.opener(request, timeout=60) as response:
                payload = response.read()
        except urllib.error.HTTPError as error:
            raise SourceError(f"Microsoft Defender returned HTTP {error.code} for {path}") from None
        except OSError as error:
            raise SourceError(f"Microsoft Defender request failed: {type(error).__name__}: {error}") from None
        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            raise SourceError("Microsoft Defender returned a response that is not JSON") from None
        values = data.get("value") if isinstance(data, dict) else None
        if not isinstance(values, list):
            raise SourceError("Microsoft Defender response has no 'value' list")
        return [value for value in values if isinstance(value, dict)]

    def machines(self):
        return self._get("/api/machines", {"$top": min(self.limit, 100)})[:self.limit]

    def vulnerabilities(self, machine_id):
        path = f"/api/machines/{urllib.parse.quote(str(machine_id), safe='')}/vulnerabilities"
        return self._get(path, {"$top": 100})

    @staticmethod
    def _asset(machine):
        machine_id = machine.get("id")
        name = machine.get("computerDnsName") or machine_id
        if not machine_id or not str(name).strip():
            return None
        exposure = str(machine.get("exposureLevel") or "").strip().lower()
        risk = str(machine.get("riskScore") or "medium").strip().lower()
        addresses = machine.get("ipAddresses") if isinstance(machine.get("ipAddresses"), list) else []
        try:
            return asset_row({
                "name": str(name),
                "os": f"{machine.get('osPlatform') or ''} {machine.get('osVersion') or ''}".strip(),
                "ip": addresses[0] if addresses else machine.get("ipAddress") or "",
                "owner": "", "environment": "",
                "criticality": MICROSOFT_RISK_CRITICALITY.get(risk, 3),
                "internet_facing": exposure in ("high", "medium"),
                "source": "microsoft",
                "details": {"machine_id": str(machine_id), "exposure": exposure, "risk": risk,
                            "health": str(machine.get("healthStatus") or ""),
                            "last_seen": str(machine.get("lastSeen") or "")},
            })
        except ValueError:
            return None

    def _finding(self, machine_id, asset, vulnerability):
        cve = str(vulnerability.get("id") or "").strip()
        if not cve:
            return None
        severity = str(vulnerability.get("severity") or "").lower()
        cvss = _number(vulnerability.get("cvssV3"))
        if cvss is None or not 0 <= cvss <= 10:
            cvss = MICROSOFT_SEVERITY_CVSS.get(severity, 5.0)
        exploit = str(vulnerability.get("exploitabilityLevel") or "").lower() in COMPROMISED_EXPLOIT_LEVELS
        title = str(vulnerability.get("name") or cve)
        description = (f"{cve} on {asset['name']}" + (f" ({asset['os']})" if asset["os"] else "")
                       + f". Severity {severity or 'unknown'}. " + str(vulnerability.get("description") or "")
                       + (f" Published {vulnerability.get('publishedOn')}." if vulnerability.get("publishedOn") else ""))
        suffix = "".join(ch for ch in str(machine_id)[:8] if ch.isalnum())[:8] or "host"
        try:
            finding = Finding(
                id=f"MS-{cve.upper().replace('CVE-', 'C')}-{suffix}"[:40], title=title[:200],
                description=description[:2000], cvss=round(min(10.0, max(0.0, cvss)), 1),
                internet_facing=asset["internet_facing"], exploit_available=exploit,
                asset_criticality=asset["criticality"], asset=asset["name"])
        except ValueError:
            return None
        return finding_row(finding)

    def fetch(self):
        """Return {'findings': [...], 'assets': [...]} from Defender machines and their vulnerabilities."""
        findings, assets = [], []
        for machine in self.machines():
            asset = self._asset(machine)
            if asset is None:
                continue
            assets.append(asset)
            machine_id = machine.get("id")
            found = [row for row in (self._finding(machine_id, asset, vulnerability)
                                     for vulnerability in self.vulnerabilities(machine_id)) if row]
            found.sort(key=lambda row: -row["cvss"])
            findings.extend(found[: max(0, self.limit - len(findings))])
            if len(findings) >= self.limit:
                break
        return {"findings": findings, "assets": assets}
