"""Strict JSON/CSV ingestion for normalized vulnerability findings."""
import csv
import json
from dataclasses import dataclass, fields
from pathlib import Path


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    description: str
    cvss: float
    internet_facing: bool
    exploit_available: bool
    asset_criticality: int
    asset: str

    def __post_init__(self):
        if not self.id.strip() or not self.title.strip() or not self.description.strip() or not self.asset.strip():
            raise ValueError("id, title, description and asset must be non-empty")
        if isinstance(self.cvss, bool) or not isinstance(self.cvss, (int, float)) or not 0 <= self.cvss <= 10:
            raise ValueError(f"{self.id}: cvss must be a number between 0 and 10")
        if type(self.internet_facing) is not bool or type(self.exploit_available) is not bool:
            raise ValueError(f"{self.id}: internet_facing and exploit_available must be booleans")
        if type(self.asset_criticality) is not int or not 1 <= self.asset_criticality <= 5:
            raise ValueError(f"{self.id}: asset_criticality must be an integer from 1 to 5")


ALIASES = {
    "id": ("id", "finding_id", "qid", "vuln_id", "cve"),
    "title": ("title", "name", "vulnerability", "finding_name"),
    "description": ("description", "result", "details", "threat"),
    "cvss": ("cvss", "cvss_score", "cvss3", "cvss_v3"),
    "internet_facing": ("internet_facing", "internet_facing_asset", "is_internet_facing"),
    "exploit_available": ("exploit_available", "known_exploited", "exploit", "is_exploitable"),
    "asset_criticality": ("asset_criticality", "criticality", "business_criticality"),
    "asset": ("asset", "hostname", "host", "dns", "ip", "ip_address"),
}


def _boolean(value, field_name):
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().lower()
    if normalized in {"true", "1", "yes", "y"}:
        return True
    if normalized in {"false", "0", "no", "n"}:
        return False
    raise ValueError(f"{field_name} must be true/false, yes/no or 1/0")


def _normalize(row, row_number):
    lowered = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    normalized = {}
    for field, aliases in ALIASES.items():
        for alias in aliases:
            if alias in lowered and str(lowered[alias]).strip() != "":
                normalized[field] = lowered[alias]
                break
    missing = set(ALIASES) - set(normalized)
    if missing:
        raise ValueError(f"row {row_number}: missing required fields: {', '.join(sorted(missing))}")
    try:
        normalized["id"] = str(normalized["id"]).strip()
        normalized["title"] = str(normalized["title"]).strip()
        normalized["description"] = str(normalized["description"]).strip()
        normalized["asset"] = str(normalized["asset"]).strip()
        normalized["cvss"] = float(normalized["cvss"])
        normalized["internet_facing"] = _boolean(normalized["internet_facing"], "internet_facing")
        normalized["exploit_available"] = _boolean(normalized["exploit_available"], "exploit_available")
        normalized["asset_criticality"] = int(normalized["asset_criticality"])
        return Finding(**normalized)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"row {row_number}: {exc}") from exc


def load_findings(path):
    """Load canonical JSON or CSV. CSV accepts common scanner header aliases."""
    path = Path(path)
    if path.suffix.lower() == ".csv":
        with path.open(encoding="utf-8-sig", newline="") as handle:
            rows = list(csv.DictReader(handle))
    elif path.suffix.lower() == ".json":
        with path.open(encoding="utf-8") as handle:
            rows = json.load(handle)
    else:
        raise ValueError("input must be a .json or .csv file")
    if not isinstance(rows, list) or not rows:
        raise ValueError("input must contain a non-empty array/table of findings")
    if len(rows) > 10000:
        raise ValueError("input exceeds the 10,000 finding safety limit")
    findings = [_normalize(row, index) for index, row in enumerate(rows, start=1)]
    ids = [finding.id for finding in findings]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate finding IDs are not allowed")
    return findings
