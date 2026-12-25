import json
from dataclasses import dataclass, fields


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    description: str
    cvss: float
    internet_facing: bool
    exploit_available: bool
    asset_criticality: int  # 1 (low) to 5 (high)
    asset: str

    def __post_init__(self):
        for name in ("id", "title", "description", "asset"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{self.id if isinstance(self.id, str) else 'finding'}: {name} must be a non-empty string")
        if isinstance(self.cvss, bool) or not isinstance(self.cvss, (int, float)):
            raise ValueError(f"{self.id}: cvss must be a number")
        if not 0 <= self.cvss <= 10:
            raise ValueError(f"{self.id}: cvss must be between 0 and 10")
        if isinstance(self.asset_criticality, bool) or not isinstance(self.asset_criticality, int):
            raise ValueError(f"{self.id}: asset_criticality must be a whole number")
        if not 1 <= self.asset_criticality <= 5:
            raise ValueError(f"{self.id}: asset_criticality must be between 1 and 5")
        for name in ("internet_facing", "exploit_available"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{self.id}: {name} must be true or false")


def finding_row(finding):
    """Return a plain dict for a Finding, used when storing or editing findings."""
    return {f.name: getattr(finding, f.name) for f in fields(Finding)}


def parse_findings(rows):
    """Validate a list of JSON-style rows and return Finding objects."""
    if not isinstance(rows, list):
        raise ValueError("findings must be a list of objects")
    names = [f.name for f in fields(Finding)]
    findings, seen = [], set()
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"row {index + 1}: expected an object")
        missing = [name for name in names if name not in row]
        if missing:
            raise ValueError(f"row {index + 1}: missing {', '.join(missing)}")
        try:
            finding = Finding(**{name: row[name] for name in names})
        except ValueError as error:
            raise ValueError(f"row {index + 1}: {error}") from None
        if finding.id in seen:
            raise ValueError(f"row {index + 1}: duplicate id {finding.id}")
        seen.add(finding.id)
        findings.append(finding)
    return findings


def load_findings(path):
    """Read a JSON export. To use a live scanner, return the same Finding objects."""
    with open(path, encoding="utf-8") as handle:
        rows = json.load(handle)
    return parse_findings(rows)
