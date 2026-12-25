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
        if not 0 <= self.cvss <= 10:
            raise ValueError(f"{self.id}: cvss must be between 0 and 10")
        if not 1 <= self.asset_criticality <= 5:
            raise ValueError(f"{self.id}: asset_criticality must be between 1 and 5")


def load_findings(path):
    """Read a JSON export. To use a live scanner, return the same Finding objects."""
    with open(path, encoding="utf-8") as handle:
        rows = json.load(handle)
    names = [f.name for f in fields(Finding)]
    return [Finding(**{name: row[name] for name in names}) for row in rows]
