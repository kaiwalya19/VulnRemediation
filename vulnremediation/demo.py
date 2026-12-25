"""Deterministic demo data: 1,000 assets and 1,000 findings for trying the workflow at scale.

The panel loads it from Sources -> Demo data, and the same rows can be written to JSON with::

    python -m vulnremediation.demo --count 1000 --out data/demo

Every asset gets exactly one finding, so any ticket can be remediated against a full asset
record. The output only depends on ``count`` and ``seed``.
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from .ingest import Finding, finding_row
from .sources import asset_row

MAX_DEMO = 1000
DEMO_SEED = 20260425
OWNERS = ("ops-network", "ops-platform", "ops-database", "app-team", "it-support", "sec-eng")
SITES = ("eu-west", "us-east", "ap-south", "on-prem")
ENVIRONMENTS = ("prod", "staging", "dev", "qa")
ENVIRONMENT_WEIGHTS = (6, 2, 1, 1)
ROLE_OS = {
    "web": ("Ubuntu 22.04", "Ubuntu 20.04", "RHEL 9.3", "Amazon Linux 2023"),
    "app": ("Ubuntu 22.04", "RHEL 9.3", "Debian 12", "Rocky Linux 9.3"),
    "db": ("RHEL 9.3", "Ubuntu 22.04", "RHEL 8.9"),
    "gateway": ("RHEL 9.3", "CentOS 7.9", "Rocky Linux 9.3"),
    "file": ("Windows Server 2022", "Windows Server 2019", "Ubuntu 22.04"),
    "mail": ("Ubuntu 22.04", "RHEL 8.9"),
    "build": ("Ubuntu 22.04", "Windows Server 2022", "Debian 12"),
    "k8s-node": ("Ubuntu 22.04", "Rocky Linux 9.3", "Amazon Linux 2023"),
    "vpn": ("RHEL 8.9", "CentOS 7.9"),
    "cache": ("Ubuntu 20.04", "Debian 12"),
    "printer": ("Embedded Linux 4.2",),
    "laptop": ("Windows 11 23H2", "macOS 14 Sonoma", "Windows 11 22H2"),
}
# Roles that are usually reachable from the internet when they run in prod or staging.
EXPOSED_ROLES = ("web", "gateway", "vpn", "mail", "app")
# (title, description, cvss range, chance of a public exploit, OS family the finding fits)
TEMPLATES = (
    ("Outdated OpenSSL package", "Library with known remote code execution needs upgrade", (7.5, 9.8), 0.45, "any"),
    ("Missing kernel security update", "Operating system kernel missing patch", (5.5, 8.1), 0.25, "linux"),
    ("Outdated Apache HTTP Server package", "Outdated package version missing security update", (5.3, 8.8), 0.3, "linux"),
    ("Outdated Samba package", "Outdated package version missing security update", (6.1, 8.8), 0.2, "linux"),
    ("Outdated OpenSSH package", "Outdated package version missing security update", (5.3, 8.1), 0.15, "linux"),
    ("Missing .NET runtime security update", "Outdated package version missing security update", (6.5, 8.1), 0.2, "windows"),
    ("Missing cumulative security update", "Operating system missing security update", (6.0, 9.8), 0.3, "windows"),
    ("Weak TLS protocol enabled", "Weak TLS protocol enabled on server: TLS 1.0 connections accepted", (5.0, 7.4), 0.1, "any"),
    ("Default admin credentials", "Default credentials left on admin console", (7.5, 9.8), 0.2, "any"),
    ("Directory listing enabled", "Directory listing enabled in web server", (3.7, 5.3), 0.02, "any"),
    ("Anonymous FTP access enabled", "Directory listing enabled with anonymous FTP access on server", (4.0, 6.5), 0.05, "any"),
    ("SMBv1 protocol enabled", "Legacy SMBv1 protocol enabled on server", (5.9, 8.1), 0.25, "windows"),
    ("SNMP default community string", "Default credentials left on network device console", (4.3, 6.5), 0.05, "any"),
    ("SQL injection", "SQL injection in web application parameter", (6.5, 9.8), 0.4, "any"),
    ("Cross-site scripting", "Cross-site scripting in login page", (4.3, 6.1), 0.05, "any"),
    ("Insecure deserialization", "Insecure deserialization in application endpoint", (7.5, 9.8), 0.35, "any"),
    ("Path traversal in upload endpoint", "Path traversal in application endpoint upload parameter", (5.3, 7.5), 0.1, "any"),
    ("Server-side request forgery", "Server-side request forgery in application endpoint", (6.1, 8.6), 0.15, "any"),
    ("Command injection in API endpoint", "Command injection in application endpoint", (7.2, 9.8), 0.3, "any"),
    ("Unusual firmware notice", "Printer vendor advisory about toner chip", (2.0, 3.5), 0.0, "any"),
    ("Expired internal certificate", "Internal certificate expired on lab host", (3.0, 5.0), 0.0, "any"),
)


def _family(os_name):
    return "windows" if os_name.startswith("Windows") or os_name.startswith("macOS") else "linux"


def dummy_assets(count=MAX_DEMO, seed=DEMO_SEED):
    """Return `count` asset records with names like web-0001 and unique 10.x addresses."""
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_DEMO:
        raise ValueError(f"count must be a whole number from 1 to {MAX_DEMO}")
    rng = random.Random(seed)
    roles = sorted(ROLE_OS)
    assets = []
    for index in range(1, count + 1):
        role = rng.choice(roles)
        environment = rng.choices(ENVIRONMENTS, weights=ENVIRONMENT_WEIGHTS)[0]
        criticality = rng.choices((1, 2, 3, 4, 5), weights=(1, 2, 4, 3, 2))[0]
        if role in EXPOSED_ROLES and environment == "prod":
            criticality = max(criticality, 4)
        assets.append(asset_row({
            "name": f"{role}-{index:04d}",
            "os": rng.choice(ROLE_OS[role]),
            "ip": f"10.{10 + index // 62500}.{index // 250 % 250}.{index % 250 + 1}",
            "owner": rng.choice(OWNERS),
            "environment": environment,
            "criticality": criticality,
            "internet_facing": role in EXPOSED_ROLES and environment in ("prod", "staging"),
            "source": "demo",
            "details": {"role": role, "site": rng.choice(SITES), "findings": 1, "last_seen": "2026-12-20"},
        }))
    return assets


def dummy_findings(assets, seed=DEMO_SEED + 1):
    """Return one finding per asset, with ids DEMO-0001.. and fields taken from that asset."""
    rng = random.Random(seed)
    findings = []
    for index, asset in enumerate(assets, start=1):
        family = _family(asset["os"])
        candidates = [template for template in TEMPLATES if template[4] in ("any", family)]
        title, description, (low, high), exploit_chance, _ = rng.choice(candidates)
        finding = Finding(
            id=f"DEMO-{index:04d}", title=title,
            description=f"{description} on {asset['name']} ({asset['os']})",
            cvss=round(rng.uniform(low, high), 1), internet_facing=asset["internet_facing"],
            exploit_available=rng.random() < exploit_chance, asset_criticality=asset["criticality"],
            asset=asset["name"])
        findings.append(finding_row(finding))
    return findings


def dummy_dataset(count=MAX_DEMO, seed=DEMO_SEED):
    """Return {'findings': [...], 'assets': [...]} with `count` of each; the same for a given seed."""
    assets = dummy_assets(count, seed)
    return {"findings": dummy_findings(assets, seed=seed + 1), "assets": assets}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Write the demo assets and findings to JSON files.")
    parser.add_argument("--count", type=int, default=MAX_DEMO, help=f"assets and findings to write (1-{MAX_DEMO})")
    parser.add_argument("--out", type=Path, default=Path("data") / "demo", help="folder to write into")
    args = parser.parse_args(argv)
    dataset = dummy_dataset(args.count)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "assets.json").write_text(json.dumps(dataset["assets"], indent=2), encoding="utf-8")
    (args.out / "findings.json").write_text(json.dumps(dataset["findings"], indent=2), encoding="utf-8")
    print(f"Wrote {len(dataset['assets'])} assets and {len(dataset['findings'])} findings to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
