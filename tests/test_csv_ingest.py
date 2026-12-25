import pytest

from vulnremediation.ingest import load_findings


def test_load_csv_findings(tmp_path):
    path = tmp_path / "findings.csv"
    path.write_text(
        "finding_id,name,description,cvss_score,internet_facing,exploit_available,criticality,hostname\n"
        "F-1,OpenSSL,Upgrade package,9.8,yes,1,5,web-01\n",
        encoding="utf-8",
    )
    findings = load_findings(path)
    assert len(findings) == 1
    assert findings[0].id == "F-1"
    assert findings[0].internet_facing is True
    assert findings[0].exploit_available is True
    assert findings[0].asset == "web-01"


def test_csv_rejects_invalid_boolean(tmp_path):
    path = tmp_path / "findings.csv"
    path.write_text(
        "id,title,description,cvss,internet_facing,exploit_available,asset_criticality,asset\n"
        "F-1,OpenSSL,Upgrade package,9.8,unknown,false,5,web-01\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="internet_facing"):
        load_findings(path)


def test_csv_rejects_duplicate_ids(tmp_path):
    path = tmp_path / "findings.csv"
    row = "F-1,OpenSSL,Upgrade package,9.8,true,false,5,web-01"
    path.write_text(
        "id,title,description,cvss,internet_facing,exploit_available,asset_criticality,asset\n"
        + row + "\n" + row + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate"):
        load_findings(path)
