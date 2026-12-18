import json

from p2.phase01.evidence import from_trivy_report, import_cyclonedx
from p2.phase01.finding_links import match_inventory_findings, stored_finding_ids


def test_scanner_finding_links_require_exact_unambiguous_inventory_evidence():
    purl = "pkg:maven/example/fixture@1.0.0"
    match = {
        "VulnerabilityID": "CVE-2099-1111",
        "PkgName": "fixture",
        "InstalledVersion": "1.0.0",
        "PkgIdentifier": {"PURL": purl},
    }
    report = {
        "Results": [
            {
                "Type": "pom",
                "Target": "fixture/pom.xml",
                "Packages": [{"Identifier": {"PURL": purl}}],
                "Vulnerabilities": [match],
            }
        ]
    }
    row = {
        "id": 17,
        "file": "fixture/pom.xml",
        "ecosystem": "pom",
        "cve": "CVE-2099-1111",
        "title": "fixture",
        "installed_version": "1.0.0",
    }
    ids = match_inventory_findings(
        report, [row, {**row, "id": 18, "file": "other/pom.xml"}]
    )
    assert ids == {purl: [17]}
    doc = from_trivy_report(report, "0.73.0", finding_ids=ids)
    assert stored_finding_ids(doc, purl) == [17]
    assert (
        stored_finding_ids(import_cyclonedx(json.dumps(doc.bom).encode()), purl) == []
    )
    report["Results"][0]["Vulnerabilities"].append(
        {**match, "PkgIdentifier": {"PURL": "pkg:maven/other/fixture@1.0.0"}}
    )
    assert not match_inventory_findings(report, [row])
