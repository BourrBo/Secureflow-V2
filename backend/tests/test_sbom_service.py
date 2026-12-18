import hashlib

from services.sbom_service import build_cyclonedx_sbom, build_vex_document


def _trivy_report():
    return {
        "Results": [{
            "Target": "package-lock.json",
            "Type": "npm",
            "Packages": [{
                "Name": "left-pad",
                "Version": "1.3.0",
                "PURL": "pkg:npm/left-pad@1.3.0",
                "Licenses": ["MIT"],
            }],
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2021-12345",
                "PkgName": "left-pad",
                "InstalledVersion": "1.3.0",
                "Severity": "HIGH",
                "Title": "Example advisory",
                "References": ["https://example.com/advisory"],
                "CVSS": {"nvd": {"V3Score": 7.5}},
            }],
        }]
    }


def test_sbom_includes_trivy_inventory_and_declares_incomplete_scope():
    document = build_cyclonedx_sbom(_trivy_report(), "fixture", 3, "sca")

    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.7"
    assert document["compositions"] == [{"aggregate": "incomplete"}]
    assert document["components"][0]["purl"] == "pkg:npm/left-pad@1.3.0"
    assert document["components"][0]["properties"][-1] == {
        "name": "secureflow:source-target", "value": "package-lock.json"
    }
    assert document["vulnerabilities"][0]["affects"][0]["versions"][0]["status"] == "affected"


def test_vex_statement_updates_affected_package_and_records_review():
    sbom = build_cyclonedx_sbom(_trivy_report(), "fixture", 3, "sca")
    vex = build_vex_document(sbom, [{
        "cve": "CVE-2021-12345",
        "finding_title": "left-pad",
        "installed_version": "1.3.0",
        "status": "not_affected",
        "justification": "code_not_reachable",
        "statement": "The affected code path is not invoked by this service.",
        "created_at": "2026-11-14T00:00:00+00:00",
    }])

    vulnerability = vex["vulnerabilities"][0]
    assert vulnerability["analysis"]["state"] == "not_affected"
    assert vulnerability["analysis"]["justification"] == "code_not_reachable"
    assert vulnerability["affects"][0]["versions"][0]["status"] == "unaffected"
    assert sbom["vulnerabilities"][0]["affects"][0]["versions"][0]["status"] == "affected"


def test_sbom_records_lockfile_hash_and_scan_id_without_absolute_paths(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    lockfile = repo / "package-lock.json"
    lockfile.write_text('{"lockfileVersion": 3}', encoding="utf-8")
    report = _trivy_report()
    report["Results"][0]["Target"] = str(lockfile)

    document = build_cyclonedx_sbom(
        report, "fixture", 3, "sca", scan_id=42, source_root=repo
    )
    properties = {prop["name"]: prop["value"] for prop in document["metadata"]["properties"]}

    assert properties["secureflow:scan-id"] == "42"
    assert properties["secureflow:source:0:path"] == "package-lock.json"
    assert properties["secureflow:source:0:sha256"] == hashlib.sha256(lockfile.read_bytes()).hexdigest()
    assert "secureflow:source:0:sha256" in properties
    assert str(tmp_path) not in str(document)


def test_vex_scope_keeps_unreviewed_components_affected():
    report = _trivy_report()
    target = report["Results"][0]
    target["Packages"].append({"Name": "second", "Version": "2.0.0", "PURL": "pkg:npm/second@2.0.0"})
    target["Vulnerabilities"].append({
        **target["Vulnerabilities"][0], "PkgName": "second", "InstalledVersion": "2.0.0",
    })
    sbom = build_cyclonedx_sbom(report, "fixture", 3, "sca")
    review = {
        "cve": "CVE-2021-12345", "finding_title": "left-pad",
        "installed_version": "1.3.0", "status": "not_affected",
        "justification": "code_not_reachable", "statement": "Synthetic review.",
    }
    stale = {**review, "cve": "CVE-2099-8888", "installed_version": "0.1.0"}
    vex = build_vex_document(sbom, [review, stale])
    vuln, = vex["vulnerabilities"]
    assert vuln["id"] == review["cve"]
    assert vuln["analysis"]["state"] == "in_triage"
    assert "justification" not in vuln["analysis"]
    assert {
        affect["ref"]: affect["versions"][0]["status"] for affect in vuln["affects"]
    } == {"pkg:npm/left-pad@1.3.0": "unaffected", "pkg:npm/second@2.0.0": "affected"}

    conflict = build_vex_document(sbom, [review, {**review, "status": "affected"}])
    assert conflict["vulnerabilities"][0]["affects"][0]["versions"][0]["status"] == "unknown"

    ambiguous = {**sbom, "components": [*sbom["components"], {
        **sbom["components"][0], "bom-ref": "pkg:gem/left-pad@1.3.0",
    }]}
    affected = ambiguous["vulnerabilities"][0]["affects"]
    ambiguous["vulnerabilities"] = [{
        **ambiguous["vulnerabilities"][0], "affects": [*affected, {
            "ref": "pkg:gem/left-pad@1.3.0", "versions": [{"version": "1.3.0", "status": "affected"}],
        }],
    }]
    assert "analysis" not in build_vex_document(ambiguous, [review])["vulnerabilities"][0]
