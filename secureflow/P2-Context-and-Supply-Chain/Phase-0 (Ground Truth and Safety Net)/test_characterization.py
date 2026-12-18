import json
import re
from pathlib import Path
from unittest.mock import MagicMock, Mock

import pytest

from models.finding import Finding
from p2.phase01 import capture
from p2.phase01.evidence import from_trivy_report
from parsers import container_parser, trivy_parser
from parsers.iac_parser import normalize_iac_findings
from parsers.semgrep_parser import normalize_findings
from scanners import container_runner, trivy_runner
from services import db_service
from services.dedup_service import compute_identity

PHASE = Path(__file__).resolve().parent
BACKEND = PHASE.parents[2] / "backend"


@pytest.fixture
def canaries():
    return json.loads(
        (PHASE / "fixtures" / "scanner-canaries.json").read_text(encoding="utf-8")
    )


@pytest.fixture
def sca_finding(canaries, monkeypatch):
    monkeypatch.setattr(trivy_parser, "get_epss_scores", Mock(return_value={}))
    return trivy_parser.normalize_trivy_findings(canaries["trivy"])[0]


def test_scanner_pins_match_canary_review(canaries):
    requirements = (BACKEND / "requirements.txt").read_text(encoding="utf-8")
    pins = dict(re.findall(r"^(semgrep|checkov)==([^\s]+)", requirements, re.MULTILINE))

    for name in ("Dockerfile", "Dockerfile.protected"):
        dockerfile = (BACKEND / name).read_text(encoding="utf-8")
        trivy_pin = re.search(r"^\s*version=(v[\d.]+);", dockerfile, re.MULTILINE)
        assert trivy_pin, f"{name}: review the Trivy installation method"
        assert {**pins, "trivy": trivy_pin.group(1)} == canaries["pins"], (
            f"{name}: review parser output and update canaries for the new pins"
        )
        archive_hashes = dict(
            re.findall(r"(amd64|arm64)\).*?checksum=([a-f0-9]{64})", dockerfile)
        )
        assert archive_hashes == canaries["trivy_release_sha256"]
        assert dockerfile.index("sha256sum -c") < dockerfile.index(
            "tar -xzf /tmp/trivy"
        )


def test_trivy_checks_architecture_and_archive_before_unpacking():
    dockerfile = (BACKEND / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"amd64\).*checksum=[a-f0-9]{64}", dockerfile)
    assert re.search(r"arm64\).*checksum=[a-f0-9]{64}", dockerfile)
    assert dockerfile.index("sha256sum -c") < dockerfile.index("tar -xzf /tmp/trivy")
    workflow = (BACKEND.parent / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    )
    assert "branches: [main, integration/v2]" in workflow


def test_trivy_normalization_preserves_existing_finding_fields(sca_finding):
    finding = Finding.model_validate(sca_finding)

    assert finding.scanner == "trivy"
    assert finding.file == "package-lock.json"
    assert finding.title == "example-package"
    assert finding.ecosystem == "npm"
    assert finding.cve == "CVE-2099-0001"
    assert finding.installed_version == "1.0.0"
    assert finding.fixed_version == "1.0.1"
    assert finding.severity == "HIGH"
    assert finding.cvss == 7.5
    assert finding.epss_score == "N/A"


def test_container_normalization_keeps_image_and_uses_existing_defaults(
    canaries, monkeypatch
):
    epss_lookup = Mock(return_value={})
    monkeypatch.setattr(container_parser, "get_epss_scores", epss_lookup)

    (raw,) = container_parser.normalize_container_findings(canaries["container"])
    finding = Finding.model_validate(raw)

    epss_lookup.assert_called_once_with(["CVE-2099-0002"])
    assert finding.cve == "CVE-2099-0002"
    assert finding.scanner == "container"
    assert finding.file == "example.invalid/fixture-image:1"
    assert finding.ecosystem == "alpine"
    assert finding.installed_version == "2.0-r0"
    assert finding.fixed_version == "No fix available"
    assert finding.description == "Synthetic container finding"
    assert finding.cwe == "CWE-000"
    assert finding.cvss is None


def test_semgrep_canary_matches_finding_contract(canaries, tmp_path):
    source = tmp_path / "synthetic-input.py"
    source.write_text("\n\npass\npass\n", encoding="utf-8")
    canaries["semgrep"]["results"][0]["path"] = source.name

    (raw,) = normalize_findings(canaries["semgrep"], base_dir=str(tmp_path))
    finding = Finding.model_validate(raw)

    assert (finding.scanner, finding.rule, finding.line) == (
        "semgrep",
        "fixture.example-rule",
        3,
    )
    assert [line.ln for line in finding.code_context if line.highlight] == [3, 4]


@pytest.mark.parametrize("multiple_frameworks", [False, True])
def test_checkov_canary_accepts_both_report_shapes(canaries, multiple_frameworks):
    report = canaries["checkov"]
    (raw,) = normalize_iac_findings([report] if multiple_frameworks else report)
    finding = Finding.model_validate(raw)

    assert (finding.scanner, finding.rule, finding.line) == (
        "checkov",
        "CKV_FIXTURE_1",
        2,
    )
    assert finding.file == "/fixtures/main.tf"


def test_dedup_identity_is_unchanged_across_rescans(sca_finding):
    identity = compute_identity(sca_finding, 17)
    updated = {
        **sca_finding,
        "file": "app/package-lock.json",
        "installed_version": "1.0.1",
    }

    assert identity == (
        "0a9ecf951d0c903519dcd033ce4bb14672b255c37a6d0a4693ec3eb4a5925e42",
        "trivy:cve-2099-0001:npm",
    )
    assert compute_identity(updated, 17) == identity
    assert compute_identity(updated, 18)[0] != identity[0]


@pytest.mark.parametrize("is_duplicate", [False, True])
def test_insert_findings_keeps_ids_and_canonical_triage(
    sca_finding, is_duplicate, monkeypatch
):
    fingerprint, unique_id = compute_identity(sca_finding, 17)
    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value
    # Duplicate detection is ONE batched lookup per scan (fingerprint = ANY(...)), not one
    # query per finding; the canonical row it returns carries the reviewer's triage state.
    cursor.fetchall.return_value = (
        [
            {
                "id": 91,
                "status": "Fixed",
                "owner": "fixture-reviewer",
                "notes": "Reviewed",
                "fingerprint": fingerprint,
                "unique_id_from_tool": unique_id,
            }
        ]
        if is_duplicate
        else []
    )
    get_db = MagicMock()
    get_db.return_value.__enter__.return_value = connection
    execute_batch = Mock()
    monkeypatch.setattr(db_service, "get_db", get_db)
    monkeypatch.setattr(db_service, "get_kev_entries", lambda ids: {})
    monkeypatch.setattr(db_service, "catalog_available", lambda: False)
    monkeypatch.setattr(db_service.psycopg2.extras, "execute_batch", execute_batch)

    db_service.insert_findings(
        "fixture-user", 47, 17, [Finding.model_validate(sca_finding)]
    )

    project_query, project_params = cursor.execute.call_args_list[0].args
    assert "FROM projects WHERE id = %s AND user_id = %s" in project_query
    assert project_params == (17, "fixture-user")
    query, params = cursor.execute.call_args_list[1].args
    assert "duplicate_of IS NULL" in query
    assert "fingerprint = ANY(%s)" in query
    assert params == ("fixture-user", 17, [fingerprint])
    _, insert_sql, rows = execute_batch.call_args_list[0].args
    columns = insert_sql.split("(", 1)[1].split(")", 1)[0]
    (row,) = rows
    assert insert_sql.count("%s") == len(row)
    stored = dict(
        zip((column.strip() for column in columns.split(",")), row, strict=True)
    )
    assert (stored["user_id"], stored["scan_id"], stored["project_id"]) == (
        "fixture-user",
        47,
        17,
    )
    assert (stored["fingerprint"], stored["unique_id_from_tool"]) == (
        fingerprint,
        unique_id,
    )

    if is_duplicate:
        assert (
            stored["duplicate_of"],
            stored["status"],
            stored["owner"],
            stored["notes"],
        ) == (
            91,
            "Fixed",
            "fixture-reviewer",
            "Reviewed",
        )
        _, update_sql, updates = execute_batch.call_args_list[1].args
        assert "WHERE user_id = %s AND id = %s" in update_sql
        assert not re.search(r"\b(status|owner|notes)\s*=", update_sql)
        assert updates[0][-2:] == ("fixture-user", 91)
    else:
        assert (
            stored["duplicate_of"],
            stored["status"],
            stored["owner"],
            stored["notes"],
        ) == (
            None,
            "Open",
            None,
            None,
        )
        # The batched prefetch already proved there is no canonical row, so no
        # per-finding fallback query runs (projects lookup + one prefetch only).
        assert len(cursor.execute.call_args_list) == 2
        assert execute_batch.call_count == 1


@pytest.mark.parametrize(
    ("runner", "target", "parse_error"),
    [
        (trivy_runner.run_trivy, "synthetic-repo", RuntimeError),
        (
            container_runner.run_container_scan,
            "example.invalid/synthetic:1",
            json.JSONDecodeError,
        ),
    ],
)
def test_malformed_scanner_output_is_not_a_clean_scan(
    runner, target, parse_error, monkeypatch
):
    monkeypatch.setattr(trivy_runner.shutil, "which", lambda _: "fixture-trivy")
    monkeypatch.setattr(
        trivy_runner.subprocess,
        "run",
        Mock(return_value=Mock(returncode=0, stdout="{incomplete", stderr="")),
    )
    with pytest.raises(parse_error):
        runner(target)


@pytest.mark.parametrize(
    ("normalizer", "defaults"),
    [
        (trivy_parser.normalize_trivy_findings, ("", "", None, None)),
        (
            container_parser.normalize_container_findings,
            (
                "Unknown Image",
                "Container",
                "Unknown",
                "No fix available",
            ),
        ),
    ],
)
def test_missing_scanner_metadata_has_stable_defaults(normalizer, defaults):
    (row,) = normalizer({"Results": [{"Vulnerabilities": [{}]}]})
    assert (
        row["file"],
        row["ecosystem"],
        row["installed_version"],
        row["fixed_version"],
    ) == defaults
    assert row["title"] == "Unknown Package"
    assert row["cve"] == "N/A"
    assert row["cwe"] == "CWE-000"


@pytest.mark.parametrize(
    ("missing_extra_target", "state"), [(False, "complete"), (True, "partial")]
)
def test_purl_inventory_and_coverage_canary(canaries, missing_extra_target, state):
    report = canaries["trivy"]
    if missing_extra_target:
        report["Results"].append({"Type": "unsupported-fixture"})
    bom = from_trivy_report(
        report, canaries["pins"]["trivy"], inventory_requested=True
    ).bom
    (component,) = bom["components"]
    assert component["purl"] == "pkg:npm/example-package@1.0.0"
    assert component["version"] == "1.0.0"
    assert {"name": "secureflow:trivy:relationship", "value": "direct"} in component[
        "properties"
    ]
    props = {item["name"]: item["value"] for item in bom["metadata"]["properties"]}
    assert props["secureflow:inventory:state"] == state
    if missing_extra_target:
        assert props["secureflow:inventory:result:1"] == "unavailable"


def test_failed_capture_does_not_save_a_complete_document(canaries, monkeypatch):
    report = canaries["trivy"]
    report["Trivy"] = {"Version": canaries["pins"]["trivy"]}
    report["Results"] = [None]
    monkeypatch.setenv("P2_CONTEXT_ENABLED", "true")
    monkeypatch.setattr(capture, "scanned_finding_identifiers", Mock(return_value=[]))
    persist, capture_state = Mock(), Mock()
    monkeypatch.setattr(capture, "save_document", persist)
    monkeypatch.setattr(capture, "record_capture_state", capture_state)

    capture.capture_trivy_document("fixture-owner", 17, 47, report)

    persist.assert_not_called()
    capture_state.assert_called_once_with("fixture-owner", 17, 47, "failed")
