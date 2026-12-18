from datetime import UTC, datetime, timedelta

import pytest

from p2.phase04.assessment import resolve_assessment
from p2.phase04.finding_context import assess_finding
from p2.phase04.native_evidence import configured_source
from p2.phase04.osv_artifacts import read_go_observation
from p2.phase04.reachability import OSV_SCANNER_VERSION


@pytest.mark.parametrize(
    ("scanner", "expected"),
    [
        ("semgrep", "UNKNOWN"),
        ("trivy", "PRESENT"),
        ("checkov", "UNKNOWN"),
        ("secrets", "PRESENT"),
        ("dast", "NEEDS_REVIEW"),
        ("container", "IMAGE_COMPONENT_PRESENT"),
    ],
)
def test_passive_context_for_each_live_scanner(scanner, expected):
    result = assess_finding(
        {
            "scanner": scanner,
            "title": "demo",
            "installed_version": "1.2.3",
            "rule": "sample",
            "file": "example.txt",
            "description": "fixture-sensitive-text",
        },
        "tenant",
        2,
        3,
    )
    assert result.status == expected
    assert result.engine_version is None
    assert "fixture-sensitive-text" not in result.model_dump_json()


@pytest.mark.parametrize(
    "report", [{"results": ["bad"]}, {"results": [{"packages": {}}]}]
)
def test_malformed_go_artifact_stays_inconclusive(report):
    result = read_go_observation(
        report,
        module="example.invalid/demo",
        version="1.2.3",
        advisory="CVE-2099-6789",
        engine_version=OSV_SCANNER_VERSION,
        evidence_ref="artifact:fixture",
        completed=True,
        full_scope=True,
    )
    assert result.status == "UNKNOWN"
    assert not result.completed
    assert result.engine_version == OSV_SCANNER_VERSION
    assert result.evidence_ref is None


def test_placeholder_versions_do_not_infer_package_presence():
    result = assess_finding(
        {"scanner": "trivy", "title": "demo", "installed_version": "N/A"},
        "tenant",
        2,
        3,
    )
    assert result.status == "UNKNOWN"


@pytest.mark.parametrize(
    ("called", "completed", "full_scope", "engine_version", "expected"),
    [
        (True, True, True, OSV_SCANNER_VERSION, "REACHABLE"),
        (False, True, True, OSV_SCANNER_VERSION, "NOT_REACHED_BY_ANALYSIS"),
        (False, True, False, OSV_SCANNER_VERSION, "UNKNOWN"),
        (False, False, True, OSV_SCANNER_VERSION, "UNKNOWN"),
        (False, True, True, "0.0.1", "UNKNOWN"),
        (None, True, True, OSV_SCANNER_VERSION, "UNKNOWN"),
    ],
)
def test_pinned_go_artifact_contract(
    called, completed, full_scope, engine_version, expected
):
    report = {
        "results": [
            {
                "packages": [
                    {
                        "package": {
                            "ecosystem": "Go",
                            "name": "example.invalid/demo",
                            "version": "1.2.3",
                        },
                        "vulnerabilities": [
                            {"id": "GO-fixture", "aliases": ["CVE-2099-6789"]}
                        ],
                        "groups": [
                            {
                                "ids": ["GO-fixture"],
                                "experimentalAnalysis": {
                                    "GO-fixture": {"called": called}
                                },
                            }
                        ],
                    }
                ]
            }
        ]
    }
    result = read_go_observation(
        report,
        module="example.invalid/demo",
        version="1.2.3",
        advisory="CVE-2099-6789",
        engine_version=engine_version,
        evidence_ref="artifact:fixture",
        completed=completed,
        full_scope=full_scope,
    )
    assert result.status == expected


def test_a05_sealed_go_observation_requires_exact_scope_and_subject(sealed_feed):
    now = datetime.now(UTC)
    module, version, advisory = "example.invalid/demo", "1.2.3", "CVE-2099-6789"
    record = {
        "user_id": "fixture-owner",
        "project_id": 2,
        "scan_id": 3,
        "finding_id": 4,
        "scanner": "sca",
        "engine": "OSV-Scanner",
        "version": OSV_SCANNER_VERSION,
        "kind": "call_analysis",
        "module": module,
        "package_version": version,
        "advisory": advisory,
        "observed_at": (now - timedelta(minutes=1)).isoformat(),
        "observation_ref": "fixture/result",
        "completed": True,
        "full_scope": True,
        "report": {
            "results": [
                {
                    "packages": [
                        {
                            "package": {
                                "ecosystem": "Go",
                                "name": module,
                                "version": version,
                            },
                            "vulnerabilities": [
                                {"id": "GO-fixture", "aliases": [advisory]}
                            ],
                            "groups": [
                                {
                                    "ids": ["GO-fixture"],
                                    "experimentalAnalysis": {
                                        "GO-fixture": {"called": True}
                                    },
                                }
                            ],
                        }
                    ]
                }
            ],
        },
    }
    finding = {
        "id": 4,
        "scan_id": 3,
        "scanner": "trivy",
        "title": module,
        "installed_version": version,
        "cve": advisory,
    }
    feed = sealed_feed("P2_REACHABILITY_FEED", "reachability", [record], issued_at=now)
    source = configured_source()
    assert source is not None
    result, mode = resolve_assessment(finding, "fixture-owner", 2, source)
    assert (result.status, mode) == ("REACHABLE", "evidence_backed")
    assert result.evidence_ref.startswith("sha256:")
    assert resolve_assessment(finding, "other-owner", 2, source)[1] == "passive"
    assert (
        resolve_assessment(
            {**finding, "cve": "CVE-2099-9999"}, "fixture-owner", 2, source
        )[1]
        == "passive"
    )
    feed.write_bytes(feed.read_bytes() + b" ")
    assert configured_source() is None
    # A fresh envelope must not revive an already stale observation.
    issued = now - timedelta(minutes=5)
    stale = {
        **record,
        "observed_at": (issued - timedelta(hours=23, minutes=58)).isoformat(),
    }
    sealed_feed("P2_REACHABILITY_FEED", "reachability", [stale], issued_at=issued)
    assert (
        resolve_assessment(finding, "fixture-owner", 2, configured_source())[1]
        == "passive"
    )

    sealed_feed("P2_REACHABILITY_FEED", "reachability", [record, record], issued_at=now)
    assert (
        resolve_assessment(finding, "fixture-owner", 2, configured_source())[1]
        == "passive"
    )


def test_sealed_native_observation_binds_finding_fingerprint(sealed_feed):
    from datetime import UTC, datetime

    from p2.phase04.assessment import resolve_assessment
    from p2.phase04.native_evidence import configured_source

    fingerprint = "a" * 64
    observed_at = datetime.now(UTC).isoformat()
    record = {
        "user_id": "fixture-owner",
        "project_id": 2,
        "scan_id": 3,
        "finding_id": 4,
        "scanner": "sast",
        "kind": "scanner_flow",
        "engine": "Semgrep",
        "version": "fixture",
        "observation_ref": "synthetic-flow",
        "observed_at": observed_at,
        "completed": True,
        "status": "SOURCE_TO_SINK",
        "report": {
            "mode": "taint",
            "trace_complete": True,
            "source_ref": "synthetic-source",
            "sink_ref": "synthetic-sink",
        },
        "finding_fingerprint": fingerprint,
    }
    finding = {"id": 4, "scan_id": 3, "scanner": "semgrep", "fingerprint": fingerprint}
    sealed_feed("P2_REACHABILITY_FEED", "reachability", [record])
    assessment, mode = resolve_assessment(
        finding, "fixture-owner", 2, configured_source()
    )
    assert (assessment.status, mode) == ("SOURCE_TO_SINK", "evidence_backed")
    for unmatched in (
        {**finding, "fingerprint": "b" * 64},
        {**finding, "fingerprint": None},
    ):
        assessment, mode = resolve_assessment(
            unmatched, "fixture-owner", 2, configured_source()
        )
        assert (assessment.status, mode) == ("UNKNOWN", "inconclusive")
    record.pop("finding_fingerprint")
    sealed_feed("P2_REACHABILITY_FEED", "reachability", [record])
    assessment, mode = resolve_assessment(
        finding, "fixture-owner", 2, configured_source()
    )
    assert (assessment.status, mode) == ("UNKNOWN", "inconclusive")
