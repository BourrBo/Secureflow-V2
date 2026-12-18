"""Phase 4 selection, artifact and authorization checks with synthetic evidence."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from p2.phase01.evidence import from_trivy_report
from p2.phase01.store import save_document
from p2.phase04.assessment import assessment_details
from p2.phase04.native_evidence import configured_source
from p2.phase04.osv_artifacts import read_go_observation
from p2.phase04.reachability import OSV_SCANNER_VERSION, osv_go_assessment

PIN = "a" * 64
OTHER = "b" * 64
MODULE = "example.invalid/synthetic"
ADVISORY = "CVE-2099-0001"


def osv_report(called, ids=("GO-FIXTURE",)):
    return {
        "results": [
            {
                "packages": [
                    {
                        "package": {
                            "ecosystem": "Go",
                            "name": MODULE,
                            "version": "1.2.3",
                        },
                        "vulnerabilities": [
                            {"id": "GO-FIXTURE", "aliases": [ADVISORY]}
                        ],
                        "groups": [{"ids": list(ids), "experimentalAnalysis": called}],
                    }
                ]
            }
        ]
    }


@pytest.mark.parametrize(
    ("report", "completed", "full_scope", "expected"),
    [
        (osv_report({"GO-FIXTURE": {"called": True}}), True, True, "REACHABLE"),
        (
            osv_report({"GO-FIXTURE": {"called": False}}),
            True,
            True,
            "NOT_REACHED_BY_ANALYSIS",
        ),
        (osv_report({"GO-FIXTURE": {"called": False}}), True, False, "UNKNOWN"),
        (osv_report({"GO-FIXTURE": {"called": True}}), False, True, "UNKNOWN"),
        (
            osv_report({"GO-FIXTURE": {"called": False}}, ("GO-FIXTURE", ADVISORY)),
            True,
            True,
            "UNKNOWN",
        ),
        (
            osv_report(
                {"OTHER-FIXTURE": {"called": True}}, ("GO-FIXTURE", "OTHER-FIXTURE")
            ),
            True,
            True,
            "UNKNOWN",
        ),
        (osv_report({"GO-FIXTURE": {"called": "false"}}), True, True, "UNKNOWN"),
        ({"results": [{"packages": "invalid"}]}, True, True, "UNKNOWN"),
    ],
)
def test_go_result_uses_exact_advisory_and_complete_negative_scope(
    report, completed, full_scope, expected
):
    result = read_go_observation(
        report,
        module=MODULE,
        version="1.2.3",
        advisory=ADVISORY,
        engine_version=OSV_SCANNER_VERSION,
        evidence_ref="synthetic-reference",
        completed=completed,
        full_scope=full_scope,
    )
    assert result.status == expected
    assert bool(result.evidence_ref) == (expected != "UNKNOWN")


@pytest.mark.parametrize(
    "language",
    ["java", "javascript", "typescript", "python", "ruby", "dotnet", "php", "rust"],
)
def test_unapproved_languages_never_dispatch(language):
    class NoRunner:
        def collect(self, *_):
            pytest.fail("An unsupported mode reached a runner")

    result = osv_go_assessment("owner", 1, 2, language, NoRunner())
    assert result.status == "NOT_SUPPORTED"
    assert result.evidence_ref is None


def record(scanner, kind, status, **updates):
    return {
        "user_id": "owner",
        "project_id": 1,
        "scan_id": 2,
        "finding_id": 3,
        "scanner": scanner,
        "kind": kind,
        "status": status,
        "engine": "Verified",
        "version": "fixture-1",
        "observation_ref": "synthetic-opaque-marker",
        "observed_at": datetime.now(UTC).isoformat(),
        "completed": True,
        "finding_fingerprint": PIN,
    } | updates


@pytest.mark.parametrize(
    ("scanner", "kind", "status", "fields", "finding_fields", "expected"),
    [
        (
            "sast",
            "scanner_flow",
            "SOURCE_TO_SINK",
            {"engine": "Semgrep"},
            {"scanner": "semgrep"},
            "UNKNOWN",
        ),
        (
            "sast",
            "scanner_flow",
            "SOURCE_TO_SINK",
            {
                "engine": "Semgrep",
                "report": {
                    "mode": "taint",
                    "trace_complete": True,
                    "source_ref": "fixture-input",
                    "sink_ref": "fixture-output",
                },
            },
            {"scanner": "semgrep"},
            "SOURCE_TO_SINK",
        ),
        (
            "sast",
            "scanner_flow",
            "NO_PATH_IN_SUPPORTED_ANALYSIS",
            {
                "engine": "Semgrep",
                "full_scope": True,
                "report": {
                    "mode": "taint",
                    "analysis_complete": True,
                    "outcome": "no_path",
                },
            },
            {"scanner": "semgrep"},
            "NO_PATH_IN_SUPPORTED_ANALYSIS",
        ),
        (
            "iac",
            "evaluated_configuration",
            "CONNECTED_BY_CONFIG",
            {
                "engine": "Checkov",
                "report": {
                    "evaluation_complete": True,
                    "resource_supported": True,
                    "unresolved_inputs": False,
                    "conflicting": False,
                    "classification": "CONNECTED_BY_CONFIG",
                },
            },
            {"scanner": "checkov"},
            "CONNECTED_BY_CONFIG",
        ),
        (
            "iac",
            "evaluated_configuration",
            "PRIVATE_BY_CONFIG",
            {
                "engine": "Checkov",
                "report": {
                    "evaluation_complete": True,
                    "resource_supported": True,
                    "unresolved_inputs": True,
                    "conflicting": False,
                    "classification": "PRIVATE_BY_CONFIG",
                },
            },
            {"scanner": "checkov"},
            "UNKNOWN",
        ),
        ("secrets", "customer_review", "CUSTOMER_VALIDATED", {}, {}, "UNKNOWN"),
        (
            "secrets",
            "customer_review",
            "CUSTOMER_VALIDATED",
            {"authorization_ref": "fixture-approval"},
            {},
            "CUSTOMER_VALIDATED",
        ),
        (
            "dast",
            "authorized_review",
            "REPRODUCED",
            {"authorization_ref": "fixture-approval", "endpoint_id": PIN},
            {"rule": "fixture"},
            "NEEDS_REVIEW",
        ),
        (
            "dast",
            "authorized_review",
            "REPRODUCED",
            {"authorization_ref": "fixture-approval", "endpoint_id": PIN},
            {"endpoint_id": OTHER},
            "UNKNOWN",
        ),
        (
            "dast",
            "authorized_review",
            "REPRODUCED",
            {"authorization_ref": "fixture-approval", "endpoint_id": PIN},
            {"endpoint_id": PIN},
            "REPRODUCED",
        ),
    ],
)
def test_pinned_receipt_requires_kind_specific_proof(
    sealed_feed, scanner, kind, status, fields, finding_fields, expected
):
    sealed_feed(
        "P2_REACHABILITY_FEED",
        "reachability",
        [record(scanner, kind, status, **fields)],
    )
    finding = {
        "id": 3,
        "scan_id": 2,
        "scanner": scanner,
        "fingerprint": PIN,
    } | finding_fields
    result, _, evidence = assessment_details(finding, "owner", 1, configured_source())
    assert result.status == expected
    if expected == status:
        assert (
            evidence.analysis_state == "completed" and evidence.observed_at is not None
        )
        assert "#sha256:" in result.evidence_ref
        assert "synthetic-opaque-marker" not in result.evidence_ref
    else:
        assert evidence.analysis_state == "ineligible"


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"completed": False}, "incomplete"),
        ({"language": "rust"}, "unsupported"),
        ({"report": {"results": []}}, "inconclusive"),
        ({"observed_at": datetime.now(UTC) - timedelta(days=2)}, "stale"),
    ],
)
def test_receipt_health_is_visible_without_promoting(sealed_feed, fields, expected):
    item = record(
        "sca",
        "call_analysis",
        "UNKNOWN",
        engine="OSV-Scanner",
        version=OSV_SCANNER_VERSION,
        module=MODULE,
        package_version="1.2.3",
        advisory=ADVISORY,
        report=osv_report({"GO-FIXTURE": {"called": True}}),
    )
    item.update(fields)
    if isinstance(item["observed_at"], datetime):
        item["observed_at"] = item["observed_at"].isoformat()
    sealed_feed("P2_REACHABILITY_FEED", "reachability", [item])
    finding = {
        "id": 3,
        "scan_id": 2,
        "scanner": "trivy",
        "title": MODULE,
        "installed_version": "1.2.3",
        "cve": ADVISORY,
    }
    result, mode, evidence = assessment_details(
        finding, "owner", 1, configured_source()
    )
    assert (result.status, mode, evidence.analysis_state) == (
        "PRESENT",
        "passive",
        expected,
    )


def test_live_reachability_is_read_only_scoped_and_bound_to_container_digest(
    local_supabase_accounts, sealed_feed
):
    from main import app
    from services import db_service

    (owner, headers), (_, denied) = local_supabase_accounts
    pid = db_service.get_or_create_project(
        owner, "P2 Phase 4 container fixture", "upload"
    )
    wrong_project = db_service.get_or_create_project(
        owner, "P2 Phase 4 wrong project", "upload"
    )
    scan = db_service.create_scan(owner, pid, "container")
    with db_service.get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO public.findings
                   (user_id,project_id,scan_id,scanner,title,installed_version,severity,fingerprint)
               VALUES (%s,%s,%s,'container','fixture-root','1','HIGH',%s)
               RETURNING id""",
            (owner, pid, scan, PIN),
        )
        finding = cur.fetchone()["id"]

    product = "pkg:npm/fixture-root@1"
    image_digest = "sha256:" + PIN
    document = from_trivy_report(
        {
            "ArtifactName": "fixture.invalid/phase4@" + image_digest,
            "ArtifactType": "container_image",
            "Results": [
                {
                    "Target": "fixture",
                    "Type": "npm",
                    "Packages": [
                        {
                            "ID": "fixture-root",
                            "Name": "fixture-root",
                            "Identifier": {"PURL": product},
                        }
                    ],
                }
            ],
        },
        "0.73.0",
        inventory_requested=True,
        finding_ids={product: [finding]},
    )
    assert save_document(owner, pid, scan, document)
    item = record(
        "container",
        "runtime_record",
        "RUNTIME_EVIDENCE_AVAILABLE",
        user_id=owner,
        project_id=pid,
        scan_id=scan,
        finding_id=finding,
        image_digest=image_digest,
        sbom_digest=document.digest,
    )
    endpoint = f"/api/p2/v1/projects/{pid}/findings/{finding}/reachability"
    with TestClient(app) as client:
        assert (
            client.get(endpoint, headers=headers).json()["result"]["status"]
            == "IMAGE_COMPONENT_PRESENT"
        )
        assert client.post(endpoint, headers=headers, json=item).status_code == 405
        assert client.get(endpoint, headers=denied).status_code == 404
        assert (
            client.get(
                endpoint.replace(f"/{pid}/", f"/{wrong_project}/"), headers=headers
            ).status_code
            == 404
        )
        sealed_feed("P2_REACHABILITY_FEED", "reachability", [item])
        evidence = client.get(endpoint, headers=headers).json()
        assert evidence["result"]["status"] == "RUNTIME_EVIDENCE_AVAILABLE"
        assert evidence["evidence"]["analysis_kind"] == "runtime_record"
        sealed_feed(
            "P2_REACHABILITY_FEED",
            "reachability",
            [item | {"image_digest": "sha256:" + OTHER}],
        )
        rejected = client.get(endpoint, headers=headers).json()
        assert rejected["result"]["status"] == "IMAGE_COMPONENT_PRESENT"
        assert rejected["evidence"]["analysis_state"] == "ineligible"
        sealed_feed("P2_REACHABILITY_FEED", "reachability", [item])
        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM sf_p2.sbom_documents WHERE user_id=%s AND project_id=%s AND scan_id=%s",
                (owner, pid, scan),
            )
        assert (
            client.get(endpoint, headers=headers).json()["result"]["status"]
            == "IMAGE_COMPONENT_PRESENT"
        )
        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM public.scans WHERE user_id=%s AND id=%s", (owner, scan)
            )
        assert client.get(endpoint, headers=headers).status_code == 404
