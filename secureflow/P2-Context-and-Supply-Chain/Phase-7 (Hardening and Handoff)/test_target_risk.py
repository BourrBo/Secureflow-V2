"""Exercise the V2 risk adapter with actual V2 finding rows and scoped Auth."""

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from p2.phase01.evidence import from_trivy_report
from p2.phase01.store import save_document


def test_target_risk_is_reused_under_owned_scan_scope(
    local_supabase_accounts, sealed_feed
):
    from main import app
    from services import db_service

    (owner, auth), (foreign_user, foreign_auth) = local_supabase_accounts
    project = db_service.get_or_create_project(owner, "P2 V2 risk fixture", "upload")
    scan = db_service.create_scan(owner, project, "sca")
    other_project = db_service.get_or_create_project(
        foreign_user, "Foreign risk fixture", "upload"
    )
    other_scan = db_service.create_scan(foreign_user, other_project, "sca")
    product = "pkg:npm/risk-fixture@1.0.0"

    def insert(user, project_id, scan_id, score, kev):
        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO public.findings
                       (user_id, project_id, scan_id, title, severity, scanner,
                        risk_score, risk_score_version, kev_status)
                   VALUES (%s,%s,%s,'risk-fixture','HIGH','trivy',%s,'fixture-v2',%s)
                   RETURNING id""",
                (user, project_id, scan_id, score, kev),
            )
            return cur.fetchone()["id"]

    finding = insert(owner, project, scan, 72, "listed")
    foreign_finding = insert(foreign_user, other_project, other_scan, 99, "not_listed")
    report = {
        "Results": [
            {
                "Target": "fixture.lock",
                "Type": "npm",
                "Packages": [
                    {
                        "ID": "risk-fixture@1.0.0",
                        "Name": "risk-fixture",
                        "Version": "1.0.0",
                        "Identifier": {"PURL": product},
                    }
                ],
            }
        ]
    }
    document = from_trivy_report(
        report,
        "0.73.0",
        inventory_requested=True,
        finding_ids={product: [finding, foreign_finding]},
    )
    assert save_document(owner, project, scan, document, capture_state="complete")

    with TestClient(app) as client:
        url = f"/api/p2/v1/projects/{project}/graph"
        assert (
            client.post(
                f"{url}/rebuild/{scan}/{document.digest}", headers=auth
            ).status_code
            == 200
        )
        graph = client.get(url, headers=auth).json()
        (asset,) = [
            node["id"] for node in graph["nodes"] if node["identity"] == product
        ]
        selected = client.get(url, params={"asset": asset}, headers=auth)
        assert selected.status_code == 200
        assert selected.json()["selected_risk"] == [
            {
                "finding_id": finding,
                "risk_score": 72.0,
                "score_version": "fixture-v2",
                "cisa_kev": True,
            }
        ]
        assert (
            client.get(url, params={"asset": asset}, headers=foreign_auth).status_code
            == 404
        )
        assert client.get(f"{url}/legacy-context", headers=auth).json()["paths"] == []
        db_service.update_project_context(
            owner, project, {"internet_exposure": "public"}
        )
        current_score = db_service.get_finding(owner, finding)["risk_score_version"]
        bridge = client.get(f"{url}/legacy-context", headers=auth)
        assert bridge.status_code == 200
        assert bridge.json()["paths"][0]["finding_id"] == finding
        assert "Declared public project exposure" in bridge.json()["paths"][0]["basis"]
        correlated = bridge.json()["evidence_by_finding"][str(finding)]
        assert current_score and correlated["score_version"] == current_score
        assert correlated["kev_status"] == "listed"
        assert correlated["sbom"]["digest"] == document.digest
        assert correlated["sbom"]["product"] == product
        assert (
            client.get(f"{url}/legacy-context", headers=foreign_auth).status_code == 404
        )

        when = datetime.now(UTC)
        environment = {
            "user_id": owner,
            "project_id": project,
            "scan_id": scan,
            "digest": document.digest,
            "asset_id": asset,
            "name": "test-east",
            "reference": "synthetic-environment",
            "observed_at": when.isoformat(),
        }
        sealed_feed(
            "P2_GRAPH_ENVIRONMENT_FEED",
            "graph_environment",
            [environment, {**environment, "user_id": foreign_user, "name": "outside"}],
        )
        observed = client.get(
            url, params={"asset": asset, "environment": "test-east"}, headers=auth
        )
        assert observed.status_code == 200
        assert observed.json()["environment_options"] == ["test-east"]
        assert observed.json()["selected_environment"]["evidence_ref"].startswith(
            "sha256:"
        )
        sealed_feed(
            "P2_GRAPH_ENVIRONMENT_FEED",
            "graph_environment",
            [{**environment, "observed_at": (when - timedelta(days=2)).isoformat()}],
        )
        assert client.get(url, headers=auth).json()["environment_options"] == []
