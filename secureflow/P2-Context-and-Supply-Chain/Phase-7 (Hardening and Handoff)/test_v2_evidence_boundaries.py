"""Regression tests for shared V2 and P2 evidence ownership and provenance."""

import os

import httpx
import pytest
from fastapi.testclient import TestClient
from psycopg2.errors import ForeignKeyViolation

from p2.phase01.evidence import from_trivy_report
from services.sbom_service import build_cyclonedx_sbom


def test_postgrest_native_evidence_is_read_only_for_authenticated_clients(
    closure_database, local_supabase_accounts
):
    from models.finding import Finding
    from services import db_service

    (owner, auth), (_, denied) = local_supabase_accounts
    project = db_service.get_or_create_project(
        owner, "Native evidence ACL fixture", "upload"
    )
    scan = db_service.create_scan(owner, project, "sca")
    db_service.save_sbom_document(
        owner, project, scan, {"metadata": {"properties": []}}
    )
    db_service.insert_findings(
        owner,
        scan,
        project,
        [
            Finding(
                title="Native fixture",
                severity="HIGH",
                scanner="trivy",
                file="fixture",
                line=0,
                installed_version="1.0.0",
                cve="CVE-2099-0123",
                description="Synthetic finding",
                rule="CVE-2099-0123",
            )
        ],
    )
    with db_service.get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id FROM public.findings WHERE user_id=%s AND scan_id=%s",
            (owner, scan),
        )
        finding = cur.fetchone()["id"]
    row = db_service.save_vex_statement(
        owner, finding, "affected", None, "Native sample"
    )
    assert row["id"]
    with httpx.Client(
        base_url=f"{os.environ['SUPABASE_URL']}/rest/v1",
        headers={"apikey": os.environ["SUPABASE_ANON_KEY"]},
        timeout=10,
    ) as client:
        for table, filters in (
            ("sbom_documents", {"scan_id": f"eq.{scan}"}),
            ("finding_vex", {"finding_id": f"eq.{finding}"}),
        ):
            visible = client.get(f"/{table}", params=filters, headers=auth)
            assert visible.status_code == 200 and len(visible.json()) == 1
            foreign = client.get(f"/{table}", params=filters, headers=denied)
            assert foreign.status_code == 200 and foreign.json() == []
            assert client.post(f"/{table}", json={}, headers=auth).status_code == 403
            assert (
                client.patch(
                    f"/{table}", params=filters, json={"user_id": owner}, headers=auth
                ).status_code
                == 403
            )
            assert (
                client.delete(f"/{table}", params=filters, headers=auth).status_code
                == 403
            )
            assert (
                len(client.get(f"/{table}", params=filters, headers=auth).json()) == 1
            )


def test_native_sbom_is_scoped_and_matches_p2_input(local_supabase_accounts):
    from main import app
    from services import db_service

    (owner, auth), (other, denied) = local_supabase_accounts
    project = db_service.get_or_create_project(owner, "Evidence fixture", "upload")
    second_project = db_service.get_or_create_project(
        owner, "Sibling project", "upload"
    )
    foreign_project = db_service.get_or_create_project(
        other, "Foreign project", "upload"
    )
    scan = db_service.create_scan(owner, project, "sca")
    peer_scan = db_service.create_scan(owner, second_project, "sca")
    foreign_scan = db_service.create_scan(other, foreign_project, "sca")
    report = {"Results": [{"Target": "package-lock.json", "Packages": []}]}
    native = build_cyclonedx_sbom(
        report, "Evidence fixture", project, "sca", scan_id=scan
    )
    p2 = from_trivy_report(report, "0.73.0", inventory_requested=True)
    assert {p["name"]: p["value"] for p in native["metadata"]["properties"]}[
        "secureflow:input:sha256"
    ] == p2.input_digest

    for invalid in (peer_scan, foreign_scan):
        with pytest.raises(ValueError, match="owner's project"):
            db_service.save_sbom_document(owner, project, invalid, native)
    db_service.save_sbom_document(owner, project, scan, native)

    # Even the application database role cannot create a new mismatched record.
    with (
        pytest.raises(ForeignKeyViolation),
        db_service.get_db() as conn,
        conn.cursor() as cur,
    ):
        cur.execute(
            """INSERT INTO public.sbom_documents (user_id, project_id, scan_id, format, document)
               VALUES (%s,%s,%s,'cyclonedx-1.7','{}')""",
            (owner, project, foreign_scan),
        )
    with TestClient(app) as client:
        url = f"/api/projects/{project}/sbom"
        result = client.get(url, headers=auth)
        assert result.status_code == 200
        assert result.json() == native
        assert client.get(url, headers=denied).status_code == 404


def test_organization_roles_do_not_grant_p2_project_access(local_supabase_accounts):
    from integrations import store
    from main import app
    from services import db_service

    (owner, auth), (other, denied) = local_supabase_accounts
    project = db_service.get_or_create_project(owner, "P2 private fixture", "upload")
    scan = db_service.create_scan(owner, project, "sca")
    with TestClient(app) as client:
        organization = store.create_organization("P2 owner fixture", owner)["id"]
        foreign_organization = store.create_organization("P2 foreign fixture", other)[
            "id"
        ]
        try:
            graph = f"/api/p2/v1/projects/{project}/graph"
            capture = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
            assert client.get(graph, headers=auth).status_code == 200
            for url in (graph, capture):
                assert client.get(url, headers=denied).status_code == 404
            legacy = client.post(
                "/api/keys", json={"name": "local evidence fixture"}, headers=auth
            )
            organization_key = client.post(
                f"/integrations/organizations/{organization}/api-keys",
                json={"name": "local evidence fixture", "scopes": ["findings:read"]},
                headers=auth,
            )
            for key in (legacy, organization_key):
                assert key.status_code == 200
                response = client.get(graph, headers={"X-API-Key": key.json()["key"]})
                assert response.status_code == 403
                assert response.json()["detail"] == "P2 context requires a user session"

            registry = f"/integrations/organizations/{organization}/integrations/1/registries/scan"
            assert client.post(registry, headers=denied, json={}).status_code == 403
            store.add_member(organization, other, "viewer")
            assert client.post(registry, headers=denied, json={}).status_code == 403
            for url in (graph, capture):
                assert client.get(url, headers=denied).status_code == 404
        finally:
            with store.db() as conn, conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM sf_organizations WHERE id IN (%s,%s)",
                    (organization, foreign_organization),
                )
