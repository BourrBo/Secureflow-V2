from fastapi.testclient import TestClient


def test_local_supabase_existing_projects_and_scan_lifecycle(local_supabase_accounts):
    from main import app
    from models.finding import Finding
    from services import db_service

    (owner, owner_headers), (_, other_headers) = local_supabase_accounts
    with TestClient(app) as client:
        project = db_service.get_or_create_project(owner, "Local fixture", "upload")
        scan = db_service.create_scan(owner, project, "sca")
        finding = Finding(
            title="example-package",
            severity="LOW",
            file="fixtures/package-lock.json",
            line=0,
            description="Local test finding",
            rule="CVE-2099-0001",
            scanner="trivy",
            cve="CVE-2099-0001",
            ecosystem="npm",
        )
        db_service.insert_findings(owner, scan, project, [finding])
        db_service.finish_scan(owner, scan, "completed")
        response = client.get(f"/api/projects/{project}/scans", headers=owner_headers)
        assert response.status_code == 200
        assert response.json()["scans"][0]["id"] == scan
        assert response.json()["scans"][0]["findings_count"] == 1
        assert (
            client.get(f"/api/projects/{project}", headers=other_headers).status_code
            == 404
        )
        assert client.get(f"/api/projects/{project}").status_code == 401

        with db_service.get_db() as connection, connection.cursor() as cursor:
            cursor.execute("SET LOCAL ROLE authenticated")
            cursor.execute(
                "SELECT set_config('request.jwt.claim.sub', %s, true)", (owner,)
            )
            cursor.execute("SELECT id FROM public.projects WHERE id = %s", (project,))
            assert cursor.fetchone()["id"] == project
            cursor.execute(
                "SELECT set_config('request.jwt.claim.sub', %s, true)",
                (local_supabase_accounts[1][0],),
            )
            cursor.execute("SELECT id FROM public.projects WHERE id = %s", (project,))
            assert cursor.fetchone() is None
