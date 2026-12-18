import os
import shutil
from io import BytesIO
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient


def test_local_supabase_zip_scan_records_incomplete_empty_inventory(
    local_supabase_accounts,
):
    if not os.getenv("P2_LOCAL_TRIVY_IMAGE") or not shutil.which("trivy"):
        pytest.skip("Run with the local Trivy acceptance fixture")
    from main import app
    from services import db_service

    owner, headers = local_supabase_accounts[0]
    name = "p2-empty-inventory-fixture.zip"
    project = db_service.get_or_create_project(owner, name, "upload")
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("README.md", "Benign local inventory fixture.")
    client = TestClient(app)
    try:
        response = client.post(
            "/api/sca/scan-local",
            files={"file": (name, buffer.getvalue(), "application/zip")},
            headers=headers,
        )
        assert response.status_code == 200
        assert response.json() == []
        scan = db_service.get_scans_for_project(owner, project)[0]["id"]
        scope = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
        docs = client.get(scope, headers=headers).json()["documents"]
        assert len(docs) == 1
        sbom = client.get(f"{scope}/{docs[0]['digest']}", headers=headers).json()
        assert sbom["compositions"] == [{"aggregate": "incomplete"}]
        assert sbom["components"] == []
    finally:
        with db_service.get_db() as connection, connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM sf_p2.sbom_documents WHERE user_id=%s AND project_id=%s",
                (owner, project),
            )
