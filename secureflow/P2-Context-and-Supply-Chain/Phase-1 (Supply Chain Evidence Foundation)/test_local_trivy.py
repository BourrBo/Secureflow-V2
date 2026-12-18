import os

import pytest
from fastapi.testclient import TestClient

from p2.phase01.evidence import FINDING_REFERENCE


def _inventory(document):
    return [
        {
            **component,
            "properties": [
                prop
                for prop in component.get("properties", [])
                if prop["name"] != FINDING_REFERENCE
            ],
        }
        for component in document["components"]
    ]


def test_local_supabase_trivy_pin_and_sbom_reproducibility(
    local_supabase_accounts, monkeypatch
):
    image = os.getenv("P2_LOCAL_TRIVY_IMAGE")
    if not image:
        pytest.skip(
            "Set P2_LOCAL_TRIVY_IMAGE to a public image already pulled by digest"
        )
    assert "@sha256:" in image
    from main import app
    from parsers import container_parser
    from services import db_service

    monkeypatch.setattr(container_parser, "get_epss_scores", lambda _cves: {})
    owner, headers = local_supabase_accounts[0]
    with TestClient(app) as client:
        project = db_service.get_or_create_project(owner, image, "upload")
        try:
            outputs = []
            documents = []
            scans = []
            input_digests = []
            content_digests = []
            for _ in range(2):
                response = client.post(
                    "/api/container/scan", json={"image_name": image}, headers=headers
                )
                assert response.status_code == 200
                outputs.append(response.json())
                scan = db_service.get_scans_for_project(owner, project)[0]["id"]
                scans.append(scan)
                url = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
                results = client.get(url, headers=headers)
                assert results.status_code == 200
                rows = results.json()["documents"]
                assert len(rows) == 1
                assert rows[0]["engine_version"] == "0.73.0"
                input_digests.append(rows[0]["input_digest"])
                assert results.json()["native_capture_comparison"] == "matching_input"
                document = client.get(
                    f"{url}/{rows[0]['digest']}", headers=headers
                ).json()
                assert document["components"]
                references = {
                    prop["name"]: prop["value"]
                    for prop in document["metadata"].get("properties", [])
                }
                content_digests.append(references["secureflow:content:sha256"])
                assert (
                    references["secureflow:image:reference"].split("@")[1]
                    == image.split("@")[1]
                )
                documents.append(document)
            # Assert every response field against the first scan plus the exact
            # native lifecycle transition. A nonempty fixture must exercise dedup.
            assert outputs[0] and scans[0] != scans[1]
            with db_service.get_db() as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT id, title, cve, installed_version, file, duplicate_of
                       FROM public.findings WHERE user_id=%s AND project_id=%s AND scan_id=%s""",
                    (owner, project, scans[0]),
                )
                canonical = {
                    (
                        row["title"],
                        row["cve"],
                        row["installed_version"],
                        row["file"],
                    ): row["id"]
                    for row in cursor.fetchall()
                    if row["duplicate_of"] is None
                }
            assert len(canonical) == len(outputs[0])
            assert all(row["duplicate_of"] is None for row in outputs[0])
            expected_rescan = [
                {
                    **row,
                    "duplicate_of": canonical[
                        (
                            row["title"],
                            row["cve"],
                            row["installed_version"],
                            row["file"],
                        )
                    ],
                }
                for row in outputs[0]
            ]
            assert outputs[1] == expected_rescan
            assert len(set(input_digests)) == 2
            assert content_digests[0] == content_digests[1]
            assert _inventory(documents[0]) == _inventory(documents[1])
            assert documents[0]["dependencies"] == documents[1]["dependencies"]
        finally:
            with db_service.get_db() as connection, connection.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM sf_p2.sbom_documents WHERE user_id = %s AND project_id = %s",
                    (owner, project),
                )
