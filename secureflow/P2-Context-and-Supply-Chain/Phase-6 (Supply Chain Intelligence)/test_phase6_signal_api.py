"""Real local Auth, migrated storage, and opt-in signal route coverage."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi.testclient import TestClient


def test_phase6_authorized_digest_pinned_observations(
    local_supabase_accounts, monkeypatch, sealed_feed
):
    from main import app
    from services import db_service

    owner, auth = local_supabase_accounts[0]
    _, other_auth = local_supabase_accounts[1]
    project = db_service.get_or_create_project(owner, f"Signals {uuid4()}", "upload")
    other_project = db_service.get_or_create_project(
        owner, f"Other {uuid4()}", "upload"
    )
    scan = db_service.create_scan(owner, project, "sca", initial_status="completed")
    prefix = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
    observed_package = "pkg:npm/fitxure@1.0.0"
    anchor = datetime.now(UTC) - timedelta(minutes=5)

    def row(kind, product, state, minutes, **extra):
        timestamp = (anchor + timedelta(minutes=minutes)).isoformat()
        return {
            "kind": kind,
            "product": product,
            "state": state,
            "publisher": kind,
            "source_url": f"https://{kind}.example.invalid/record/1",
            "source_at": timestamp,
            "observed_at": timestamp,
            **extra,
        }

    rules = [
        {
            "kind": kind,
            "publisher": kind,
            "host": f"{kind}.example.invalid",
            "path_prefix": "/record/",
            "max_age_hours": 72,
        }
        for kind in ("registry", "reference", "recommendation")
    ]
    rule = sealed_feed(
        "P2_SIGNAL_SOURCE_POLICY",
        "signal_source_policy",
        [{"version": "1.0", "rules": rules}],
    )
    try:
        with TestClient(app) as client:
            bom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "name": "fixture",
                        "bom-ref": "fixture",
                        "purl": observed_package,
                    }
                ],
            }
            upload = client.post(prefix, json=bom, headers=auth)
            assert upload.status_code == 201
            digest = upload.json()["digest"]
            path = f"{prefix}/{digest}/signals"
            monkeypatch.delenv("P2_SIGNALS_ENABLED", raising=False)
            assert client.get(path, headers=auth).status_code == 404
            monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
            assert client.get(path, headers=auth).status_code == 503
            scope = {
                "owner": owner,
                "project_id": project,
                "scan_id": scan,
                "sbom_digest": digest,
            }
            records = [
                row("registry", observed_package, "exists", 0, maintainer="a" * 64),
                row(
                    "reference",
                    "pkg:npm/fixture@1.0.0",
                    "known",
                    -1,
                    maintainer="b" * 64,
                ),
                row(
                    "recommendation",
                    observed_package,
                    "ai_attested",
                    -4,
                    scope=scope | {"project_id": other_project},
                ),
                row("registry", observed_package, "exists", 0, raw="credential-marker"),
            ]
            source = sealed_feed(
                "P2_SIGNAL_OBSERVATIONS", "signal_observations", records
            )
            assert client.get(path).status_code in {401, 403}
            assert client.get(path, headers=other_auth).status_code == 404
            assert (
                client.get(
                    path.replace(f"/{project}/", f"/{other_project}/"), headers=auth
                ).status_code
                == 404
            )
            assert (
                client.get(path.replace(digest, "f" * 64), headers=auth).status_code
                == 404
            )
            assert client.post(path, headers=auth).status_code == 405
            response = client.get(path, headers=auth)
            assert response.status_code == 200
            body = response.json()
            assert body["producer_coverage"]["state"] == "partial"
            assert body["producer_coverage"]["malformed"] == 1
            assert [(r["kind"], r["classification"]) for r in body["signals"]] == [
                ("typosquat", "candidate")
            ]
            assert len(body["signals"][0]["evidence_refs"]) == 2
            assert "credential-marker" not in response.text
            assert owner not in response.text
            assert body == client.get(path, headers=auth).json()
            source.write_bytes(source.read_bytes() + b" ")
            response = client.get(path, headers=auth)
            assert response.status_code == 503
            assert str(source) not in response.text
            sealed_feed("P2_SIGNAL_OBSERVATIONS", "signal_observations", records)
            sealed_feed(
                "P2_SIGNAL_SOURCE_POLICY",
                "signal_source_policy",
                [{"version": "1.0", "rules": rules}],
                issued_at=anchor - timedelta(days=2),
                expires_at=anchor - timedelta(days=1),
            )
            assert client.get(path, headers=auth).status_code == 503
            assert rule.is_file()
            with db_service.get_db() as connection, connection.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM sf_p2.sbom_documents WHERE user_id=%s AND project_id=%s",
                    (owner, project),
                )
                assert cursor.rowcount == 1
            assert client.get(path, headers=auth).status_code == 404
    finally:
        with db_service.get_db() as connection, connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM sf_p2.sbom_documents WHERE user_id=%s AND project_id=%s",
                (owner, project),
            )
