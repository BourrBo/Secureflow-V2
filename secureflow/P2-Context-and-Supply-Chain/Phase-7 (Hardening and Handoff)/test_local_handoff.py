import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from statistics import quantiles
from time import perf_counter

from fastapi.testclient import TestClient

from p2.phase05.depsentry import Advisory, index_advisories


def test_local_supabase_bounded_graph_and_supply_chain_isolation(
    local_supabase_accounts,
    tmp_path: Path,
    monkeypatch,
    sealed_feed,
):
    from main import app
    from services import db_service

    owner, auth = local_supabase_accounts[0]
    _, denied = local_supabase_accounts[1]
    count = 2450
    purls = [f"pkg:maven/org.example/fixture-{index}@1.0.0" for index in range(count)]
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": f"fixture-{index}",
                "bom-ref": f"ref-{index}",
                "purl": purl,
            }
            for index, purl in enumerate(purls)
        ],
        "dependencies": [
            {"ref": f"ref-{index}", "dependsOn": [f"ref-{index + 1}"]}
            for index in range(count - 1)
        ],
    }
    snapshot = tmp_path / "advisories.sqlite"
    index_advisories(
        snapshot,
        [
            Advisory(
                id="CVE-2099-0010",
                source="https://osv.dev/vulnerability/CVE-2099-0010",
                modified="2026-12-03T00:00:00Z",
                affected=[
                    {
                        "package": {
                            "ecosystem": "Maven",
                            "name": "org.example:fixture-0",
                        },
                        "versions": ["1.0.0"],
                    }
                ],
            )
        ],
    )
    monkeypatch.setenv("P2_DEPSENTRY_ENABLED", "true")
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT", str(snapshot))
    monkeypatch.setenv(
        "P2_DEPSENTRY_SNAPSHOT_SHA256",
        hashlib.sha256(snapshot.read_bytes()).hexdigest(),
    )
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_ISSUED_AT", datetime.now(UTC).isoformat())
    sealed_feed(
        "P2_SIGNALS_SNAPSHOT",
        "curated_signals",
        [
            {
                "kind": "license_policy",
                "product": "pkg:maven/org.example/fixture-0@1.0.0",
                "source_url": "https://policy.example.invalid/fixture",
                "observed_at": datetime.now(UTC).isoformat(),
                "evidence": "Synthetic policy assessment",
            }
        ],
    )
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    monkeypatch.setenv(
        "P2_SIGNALS_TRUSTED_HOSTS", '{"license_policy":["policy.example.invalid"]}'
    )

    with TestClient(app) as client:
        project = db_service.get_or_create_project(
            owner, "Local large graph fixture", "upload"
        )
        scan = db_service.create_scan(owner, project, "sca")
        prefix = f"/api/p2/v1/projects/{project}"
        try:
            result = client.post(f"{prefix}/scans/{scan}/sboms", json=bom, headers=auth)
            assert result.status_code == 201
            digest = result.json()["digest"]
            assert (
                client.post(
                    f"{prefix}/graph/rebuild/{scan}/{digest}", headers=auth
                ).json()["edges"]
                == count - 1
            )
            for suffix, key in [("depsentry", "matches"), ("signals", "signals")]:
                route = f"{prefix}/scans/{scan}/sboms/{digest}/{suffix}"
                assert client.get(route, headers=denied).status_code == 404
                response = client.get(route, headers=auth)
                assert response.status_code == 200
                assert len(response.json()[key]) == 1
            depsentry = f"{prefix}/scans/{scan}/sboms/{digest}/depsentry"
            with monkeypatch.context() as invalid:
                invalid.setenv("P2_DEPSENTRY_SNAPSHOT_SHA256", "0" * 64)
                assert client.get(depsentry, headers=auth).status_code == 503
            with monkeypatch.context() as invalid:
                invalid.setenv(
                    "P2_DEPSENTRY_SNAPSHOT_ISSUED_AT",
                    (datetime.now(UTC) - timedelta(days=8)).isoformat(),
                )
                assert client.get(depsentry, headers=auth).status_code == 503
            elapsed = []
            for _ in range(20):
                start = perf_counter()
                response = client.get(f"{prefix}/graph?limit=24", headers=auth)
                elapsed.append((perf_counter() - start) * 1000)
                assert response.status_code == 200
                assert len(response.json()["nodes"]) <= 100
                assert response.json()["next_offset"] == 24
            p95 = quantiles(elapsed, n=100, method="inclusive")[94]
            print(
                f"Local graph sample: {count} nodes, {count - 1} edges, 20 requests, p95={p95:.1f} ms"
            )
        finally:
            with db_service.get_db() as connection, connection.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM sf_p2.sbom_documents WHERE user_id = %s AND project_id = %s",
                    (owner, project),
                )
