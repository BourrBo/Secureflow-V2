"""Opt-in local benchmark. Run with pytest and the disposable P2 Auth fixture."""

import csv
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import perf_counter, process_time

from fastapi.testclient import TestClient

PROFILES = (
    (256, (1,), "chain"),
    (1000, (1, 7), "two-stride"),
    (2500, (1, 7, 19), "three-stride"),
)


def document(size, strides):
    refs = [f"synthetic-{number:04d}" for number in range(size)]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {"type": "library", "name": ref, "bom-ref": ref, "purl": f"pkg:npm/{ref}@1"}
            for ref in refs
        ],
        "dependencies": [
            {
                "ref": ref,
                "dependsOn": [refs[i + step] for step in strides if i + step < size],
            }
            for i, ref in enumerate(refs)
        ],
    }


def test_phase7_bounded_graph_benchmark(local_supabase_accounts, closure_database):
    from main import app
    from services import db_service

    owner, auth = local_supabase_accounts[0]
    project = db_service.get_or_create_project(
        owner, "Disposable Phase 7 capacity", "upload"
    )
    scan = db_service.create_scan(owner, project, "sca", initial_status="completed")
    prefix = f"/api/p2/v1/projects/{project}"
    receipts = []
    clock = process_time()

    with TestClient(app) as client:

        def timed(method, path, operation, expected, concurrency=1):
            start = perf_counter()
            reply = client.request(method, prefix + path, headers=auth)
            duration = (perf_counter() - start) * 1000
            receipts.append(
                (
                    label,
                    size,
                    edges,
                    operation,
                    concurrency,
                    f"{duration:.3f}",
                    reply.status_code,
                    expected,
                )
            )
            return reply

        try:
            for size, strides, label in PROFILES:
                edges = sum(size - step for step in strides)
                data = document(size, strides)
                uploaded = client.post(
                    f"{prefix}/scans/{scan}/sboms", headers=auth, json=data
                )
                assert uploaded.status_code == 201
                digest = uploaded.json()["digest"]
                rebuild = f"/graph/rebuild/{scan}/{digest}"
                setup = client.post(prefix + rebuild, headers=auth)
                assert setup.status_code == 200
                assert (setup.json()["nodes"], setup.json()["edges"]) == (size, edges)
                first = client.get(prefix + "/graph?limit=30", headers=auth)
                assert first.status_code == 200
                assert first.json()["next_offset"] == 30
                asset = first.json()["nodes"][0]["id"]
                views = {
                    "first_page": "/graph?limit=30",
                    "filtered": "/graph?kind=package&scanner=sca&limit=30",
                    "lazy_asset": f"/graph?asset={asset}",
                    "table_page": "/graph?limit=30&offset=60",
                    "attack_path": f"/graph/paths/{asset}?depth=3&limit=30",
                }
                for name, path in views.items():
                    warmup = client.get(prefix + path, headers=auth)
                    assert warmup.status_code == 200
                    for _ in range(12):
                        response = timed("GET", path, name, 200)
                        assert response.status_code == 200
                        assert response.json() == warmup.json()
                for _ in range(3):
                    response = timed("POST", rebuild, "rebuild", 200)
                    assert response.json() == setup.json()
                with ThreadPoolExecutor(max_workers=6) as pool:
                    jobs = [
                        pool.submit(
                            timed, "GET", views["first_page"], "parallel_read", 200, 6
                        )
                        for _ in range(6)
                    ]
                    assert all(job.result().status_code == 200 for job in jobs)
                    with db_service.get_db() as conn, conn.cursor() as cur:
                        cur.execute(
                            "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                            (f"sf_p2:graph:{owner}/{project}",),
                        )
                        jobs = [
                            pool.submit(
                                timed, "GET", views["table_page"], "mixed_read", 200, 6
                            )
                            for _ in range(5)
                        ]
                        conflict = pool.submit(
                            timed, "POST", rebuild, "held_lock_rebuild", 409, 6
                        )
                        assert conflict.result().status_code == 409
                        assert all(job.result().status_code == 200 for job in jobs)
                assert (
                    client.get(prefix + views["first_page"], headers=auth).json()
                    == first.json()
                )
            size, strides, label = 2501, (1,), "over-node-cap"
            edges = size - 1
            uploaded = client.post(
                f"{prefix}/scans/{scan}/sboms",
                headers=auth,
                json=document(size, strides),
            )
            assert uploaded.status_code == 201
            response = timed(
                "POST",
                f"/graph/rebuild/{scan}/{uploaded.json()['digest']}",
                "node_limit_rejection",
                422,
            )
            assert response.status_code == 422
            assert response.json()["detail"] == "SBOM exceeds the graph node limit"
        finally:
            with db_service.get_db() as conn, conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM sf_p2.sbom_documents WHERE user_id=%s AND project_id=%s",
                    (owner, project),
                )
            with Path(os.environ["P2_PHASE7_BENCHMARK_CSV"]).open(
                "w", encoding="utf-8", newline=""
            ) as stream:
                writer = csv.writer(stream, lineterminator="\n")
                writer.writerow(
                    (
                        "profile",
                        "nodes",
                        "input_edges",
                        "operation",
                        "concurrency",
                        "duration_ms",
                        "status",
                        "expected",
                    )
                )
                writer.writerows(receipts)
            print(f"Benchmark process CPU time {process_time() - clock:.3f} seconds")
