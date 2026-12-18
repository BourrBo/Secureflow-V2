"""Bounded Phase 3 API workload on an isolated, synthetic PostgreSQL graph."""

import json
from concurrent.futures import ThreadPoolExecutor
from math import ceil
from statistics import median
from time import perf_counter

import pytest
from fastapi.testclient import TestClient

from p2.phase01.evidence import from_trivy_report
from p2.phase01.store import save_document


def latency_summary(samples):
    sorted_samples = sorted(samples)
    return {
        "requests": len(samples),
        "median_ms": round(median(samples), 2),
        "p95_ms": round(sorted_samples[ceil(len(samples) * 0.95) - 1], 2),
        "max_ms": round(sorted_samples[-1], 2),
    }


@pytest.mark.parametrize("size", [64, 256])
def test_bounded_phase3_graph_requests(size, closure_database, local_supabase_accounts):
    from main import app
    from services import db_service

    (owner, auth), _ = local_supabase_accounts
    project = db_service.get_or_create_project(
        owner, f"Phase 3 bounded {size}", "upload"
    )
    scan = db_service.create_scan(owner, project, "sca")
    base = f"/api/p2/v1/projects/{project}/graph"
    packages = [
        {
            "ID": f"p-{i:04}",
            "Name": f"p-{i:04}",
            "Identifier": {"PURL": f"pkg:npm/p-{i:04}@1"},
            "DependsOn": [f"p-{i + 1:04}"] if i + 1 < size else [],
        }
        for i in range(size)
    ]
    document = from_trivy_report(
        {"Results": [{"Target": "local fixture", "Type": "npm", "Packages": packages}]},
        "0.73.0",
        inventory_requested=True,
    )
    assert save_document(owner, project, scan, document, capture_state="complete")
    rebuild = f"{base}/rebuild/{scan}/{document.digest}"
    samples = {}
    with TestClient(app) as client:

        def request(label, method, url, expected=200, params=None):
            start = perf_counter()
            response = client.request(method, url, headers=auth, params=params)
            duration = (perf_counter() - start) * 1000
            assert response.status_code == expected, (label, response.status_code)
            return response.json(), duration

        def measure(label, method, url, expected=200, params=None):
            result, duration = request(label, method, url, expected, params)
            samples.setdefault(label, []).append(duration)
            return result

        source = measure("rebuild", "POST", rebuild)
        assert (source["nodes"], source["edges"]) == (size, size - 1)
        initial_query = {"limit": 24}
        initial = measure("initial", "GET", base, params=initial_query)
        assert initial["next_offset"] == 24
        asset = initial["edges"][0]["source_asset_id"]
        start_scope = {"scan_id": scan, "sbom_digest": document.digest}
        for _ in range(5):
            assert measure("initial", "GET", base, params=initial_query) == initial
            page = measure(
                "filtered_page",
                "GET",
                base,
                params={
                    "limit": 24,
                    "offset": 24,
                    "kind": "package",
                    "scanner": "sca",
                    "evidence_level": "PARSED",
                },
            )
            assert page["next_offset"] == 48
            expand = measure(
                "expand", "GET", base, params={"asset": asset, "limit": 24}
            )
            assert len(expand["nodes"]) <= 3 and len(expand["edges"]) <= 2
            assert len({node["id"] for node in expand["nodes"]}) == len(expand["nodes"])
            paths = measure(
                "paths",
                "GET",
                f"{base}/paths/{asset}",
                params=start_scope | {"depth": 3},
            )
            assert all(len(row["edge_ids"]) <= 3 for row in paths["paths"])

        with ThreadPoolExecutor(max_workers=2) as pool:
            read = pool.submit(
                request, "concurrent_read", "GET", base, params=initial_query
            )
            write = pool.submit(request, "concurrent_rebuild", "POST", rebuild)
            for label, job, expected in (
                ("concurrent_read", read, initial),
                ("concurrent_rebuild", write, source),
            ):
                result, duration = job.result(timeout=15)
                assert result == expected
                samples[label] = [duration]

        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                (f"sf_p2:graph:{owner}/{project}",),
            )
            conflict = measure("expected_conflict", "POST", rebuild, expected=409)
            assert conflict["detail"] == "A graph rebuild is already in progress"
        assert measure("initial", "GET", base, params=initial_query) == initial

    print(
        "PHASE_3_WORKLOAD "
        + json.dumps(
            {
                "nodes": size,
                "edges": size - 1,
                "expected_conflicts": 1,
                "unexpected_failures": 0,
                "workload": {
                    label: latency_summary(times) for label, times in samples.items()
                },
            },
            sort_keys=True,
        )
    )
