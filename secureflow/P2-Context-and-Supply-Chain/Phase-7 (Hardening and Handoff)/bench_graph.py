"""Repeatable authenticated graph workload for the disposable closure stack."""

import json
import os
import platform
import secrets
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from statistics import quantiles
from time import perf_counter
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
import psycopg2

INTEGRATED = os.getenv("P2_UI_STACK") == "integration"
AUTH_URL = "http://127.0.0.1:54621" if INTEGRATED else "http://127.0.0.1:54421"
API_URL = "http://127.0.0.1:8064" if INTEGRATED else "http://127.0.0.1:8014"
DB_PORT = 54622 if INTEGRATED else 54422
DB_CONTAINER = (
    "supabase_db_secureflow-v2-p2-integration-20261203"
    if INTEGRATED
    else "supabase_db_secureflow-p2-closure"
)
WORKERS = 4


@contextmanager
def fixture_accounts(client, db):
    token = os.environ["P2_LOCAL_SUPABASE_SERVICE_ROLE"]
    admin = {"apikey": token, "Authorization": f"Bearer {token}"}
    public = {"apikey": os.environ["SUPABASE_ANON_KEY"]}
    users = []
    try:
        accounts = []
        for _ in range(2):
            login = {
                "email": f"p2-load-{uuid4().hex}@secureflow-test.example",
                "password": secrets.token_urlsafe(24),
            }
            response = client.post(
                f"{AUTH_URL}/auth/v1/admin/users",
                headers=admin,
                json={**login, "email_confirm": True},
            )
            response.raise_for_status()
            user = response.json()["id"]
            users.append(user)
            response = client.post(
                f"{AUTH_URL}/auth/v1/token?grant_type=password",
                headers=public,
                json=login,
            )
            response.raise_for_status()
            accounts.append(
                (user, {"Authorization": "Bearer " + response.json()["access_token"]})
            )
        yield accounts
    finally:
        for user in users:
            with db, db.cursor() as cur:
                cur.execute(
                    "DELETE FROM sf_p2.sbom_documents WHERE user_id=%s", (user,)
                )
            client.delete(
                f"{AUTH_URL}/auth/v1/admin/users/{user}", headers=admin
            ).raise_for_status()


def bom_for(count, fanout):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": f"node-{index}",
                "purl": f"pkg:maven/example/node-{index}@1.0.0",
                "bom-ref": str(index),
            }
            for index in range(count)
        ],
        "dependencies": [
            {
                "ref": str(index),
                "dependsOn": [
                    str(child)
                    for child in range(index + 1, min(count, index + fanout + 1))
                ],
            }
            for index in range(count - 1)
        ],
    }


def seed(client, db, account, size, fanout):
    user, headers = account
    with db, db.cursor() as cur:
        cur.execute(
            "INSERT INTO public.projects(user_id,name,source_type) VALUES (%s,%s,'upload') RETURNING id",
            (user, f"Graph load fixture {size}"),
        )
        project = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO public.scans(user_id,project_id,scan_type,status) VALUES (%s,%s,'sca','completed') RETURNING id",
            (user, project),
        )
        scan = cur.fetchone()[0]
    graph = f"{API_URL}/api/p2/v1/projects/{project}/graph"
    documents = graph.removesuffix("/graph") + f"/scans/{scan}/sboms"
    uploaded = client.post(documents, headers=headers, json=bom_for(size, fanout))
    uploaded.raise_for_status()
    rebuild = f"{graph}/rebuild/{scan}/{uploaded.json()['digest']}"
    response = client.post(rebuild, headers=headers)
    response.raise_for_status()
    assert response.json()["edges"] == sum(
        min(fanout, size - i - 1) for i in range(size)
    )
    graph_state = client.get(graph, headers=headers).json()
    # The stable identity can be read via any page for the path request.
    asset = graph_state["nodes"][0]["id"]
    return graph, f"{graph}/paths/{asset}", rebuild, documents, headers


def workload(client, requests):
    def run(item):
        method, url, headers, options = item
        start = perf_counter()
        response = client.request(method, url, headers=headers, **options)
        elapsed = (perf_counter() - start) * 1000
        if response.is_success and method == "GET":
            payload = response.json()
            if "/paths/" in url:
                assert len(payload["paths"]) <= 24
                assert all(len(path["edge_ids"]) <= 6 for path in payload["paths"])
            else:
                nodes = {node["id"] for node in payload["nodes"]}
                assert all(
                    edge[key] in nodes
                    for edge in payload["edges"]
                    for key in ("source_asset_id", "target_asset_id")
                )
        competing_rebuild = (
            method == "POST"
            and response.status_code == 409
            and response.json().get("detail")
            == "A graph rebuild is already in progress"
        )
        return response.status_code, elapsed, competing_rebuild

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        samples = list(pool.map(run, requests))
    counts = Counter(status for status, _, _ in samples)
    percentiles = quantiles(
        [sample for _, sample, _ in samples], n=100, method="inclusive"
    )
    return {
        "requests": len(samples),
        "status_counts": dict(counts),
        "competing_rebuild_responses": sum(blocked for _, _, blocked in samples),
        "error_rate": round(
            sum(code >= 400 and not blocked for code, _, blocked in samples)
            / len(samples),
            4,
        ),
        "p50_ms": round(percentiles[49], 1),
        "p95_ms": round(percentiles[94], 1),
        "p99_ms": round(percentiles[98], 1),
    }


def docker_snapshot():
    return subprocess.check_output(
        [
            "docker",
            "stats",
            "--no-stream",
            "--format",
            "{{.CPUPerc}} {{.MemUsage}}",
            DB_CONTAINER,
        ],
        text=True,
        timeout=15,
    ).strip()


def backend_snapshot():
    pid = int(os.environ["P2_CLOSURE_API_PID"])
    return json.loads(
        subprocess.check_output(
            [
                "pwsh",
                "-NoProfile",
                "-Command",
                f"Get-Process -Id {pid} | Select-Object CPU,WorkingSet64,PeakWorkingSet64 | ConvertTo-Json -Compress",
            ],
            text=True,
            timeout=10,
        )
    )


def measure(output: Path):
    dsn = os.environ["DATABASE_URL"]
    parsed = urlsplit(dsn)
    if (
        parsed.hostname != "127.0.0.1"
        or parsed.port != DB_PORT
        or os.environ["SUPABASE_URL"].rstrip("/") != AUTH_URL
    ):
        raise ValueError("This workload requires the disposable closure stack")
    results = {
        "workers": WORKERS,
        "authenticated_users": 2,
        "host_logical_cpus": os.cpu_count(),
        "host_os": platform.platform(),
        "db_idle_sample": docker_snapshot(),
        "backend_before": backend_snapshot(),
        "graphs": [],
    }
    with (
        httpx.Client(timeout=45, trust_env=False) as client,
        closing(psycopg2.connect(dsn)) as db,
        fixture_accounts(client, db) as accounts,
    ):
        for size, fanout in ((64, 1), (512, 2), (2450, 4)):
            projects = [seed(client, db, account, size, fanout) for account in accounts]
            read = [
                (
                    "GET",
                    graph,
                    headers,
                    {"params": {"limit": 24, "offset": index % 4 * 24}},
                )
                for index in range(30)
                for graph, _, _, _, headers in projects
            ]
            paths = [
                ("GET", path, headers, {"params": {"limit": 24, "depth": 6}})
                for _ in range(12)
                for _, path, _, _, headers in projects
            ]
            mixed = []
            for index in range(4):
                mixed.extend(
                    item
                    for graph, _, rebuild, _, headers in projects
                    for item in (
                        ("POST", rebuild, headers, {}),
                        (
                            "GET",
                            graph,
                            headers,
                            {"params": {"limit": 24, "offset": index}},
                        ),
                    )
                )
            with ThreadPoolExecutor(max_workers=1) as monitor:
                resource = monitor.submit(docker_snapshot)
                report = {
                    "nodes_per_project": size,
                    "edges_per_project": sum(
                        min(fanout, size - i - 1) for i in range(size)
                    ),
                    "graph_reads": workload(client, read),
                    "path_reads": workload(client, paths),
                    "mixed_rebuild_and_read": workload(client, mixed),
                    "db_during_workload_sample": resource.result(),
                }
            graph, path, _, documents, headers = projects[0]
            wrong_user = projects[1][-1]
            assert client.get(graph, headers=wrong_user).status_code == 404
            assert (
                client.get(graph, headers=headers, params={"limit": 101}).status_code
                == 422
            )
            assert (
                client.get(path, headers=headers, params={"depth": 7}).status_code
                == 422
            )
            assert (
                client.post(
                    documents, headers=headers, content=b" " * (2 * 1024 * 1024 + 1)
                ).status_code
                == 413
            )
            results["graphs"].append(report)
    results["backend_after"] = backend_snapshot()
    output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))
    assert all(
        entry[work]["error_rate"] == 0
        for entry in results["graphs"]
        for work in ("graph_reads", "path_reads", "mixed_rebuild_and_read")
    )


if __name__ == "__main__":
    measure(Path(sys.argv[1]))
