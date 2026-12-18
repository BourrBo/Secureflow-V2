"""Phase 3 graph contract tests against synthetic evidence and local Auth."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from psycopg2.errors import QueryCanceled

from p2.phase00.contracts import GraphEdge
from p2.phase01.evidence import from_trivy_report
from p2.phase01.store import save_document
from p2.phase02.graph import Node, Snapshot
from p2.phase03 import budget, context, routes
from p2.phase03.paths import FindingRisk, VerifiedPathReceipt, dependency_paths

DIGEST = "d" * 64


@pytest.fixture
def sample():
    nodes = tuple(
        Node(
            id=asset,
            kind="package",
            label=asset,
            identity=f"pkg:npm/{asset}@1",
            evidence_refs=(),
        )
        for asset in ("root", "mid", "leaf", "detached")
    )
    now = datetime.now(UTC)
    edge = GraphEdge(
        tenant_id="owner",
        project_id=1,
        scan_id=2,
        edge_id="first",
        source_asset_id="root",
        target_asset_id="mid",
        relationship_type="DEPENDS_ON",
        evidence_type="SBOM_DEPENDENCY",
        evidence_ref=f"sbom:{DIGEST}#synthetic-fragment",
        evidence_origin="trivy",
        evidence_level="PARSED",
        extractor_version="fixture",
        observed_at=now - timedelta(minutes=5),
    )
    second = edge.model_copy(
        update={
            "edge_id": "second",
            "source_asset_id": "mid",
            "target_asset_id": "leaf",
        }
    )
    snapshot = Snapshot(
        nodes=nodes,
        edges=(second, edge),
        orphan_refs=(),
        duplicate_refs=(),
        skipped_components=0,
        partial=False,
    )
    receipt = VerifiedPathReceipt(
        "owner",
        1,
        2,
        ("first", "second"),
        "fixture-authority",
        "fixture-receipt",
        now - timedelta(minutes=2),
        now + timedelta(minutes=10),
    )
    return snapshot, edge, second, receipt


@pytest.mark.parametrize(
    "change",
    [
        {"tenant_id": "foreign"},
        {"project_id": 3},
        {"scan_id": 4},
        {"edge_ids": ("second", "first")},
        {"authorization_ref": " "},
        {"receipt_ref": " "},
        {"outcome": "contradicted"},
    ],
)
def test_unmatched_or_conflicting_review_cannot_validate(sample, change):
    snapshot, _, _, receipt = sample
    paths, _ = dependency_paths(
        snapshot, "root", 2, 10, receipts=(replace(receipt, **change),)
    )
    assert paths[-1]["evidence_level"] == "Evidence-backed Path"
    assert not paths[-1]["validation_refs"]


def test_review_requires_complete_current_evidence(sample):
    snapshot, _, _, receipt = sample
    positive, _ = dependency_paths(snapshot, "root", 2, 10, receipts=(receipt,))
    assert positive[-1]["evidence_level"] == "Validated in Authorised Test Environment"
    stale = replace(receipt, expires_at=datetime.now(UTC) - timedelta(seconds=1))
    future = replace(receipt, observed_at=datetime.now(UTC) + timedelta(seconds=30))
    before_observation = replace(
        receipt, observed_at=datetime.now(UTC) - timedelta(hours=1)
    )
    for graph, review in (
        (snapshot.model_copy(update={"partial": True}), receipt),
        (snapshot, stale),
        (snapshot, future),
        (snapshot, before_observation),
    ):
        rows, _ = dependency_paths(graph, "root", 2, 10, receipts=(review,))
        assert rows[-1]["evidence_level"] == "Evidence-backed Path"
        assert not rows[-1]["validation_refs"]


def test_path_integrity_is_deterministic_and_keeps_strong_chain(sample):
    snapshot, edge, second, receipt = sample
    excluded = (
        edge.model_copy(
            update={
                "edge_id": "cycle",
                "source_asset_id": "mid",
                "target_asset_id": "root",
            }
        ),
        edge.model_copy(
            update={"edge_id": "invalid", "target_asset_id": "invalid-node"}
        ),
        edge.model_copy(
            update={
                "edge_id": "wrong-type",
                "target_asset_id": "detached",
                "relationship_type": "UNSUPPORTED_FIXTURE",
            }
        ),
        edge.model_copy(
            update={
                "edge_id": "missing-ref",
                "target_asset_id": "detached",
                "evidence_ref": "",
            }
        ),
        edge.model_copy(
            update={
                "edge_id": "other-sbom",
                "target_asset_id": "detached",
                "evidence_ref": "sbom:" + "a" * 64 + "#ref",
            }
        ),
    )
    shortcut = edge.model_copy(
        update={
            "edge_id": "shortcut",
            "target_asset_id": "leaf",
            "evidence_origin": "customer",
        }
    )
    edges = (*excluded, second, edge, edge, shortcut)
    expected = [("first",), ("first", "second")]
    for ordering in (edges, edges[::-1]):
        graph = snapshot.model_copy(update={"edges": ordering})
        results, limited = dependency_paths(
            graph, "root", 2, 10, evidence_digest=DIGEST
        )
        assert {row["edge_ids"] for row in results} == set(expected) and not limited
        assert all(row["evidence_level"] == "Evidence-backed Path" for row in results)
        assert [row["edge_ids"] for row in results] == expected
    missing = snapshot.model_copy(update={"edges": (second,)})
    assert dependency_paths(missing, "root", 2, 10, receipts=(receipt,)) == ([], False)


def test_risk_and_kev_inputs_preserve_partial_and_unknown_data(sample, monkeypatch):
    snapshot, _, _, _ = sample
    scope = context.GraphScope("owner", 1, 2, DIGEST)
    monkeypatch.setattr(context.store, "get_document", lambda *_: object())
    monkeypatch.setattr(
        context,
        "finding_inventory",
        lambda _: {
            "pkg:npm/root@1": {1, 2, 3, 4, 5, 6},
        },
    )
    monkeypatch.setattr(context.store, "live_finding_ids", lambda *_: [1, 2, 3, 4, 5])
    risks = (
        FindingRisk(1, 74, "producer-v2", None),
        FindingRisk(2, None, None, True),
        FindingRisk(3, float("nan"), "producer-v2", False),
        FindingRisk(4, 110, "producer-v2", None),
        FindingRisk(5, 60, " ", None),
        FindingRisk(6, 99, "foreign", True),
    )
    source = Mock()
    source.for_snapshot.return_value = context.GraphContext(scope, risks)
    _, output = context.verified_context(source, scope, snapshot)
    assert output == {
        "root": (
            FindingRisk(1, 74.0, "producer-v2", None),
            FindingRisk(2, None, None, True),
            FindingRisk(3, None, None, False),
        )
    }
    source.for_snapshot.return_value = context.GraphContext(
        replace(scope, scan_id=3), risks
    )
    assert context.verified_context(source, scope, snapshot) == ({}, {})
    assert context.verified_context(None, scope, snapshot) == ({}, {})
    source.for_snapshot.return_value = context.GraphContext(
        scope, risks, risk_expires_at=datetime.now(UTC) - timedelta(seconds=1)
    )
    assert context.verified_context(source, scope, snapshot) == ({}, {})


def test_graph_api_capacity_and_timeout_precede_projection(monkeypatch):
    from fastapi import FastAPI

    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[routes.Session.__metadata__[0].dependency] = lambda: (
        "owner"
    )
    app.dependency_overrides[context.graph_context_source] = lambda: None
    monkeypatch.setattr(routes, "owned_project", lambda *_: None)
    latest = Mock(side_effect=QueryCanceled("private fixture backend text"))
    monkeypatch.setattr(routes.store, "latest", latest)
    url = "/api/p2/v1/projects/1/graph"
    with TestClient(app) as client:
        for _ in range(6):
            assert budget._slots.acquire(blocking=False)
        try:
            busy = client.get(url)
            assert busy.status_code == 429
            assert busy.headers["Retry-After"] == "1"
            latest.assert_not_called()
        finally:
            for _ in range(6):
                budget._slots.release()
        timeout = client.get(url)
        assert timeout.status_code == 503
        assert timeout.headers["Retry-After"] == "1"
        assert "private fixture" not in timeout.text
        latest.assert_called_once()


def test_graph_path_snapshot_and_scope_live(local_supabase_accounts):
    from main import app
    from services import db_service

    (owner, auth), (_, foreign_auth) = local_supabase_accounts
    project = db_service.get_or_create_project(owner, "Phase 3 graph fixture", "upload")
    empty_project = db_service.get_or_create_project(
        owner, "Phase 3 empty fixture", "upload"
    )
    scan = db_service.create_scan(owner, project, "sca")
    raw_ref = "phase3-synthetic-bom-ref-fixture"
    product = "pkg:npm/p2-phase3-root@1"
    child = "pkg:npm/p2-phase3-leaf@1"
    with db_service.get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO public.findings
               (user_id,project_id,scan_id,title,severity,scanner,risk_score,risk_score_version,
                risk_factors,kev_status)
               VALUES (%s,%s,%s,'p2-phase3-leaf','HIGH','trivy',NULL,NULL,
                       '{"severity":75}'::jsonb,'listed') RETURNING id""",
            (owner, project, scan),
        )
        finding = cur.fetchone()["id"]
    assert db_service.get_finding(owner, finding)["risk_factors"] == {"severity": 75}
    doc = from_trivy_report(
        {
            "Results": [
                {
                    "Target": "fixture.lock",
                    "Type": "npm",
                    "Packages": [
                        {
                            "ID": raw_ref,
                            "Name": "p2-phase3-root",
                            "Identifier": {"PURL": product},
                            "DependsOn": ["leaf"],
                        },
                        {
                            "ID": "leaf",
                            "Name": "p2-phase3-leaf",
                            "Identifier": {"PURL": child},
                        },
                    ],
                }
            ]
        },
        "0.73.0",
        finding_ids={child: [finding]},
        inventory_requested=True,
    )
    assert save_document(owner, project, scan, doc)
    url = f"/api/p2/v1/projects/{project}/graph"
    with TestClient(app) as client:
        assert (
            client.post(f"{url}/rebuild/{scan}/{doc.digest}", headers=auth).status_code
            == 200
        )
        original = client.get(url, headers=auth)
        assert original.status_code == 200 and raw_ref not in original.text
        body = original.json()
        assert (
            body["scan_id"] == scan and body["provenance"]["sbom_digest"] == doc.digest
        )
        ids = {node["identity"]: node["id"] for node in body["nodes"]}
        root, leaf = ids[product], ids[child]
        assert body["edges"][0]["evidence_ref"].startswith(f"sbom:{doc.digest}#sha256:")
        assert body["kev_available"] is True
        selected = client.get(url, params={"asset": leaf}, headers=auth).json()
        assert selected["finding_ids"] == [finding]
        assert selected["selected_risk"] == [
            {
                "finding_id": finding,
                "risk_score": None,
                "score_version": None,
                "cisa_kev": True,
            }
        ]
        matched = client.get(
            url,
            params={
                "kev": True,
                "severity": "HIGH",
                "kind": "package",
                "scanner": "sca",
                "evidence_level": "PARSED",
                "limit": 1,
            },
            headers=auth,
        ).json()
        assert matched["context_asset_ids"] == [root]
        assert {node["id"] for node in matched["nodes"]} - {root} == {leaf}
        unavailable = client.get(
            url, params={"environment": "unknown-site"}, headers=auth
        ).json()
        assert (
            unavailable["unavailable_filters"] == ["environment"]
            and not unavailable["nodes"]
        )
        assert not client.get(url, params={"kev": False}, headers=auth).json()["nodes"]
        assert (
            client.get(url, params={"reachability": "SAFE"}, headers=auth).status_code
            == 422
        )
        assert client.get(url, params={"limit": 101}, headers=auth).status_code == 422
        assert client.get(url, params={"asset": "bad"}, headers=auth).status_code == 422
        assert (
            client.get(url, params={"asset": "a" * 64}, headers=auth).status_code == 404
        )
        assert (
            client.get(url, params={"asset": leaf}, headers=foreign_auth).status_code
            == 404
        )
        paths = f"{url}/paths/{root}"
        scope = {"scan_id": scan, "sbom_digest": doc.digest}
        assert (
            client.get(paths, params={"scan_id": scan}, headers=auth).status_code == 422
        )
        assert (
            client.get(paths, params=scope | {"depth": 7}, headers=auth).status_code
            == 422
        )
        assert (
            client.get(
                paths, params=scope | {"sbom_digest": "f" * 64}, headers=auth
            ).status_code
            == 409
        )
        valid = client.get(paths, params=scope, headers=auth)
        assert valid.status_code == 200 and raw_ref not in valid.text
        assert valid.json()["paths"][0]["evidence_level"] == "Evidence-backed Path"
        assert client.get(paths, params=scope, headers=foreign_auth).status_code == 404
        assert (
            client.get(
                paths.replace(f"/{project}/", f"/{empty_project}/"), headers=auth
            ).status_code
            == 404
        )
        graph_page = client.get(url, params={"limit": 1}, headers=auth).json()
        assert graph_page["next_offset"] == 1
        next_page = client.get(
            url, params={"limit": 1, "offset": 1}, headers=auth
        ).json()
        assert next_page["next_offset"] is None
        assert len({node["id"] for node in next_page["nodes"]}) == len(
            next_page["nodes"]
        )
        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM public.scans WHERE user_id=%s AND id=%s", (owner, scan)
            )
        assert client.get(url, headers=auth).json()["state"] == "empty"
        assert client.get(paths, params=scope, headers=auth).status_code == 404
