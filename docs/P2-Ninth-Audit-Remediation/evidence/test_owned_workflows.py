from datetime import UTC, datetime
from hashlib import sha256
import json
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from p2.phase00 import evidence_feed


NOW = datetime(2026, 10, 5, 12, 5, 0, 123456, tzinfo=UTC)


@pytest.fixture
def owned_document(local_supabase_accounts):
    from main import app
    from services import db_service

    (owner, own), (_, other) = local_supabase_accounts
    project = db_service.get_or_create_project(owner, f"Ninth audit {uuid4()}", "upload")
    unrelated_project = db_service.get_or_create_project(owner, f"Other {uuid4()}", "upload")
    scan = db_service.create_scan(owner, project, "sca", initial_status="completed")
    prefix = f"/api/p2/v1/projects/{project}"
    upload = f"{prefix}/scans/{scan}/sboms"
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": [
            {"type": "library", "name": "ninth-frontend", "purl": "pkg:npm/ninth-frontend@1.0.0", "bom-ref": "front"},
            {"type": "library", "name": "ninth-library", "purl": "pkg:npm/ninth-library@2.0.0", "bom-ref": "library"},
        ],
        "dependencies": [{"ref": "front", "dependsOn": ["library"]}],
    }
    with TestClient(app) as client:
        created = client.post(upload, headers=own, json=bom)
        assert created.status_code == 201
        digest = created.json()["digest"]
        yield client, own, other, prefix, scan, digest, unrelated_project


def test_mounted_scope_with_valid_input_and_graph_limits(owned_document):
    client, own, other, prefix, scan, digest, unrelated = owned_document
    route = f"{prefix}/scans/{scan}/sboms/{digest}"
    assert client.get(route, headers=own).status_code == 200
    assert client.get(route, headers=other).status_code == 404
    assert client.get(route.replace(prefix, f"/api/p2/v1/projects/{unrelated}"), headers=own).status_code == 404
    assert client.post(f"{prefix}/graph/rebuild/{scan}/{digest}", headers=own).status_code == 200
    graph = client.get(f"{prefix}/graph?limit=2", headers=own)
    assert graph.status_code == 200 and len(graph.json()["nodes"]) == 2
    assert client.get(f"{prefix}/graph?limit=2", headers=other).status_code == 404
    assert client.get(f"{prefix}/graph?limit=101", headers=own).status_code == 422
    asset = graph.json()["nodes"][0]["id"]
    assert client.get(f"{prefix}/graph/paths/{asset}?depth=7", headers=own).status_code == 422


@pytest.mark.parametrize(
    "issued,expires,expected_state",
    [
        ("00.1234559", "00.1234567", "evaluated"),
        ("00.1234567", "01.1234567", "unavailable"),
    ],
)
def test_approved_feed_window_through_owned_signal_api(
    owned_document, monkeypatch, tmp_path, issued, expires, expected_state
):
    client, own, other, prefix, scan, digest, _ = owned_document

    class FeedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.astimezone(tz)

    base = "2026-10-05T12:05:"
    body = {
        "schema_version": "1.0", "purpose": "osv_malicious",
        "issued_at": base + issued + "Z", "expires_at": base + expires + "Z",
        "records": [{
            "id": "MAL-2099-9918", "modified": base + "00.1234550Z",
            "affected": [
                {"package": {"name": "ninth-frontend", "ecosystem": "npm"}, "versions": ["1.0.0"]},
                {"package": {"name": "ninth-library", "ecosystem": "npm"}, "versions": ["2.1.0"]},
            ],
        }],
    }
    snapshot = tmp_path / "audit.json"
    raw = json.dumps(body).encode()
    snapshot.write_bytes(raw)
    monkeypatch.setattr(evidence_feed, "datetime", FeedClock)
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    monkeypatch.setenv("P2_OSV_MALICIOUS_SNAPSHOT", str(snapshot))
    monkeypatch.setenv("P2_OSV_MALICIOUS_SNAPSHOT_SHA256", sha256(raw).hexdigest())
    route = f"{prefix}/scans/{scan}/sboms/{digest}/signals"
    assert client.get(route, headers=other).status_code == 404
    result = client.get(route, headers=own)
    assert result.status_code == 200
    data = result.json()
    observed_state = data["source_coverage"]["osv_malicious"]
    print({"expected": expected_state, "actual": observed_state, "observed_signals": len(data["signals"])})
    assert observed_state == expected_state
    assert len(data["signals"]) == (1 if expected_state == "evaluated" else 0)
