"""Separate cases through local Auth, the mounted API and persisted CycloneDX."""
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4
import os

from fastapi.testclient import TestClient

from test_eighth import approved, bom, component, mal, selector, sign_feed


def scope(local_supabase_accounts, client, body):
    from services import db_service
    (owner, auth), (_, denied) = local_supabase_accounts
    project = db_service.get_or_create_project(owner, f"Eighth audit {uuid4()}", "upload")
    scan = db_service.create_scan(owner, project, "sca", initial_status="completed")
    route = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
    uploaded = client.post(route, json=body, headers=auth)
    assert uploaded.status_code == 201, uploaded.status_code
    path = f"{route}/{uploaded.json()['digest']}"
    document = client.get(path, headers=auth)
    assert document.status_code == 200
    return path, auth, denied, scan


def test_canonical_legacy_case_through_authenticated_route(local_supabase_accounts, monkeypatch):
    from main import app
    from services import db_service
    subject = "pkg:nuget/legacy.widget@1.2.0"
    approved(monkeypatch, Path(os.environ["EIGHTH_LEGACY_SNAPSHOT"]))
    with TestClient(app) as client:
        path, auth, denied, scan = scope(local_supabase_accounts, client, bom(component("legacy.widget",subject,"1.2.0")))
        foreign = client.get(f"{path}/depsentry", headers=denied)
        assert foreign.status_code==404
        response = client.get(f"{path}/depsentry", headers=auth)
        assert response.status_code==200
        seen=response.json()
        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) AS count FROM findings WHERE scan_id=%s",(scan,))
            assert cur.fetchone()["count"]==0
        print({key:seen[key] for key in ("match_state","coverage_state","matches","packages_missing_from_snapshot")})
        assert {hit["advisory_id"] for hit in seen["matches"]}=={"LEGACY-EXACT","LEGACY-RANGE"}


def test_equivalent_release_through_authenticated_signal_route(local_supabase_accounts,monkeypatch,tmp_path):
    from main import app
    target="pkg:nuget/eighth-widget@1.2.3"
    sibling="pkg:nuget/sibling-widget@2.0.0"
    now=datetime.now(UTC)-timedelta(minutes=5)
    pin=sign_feed(monkeypatch,tmp_path/"osv.json","P2_OSV_MALICIOUS_SNAPSHOT","osv_malicious",
             [mal(selector("eighth-widget",["1.2.3.0"]),selector("sibling-widget",["2.0.0"]),when=now)])
    monkeypatch.setenv("P2_SIGNALS_ENABLED","true")
    with TestClient(app) as client:
        path, auth, denied, _=scope(local_supabase_accounts,client,bom(
            component("eighth-widget",target,"1.2.3"),component("sibling-widget",sibling,"2.0.0")))
        assert client.get(f"{path}/signals",headers=denied).status_code==404
        response=client.get(f"{path}/signals",headers=auth)
        assert response.status_code==200
        outcome=response.json()
        assert all(row["snapshot_sha256"]==pin and row["classification"]=="authoritative" for row in outcome["signals"])
        print({"coverage":outcome["coverage_state"],"MAL_coverage":outcome["osv_malicious_coverage"]["state"],
               "products":[row["product"] for row in outcome["signals"]]})
        assert {row["product"] for row in outcome["signals"]}=={target,sibling}


def test_host_denied_policy_keeps_mal_and_reports_degraded_scope(local_supabase_accounts,monkeypatch,tmp_path):
    from main import app
    subject="pkg:npm/eighth-policy@1.0.0"
    stamp=datetime.now(UTC)-timedelta(minutes=5)
    sign_feed(monkeypatch,tmp_path/"osv.json","P2_OSV_MALICIOUS_SNAPSHOT","osv_malicious",
              [mal(selector("eighth-policy",["1.0.0"],ecosystem="npm"),when=stamp)])
    sign_feed(monkeypatch,tmp_path/"spdx.json","P2_LICENSE_POLICY","license_policy",[
        {"source_url":"https://unapproved.example.invalid/policy", "observed_at":stamp.isoformat(),
         "denied_ids":["MIT"], "version":"1.0"}])
    monkeypatch.setenv("P2_SIGNALS_ENABLED","true")
    monkeypatch.setenv("P2_SIGNALS_TRUSTED_HOSTS",'{"license_policy":["approved.example.invalid"]}')
    with TestClient(app) as client:
        path,auth,denied,_=scope(local_supabase_accounts,client,bom(
            component("eighth-policy",subject,"1.0.0",licenses=[{"license":{"id":"MIT"}}])))
        assert client.get(f"{path}/signals",headers=denied).status_code==404
        response=client.get(f"{path}/signals",headers=auth)
        assert response.status_code==200
        data=response.json()
        assert [(signal["product"],signal["kind"]) for signal in data["signals"]]==[(subject,"malicious_package")]
        print({"coverage":data["coverage_state"],"licence_scope":data["source_coverage"]["approved_spdx_policy"]})
        assert data["source_coverage"]["approved_spdx_policy"] in {"unavailable","partial"}
        assert data["coverage_state"]=="partial"

