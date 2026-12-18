"""Independent expected selectors, coverage, and authorized feed boundaries."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from itertools import permutations
from random import Random
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from p2.phase05.depsentry import Advisory, index_advisories
from p2.phase06.osv_advisories import evaluate_malicious_snapshot

AT = datetime(2026, 12, 1, tzinfo=UTC)
SUBJECT = "pkg:npm/v7-package"


def affected(name, versions=(), intervals=()):
    return {
        "package": {"ecosystem": "npm", "name": name},
        "versions": list(versions),
        "ranges": [
            {"type": "SEMVER", "events": [{"introduced": first}, {"fixed": last}]}
            for first, last in intervals
        ],
    }


def revision(*rows, identifier="MAL-2099-720", modified=AT, **extra):
    return {
        "id": identifier,
        "modified": modified.isoformat(),
        "affected": list(rows),
        **extra,
    }


@pytest.mark.parametrize("seed", [8200, 8201, 8202, 8203, 8204, 8205, 8206, 8207])
def test_revision_and_coverage_model(seed):
    random = Random(seed)
    low, high = sorted(random.sample(range(1, 8), 2))
    versions = {f"{version}.0.0" for version in range(8)}
    equal = affected("v7-package", intervals=[(f"{low}.0.0", f"{high}.0.0")])
    exact = affected("v7-package", versions=["0.0.0"])
    merged = revision(
        affected("v7-package", exact["versions"], [(f"{low}.0.0", f"{high}.0.0")])
    )
    split = revision(equal, exact)
    changed = revision(affected("v7-package", ["7.0.0"]))
    sibling = revision(affected("separate", ["1.0.0"]), identifier="MAL-2099-721")
    inventory = {f"{SUBJECT}@{v}" for v in versions} | {
        f"{SUBJECT}@latest",
        "pkg:npm/separate@1.0.0",
    }
    matching = {f"{SUBJECT}@{v}.0.0" for v in range(low, high)} | {f"{SUBJECT}@0.0.0"}
    for order in permutations((merged, split, sibling)):
        rows, coverage = evaluate_malicious_snapshot(
            list(order), inventory, issued_at=AT
        )
        assert {row.product for row in rows} == matching | {"pkg:npm/separate@1.0.0"}
        assert coverage["state"] == "partial"
        assert (
            coverage["unsupported_inventory_versions"]
            == coverage["uncomparable_range_inputs"]
            == 1
        )
        assert coverage["conflicting_revisions"] == 0
    for replacement, conflict in (
        (changed, 1),
        (revision(withdrawn=AT.isoformat()), 0),
    ):
        rows, coverage = evaluate_malicious_snapshot(
            [merged, replacement, sibling], inventory, issued_at=AT
        )
        assert {row.product for row in rows} == {"pkg:npm/separate@1.0.0"}
        assert coverage["conflicting_revisions"] == conflict


def test_exact_release_survives_an_uncomparable_range():
    exact = affected("v7-package", ["2"])
    whole = affected("v7-package", intervals=[("1.0.0", "4.0.0")])
    split = [
        affected("v7-package", intervals=[span])
        for span in [("1.0.0", "3.0.0"), ("3.0.0", "4.0.0")]
    ]
    rows, scope = evaluate_malicious_snapshot(
        [revision(exact, whole), revision(exact, *split)], {f"{SUBJECT}@2"}
    )
    assert [row.product for row in rows] == [f"{SUBJECT}@2"]
    assert scope["uncomparable_range_inputs"] == 1 and scope["state"] == "partial"
    assert scope["conflicting_revisions"] == 0


def test_retrieval_from_persisted_document_and_partial_separate_source(
    local_supabase_accounts, sealed_feed, monkeypatch, tmp_path
):
    from main import app
    from services import db_service

    (owner, auth), (_, foreign) = local_supabase_accounts
    project = db_service.get_or_create_project(owner, f"v7 fixture {uuid4()}", "upload")
    scan = db_service.create_scan(owner, project, "sca", initial_status="completed")
    prefix = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
    issued = datetime.now(UTC) - timedelta(minutes=2)
    snapshot = tmp_path / "isolated.sqlite"
    index_advisories(
        snapshot,
        [
            Advisory(
                id="V7-SYNTHETIC",
                source="https://osv.dev/vulnerability/V7-SYNTHETIC",
                modified=issued,
                affected=[
                    {
                        "package": {"ecosystem": "NuGet", "name": "correct"},
                        "versions": ["1.0.0", "2.0.0"],
                    }
                ],
            )
        ],
    )
    monkeypatch.setenv("P2_DEPSENTRY_ENABLED", "true")
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT", str(snapshot))
    monkeypatch.setenv(
        "P2_DEPSENTRY_SNAPSHOT_SHA256", sha256(snapshot.read_bytes()).hexdigest()
    )
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_ISSUED_AT", issued.isoformat())
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    records = [
        revision(
            affected("v7-package", ["1.0.0", "2.0.0"], [("1.0.0", "3.0.0")]),
            modified=issued,
        ),
        revision(
            affected("v7-package", ["1.0.0"]),
            affected("v7-package", ["2.0.0"], [("1.0.0", "3.0.0")]),
            modified=issued,
        ),
    ]
    sealed_feed("P2_OSV_MALICIOUS_SNAPSHOT", "osv_malicious", records)
    sealed_feed("P2_LICENSE_POLICY", "license_policy", [])
    monkeypatch.setenv("P2_LICENSE_POLICY_SHA256", "0" * 64)

    def component(name, purl, version):
        return {"type": "library", "name": name, "purl": purl, "version": version}

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                **component("Correct", "pkg:nuget/correct@1.0.0", "1.0.0"),
                "components": [
                    component("contradicts-nuget", "pkg:nuget/correct@2.0.0", "2.0.0"),
                    component("contradicts-npm", f"{SUBJECT}@2.0.0", "2.0.0"),
                ],
            }
        },
        "components": [
            component("v7-package", f"{SUBJECT}@1.0.0", "1.0.0"),
            component("v7-package", f"{SUBJECT}@latest", "latest"),
        ],
    }
    with TestClient(app) as client:
        imported = client.post(prefix, json=bom, headers=auth)
        assert imported.status_code == 201
        url = f"{prefix}/{imported.json()['digest']}"
        persisted = client.get(url, headers=auth)
        assert persisted.status_code == 200
        assert (
            "contradicts-nuget" in persisted.text
            and "contradicts-npm" in persisted.text
        )
        comparison = client.get(f"{url}/depsentry", headers=auth).json()
        assert [match["purl"] for match in comparison["matches"]] == [
            "pkg:nuget/correct@1.0.0"
        ]
        assert comparison["coverage_state"] == "partial"
        assert comparison["inventory_coverage_gaps"]["conflicting"] == 1
        observed = client.get(f"{url}/signals", headers=auth).json()
        assert [
            (item["product"], item["classification"]) for item in observed["signals"]
        ] == [(f"{SUBJECT}@1.0.0", "authoritative")]
        assert observed["coverage_state"] == "partial"
        assert observed["source_coverage"]["approved_spdx_policy"] == "unavailable"
        assert observed["osv_malicious_coverage"]["uncomparable_range_inputs"] == 1
        assert observed["signals"][0]["evidence_refs"][0].startswith("sha256:")
        for route in ("depsentry", "signals"):
            assert client.get(f"{url}/{route}", headers=foreign).status_code == 404
        with db_service.get_db() as conn, conn.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) AS count FROM findings WHERE scan_id=%s", (scan,)
            )
            assert cursor.fetchone()["count"] == 0
