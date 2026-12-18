"""Independent registry and source-coverage expectations for the v8 route."""

import json
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from p2.advisory_identity import OSV_ECOSYSTEMS, advisory_inventory
from p2.phase06.osv_advisories import evaluate_malicious_snapshot
from p2.phase06.routes import _read_legacy
from p2.phase06.sources import LicensePolicy, evaluate_license_policy

AT = datetime(2026, 1, 3, 12, tzinfo=UTC)


def record(versions, ranges=(), *, modified=None, **extra):
    return {
        "id": "MAL-2099-810",
        "modified": modified or AT.isoformat(),
        "affected": [
            {
                "package": {"ecosystem": "NuGet", "name": "Package"},
                "versions": list(versions),
                "ranges": list(ranges),
            }
        ],
        **extra,
    }


def matches(records, *versions):
    return evaluate_malicious_snapshot(
        records, {f"pkg:nuget/package@{version}" for version in versions}
    )


@pytest.mark.parametrize(
    ("advised", "installed", "expected"),
    [
        ("1.2.3.0", "1.2.3", True),
        ("1.2.3.1", "1.2.3", False),
        ("1.2.3-alpha.1", "1.2.3-ALPHA.1", True),
        ("1.2.3+declared", "1.2.3+installed", True),
        ("1.2.3-beta.2", "1.2.3-beta.12", False),
        ("1.2.3", "latest", False),
        ("invalid", "invalid", False),
    ],
)
def test_registry_exact_versions(advised, installed, expected):
    result, coverage = matches([record([advised])], installed)
    assert bool(result) == expected
    assert (coverage["state"] == "partial") == (installed in {"latest", "invalid"})


def test_exact_match_survives_unevaluated_semver_range_and_duplicate_alias():
    semver = {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}
    approved = record(["1.2.3.0"], [semver])
    same = record(["1.2.3"], [semver])
    for order in ([approved, same], [same, approved]):
        result, coverage = matches(order, "1.2.3.0", "1.2.3", "latest")
        assert len(result) == 1 and "exact" in result[0].evidence
        assert coverage["conflicting_revisions"] == 0
        assert (
            coverage["uncomparable_range_inputs"] == 2
            and coverage["state"] == "partial"
        )


def test_controlling_withdrawal_keeps_precision_and_malformed_candidate_ineligible():
    early = record(["1.2.3"], modified="2026-01-03T12:00:00.001000001Z")
    newer = record(["1.2.3.0"], modified="2026-01-03T12:00:00.001000002Z")
    malformed = record(["broken"], modified="2026-01-03T12:00:00.001000004Z")
    observed, coverage = matches([malformed, newer, early], "1.2.3")
    assert observed[0].exact_observation() == "2026-01-03T12:00:00.001000002+00:00"
    assert coverage["retained_earlier_revisions"] == 1
    withdrawn = record(
        [],
        modified="2026-01-03T12:00:00.001000003Z",
        withdrawn="2026-01-03T12:00:00.001000003Z",
    )
    assert matches([newer, malformed, withdrawn, early], "1.2.3")[0] == []


@pytest.mark.parametrize(
    ("revision_tail", "snapshot_offset", "withdrawal", "signal", "future_key"),
    [
        ("70", timedelta(0), False, True, None),
        ("6", timedelta(0), False, True, None),
        ("8", timedelta(0), False, False, "future_revisions"),
        ("8", timedelta(hours=5, minutes=30), True, True, "future_withdrawals"),
    ],
)
def test_verified_envelope_cutoff_preserves_exact_revision_order(
    tmp_path,
    monkeypatch,
    revision_tail,
    snapshot_offset,
    withdrawal,
    signal,
    future_key,
):
    now = datetime.now(UTC)
    issued = (now - timedelta(minutes=2)).replace(microsecond=123456)

    def timestamp(instant, tail):
        head, offset = instant.isoformat(timespec="microseconds").rsplit("+", 1)
        return f"{head}{tail}+{offset}"

    zone = timezone(snapshot_offset)
    baseline = record(["1.2.3"], modified=timestamp(issued, "5"))
    tested = record(["1.2.3"], modified=timestamp(issued, revision_tail))
    records = [tested]
    if withdrawal:
        tested["modified"] = timestamp(issued, "7")
        tested["withdrawn"] = timestamp(issued, revision_tail)
        records.append(baseline)
    payload = json.dumps(
        {
            "schema_version": "1.0",
            "purpose": "osv_malicious",
            "issued_at": timestamp(issued.astimezone(zone), "7"),
            "expires_at": (now + timedelta(minutes=5)).isoformat(),
            "records": records,
        }
    ).encode()
    snapshot = tmp_path / "approved.json"
    snapshot.write_bytes(payload)
    monkeypatch.setenv("P2_OSV_MALICIOUS_SNAPSHOT", str(snapshot))
    monkeypatch.setenv("P2_OSV_MALICIOUS_SNAPSHOT_SHA256", sha256(payload).hexdigest())
    inventory = advisory_inventory(
        {"components": [{"purl": "pkg:nuget/package@1.2.3"}]},
        set(OSV_ECOSYSTEMS.values()),
    )
    rows, aggregate, sources = _read_legacy(inventory, now)
    assert bool(rows) == signal
    coverage = sources["osv_malicious"]
    assert aggregate == coverage["state"] == ("partial" if future_key else "evaluated")
    if future_key:
        assert coverage[future_key] == 1
    if rows:
        assert rows[0]["snapshot_issued_at"] == timestamp(issued, "7")
        expected_tail = "5" if withdrawal else revision_tail.rstrip("0")
        assert rows[0]["source_at"] == timestamp(issued, expected_tail)


@pytest.mark.parametrize(
    ("expression", "expected_match", "unknown"),
    [
        ("MIT AND Apache-2.0", True, 0),
        ("MIT OR Apache-2.0", False, 0),
        ("MIT", True, 0),
        ("LicenseRef-UnknownExample", False, 1),
        (None, False, 1),
    ],
)
def test_spdx_outcome_separates_unknown_from_completed_negative(
    expression, expected_match, unknown
):
    item = {
        "purl": "pkg:npm/subject@1.0.0",
        "licenses": [{"expression": expression}] if expression else [],
    }
    policy = LicensePolicy(
        source_url="https://trusted.example.invalid/policy",
        observed_at=AT,
        denied_ids={"MIT"},
    )
    result, count = evaluate_license_policy([item], policy)
    assert bool(result) == expected_match and count == unknown


def test_authorized_licence_coverage_survives_unavailable_mal(
    local_supabase_accounts, monkeypatch, sealed_feed
):
    from main import app
    from services import db_service

    (owner, auth), (_, denied) = local_supabase_accounts
    project = db_service.get_or_create_project(
        owner, f"Eight remediation {uuid4()}", "upload"
    )
    scan = db_service.create_scan(owner, project, "sca", initial_status="completed")
    prefix = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
    stamp = datetime.now(UTC) - timedelta(minutes=5)
    sealed_feed(
        "P2_LICENSE_POLICY",
        "license_policy",
        [
            {
                "source_url": "https://trusted.example.invalid/policy",
                "observed_at": stamp.isoformat(),
                "version": "1.0",
                "denied_ids": ["MIT"],
            }
        ],
    )
    monkeypatch.setenv(
        "P2_SIGNALS_TRUSTED_HOSTS", '{"license_policy":["trusted.example.invalid"]}'
    )
    monkeypatch.setenv("P2_OSV_MALICIOUS_SNAPSHOT_SHA256", "b" * 64)
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    evaluated = {
        "type": "library",
        "name": "subject",
        "version": "1.0.0",
        "purl": "pkg:npm/subject@1.0.0",
        "licenses": [{"expression": "MIT AND Apache-2.0"}],
    }
    unknown = {
        "type": "library",
        "name": "unknown",
        "version": "1.0.0",
        "purl": "pkg:npm/unknown@1.0.0",
    }
    for components, current in (
        ([evaluated], "evaluated"),
        ([unknown, evaluated], "partial"),
    ):
        with TestClient(app) as client:
            doc = client.post(
                prefix,
                json={
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "version": 1,
                    "components": components,
                },
                headers=auth,
            )
            assert doc.status_code == 201
            path = f"{prefix}/{doc.json()['digest']}/signals"
            assert client.get(path, headers=denied).status_code == 404
            response = client.get(path, headers=auth)
            assert response.status_code == 200
            body = response.json()
            assert [row["kind"] for row in body["signals"]] == ["license_policy"]
            assert body["source_coverage"]["approved_spdx_policy"] == current
            assert body["license_policy_coverage"]["unknown_products"] == (
                len(components) - 1
            )
            assert body["osv_malicious_coverage"]["state"] == "unavailable"
            assert body["coverage_state"] == "partial"
