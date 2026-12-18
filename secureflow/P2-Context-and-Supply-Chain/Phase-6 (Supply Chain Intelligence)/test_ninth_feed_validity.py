"""Independent clock and boundary expectations for digest-approved evidence."""

import json
from calendar import timegm
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from p2.phase00 import evidence_feed
from p2.phase04 import receipts
from p2.phase04.reachability import Observation
from p2.phase04.receipts import AssessmentReceipt, FindingScope
from p2.phase05.osv_metadata import timestamp_isoformat

NOW = datetime(2026, 10, 6, 0, 0, 0, 123456, tzinfo=UTC)
MAX_AGE = timedelta(days=1)
UTC_DAY = "2026-10-06"
PREFIX = "P2_OSV_MALICIOUS_SNAPSHOT"
LICENSE = "P2_LICENSE_POLICY"


class FixedClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW.astimezone(tz)


def stamp(fraction):
    return f"{UTC_DAY}T00:00:00.{fraction}Z"


def pinned(tmp_path, monkeypatch, prefix, purpose, issue, expiry, records=()):
    path = tmp_path / f"{purpose}.json"
    body = {
        "schema_version": "1.0",
        "purpose": purpose,
        "issued_at": issue,
        "expires_at": expiry,
        "records": records,
    }
    raw = json.dumps(body).encode()
    path.write_bytes(raw)
    monkeypatch.setenv(prefix, str(path))
    monkeypatch.setenv(prefix + "_SHA256", sha256(raw).hexdigest())
    return path


@pytest.mark.parametrize(
    ("issue", "expiry", "eligible"),
    [
        (stamp("1234559"), stamp("1234561"), True),
        (stamp("1234560"), stamp("1234561"), True),
        (stamp("1234561"), stamp("1234562"), False),
        (stamp("123450"), stamp("1234559"), False),
        (stamp("123450"), stamp("1234560"), False),
        (stamp("123450"), stamp("1234561"), True),
        (stamp("12345600000000"), stamp("12345600000001"), True),
        (stamp("12345600001"), stamp("12345600002"), False),
        (stamp("123456"), stamp("1234560000"), False),
        ("2026-10-05T23:59:59.999999999Z", stamp("1234561"), True),
        ("2026-10-06T05:29:59.999999999+05:30", stamp("1234561"), True),
        (
            "2026-10-05T20:00:00.123456000-04:00",
            "2026-10-06T05:30:00.123456007+05:30",
            True,
        ),
        ("2026-10-06 00:00:00,1234559+0000", "2026-10-06_00:00:00.1234567z", True),
        (stamp("1234559"), "2026-10-06T00:00:00.1234567-00:00", True),
        ("2026-10-05T00:00:00.1234561Z", stamp("1234561"), True),
        ("2026-10-05T00:00:00.1234561Z", stamp("1234562"), False),
        ("2026-10-05T00:00:00.1234559Z", stamp("1234561"), False),
        ("not-a-time", stamp("1234567"), False),
        (stamp("123450"), "not-a-time", False),
        (None, stamp("1234567"), False),
        (stamp("123450"), None, False),
        (stamp("1234563"), stamp("1234562"), False),
        ("2026-10-06T00:00:00", stamp("1234561"), False),
        ("2026-10-06T00:00:00.1+00:60", stamp("1234561"), False),
        (stamp("123450"), "9999-12-31T23:59:59.999999999Z", False),
    ],
)
def test_exact_envelope_boundaries(tmp_path, monkeypatch, issue, expiry, eligible):
    pinned(tmp_path, monkeypatch, PREFIX, "osv_malicious", issue, expiry)
    if eligible:
        feed = evidence_feed.verified_feed(
            PREFIX, "osv_malicious", max_age=MAX_AGE, now=NOW
        )
        assert feed and (feed.issued_at, feed.issued_at_fraction_tail) <= (NOW, "")
        assert (feed.expires_at, feed.expires_at_fraction_tail) > (NOW, "")
    else:
        with pytest.raises(ValueError):
            evidence_feed.verified_feed(
                PREFIX, "osv_malicious", max_age=MAX_AGE, now=NOW
            )


@pytest.mark.parametrize(
    "representation", ["number", "string", "milliseconds", "mixed"]
)
def test_legacy_epoch_representation_preserves_exact_time(
    tmp_path, monkeypatch, representation
):
    epoch = timegm(NOW.utctimetuple())
    issue = f"{epoch}.123455987654321"
    expiry = f"{epoch}.123456123456789"
    if representation == "milliseconds":
        issue = f"{epoch}123.455987654321"
        expiry = f"{epoch}123.456123456789"
    issue_wire = json.dumps(issue) if representation in {"string", "mixed"} else issue
    expiry_wire = json.dumps(expiry) if representation == "string" else expiry
    path = tmp_path / "epoch.json"
    raw = (
        '{"schema_version":"1.0","purpose":"osv_malicious","records":[2.5],'
        f'"issued_at":{issue_wire},"expires_at":{expiry_wire}'
        "}"
    ).encode()
    path.write_bytes(raw)
    monkeypatch.setenv(PREFIX, str(path))
    monkeypatch.setenv(PREFIX + "_SHA256", sha256(raw).hexdigest())
    feed = evidence_feed.verified_feed(
        PREFIX, "osv_malicious", max_age=MAX_AGE, now=NOW
    )
    assert feed and feed.records == [2.5] and type(feed.records[0]) is float
    assert (
        timestamp_isoformat((feed.issued_at, feed.issued_at_fraction_tail))
        == f"{UTC_DAY}T00:00:00.123455987654321+00:00"
    )
    assert (
        timestamp_isoformat((feed.expires_at, feed.expires_at_fraction_tail))
        == f"{UTC_DAY}T00:00:00.123456123456789+00:00"
    )


@pytest.mark.parametrize("tampered", [False, True])
def test_invalid_feed_cannot_establish_pending_state(tmp_path, monkeypatch, tampered):
    path = pinned(
        tmp_path,
        monkeypatch,
        PREFIX,
        "osv_malicious",
        stamp("1234561"),
        stamp("123457"),
    )
    if tampered:
        path.write_bytes(path.read_bytes() + b" ")
    else:
        monkeypatch.delenv(PREFIX + "_SHA256")
    with pytest.raises(ValueError, match="pin|digest mismatch") as caught:
        evidence_feed.verified_feed(PREFIX, "osv_malicious", max_age=MAX_AGE, now=NOW)
    assert not isinstance(caught.value, evidence_feed.FeedNotYetEffective)


def test_reachability_receipt_uses_the_feed_expiry_tail(monkeypatch):
    monkeypatch.setattr(receipts, "datetime", FixedClock)
    scope = FindingScope("synthetic", 1, 2, 3, "sca")
    expiry = NOW
    observed = Observation("REFERENCED", "fixture", "1.0", "sha256:fixture", True)
    eligible = AssessmentReceipt(
        scope,
        "scanner_reference",
        observed,
        expires_at=expiry,
        expires_at_fraction_tail="1",
    )
    expired = AssessmentReceipt(scope, "scanner_reference", observed, expires_at=expiry)
    assert eligible.observation_for(scope) == observed
    assert expired.observation_for(scope) is None


@pytest.fixture
def owned_signal_document(local_supabase_accounts, monkeypatch):
    from main import app
    from services import db_service

    (owner, own), (_, other) = local_supabase_accounts
    project = db_service.get_or_create_project(owner, f"Timestamp {uuid4()}", "upload")
    scan = db_service.create_scan(owner, project, "sca", initial_status="completed")
    route = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
    product = "pkg:npm/timestamp-fixture@1.0.0"
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "timestamp-fixture",
                "purl": product,
                "licenses": [{"license": {"id": "MIT"}}],
            }
        ],
    }
    monkeypatch.setattr(evidence_feed, "datetime", FixedClock)
    for prefix in (
        PREFIX,
        LICENSE,
        "P2_SIGNALS_SNAPSHOT",
        "P2_SIGNAL_SOURCE_POLICY",
        "P2_SIGNAL_OBSERVATIONS",
    ):
        monkeypatch.delenv(prefix, raising=False)
        monkeypatch.delenv(prefix + "_SHA256", raising=False)
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    monkeypatch.setenv(
        "P2_SIGNALS_TRUSTED_HOSTS", '{"license_policy":["approved.example.invalid"]}'
    )
    with TestClient(app) as client:
        created = client.post(route, json=bom, headers=own)
        assert created.status_code == 201
        yield client, f"{route}/{created.json()['digest']}/signals", own, other


@pytest.mark.parametrize(
    ("mal", "license_state", "status", "coverage", "kinds"),
    [
        ("current", "expired", 200, "partial", {"malicious_package"}),
        ("expired", "current", 200, "partial", {"license_policy"}),
        ("malformed", "current", 200, "partial", {"license_policy"}),
        ("future", "current", 200, "partial", {"license_policy"}),
        ("future", None, 200, "unavailable", set()),
        ("future-later", None, 503, None, set()),
        ("expired", None, 503, None, set()),
        ("tampered", None, 503, None, set()),
        ("unapproved", None, 503, None, set()),
        (
            "current",
            "current",
            200,
            "evaluated",
            {"malicious_package", "license_policy"},
        ),
    ],
)
def test_authenticated_sources_keep_independent_validity(
    tmp_path,
    monkeypatch,
    owned_signal_document,
    mal,
    license_state,
    status,
    coverage,
    kinds,
):
    def validity(state):
        issue = {
            "future": stamp("1234561"),
            "future-later": stamp("1234570"),
            "malformed": "invalid",
        }.get(state, stamp("1234559"))
        expiry = {
            "expired": stamp("1234560"),
            "future-later": stamp("1234571"),
        }.get(state, stamp("1234567"))
        return issue, expiry

    path = pinned(
        tmp_path,
        monkeypatch,
        PREFIX,
        "osv_malicious",
        *validity(mal),
        records=[
            {
                "id": "MAL-2099-9191",
                "modified": stamp("1234558"),
                "affected": [
                    {
                        "package": {"name": "timestamp-fixture", "ecosystem": "npm"},
                        "versions": ["1.0.0"],
                    }
                ],
            }
        ],
    )
    if mal == "tampered":
        path.write_bytes(path.read_bytes() + b" ")
    elif mal == "unapproved":
        monkeypatch.delenv(PREFIX + "_SHA256")
    if license_state is not None:
        pinned(
            tmp_path,
            monkeypatch,
            LICENSE,
            "license_policy",
            *validity(license_state),
            records=[
                {
                    "source_url": "https://approved.example.invalid/policy",
                    "observed_at": "2026-10-05T23:59:59.999999Z",
                    "denied_ids": ["MIT"],
                    "version": "1",
                }
            ],
        )
    client, target, own, other = owned_signal_document
    assert client.get(target, headers=other).status_code == 404
    response = client.get(target, headers=own)
    assert response.status_code == status
    if status == 200:
        result = response.json()
        assert result["coverage_state"] == coverage
        assert {row["kind"] for row in result["signals"]} == kinds
        assert result["source_coverage"]["osv_malicious"] == (
            "evaluated" if mal == "current" else "unavailable"
        )
        if mal == "future":
            assert result["osv_malicious_coverage"]["reason"] == "not_yet_effective"
        for row in result["signals"]:
            assert row["snapshot_issued_at"] == f"{UTC_DAY}T00:00:00.1234559+00:00"
            assert row["snapshot_expires_at"] == f"{UTC_DAY}T00:00:00.1234567+00:00"
