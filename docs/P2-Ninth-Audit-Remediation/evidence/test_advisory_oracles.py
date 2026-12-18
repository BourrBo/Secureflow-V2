from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from hashlib import sha256
import json

import pytest

from p2.advisory_identity import OSV_ECOSYSTEMS, advisory_inventory
from p2.phase00 import evidence_feed
from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories
from p2.phase06.osv_advisories import evaluate_malicious_snapshot
from p2.phase06.routes import _read_legacy

APPROVAL = datetime(2026, 10, 6, 11, 20, 0, 123456, tzinfo=UTC)
PREFIX = "P2_OSV_MALICIOUS_SNAPSHOT"
PACKAGE = "Audit.Checkout"
PURL = "pkg:nuget/audit.checkout"


def instant(seconds):
    return f"2026-10-06T11:20:{seconds}Z"


def feed(monkeypatch, path, *, issued, expiry, records=(), scope=PREFIX, purpose="osv_malicious"):
    raw = json.dumps({
        "schema_version": "1.0", "purpose": purpose, "issued_at": issued,
        "expires_at": expiry, "records": list(records),
    }).encode()
    path.write_bytes(raw)
    monkeypatch.setenv(scope, str(path))
    monkeypatch.setenv(scope + "_SHA256", sha256(raw).hexdigest())


@pytest.mark.parametrize(
    "issued,expiry,eligible",
    [
        ("00.1234559", "00.1234567", True),
        ("00.1234567", "01.0000000", False),
        ("00.1234560", "01.0000000", True),
        ("59.1234560", "59.1234561", False),
        ("00.1234559", "00.1234560", False),
        ("00.1234559", "00.1234559", False),
    ],
)
def test_exact_approved_envelope_window(tmp_path, monkeypatch, issued, expiry, eligible):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return APPROVAL.astimezone(tz)
    if Decimal(issued) < 1 and Decimal(expiry) < 1:
        assert eligible == (Decimal(issued) <= Decimal("00.1234560") < Decimal(expiry))
    monkeypatch.setattr(evidence_feed, "datetime", Clock)
    feed(monkeypatch, tmp_path / "feed.json", issued=instant(issued), expiry=instant(expiry))
    if eligible:
        assert evidence_feed.verified_feed(PREFIX, "osv_malicious", max_age=timedelta(days=1))
    else:
        with pytest.raises(ValueError, match="expired or not yet effective"):
            evidence_feed.verified_feed(PREFIX, "osv_malicious", max_age=timedelta(days=1))


def test_current_pin_withholds_modified_bytes(tmp_path, monkeypatch):
    now = datetime.now(UTC)
    path = tmp_path / "approval.json"
    feed(monkeypatch, path, issued=(now - timedelta(seconds=2)).isoformat(),
         expiry=(now + timedelta(minutes=10)).isoformat())
    assert evidence_feed.verified_feed(PREFIX, "osv_malicious", max_age=timedelta(days=1))
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError, match="digest mismatch"):
        evidence_feed.verified_feed(PREFIX, "osv_malicious", max_age=timedelta(days=1))


def release(lower, upper, action="fixed", kind="ECOSYSTEM"):
    return {"type": kind, "events": [{"introduced": lower}, {action: upper}]}


def advisory(ranges, *, modified="2026-01-01T23:59:59.77777771Z", identifier="AUDIT-9001"):
    return Advisory(id=identifier, source=f"https://osv.dev/vulnerability/{identifier}",
                    modified=modified, affected=[{
                        "package": {"name": PACKAGE, "ecosystem": "NuGet"},
                        "ranges": ranges,
                    }])


@pytest.mark.parametrize("partition", [
    [release("2.0.0-rc.1", "4.0.0"), release("3.1.0", "5.0.0")],
    [release("2.0.0-RC.1", "3.2.0.0"), release("3.2.0", "5.0.0.0")],
    [release("2.0.0-rc.1", "3.0.0", "last_affected"), release("3.0.0.0", "5.0.0")],
])
def test_range_union_against_frozen_release_table(tmp_path, partition):
    releases = [("2.0.0-beta.9", False), ("2.0.0-rc.1", True), ("2.0.0", True),
                ("3.0.0", True), ("3.2.0-rc.1", True), ("4.0.0", True),
                ("5.0.0-rc.1", True), ("5.0.0", False)]
    lo, hi = advisory([release("2.0.0-rc.1", "5.0.0")]), advisory(partition)
    paths = [tmp_path / "first.sqlite", tmp_path / "second.sqlite"]
    for index, ordered in zip(paths, [[lo, hi], [hi, lo]], strict=True):
        index_advisories(index, ordered)
        result = compare_snapshot(index, [f"{PURL}@{value}" for value, _ in releases])
        observed = {row["purl"] for row in result["matches"]}
        assert observed == {f"{PURL}@{value}" for value, affected in releases if affected}
    assert sha256(paths[0].read_bytes()).digest() == sha256(paths[1].read_bytes()).digest()


@pytest.mark.parametrize("other", [
    [release("2.0.0", "3.0.0"), release("3.0.1", "5.0.0")],
    [release("2.0.0", "5.0.0", "last_affected")],
])
def test_range_union_keeps_gap_or_included_boundary(tmp_path, other):
    orig = advisory([release("2.0.0", "5.0.0")])
    with pytest.raises(ValueError, match="Conflicting revisions"):
        index_advisories(tmp_path / "index.sqlite", [orig, advisory(other)])


def test_timezone_and_second_transition_after_reload(tmp_path):
    early = advisory([release("2.0.0", "3.0.0")], modified="2026-01-02T05:29:59.999999999+05:30")
    late = advisory([release("4.0.0", "5.0.0")], modified="2026-01-02T00:00:00.000000007Z")
    same = advisory([release("4.0.0", "5.0.0")], modified="2026-01-01T20:00:00.000000007000-04:00")
    index = tmp_path / "chronology.sqlite"
    index_advisories(index, [late, early, same])
    result = compare_snapshot(index, [f"{PURL}@2.0.0", f"{PURL}@4.1.0"])
    assert [row["purl"] for row in result["matches"]] == [f"{PURL}@4.1.0"]
    assert result["matches"][0]["modified"] == "2026-01-02T00:00:00.000000007+00:00"


@pytest.mark.parametrize("a,b,equal", [
    ("3.0.0.0", "3.0.0", True), ("3.0.0.1", "3.0.0", False),
    ("3.0.0-RC.11", "3.0.0-rc.11", True), ("3.0.0-rc.11", "3.0.0-rc.2", False),
    ("3.0.0+one", "3.0.0+two", True), ("3.1.0", "3.0.0", False),
])
def test_nuget_release_identity(a, b, equal):
    record = mal("2026-01-01T00:00:00Z", a)
    rows, detail = evaluate_malicious_snapshot([record], {f"{PURL}@{b}"})
    assert bool(rows) == equal
    assert detail["state"] == "evaluated"


def mal(modified, release):
    return {"id": "MAL-2099-917", "modified": modified,
            "affected": [{"package": {"name": PACKAGE, "ecosystem": "NuGet"}, "versions": [release]}]}


def test_rejected_licence_with_exact_offset_envelope_and_mal_sibling(tmp_path, monkeypatch):
    now = datetime.now(UTC)
    issue = (now - timedelta(minutes=2)).replace(microsecond=876543)
    def precision(stamp, suffix):
        head, offset = stamp.isoformat(timespec="microseconds").rsplit("+", 1)
        return f"{head}{suffix}+{offset}"
    expiry = (now + timedelta(minutes=2)).isoformat()
    near = precision(issue, "9")
    future = mal(precision(issue, "91"), "4.0.0")
    valid = mal(near, "3.0.0.0")
    feed(monkeypatch, tmp_path / "mal.json",
         issued=precision(issue.astimezone(timezone(timedelta(hours=9))), "900"),
         expiry=expiry, records=[future, valid])
    feed(monkeypatch, tmp_path / "licence.json", issued=near, expiry=expiry, records=[{
        "source_url": "https://unapproved.example.invalid/policy",
        "observed_at": issue.isoformat(), "denied_ids": ["MIT"], "version": "1",
    }], scope="P2_LICENSE_POLICY", purpose="license_policy")
    monkeypatch.setenv("P2_SIGNALS_TRUSTED_HOSTS", '{"license_policy":["approved.example.invalid"]}')
    inventory = advisory_inventory({"components": [
        {"purl": f"{PURL}@3.0.0", "licenses": [{"license": {"id": "MIT"}}]},
        {"purl": f"{PURL}@4.0.0"},
    ]}, set(OSV_ECOSYSTEMS.values()))
    signals, state, sources = _read_legacy(inventory, now)
    assert state == "partial"
    assert sources["approved_spdx_policy"]["state"] == "unavailable"
    assert sources["osv_malicious"]["future_revisions"] == 1
    assert [(row["classification"], row["product"], row["source_at"]) for row in signals] == [
        ("authoritative", f"{PURL}@3.0.0", near),
    ]

