"""Synthetic tests for snapshot data integrity and scoped coverage."""

import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from hashlib import sha256

import pytest

from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories
from p2.phase05.routes import approved_snapshot


def advisory(identifier, affected, **fields):
    return Advisory(
        id=identifier,
        source=f"https://osv.dev/vulnerability/{identifier}",
        modified=datetime(2026, 12, 3, tzinfo=UTC),
        affected=affected,
        **fields,
    )


@pytest.mark.parametrize(
    ("ecosystem", "name", "purl"),
    [
        ("Maven", "fixture:one", "pkg:maven/fixture/one"),
        ("NuGet", "Fixture.One", "pkg:nuget/Fixture.One"),
        ("RubyGems", "fixture-one", "pkg:gem/fixture-one"),
        ("Packagist", "fixture/one", "pkg:composer/fixture/one"),
    ],
)
def test_known_package_and_absent_packagedata_remain_distinct(
    tmp_path, ecosystem, name, purl
):
    path = tmp_path / "test.sqlite"
    record = advisory(
        "SYNTHETIC-ONE",
        [{"package": {"ecosystem": ecosystem, "name": name}, "versions": ["1.0.0"]}],
    )
    index_advisories(path, [record])
    result = compare_snapshot(path, [f"{purl}@1.0.0"])
    assert result["match_state"] == "affected"
    assert result["packages_missing_from_snapshot"] == 0
    assert (
        compare_snapshot(path, [f"{purl}@2.0.0"])["match_state"]
        == "not_affected_in_snapshot"
    )
    root, _, last = purl.rpartition("/")
    absent = compare_snapshot(
        path, [f"{root}/{last}-absent@1.0.0", f"{root}/{last}-absent@2.0.0"]
    )
    assert absent["match_state"] == "incomplete"
    assert absent["packages_missing_from_snapshot"] == 1
    assert absent["coverage_state"] == "partial"
    mixed = compare_snapshot(path, [f"{purl}@1.0.0", f"{root}/{last}-absent@2.0.0"])
    assert mixed["match_state"] == "affected" and mixed["coverage_state"] == "partial"


@pytest.mark.parametrize(
    ("entry", "invalid", "skips"),
    [
        ({"versions": "2.3.4"}, 1, 0),
        ({"versions": [3, None, "", " 2.0.0 "]}, 4, 0),
        ({"versions": None}, 1, 0),
        ({}, 1, 0),
        ({"ranges": {"type": "ECOSYSTEM"}}, 0, 1),
        ({"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}, 0, 1),
    ],
)
def test_invalid_advisory_rows_cannot_match_or_claim_a_negative(
    tmp_path, entry, invalid, skips
):
    path = tmp_path / "broken.sqlite"
    record = advisory(
        "SYNTHETIC-INVALID",
        [
            {"package": {"ecosystem": "NuGet", "name": "Fixture.One"}, **entry},
            {
                "package": {"ecosystem": "Maven", "name": "fixture:valid"},
                "versions": ["1.0.0"],
            },
        ],
    )
    assert index_advisories(path, [record]) == skips
    result = compare_snapshot(path, ["pkg:nuget/Fixture.One@2"])
    assert not result["matches"] and result["match_state"] == "incomplete"
    assert result["packages_missing_from_snapshot"] == 0
    assert result["invalid_advisory_version_records"] == invalid
    assert result["unsupported_range_records"] == skips
    assert (
        compare_snapshot(path, ["pkg:maven/fixture/valid@1.0.0"])["match_state"]
        == "affected"
    )


def test_legacy_coverage_uses_exact_package_prefix_without_near_name_matches(tmp_path):
    path = tmp_path / "legacy.sqlite"
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
            CREATE TABLE advisories (purl TEXT PRIMARY KEY, id TEXT, source TEXT, modified TEXT);
            CREATE TABLE advisory_coverage (package TEXT PRIMARY KEY, unsupported_ranges INTEGER);
            INSERT INTO advisories VALUES
              ('pkg:gem/similar-extra@1.0', 'DEMO', 'https://osv.dev/vulnerability/DEMO', '2026-12-03');
        """)
    missing = compare_snapshot(path, ["pkg:gem/similar@1.0"])
    assert (
        missing["packages_missing_from_snapshot"] == 1
        and missing["match_state"] == "incomplete"
    )
    known = compare_snapshot(path, ["pkg:gem/similar-extra@2.0"])
    assert (
        known["packages_missing_from_snapshot"] == 0
        and known["match_state"] == "not_affected_in_snapshot"
    )
    assert known["invalid_advisory_version_records"] is None


def test_withdrawn_records_and_cross_ecosystem_names_do_not_establish_coverage(
    tmp_path,
):
    path = tmp_path / "withdrawn.sqlite"
    affected = [
        {"package": {"ecosystem": "RubyGems", "name": "fixture"}, "versions": ["1.0.0"]}
    ]
    withdrawn = advisory(
        "SYNTHETIC-WITHDRAWN", affected, withdrawn=datetime(2026, 12, 3, tzinfo=UTC)
    )
    other = advisory(
        "SYNTHETIC-OTHER",
        [
            {
                "package": {"ecosystem": "NuGet", "name": "fixture"},
                "versions": ["1.0.0"],
            },
        ],
    )
    assert index_advisories(path, [withdrawn, other, other]) == 0
    result = compare_snapshot(
        path, ["pkg:gem/fixture@1.0.0", "pkg:nuget/fixture@1.0.0"]
    )
    assert [row["advisory_id"] for row in result["matches"]] == ["SYNTHETIC-OTHER"]
    assert (
        result["coverage_state"] == "partial"
        and result["packages_missing_from_snapshot"] == 1
    )


def test_snapshot_rebuild_requires_approval_of_examined_bytes(tmp_path, monkeypatch):
    one, two, different = (tmp_path / name for name in ("a.db", "b.db", "c.db"))
    first = advisory(
        "SYNTHETIC-A",
        [
            {
                "package": {"ecosystem": "Maven", "name": "fixture:a"},
                "versions": ["1.0.0"],
            },
        ],
    )
    second = advisory(
        "SYNTHETIC-B",
        [
            {
                "package": {"ecosystem": "NuGet", "name": "Fixture.B"},
                "versions": ["2.0.0"],
            },
        ],
    )
    index_advisories(one, [first, second])
    index_advisories(two, [second, first])
    index_advisories(different, [first])
    assert (
        one.read_bytes() == two.read_bytes()
        and one.read_bytes() != different.read_bytes()
    )
    now = datetime.now(UTC)
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_ISSUED_AT", now.isoformat())
    checksum = sha256(one.read_bytes()).hexdigest()
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_SHA256", checksum)
    data, accepted, _ = approved_snapshot(two)
    assert accepted == checksum and data == two.read_bytes()
    with pytest.raises(ValueError, match="digest"):
        approved_snapshot(different)
    with two.open("ab") as raw:
        raw.write(b"tampered")
    with pytest.raises(ValueError, match="digest"):
        approved_snapshot(two)
    monkeypatch.setenv(
        "P2_DEPSENTRY_SNAPSHOT_ISSUED_AT", (now - timedelta(days=8)).isoformat()
    )
    with pytest.raises(ValueError, match="freshness"):
        approved_snapshot(one)
    monkeypatch.delenv("P2_DEPSENTRY_SNAPSHOT_SHA256")
    assert "P2_DEPSENTRY_SNAPSHOT_SHA256" not in os.environ
    with pytest.raises(ValueError, match="reviewed"):
        approved_snapshot(one)
