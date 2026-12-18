"""P2 advisory identity and atomic SQLite rebuild verification."""

import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from itertools import permutations
from random import Random

import pytest
from p2.advisory_identity import IdentityError, component_package
from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories

AT = datetime(2026, 12, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    ("identity", "name", "group", "version", "canonical"),
    [
        (
            "pkg:maven/org.example/library@1",
            "library",
            "org.example",
            "1",
            "pkg:maven/org.example/library@1",
        ),
        (
            "pkg:nuget/Case%2EId@1.0.0",
            "CASE.ID",
            None,
            "1.0",
            "pkg:nuget/case.id@1.0.0",
        ),
        ("pkg:gem/Some.Gem@1", "Some.Gem", None, "1", "pkg:gem/Some.Gem@1"),
        (
            "pkg:composer/vendor/library@v1.0",
            "Vendor/Library",
            "Vendor",
            "1.0",
            "pkg:composer/vendor/library@v1.0",
        ),
        (
            "pkg:npm/%40scope/widget@1.0.0",
            "@scope/widget",
            "@scope",
            "1.0.0",
            "pkg:npm/%40scope/widget@1.0.0",
        ),
        (
            "pkg:pypi/Example__Project@1.0",
            "example-project",
            None,
            "1.0.0",
            "pkg:pypi/example-project@1.0",
        ),
    ],
)
def test_identity_contract(identity, name, group, version, canonical):
    subject = {"purl": identity, "name": name, "group": group, "version": version}
    kind = identity.split(":")[1].split("/")[0]
    assert component_package(subject, {kind}).to_string() == canonical
    assert component_package({"purl": identity}, {kind}).to_string() == canonical
    with pytest.raises(IdentityError, match="conflicting"):
        component_package({**subject, "version": "8.0.0"}, {kind})
    with pytest.raises(IdentityError, match="conflicting"):
        component_package({**subject, "name": "disagrees"}, {kind})


@pytest.mark.parametrize(
    ("subject", "state"),
    [
        ({"name": "widget"}, "missing"),
        ({"purl": "pkg:npm/widget"}, "missing_version"),
        ({"purl": "pkg:npm/wid%xxget@1.0.0"}, "invalid"),
        ({"purl": "pkg:npm/widget@1.0.0#inside"}, "unsupported"),
        ({"purl": "pkg:npm/widget@1.0.0?repository_url=a"}, "unsupported"),
        ({"purl": "pkg:npm/widget@1.0.0", "group": "@other"}, "conflicting"),
        (
            {"purl": "pkg:npm/%40other/widget@1.0.0", "name": "@scope/widget"},
            "conflicting",
        ),
    ],
)
def test_identity_gaps(subject, state):
    with pytest.raises(IdentityError, match=state):
        component_package(subject, {"npm"})


def record(identifier, affected, *, minute=0, withdrawn=None):
    return Advisory(
        id=identifier,
        source=f"https://osv.dev/vulnerability/{identifier}",
        modified=AT + timedelta(minutes=minute),
        withdrawn=withdrawn,
        affected=affected,
    )


def selector(name, *versions, **identity):
    return {
        "package": {"name": name, "ecosystem": "NuGet", **identity},
        "versions": list(versions),
    }


@pytest.mark.parametrize("seed", [8100, 8101, 8102, 8103, 8104, 8105])
def test_snapshot_bytes_and_models_for_equivalent_and_conflicting_revisions(
    tmp_path, seed
):
    random = Random(seed)
    numbers = random.sample(range(1, 20), 4)
    expected = {f"pkg:nuget/example@{n}.0.0" for n in numbers}
    releases = [f"{n}.0.0" for n in numbers]
    merged = record("SYNTH-ONE", [selector("Example", *releases)])
    split = record("SYNTH-ONE", [selector("example", v) for v in reversed(releases)])
    sibling = record("SYNTH-TWO", [selector("other", "1.0.0")])
    unknown = record(
        "SYNTH-INVALID", [selector("example", "20.0.0", purl="pkg:maven/x/y")]
    )
    snapshots = []
    for position, rows in enumerate(permutations((merged, split, sibling))):
        path = tmp_path / f"snapshot-{position}.sqlite"
        index_advisories(path, [*rows, unknown])
        snapshots.append(path.read_bytes())
        data = compare_snapshot(
            path,
            sorted(
                expected | {"pkg:nuget/example@20.0.0", "pkg:nuget/other@1.0.0"},
                reverse=True,
            ),
        )
        assert {item["purl"] for item in data["matches"]} == expected | {
            "pkg:nuget/other@1.0.0"
        }
        assert data["coverage_state"] == "partial"
        assert data["advisory_identity_gaps"] == {"identity_conflicting": 1}
    assert all(value == snapshots[0] for value in snapshots)

    active = tmp_path / "active.sqlite"
    active.write_bytes(snapshots[0])
    conflicting = record("SYNTH-ONE", [selector("example", "99.0.0")])
    replacement = tmp_path / "replacement.sqlite"
    with pytest.raises(ValueError, match="Conflicting revisions"):
        index_advisories(replacement, [merged, conflicting, sibling])
    assert not replacement.exists()
    assert active.read_bytes() == snapshots[0]


def test_interrupted_publish_does_not_replace_approved_snapshot(tmp_path, monkeypatch):
    from p2.phase05 import depsentry

    old = tmp_path / "approved.sqlite"
    row = record("SYNTH-ATOMIC", [selector("atomic", "1.0.0")])
    index_advisories(old, [row])
    previous = old.read_bytes()
    replacement = tmp_path / "replacement.sqlite"

    def fail(source, destination):
        assert source.is_file() and destination == replacement
        raise OSError("simulated interruption before publish")

    monkeypatch.setattr(depsentry.os, "link", fail)
    with pytest.raises(OSError, match="simulated interruption"):
        index_advisories(replacement, [row])
    assert not replacement.exists() and old.read_bytes() == previous
    assert set(tmp_path.iterdir()) == {old}


def test_approved_legacy_nuget_spelling_keeps_exact_and_range_matches(tmp_path):
    old = tmp_path / "legacy.sqlite"
    rows = [
        record("SYNTH-EXACT", [selector("legacy.core", "1.0.0")]),
        record(
            "SYNTH-RANGE",
            [
                {
                    **selector("legacy.core"),
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [
                                {"introduced": "1.0.0"},
                                {"fixed": "2.0.0"},
                            ],
                        }
                    ],
                }
            ],
        ),
    ]
    index_advisories(old, rows)
    with closing(sqlite3.connect(old)) as db, db:
        for table, column in (
            ("advisories", "purl"),
            ("advisory_ranges", "package"),
            ("advisory_coverage", "package"),
        ):
            db.execute(
                f"UPDATE {table} SET {column} = replace({column}, 'legacy.core', 'Legacy.Core')"
            )
    result = compare_snapshot(old, ["pkg:nuget/Legacy.Core@1.0.0"])
    assert {match["advisory_id"] for match in result["matches"]} == {
        "SYNTH-EXACT",
        "SYNTH-RANGE",
    }
    assert result["coverage_state"] == "supported_scope"
