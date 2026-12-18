"""Independent boundary, chronology, and parity assertions for v8 snapshots."""

import hashlib
import random
import sqlite3
from contextlib import closing

import pytest
from p2.phase05 import depsentry as dep
from pydantic import ValidationError

AT = "2026-01-02T00:00:00Z"


def advisory(
    identifier="SEMANTIC",
    *,
    modified=AT,
    name="example",
    ecosystem="NuGet",
    versions=(),
    ranges=(),
    **extra,
):
    return dep.Advisory(
        id=identifier,
        modified=modified,
        source=f"https://osv.dev/vulnerability/{identifier}",
        affected=[
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "versions": list(versions),
                "ranges": list(ranges),
            }
        ],
        **extra,
    )


def native(lower, upper=None, event="fixed"):
    return {
        "type": "ECOSYSTEM",
        "events": [{"introduced": lower}]
        + ([{event: upper}] if upper is not None else []),
    }


def findings(snapshot, versions, prefix="pkg:nuget/example"):
    result = dep.compare_snapshot(snapshot, [f"{prefix}@{v}" for v in versions])
    return {row["purl"].rsplit("@", 1)[1] for row in result["matches"]}


@pytest.mark.parametrize(
    ("ecosystem", "name", "prefix", "alternate"),
    [
        ("Maven", "org.example:example", "pkg:maven/org.example/example", "2.0-ga"),
        ("NuGet", "Example", "pkg:nuget/example", "2.0.0.0"),
        ("RubyGems", "example", "pkg:gem/example", "2.0.0.0"),
        ("Packagist", "vendor/example", "pkg:composer/vendor/example", "v2.0.0"),
    ],
)
def test_native_merged_and_partitioned_revisions_have_same_meaning(
    tmp_path, ecosystem, name, prefix, alternate
):
    one = advisory(ecosystem=ecosystem, name=name, ranges=[native("1.0.0", "4.0.0")])
    two = advisory(
        ecosystem=ecosystem,
        name=name,
        ranges=[
            native("1.0.0", alternate),
            native("2.0.0", "4.0.0"),
            native("1.0.0", alternate),
        ],
    )
    digest = []
    for i, order in enumerate(((one, two), (two, one))):
        path = tmp_path / f"{i}.sqlite"
        dep.index_advisories(path, list(order))
        assert findings(
            path, ["0.0.1", "1.0.0", "2.0.0", "3.0.0", "4.0.0"], prefix
        ) == {"1.0.0", "2.0.0", "3.0.0"}
        digest.append(hashlib.sha256(path.read_bytes()).digest())
    assert digest[0] == digest[1]


@pytest.mark.parametrize(
    ("left", "right", "matches"),
    [
        ([native("1", "4")], [native("1", "3"), native("2", "4")], {"1", "2", "3"}),
        ([native("1"), native("2")], [native("1")], {"1", "2", "3", "4"}),
        (
            [native("1", "2"), native("3", "4")],
            [native("3", "4"), native("1", "2")],
            {"1", "3"},
        ),
        (
            [native("0", "4", "limit")],
            [native("0", "4", "limit"), native("0", "4", "limit")],
            {"1", "2", "3"},
        ),
    ],
)
def test_supported_interval_forms(tmp_path, left, right, matches):
    path = tmp_path / "index.sqlite"
    dep.index_advisories(path, [advisory(ranges=left), advisory(ranges=right)])
    assert findings(path, ["1", "2", "3", "4"]) == matches


@pytest.mark.parametrize(
    "different",
    [
        [native("1", "2"), native("3", "4")],
        [native("1", "4", "last_affected")],
        [native("1", "4", "limit")],
        [native("2", "4")],
        [native("1", "5")],
        [
            native("1", "4"),
            {
                "type": "GIT",
                "repo": "https://example.invalid/repo",
                "events": [{"introduced": "0"}],
            },
        ],
    ],
)
def test_material_range_differences_are_not_ties_that_can_publish(tmp_path, different):
    path = tmp_path / "loser.sqlite"
    with pytest.raises(ValueError, match="Conflicting revisions"):
        dep.index_advisories(
            path, [advisory(ranges=[native("1", "4")]), advisory(ranges=different)]
        )
    assert not path.exists()


@pytest.mark.parametrize("seed", [8300, 8301, 8302, 8303, 8304, 8305, 8306, 8307])
def test_revision_permutation_oracle_with_precise_offsets_and_malformed_later(
    tmp_path, seed
):
    rng = random.Random(seed)
    left, mid, right = sorted(rng.sample(range(1, 20), 3))
    early = advisory(modified="2026-01-01T19:00:00.0345671-05:00", versions=["50"])
    newer = advisory(
        modified="2026-01-02T00:00:00.03456720Z", ranges=[native(str(left), str(right))]
    )
    equivalent = advisory(
        modified="2026-01-02T02:00:00.0345672+02:00",
        ranges=[native(str(mid), str(right)), native(str(left), str(mid))],
    )
    bad = advisory(modified="2026-01-02T00:00:00.0345673Z", versions=["invalid"])
    rows = [early, newer, equivalent, bad]
    for i in range(3):
        rng.shuffle(rows)
        path = tmp_path / f"{i}.sqlite"
        dep.index_advisories(path, rows)
        result = dep.compare_snapshot(
            path,
            [f"pkg:nuget/example@{value}" for value in range(1, 21)]
            + ["pkg:nuget/example@50"],
        )
        # Integer membership is independent of the production interval code.
        assert {x["purl"] for x in result["matches"]} == {
            f"pkg:nuget/example@{value}" for value in range(left, right)
        }
        assert {x["modified"] for x in result["matches"]} == {
            "2026-01-02T00:00:00.0345672+00:00"
        }
        assert result["coverage_state"] == "partial"


@pytest.mark.parametrize(
    "invalid",
    [
        "2026-01-02T00:00:00+24:00",
        "2026-01-02T00:00:00-00:00",
        "2026-01-02T00:00:00+01:60",
        "2026-02-30T00:00:00Z",
        None,
    ],
)
def test_invalid_timestamp_fails_validation(invalid):
    with pytest.raises(ValidationError, match="Expected a UTC OSV timestamp"):
        advisory(modified=invalid, versions=["1"])


def test_precision_survives_json_round_trip_and_controlling_withdrawal(tmp_path):
    early = advisory(modified="2026-01-01T23:59:59.999999999Z", versions=["1"])
    last = advisory(modified="2026-01-02T01:00:00.00000001+01:00", versions=["2"])
    assert dep.Advisory.model_validate_json(last.model_dump_json()).revision_timestamp(
        "modified"
    ) == last.revision_timestamp("modified")
    withdrawal = advisory(
        modified="2026-01-02T00:00:00.000000010Z",
        withdrawn="2026-01-02T00:00:00.00000001Z",
    )
    path = tmp_path / "withdrawal.sqlite"
    dep.index_advisories(path, [last, early, withdrawal])
    assert not findings(path, ["1", "2"])
    with closing(sqlite3.connect(path)) as db:
        assert (
            db.execute("SELECT modified, withdrawn FROM advisory_states").fetchone()
            == ("2026-01-02T00:00:00.00000001+00:00",) * 2
        )


def test_legacy_case_aliases_are_bounded_and_preserve_all_matches(
    tmp_path, monkeypatch
):
    path = tmp_path / "legacy.sqlite"
    dep.index_advisories(
        path,
        [
            advisory("LEGACY-A", versions=["2.0"]),
            advisory("LEGACY-B", ranges=[native("1", "3")]),
            advisory("OTHER", name="other", versions=["2.0"]),
            advisory("WITHDRAWN", name="example", versions=["2.0"], withdrawn=AT),
        ],
    )
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "UPDATE advisories SET purl=replace(purl,'example','ExAmPlE') WHERE id='LEGACY-A'"
        )
        db.execute(
            "INSERT INTO advisories SELECT replace(purl,'ExAmPlE','EXAMPLE'),id,source,modified FROM advisories WHERE id='LEGACY-A'"
        )
        db.execute(
            "UPDATE advisory_ranges SET package='pkg:nuget/Example' WHERE id='LEGACY-B'"
        )
    pinned = path.read_bytes()
    for name in ["example", "EXAMPLE", "eXaMpLe", "ExAmPlE"]:
        observed = dep.compare_snapshot(
            path,
            [f"pkg:nuget/{name}@2.0", "pkg:nuget/other@2.0"],
            verified_bytes=pinned,
        )
        assert len(observed["matches"]) == 3
        assert {x["advisory_id"] for x in observed["matches"]} == {
            "LEGACY-A",
            "LEGACY-B",
            "OTHER",
        }
    assert path.read_bytes() == pinned
    monkeypatch.setattr(dep, "MAX_NUGET_IDENTITY_KEYS", 1)
    limited = dep.compare_snapshot(
        path, ["pkg:nuget/example@2.0", "pkg:nuget/other@2.0"], verified_bytes=pinned
    )
    assert (
        limited["legacy_nuget_identity_incomplete"]
        and limited["coverage_state"] == "partial"
    )
    assert "OTHER" in {x["advisory_id"] for x in limited["matches"]}
