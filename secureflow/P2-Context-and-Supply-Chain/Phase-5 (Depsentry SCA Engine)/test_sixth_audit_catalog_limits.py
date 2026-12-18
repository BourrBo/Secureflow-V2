"""Synthetic checks for independent package, resource and revision outcomes."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from itertools import permutations
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from p2.phase05 import depsentry, routes
from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories

AT = datetime.now(UTC) - timedelta(minutes=2)


def record(
    name, versions, *, identifier=None, ecosystem="NuGet", ranges=None, **metadata
):
    item = {"package": {"ecosystem": ecosystem, "name": name}, "versions": versions}
    if ranges is not None:
        item["ranges"] = ranges
    key = identifier or f"AUDIT-{name}"
    return Advisory(
        id=key,
        source=f"https://osv.dev/vulnerability/{key}",
        modified=metadata.pop("modified", AT),
        affected=[item],
        **metadata,
    )


def selected(response):
    return {(entry["purl"], entry["advisory_id"]) for entry in response["matches"]}


@pytest.mark.parametrize(("position", "truncated"), [(3, False), (4, False), (5, True)])
def test_exact_boundaries_preserve_both_siblings(
    tmp_path, monkeypatch, position, truncated
):
    monkeypatch.setattr(depsentry, "MAX_NUGET_EXACT_ROWS", 4)
    rows = [
        record("aaa.good", ["2.0.0"]),
        record("mid.catalog", [f"1.0.{i}" for i in range(position)]),
        record("zzz.good", ["4.0.0"]),
    ]
    inputs = [
        "pkg:nuget/aaa.good@2.0.0",
        "pkg:nuget/mid.catalog@2.0.0",
        "pkg:nuget/zzz.good@4.0.0",
    ]
    expected = {(inputs[0], "AUDIT-aaa.good"), (inputs[2], "AUDIT-zzz.good")}
    for order in (rows, rows[::-1]):
        db = tmp_path / f"{order[0].id}.sqlite"
        index_advisories(db, order)
        results = [
            compare_snapshot(db, list(sequence)) for sequence in permutations(inputs)
        ]
        assert all(result == results[0] for result in results)
        assert selected(results[0]) == expected
        assert results[0]["scanned"] == 3 and results[0]["truncated"] is truncated
        assert results[0]["coverage_limits"]["incomplete_catalogs"] == (
            {"pkg:nuget/mid.catalog": ["exact"]} if truncated else {}
        )


def test_multiple_local_caps_and_global_candidate_budget_preserve_direct_exact(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(depsentry, "MAX_NUGET_EXACT_ROWS", 3)
    monkeypatch.setattr(depsentry, "MAX_RANGE_ROWS", 2)
    monkeypatch.setattr(depsentry, "MAX_CANDIDATE_ROWS", 5)
    rows = [
        record(
            name,
            [f"1.0.{i}" for i in range(6)],
            ranges=[
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": f"3.0.{i}"}, {"fixed": f"3.1.{i}"}],
                }
                for i in range(4)
            ],
        )
        for name in ("aaa.full", "bbb.full")
    ]
    db = tmp_path / "catalog.sqlite"
    index_advisories(
        db,
        [
            *rows,
            record("zzz.positive", ["2.1.0"], identifier="ALIAS-1"),
            record("zzz.positive", ["2.1.0"], identifier="ALIAS-2"),
        ],
    )
    exact = "pkg:nuget/zzz.positive@2.1.0"
    results = compare_snapshot(
        db, ["pkg:nuget/aaa.full@2", "pkg:nuget/bbb.full@2", exact, exact]
    )
    assert selected(results) == {(exact, "ALIAS-1"), (exact, "ALIAS-2")}
    assert results["scanned"] == 3 and results["coverage_state"] == "partial"
    assert results["coverage_limits"] == {
        "candidate_budget_exhausted": True,
        "input_limit_reached": False,
        "match_limit_reached": False,
        "unevaluated_inputs": 0,
        "incomplete_catalogs": {
            "pkg:nuget/aaa.full": ["exact", "ranges"],
            "pkg:nuget/bbb.full": ["exact", "ranges"],
            "pkg:nuget/zzz.positive": ["exact"],
        },
    }


def test_global_input_and_match_caps_are_independent(tmp_path, monkeypatch):
    db = tmp_path / "limits.sqlite"
    records = [record(name, ["1"]) for name in ("aaa", "bbb", "ccc", "ddd")]
    index_advisories(db, records)
    inputs = [f"pkg:nuget/{name}@1" for name in ("aaa", "bbb", "ccc", "ddd")]
    monkeypatch.setattr(depsentry, "MAX_MATCHES", 1)
    result = compare_snapshot(db, inputs[::-1])
    assert selected(result) == {(inputs[0], "AUDIT-aaa")}
    assert result["coverage_limits"]["match_limit_reached"]
    assert result["coverage_limits"]["unevaluated_inputs"] == 2
    assert not compare_snapshot(db, inputs[:1])["truncated"]
    monkeypatch.setattr(depsentry, "MAX_INPUTS", 1)
    limited = compare_snapshot(db, inputs[::-1])
    assert selected(limited) == selected(result)
    assert limited["coverage_limits"]["input_limit_reached"]
    assert not limited["coverage_limits"]["match_limit_reached"]
    assert limited["coverage_limits"]["unevaluated_inputs"] == 3


def test_partial_range_catalog_preserves_existing_route_identity_and_exact_in_other_ecosystem(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(depsentry, "MAX_RANGE_ROWS", 1)
    db = tmp_path / "approved.sqlite"
    spans = [
        {"type": "ECOSYSTEM", "events": [{"introduced": f"1.{i}"}, {"fixed": f"2.{i}"}]}
        for i in range(2)
    ]
    index_advisories(
        db,
        [
            record("sample", [], ranges=spans),
            record("sample", ["1.0"], identifier="GEM", ecosystem="RubyGems"),
        ],
    )
    gem, nuget = "pkg:gem/sample@1.0", "pkg:nuget/sample@3.0.0"
    document = SimpleNamespace(
        bom={
            "metadata": {"component": {"purl": gem, "components": [{"purl": nuget}]}},
            "components": [{"purl": gem}, {"purl": "pkg:nuget/sample@broken"}],
        }
    )

    def scoped(user, project, scan, digest):
        assert (user, project, scan, digest) == ("fixture-owner", 13, 15, "a" * 64)
        return document

    monkeypatch.setattr(routes, "require_document", scoped)
    monkeypatch.setenv("P2_DEPSENTRY_ENABLED", "true")
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT", str(db))
    monkeypatch.setenv(
        "P2_DEPSENTRY_SNAPSHOT_SHA256", sha256(db.read_bytes()).hexdigest()
    )
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_ISSUED_AT", AT.isoformat())
    result = routes.compare(13, 15, "a" * 64, "fixture-owner")
    assert selected(result) == {(gem, "GEM")}
    assert result["scanned"] == 3 and result["unsupported_version_inputs"] == 1
    assert result["coverage_limits"]["incomplete_catalogs"] == {
        "pkg:nuget/sample": ["ranges"]
    }
    assert result["match_state"] == "affected"


@pytest.mark.parametrize(
    "bad",
    [
        {"package": {"ecosystem": [], "name": "fixture"}, "versions": ["2.0"]},
        {"package": {"ecosystem": "NuGet", "name": {}}, "versions": ["2.0"]},
        {
            "package": {"ecosystem": "NuGet", "name": "fixture"},
            "versions": [True, "not-a-version"],
        },
        {
            "package": {"ecosystem": "NuGet", "name": "fixture"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": 5}]}],
        },
    ],
)
def test_invalid_index_revision_preserves_previous_positive_and_partial_coverage(
    tmp_path, bad
):
    db = tmp_path / "snapshot.sqlite"
    earlier = record("fixture", ["2.0"])
    later = earlier.model_copy(
        update={"affected": [bad], "modified": AT + timedelta(seconds=1)}
    )
    index_advisories(db, [later, record("sibling", ["3"]), earlier])
    result = compare_snapshot(db, ["pkg:nuget/fixture@2.0", "pkg:nuget/sibling@3"])
    assert {identifier for _, identifier in selected(result)} == {
        "AUDIT-fixture",
        "AUDIT-sibling",
    }
    assert result["coverage_state"] == "partial"
    assert result["invalid_advisory_version_records"] == 1


def test_empty_snapshot_is_unknown_and_non_nuget_invalid_exact_does_not_confirm(
    tmp_path,
):
    db = tmp_path / "empty.sqlite"
    index_advisories(db, [])
    result = compare_snapshot(db, ["pkg:nuget/absent@1"])
    assert (
        result["match_state"] == "incomplete"
        and result["packages_missing_from_snapshot"] == 1
    )
    db = tmp_path / "invalid.sqlite"
    index_advisories(
        db,
        [
            record(
                "fixture/name",
                ["unsupported"],
                ecosystem="Packagist",
                identifier="COMPOSER",
            )
        ],
    )
    result = compare_snapshot(db, ["pkg:composer/fixture/name@unsupported"])
    assert not result["matches"] and result["unsupported_version_inputs"] == 1


@pytest.mark.parametrize(
    "timestamp", [False, 0, 1780000000, "1780000000", "2026-12-04"]
)
def test_index_rejects_coerced_revision_timestamps(timestamp):
    with pytest.raises(ValidationError, match="Expected a UTC OSV timestamp"):
        record("fixture", ["2.0"], modified=timestamp)
