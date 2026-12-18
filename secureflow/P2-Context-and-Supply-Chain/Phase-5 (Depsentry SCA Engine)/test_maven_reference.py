import json
import sqlite3
from contextlib import closing
from itertools import combinations
from pathlib import Path

import pytest

from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories
from p2.phase05.native_versions import native_precedence

FIXTURE = Path(__file__).with_name("fixtures") / "maven-comparable-version.json"
MAVEN_PREFIX = "pkg:maven/audit.example/ordering@"


def _advisory(events, *, versions=None):
    return Advisory(
        id="AUDIT-MAVEN-ORDER",
        modified="2026-12-01T00:00:00Z",
        source="https://osv.dev/vulnerability/AUDIT-MAVEN-ORDER",
        affected=[
            {
                "package": {"ecosystem": "Maven", "name": "audit.example:ordering"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
                "versions": versions or [],
            }
        ],
    )


def test_maven_precedence_matches_apache_reference():
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    versions = {
        value: native_precedence("maven", value) for value in fixture["versions"]
    }
    pairs = combinations(versions, 2)
    for (left, right), expected in zip(pairs, "".join(fixture["order"]), strict=True):
        a, b = versions[left], versions[right]
        assert (a > b) - (a < b) == "<=>".index(expected) - 1, (left, right)


def test_third_audit_maven_release_is_affected(tmp_path):
    snapshot = tmp_path / "snapshot.sqlite"
    events = [{"introduced": "1-alpha1"}, {"fixed": "1.0"}]
    assert index_advisories(snapshot, [_advisory(events)]) == 0
    result = compare_snapshot(snapshot, [MAVEN_PREFIX + "1.beta2"])
    assert [(row["purl"], row["advisory_id"]) for row in result["matches"]] == [
        (MAVEN_PREFIX + "1.beta2", "AUDIT-MAVEN-ORDER"),
    ]
    assert result["coverage_state"] == "supported_scope"
    assert result["match_state"] == "affected"


@pytest.mark.parametrize(
    ("events", "included", "excluded"),
    [
        pytest.param(
            [{"introduced": "1-b2"}, {"fixed": "1.0-release"}],
            ["1.beta2", "1-rc1"],
            ["1-beta1", "1.0.0-ga", "1-sp"],
            id="introduced-and-fixed",
        ),
        pytest.param(
            [{"introduced": "0"}, {"last_affected": "1-b2"}],
            ["1-alpha1", "1.beta2"],
            ["1-beta3", "1.0"],
            id="last-affected-inclusive",
        ),
        pytest.param(
            [{"introduced": "0"}, {"limit": "1.0"}, {"limit": "1-alpha1"}],
            ["1-alpha1", "1.beta2"],
            ["1.0-final", "1.1"],
            id="exclusive-alternative-limits",
        ),
        pytest.param(
            [{"introduced": "1.0"}, {"limit": "1.0"}, {"limit": "*"}],
            ["1.0-ga", "1.1"],
            ["1-beta2"],
            id="unbounded-limit",
        ),
        pytest.param(
            [
                {"introduced": "1-rc1"},
                {"fixed": "1.0"},
                {"introduced": "1-alpha1"},
                {"fixed": "1-b2"},
            ],
            ["1-alpha1", "1.0-rc1"],
            ["1.beta2", "1-beta3", "1.0"],
            id="disjoint-unsorted-intervals",
        ),
        pytest.param(
            [{"introduced": "1.0-ga"}, {"last_affected": "1.0-release"}],
            ["01.00", "1.0-final"],
            ["1-rc1", "1-sp"],
            id="equivalent-single-release",
        ),
    ],
)
def test_maven_osv_boundaries(tmp_path, events, included, excluded):
    snapshot = tmp_path / "snapshot.sqlite"
    assert index_advisories(snapshot, [_advisory(events)]) == 0
    for versions, state in [
        (included, "affected"),
        (excluded, "not_affected_in_snapshot"),
    ]:
        for version in versions:
            result = compare_snapshot(snapshot, [MAVEN_PREFIX + version])
            assert result["coverage_state"] == "supported_scope"
            assert result["match_state"] == state, version


def test_unsupported_and_incomplete_maven_evaluation(tmp_path):
    snapshot = tmp_path / "snapshot.sqlite"
    assert (
        index_advisories(
            snapshot, [_advisory([{"introduced": "0"}, {"fixed": "[1.0,2.0)"}])]
        )
        == 1
    )
    unsupported = compare_snapshot(snapshot, [MAVEN_PREFIX + "1.0?type=jar"])
    assert unsupported["match_state"] == "unsupported"
    assert unsupported["coverage_state"] == "partial"
    malformed = compare_snapshot(snapshot, [MAVEN_PREFIX + "1.*"])
    assert malformed["match_state"] == "incomplete"
    assert malformed["unsupported_version_inputs"] == 1
    incomplete = compare_snapshot(snapshot, [MAVEN_PREFIX + "1.0"])
    assert incomplete["match_state"] == "incomplete"
    assert incomplete["coverage_state"] == "partial"
    assert incomplete["unsupported_range_records"] == 1


def test_legacy_maven_range_index_requires_rebuild_and_keeps_exact_matches(tmp_path):
    snapshot = tmp_path / "snapshot.sqlite"
    events = [{"introduced": "1-alpha1"}, {"fixed": "1.0"}]
    assert index_advisories(snapshot, [_advisory(events, versions=["2.0"])]) == 0
    with closing(sqlite3.connect(snapshot)) as db, db:
        db.execute("PRAGMA user_version = 0")

    unknown = compare_snapshot(snapshot, [MAVEN_PREFIX + "1.beta2"])
    assert unknown["maven_range_reindex_required"]
    assert unknown["coverage_state"] == "partial"
    assert unknown["match_state"] == "incomplete"
    affected = compare_snapshot(snapshot, [MAVEN_PREFIX + "2.0"])
    assert affected["maven_range_reindex_required"]
    assert affected["coverage_state"] == "partial"
    assert affected["match_state"] == "affected"
