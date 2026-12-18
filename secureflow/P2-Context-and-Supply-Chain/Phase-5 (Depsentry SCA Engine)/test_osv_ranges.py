import json
from pathlib import Path

import pytest

from p2.phase05.compare_corpus import run
from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories


def test_offline_explicit_semver_and_ambiguous_ecosystem_ranges(tmp_path):
    path = tmp_path / "snapshot.sqlite"
    row = Advisory(
        id="FIXTURE-1",
        source="https://osv.dev/vulnerability/FIXTURE-1",
        modified="2026-12-03T00:00:00Z",
        affected=[
            {
                "package": {"ecosystem": "NuGet", "name": "fixture"},
                "versions": ["2.1.0"],
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"fixed": "1.2.0"}, {"introduced": "0"}],
                    },
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "1.3.0-alpha"},
                            {"last_affected": "1.3.0"},
                        ],
                    },
                    {"type": "ECOSYSTEM", "events": [{"introduced": "1.*"}]},
                ],
            }
        ],
    )
    assert index_advisories(path, [row]) == 1
    purls = [
        f"pkg:nuget/fixture@{version}"
        for version in ["1.1.0", "1.2.0", "1.3.0-alpha", "1.3.0", "1.3.1", "2.1.0"]
    ]
    result = compare_snapshot(path, purls)
    assert {pair["purl"] for pair in result["matches"]} == {
        purls[0],
        purls[2],
        purls[3],
        purls[5],
    }
    assert result["coverage_state"] == "partial"
    assert result["unsupported_range_records"] == 1
    unlisted = compare_snapshot(path, ["pkg:nuget/fixture@3.0.0"])
    assert unlisted["matches"] == [] and unlisted["coverage_state"] == "partial"


def test_frozen_depsentry_corpus_replays_without_live_clients():
    fixtures = Path(__file__).with_name("fixtures")
    result = run(
        fixtures / "depsentry-corpus.cdx.json",
        None,
        "unavailable",
        fixture=fixtures / "depsentry-reference.json",
    )
    assert result["components"] == 4
    assert result["shared"] == 46
    assert result["depsentry_only"] == 4
    assert result["jaccard"] == 0.92
    assert result["trivy_findings"] == result["shared"] + result["trivy_only"]
    assert result["depsentry_findings"] == result["shared"] + result["depsentry_only"]


def test_expanded_corpus_offline_replay_retains_asymmetry_and_versions(monkeypatch):
    import p2.phase05.compare_corpus as comparison

    monkeypatch.setattr(
        comparison,
        "capture_reference",
        lambda *args: pytest.fail("offline replay fetched data"),
    )
    fixtures = Path(__file__).with_name("fixtures")
    corpus = fixtures / "depsentry-closure-corpus.cdx.json"
    result = run(
        corpus,
        None,
        "unavailable",
        fixture=fixtures / "depsentry-closure-reference.json",
        details=True,
    )
    assert (
        result["components"],
        result["shared"],
        result["depsentry_only"],
        result["trivy_only"],
    ) == (18, 75, 5, 10)
    assert result["per_release"]["pkg:nuget/Newtonsoft.Json@12.0.1"]["depsentry"] > 0
    assert result["per_release"]["pkg:nuget/Newtonsoft.Json@13.0.3"] == {
        "depsentry": 0,
        "trivy": 0,
    }
    assert json.loads(corpus.read_text(encoding="utf-8"))["dependencies"][1][
        "dependsOn"
    ]
    assert result["per_release"]["pkg:composer/symfony/http-foundation@4.4.0"] == {
        "depsentry": 4,
        "trivy": 6,
    }


def test_comparison_rejects_malformed_manifest_before_network(tmp_path, monkeypatch):
    import p2.phase05.compare_corpus as comparison

    malformed = tmp_path / "malformed.json"
    malformed.write_text(
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":{}}',
        encoding="utf-8",
    )
    monkeypatch.setattr(
        comparison,
        "capture_reference",
        lambda *args: pytest.fail("malformed manifest fetched data"),
    )
    with pytest.raises(ValueError, match="schema"):
        run(malformed, tmp_path, "unavailable")
