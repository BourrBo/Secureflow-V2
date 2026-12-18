import pytest

from p2.phase05.depsentry import Advisory, agreement, compare_snapshot, index_advisories


def test_invalid_advisory_does_not_publish_a_snapshot(tmp_path):
    path = tmp_path / "advisories.sqlite"
    advisory = Advisory(
        id="CVE-2099-0003",
        source="https://osv.dev/vulnerability/other",
        modified="2026-12-03T00:00:00Z",
        affected=[],
    )
    with pytest.raises(ValueError, match="indexed record"):
        index_advisories(path, [advisory])
    assert not path.exists()


def test_all_four_ecosystems_compare_exact_versions_and_keep_trivy_default(tmp_path):
    path = tmp_path / "advisories.sqlite"
    packages = [
        ("Maven", "org.example:demo", "pkg:maven/org.example/demo@1.0.0"),
        ("NuGet", "Fixture.Demo", "pkg:nuget/Fixture.Demo@1.0.0"),
        ("RubyGems", "fixture-demo", "pkg:gem/fixture-demo@1.0.0"),
        ("Packagist", "fixture/demo", "pkg:composer/fixture/demo@1.0.0"),
    ]
    advisory = Advisory(
        id="CVE-2099-0003",
        source="https://osv.dev/vulnerability/CVE-2099-0003",
        modified="2026-12-03T00:00:00Z",
        affected=[
            {"package": {"ecosystem": ecosystem, "name": name}, "versions": ["1.0.0"]}
            for ecosystem, name, _ in packages
        ],
    )
    assert index_advisories(path, [advisory]) == 0
    result = compare_snapshot(
        path, [purl for _, _, purl in packages] + ["pkg:npm/unrelated@1"]
    )
    assert result["scanned"] == 4 and result["unsupported"] == 1
    assert len(result["matches"]) == 4
    depsentry = {(match["purl"], match["advisory_id"]) for match in result["matches"]}
    recorded_trivy = {
        ("pkg:maven/org.example/demo@1.0.0", advisory.id),
        ("pkg:gem/other@2", "CVE-2099-0004"),
    }
    assert agreement(depsentry, recorded_trivy) == {
        "shared": 1,
        "depsentry_only": 3,
        "trivy_only": 1,
        "jaccard": 0.2,
    }
    assert not compare_snapshot(path, ["pkg:composer/fixture/demo@1.0.1"])["matches"]
