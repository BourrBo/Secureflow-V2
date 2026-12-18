"""Audit regressions for metadata-root scope and NuGet version eligibility."""

import hashlib
import json
import sqlite3
from datetime import UTC, datetime

import pytest

from p2.phase01.evidence import import_cyclonedx
from p2.phase05 import routes
from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories

AT = datetime.now(UTC)
PRODUCT = "pkg:nuget/fixture.core@2.1.0"


def record(identifier, versions=(), ranges=(), *, name="fixture.core"):
    return Advisory(
        id=identifier,
        source=f"https://osv.dev/vulnerability/{identifier}",
        modified=AT,
        affected=[
            {
                "package": {"ecosystem": "NuGet", "name": name},
                "versions": list(versions),
                "ranges": list(ranges),
            }
        ],
    )


def component(purl, *, children=()):
    item = {"type": "library", "name": "fixture.core"}
    if purl is not None:
        item["purl"] = purl
    if children:
        item["components"] = list(children)
    return item


def request(monkeypatch, location, spec, metadata, components):
    path = location / "pin.sqlite"
    index_advisories(
        path, [record("AUDIT-ROOT", ["2.1.0"]), record("AUDIT-SECOND", ["2.1.0"])]
    )
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "version": 1,
        "metadata": {"component": metadata},
        "components": components,
    }
    doc = import_cyclonedx(json.dumps(bom).encode())
    monkeypatch.setattr(routes, "require_document", lambda *_: doc)
    monkeypatch.setenv("P2_DEPSENTRY_ENABLED", "true")
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT", str(path))
    monkeypatch.setenv(
        "P2_DEPSENTRY_SNAPSHOT_SHA256", hashlib.sha256(path.read_bytes()).hexdigest()
    )
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_ISSUED_AT", AT.isoformat())
    return routes.compare(1, 2, doc.digest, "owner")


@pytest.mark.parametrize("spec", ["1.5", "1.6"])
@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        (PRODUCT, "affected"),
        ("pkg:nuget/fixture.core@2.2.0", "not_affected_in_snapshot"),
    ],
)
def test_metadata_root_only_is_evaluated(monkeypatch, tmp_path, spec, purl, expected):
    result = request(monkeypatch, tmp_path, spec, component(purl), [])
    assert result["scanned"] == 1
    assert result["match_state"] == expected
    assert len(result["matches"]) == (2 if expected == "affected" else 0)


def test_root_nested_and_duplicate_components_with_distinct_identities(
    monkeypatch, tmp_path
):
    root = component(PRODUCT, children=[component("pkg:nuget/other.core@2.1.0")])
    result = request(monkeypatch, tmp_path, "1.6", root, [component(PRODUCT)])
    assert result["scanned"] == 2
    assert result["packages_missing_from_snapshot"] == 1
    assert [entry["purl"] for entry in result["matches"]] == [PRODUCT, PRODUCT]


@pytest.mark.parametrize(
    "purl",
    [None, "pkg:nuget/fixture.core", "pkg:npm/fixture.core@1", "not-a-package-url"],
)
def test_metadata_root_without_eligible_identity_does_not_guess(
    monkeypatch, tmp_path, purl
):
    result = request(monkeypatch, tmp_path, "1.6", component(purl), [])
    assert result["scanned"] == 0 and result["matches"] == []
    assert result["coverage_state"] == "partial"


@pytest.mark.parametrize(
    "version", ["unversioned", "3.1.*", "2.1.0 prerelease", "2.1.0.0.0"]
)
def test_invalid_nuget_version_is_rejected_in_new_and_legacy_exact_records(
    tmp_path, version
):
    path = tmp_path / "snapshot.sqlite"
    index_advisories(
        path, [record("AUDIT-BAD", [version]), record("AUDIT-GOOD", ["2.1.0"])]
    )
    good = compare_snapshot(path, [PRODUCT])
    assert [row["advisory_id"] for row in good["matches"]] == ["AUDIT-GOOD"]
    assert good["invalid_advisory_version_records"] == 1
    with sqlite3.connect(path) as db:
        db.execute(
            "INSERT INTO advisories VALUES (?,?,?,?)",
            (
                f"pkg:nuget/fixture.core@{version}",
                "AUDIT-LEGACY",
                "https://osv.dev/vulnerability/AUDIT-LEGACY",
                AT.isoformat(),
            ),
        )
    invalid = compare_snapshot(path, [f"pkg:nuget/fixture.core@{version}"])
    assert invalid["matches"] == [] and invalid["match_state"] != "affected"
    assert invalid["unsupported"] or invalid["unsupported_version_inputs"]
    assert invalid["coverage_state"] == "partial"


def test_valid_normalized_exact_and_prerelease_matching(tmp_path):
    path = tmp_path / "snapshot.sqlite"
    index_advisories(
        path,
        [record("AUDIT-A", ["2.01.0.0+metadata"]), record("AUDIT-B", ["3.0.0-BETA.2"])],
    )
    result = compare_snapshot(
        path,
        [
            PRODUCT,
            "pkg:nuget/fixture.core@3.0.0-beta.2+build",
            "pkg:nuget/fixture.core@3.0.0-beta.3",
        ],
    )
    assert [row["advisory_id"] for row in result["matches"]] == ["AUDIT-A", "AUDIT-B"]
    assert result["coverage_state"] == "supported_scope"


def test_exact_and_range_scopes_stay_distinct(tmp_path):
    path = tmp_path / "snapshot.sqlite"
    native = {
        "type": "ECOSYSTEM",
        "events": [
            {"introduced": "2.0.0"},
            {"fixed": "3.0.0"},
            {"introduced": "4.0.0"},
            {"fixed": "4.1.0"},
        ],
    }
    semver = {"type": "SEMVER", "events": [{"introduced": "3.0.0"}, {"fixed": "4.0.0"}]}
    index_advisories(
        path,
        [
            record("AUDIT-RANGE", ranges=[native, semver]),
            record("AUDIT-EXACT", ["5.0.0.1"]),
        ],
    )
    result = compare_snapshot(path, ["pkg:nuget/fixture.core@5.0.0.1"])
    assert result["match_state"] == "affected" and result["coverage_state"] == "partial"
    assert (
        result["unsupported_version_inputs"] == 0
        and result["unsupported_range_version_inputs"] == 1
    )
    for version in ("2.1.0", "4.0.1"):
        result = compare_snapshot(path, [f"pkg:nuget/fixture.core@{version}"])
        assert [row["advisory_id"] for row in result["matches"]] == ["AUDIT-RANGE"]
    for version in ("1.9.0", "4.1.0"):
        result = compare_snapshot(path, [f"pkg:nuget/fixture.core@{version}"])
        assert result["match_state"] == "not_affected_in_snapshot"
