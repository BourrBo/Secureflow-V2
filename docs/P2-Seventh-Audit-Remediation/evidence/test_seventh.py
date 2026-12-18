"""Audit-only inert advisory data and independent reference models."""
import hashlib
import itertools
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from p2.phase05 import depsentry as de
from p2.phase05 import routes as deps_route
from p2.phase06 import routes as signal_route
from p2.phase06.osv_advisories import evaluate_malicious_snapshot

TIME = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=5)
PRODUCT = "pkg:npm/seventh-example@1.0.0"
ADVISORY = "MAL-2026-9100"


def package(name, registry="NuGet", **kw):
    return {"name": name, "ecosystem": registry, **kw}


def dep_record(identifier, *affected, minute=0):
    return de.Advisory(
        id=identifier, modified=TIME + timedelta(minutes=minute),
        source=f"https://osv.dev/vulnerability/{identifier}", affected=list(affected),
    )


def release(name, versions, registry="NuGet", **identity):
    return {"package": package(name, registry, **identity), "versions": versions}


def pairs(result):
    return {(match["purl"], match["advisory_id"]) for match in result["matches"]}


def mal(revision=0, *, identifier=ADVISORY, affected=None, **extra):
    result = {"id": identifier, "modified": (TIME + timedelta(seconds=revision)).isoformat()}
    result["affected"] = [release("seventh-example", ["1.0.0"], "npm")] if affected is None else affected
    return result | extra


@pytest.mark.parametrize("seed", range(7400, 7424))
def test_catalog_small_reference(tmp_path, monkeypatch, seed):
    rng = random.Random(seed)
    monkeypatch.setattr(de, "MAX_NUGET_EXACT_ROWS", 4)
    monkeypatch.setattr(de, "MAX_CANDIDATE_ROWS", 9)
    records, inventory, model = [], [], {}
    for key in ("alpha", "bravo", "charlie", "delta"):
        rows = rng.randrange(1, 8)
        model[key] = rows
        records.append(dep_record("FIXTURE-" + key, release(key, [f"1.0.{i}" for i in range(rows)])))
        inventory.append(f"pkg:nuget/{key}@1.0.{rng.randrange(0, rows + 1)}")
    # Same name in another ecosystem and exact positives require no NuGet allowance.
    records.append(dep_record("FIXTURE-GEM", release("bravo", ["1.0.0"], "RubyGems")))
    inventory.extend(["pkg:gem/bravo@1.0.0", inventory[0]])
    budget, expected_cut, global_drop = 9, {}, False
    expected = {("pkg:gem/bravo@1.0.0", "FIXTURE-GEM")}
    for purl in sorted(set(inventory)):
        if not purl.startswith("pkg:nuget"):
            continue
        key, tail = purl.rsplit("/", 1)[1].split("@")
        n = model[key]
        take = min(budget, 4, n)
        if take < n:
            expected_cut["pkg:nuget/" + key] = ["exact"]
            global_drop |= budget < min(4, n)
        budget -= take
        # Literal membership is independent of the legacy normalization scan.
        if int(tail.split(".")[-1]) < n:
            expected.add((purl, "FIXTURE-" + key))
    test_db = tmp_path / "catalog.sqlite"
    rng.shuffle(records)
    de.index_advisories(test_db, records)
    for mutation in (list(inventory), list(reversed(inventory)), rng.sample(inventory, len(inventory))):
        observed = de.compare_snapshot(test_db, mutation)
        assert pairs(observed) == expected
        assert observed["coverage_state"] == ("partial" if expected_cut else "supported_scope")
        assert observed["coverage_limits"]["incomplete_catalogs"] == expected_cut
        assert observed["coverage_limits"]["candidate_budget_exhausted"] == global_drop


@pytest.mark.parametrize("catalog_size", [4999, 5000, 5001])
def test_real_catalog_boundary_api(tmp_path, monkeypatch, catalog_size):
    path = tmp_path / "reviewed.sqlite"
    de.index_advisories(path, [
        dep_record("FIXTURE-A", release("aaa", ["1.0.0"])),
        dep_record("FIXTURE-CATALOG", release("middle", [f"1.0.{x}" for x in range(catalog_size)])),
        dep_record("FIXTURE-Z", release("zzz", ["2.0.0"])),
    ])
    a, z = "pkg:nuget/aaa@1.0.0", "pkg:nuget/zzz@2.0.0"
    # Optional digest and isolation are tested independently by the combined route suite.
    document = SimpleNamespace(bom={"metadata": {"component": {
        "purl": a, "components": [{"purl": "pkg:nuget/middle@9.0.0"}, {"purl": z}, {"purl": a}]}},
        "components": [{"purl": "pkg:nuget/uncovered@bogus"}]})
    monkeypatch.setattr(deps_route, "require_document", lambda *_: document)
    monkeypatch.setenv("P2_DEPSENTRY_ENABLED", "true")
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT", str(path))
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_ISSUED_AT", TIME.isoformat())
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())
    observed = deps_route.compare(1, 1, "0" * 64, "synthetic-owner")
    assert pairs(observed) == {(a, "FIXTURE-A"), (z, "FIXTURE-Z")}
    assert observed["coverage_state"] == "partial"
    assert observed["coverage_limits"]["incomplete_catalogs"] == (
        {"pkg:nuget/middle": ["exact"]} if catalog_size > 5000 else {}
    )
    assert observed["unsupported_version_inputs"] == 1
    assert observed["packages_missing_from_snapshot"] == 1


@pytest.mark.parametrize("seed", range(7500, 7524))
def test_osv_revision_reference(seed):
    rng = random.Random(seed)
    history = [(second, rng.choice(("active", "withdrawn", "malformed", "metadata")))
               for second in range(6)]
    mapping = {
        "active": lambda t: mal(t),
        "withdrawn": lambda t: mal(t, affected=[], withdrawn=(TIME + timedelta(seconds=t)).isoformat()),
        "malformed": lambda t: mal(t, withdrawn=None),
        "metadata": lambda t: mal(t, affected=[{}]),
    }
    rows = [mapping[kind](second) for second, kind in history]
    issued = TIME + timedelta(seconds=3)
    good = [entry for entry in history if entry[0] <= 3 and entry[1] in ("active", "withdrawn")]
    expected = max(good) if good else None
    for permutation in (rows, list(reversed(rows)), rng.sample(rows, len(rows))):
        observed, coverage = evaluate_malicious_snapshot(permutation, {PRODUCT}, issued_at=issued)
        assert [(result.product, result.observed_at) for result in observed] == (
            [(PRODUCT, TIME + timedelta(seconds=expected[0]))]
            if expected and expected[1] == "active" else []
        )
        assert coverage["future_revisions"] == 2 and coverage["state"] == "partial"


@pytest.mark.parametrize("bad", [
    {"withdrawn":None}, {"withdrawn":" "}, {"modified":False},
    {"modified":123}, {"affected":{}}, {"affected":[{"package":{}}]},
    {"affected":[{"package": package("seventh-example","npm"), "versions":[True]}]},
    {"affected":[{"package": package("seventh-example","npm"), "ranges":[{"type":"SEMVER","events":[{"fixed":"1.0.0"}]}]}]},
])
def test_osv_bad_later_preserves_unrelated_and_controlling_withdrawal(bad):
    valid_withdrawal = mal(2, affected=[], withdrawn=(TIME + timedelta(seconds=2)).isoformat())
    other = mal(1, identifier="MAL-2026-9101")
    for order in itertools.permutations([valid_withdrawal, mal(3) | bad, other]):
        result, coverage = evaluate_malicious_snapshot(list(order), {PRODUCT}, issued_at=TIME+timedelta(minutes=1))
        assert [row.source_url.rsplit("/",1)[1] for row in result] == ["MAL-2026-9101"]
        assert coverage["state"] == "partial"


def pin(monkeypatch, tmp_path, variable, purpose, records, issued=TIME, expires=None):
    document = {"schema_version":"1.0","purpose":purpose,"issued_at":issued.isoformat(),
                "expires_at":(expires or issued+timedelta(hours=1)).isoformat(),"records":records}
    path = tmp_path / f"{purpose}.json"
    path.write_text(json.dumps(document))
    monkeypatch.setenv(variable, str(path))
    monkeypatch.setenv(f"{variable}_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())


def signal_scope(monkeypatch, product=PRODUCT):
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    monkeypatch.setattr(signal_route, "require_document", lambda *_: SimpleNamespace(
        bom={"components":[{"purl":product}]}))


@pytest.mark.parametrize("guard", ["digest","expired","future"])
def test_approved_mal_feed_guards(tmp_path, monkeypatch, guard):
    signal_scope(monkeypatch)
    when = TIME if guard != "future" else TIME + timedelta(hours=2)
    expires = None if guard != "expired" else TIME + timedelta(seconds=1)
    pin(monkeypatch, tmp_path, "P2_OSV_MALICIOUS_SNAPSHOT", "osv_malicious", [mal()], when, expires)
    if guard == "digest":
        monkeypatch.setenv("P2_OSV_MALICIOUS_SNAPSHOT_SHA256", "f"*64)
    with pytest.raises(HTTPException) as exc:
        signal_route.signals(1,1,"0"*64,"synthetic-owner")
    assert exc.value.status_code==503 and "unavailable" in str(exc.value.detail)


def test_depsentry_requires_agreeing_optional_package_identity(tmp_path):
    path = tmp_path / "reviewed.sqlite"
    de.index_advisories(path, [
        dep_record("SEVENTH-CONFLICT", release("identity-one", ["1.0.0"], purl="pkg:nuget/identity-two")),
        dep_record("SEVENTH-GOOD", release("identity-one", ["2.0.0"], purl="pkg:nuget/identity-one")),
    ])
    observed = de.compare_snapshot(path, ["pkg:nuget/identity-one@1.0.0", "pkg:nuget/identity-one@2.0.0"])
    assert pairs(observed) == {("pkg:nuget/identity-one@2.0.0", "SEVENTH-GOOD")}
    assert observed["coverage_state"] == "partial"


def test_depsentry_equivalent_revision_versions_permutations(tmp_path):
    rows = [
        dep_record("SEVENTH-DUP", release("example", ["1.0.0","2.0.0"])),
        dep_record("SEVENTH-DUP", release("example", ["2.0.0","1.0.0"])),
        dep_record("SEVENTH-OTHER", release("independent", ["1.0.0"])),
    ]
    for ix, ordered in enumerate(itertools.permutations(rows)):
        path = tmp_path / f"case-{ix}.sqlite"
        de.index_advisories(path, list(ordered))
        observed = de.compare_snapshot(path, ["pkg:nuget/example@2.0.0", "pkg:nuget/independent@1.0.0"])
        assert len(observed["matches"]) == 2


def test_osv_uncomparable_inventory_is_visible_in_api(tmp_path, monkeypatch):
    signal_scope(monkeypatch, "pkg:npm/seventh-example@latest")
    row = mal(affected=[{"package": package("seventh-example","npm"),
                        "ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"}]}]}])
    pin(monkeypatch,tmp_path,"P2_OSV_MALICIOUS_SNAPSHOT","osv_malicious",[row])
    result = signal_route.signals(1,1,"0"*64,"synthetic-owner")
    assert not result["signals"]
    assert result["osv_malicious_coverage"]["state"] == "partial"


def test_osv_equivalent_partitioned_selector_tie():
    a = mal(affected=[release("seventh-example", ["1.0.0","2.0.0"], "npm")])
    b = mal(affected=[release("seventh-example", ["1.0.0"], "npm"),
                      release("seventh-example", ["2.0.0"], "npm")])
    for rows in ([a,b],[b,a]):
        signals, coverage = evaluate_malicious_snapshot(rows,{PRODUCT},issued_at=TIME)
        assert len(signals) == 1 and coverage["conflicting_revisions"] == 0


def test_signal_snapshot_failure_isolated_from_other_approved_source(tmp_path, monkeypatch):
    signal_scope(monkeypatch)
    pin(monkeypatch,tmp_path,"P2_OSV_MALICIOUS_SNAPSHOT","osv_malicious",[mal()])
    pin(monkeypatch,tmp_path,"P2_LICENSE_POLICY","license_policy",[])
    monkeypatch.setenv("P2_LICENSE_POLICY_SHA256", "f"*64)
    result = signal_route.signals(1,1,"0"*64,"synthetic-owner")
    assert [item["kind"] for item in result["signals"]] == ["malicious_package"]

