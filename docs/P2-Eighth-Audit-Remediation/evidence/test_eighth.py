"""Independent bounded advisory oracles and synthetic cases for sealed v7."""
import hashlib
import itertools
import json
import os
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from p2.advisory_identity import DEPSENTRY_ECOSYSTEMS, IdentityError, OSV_ECOSYSTEMS
from p2.advisory_identity import advisory_package, component_package
from p2.phase01.evidence import import_cyclonedx
from p2.phase05 import depsentry as dep
from p2.phase05 import routes as dep_route
from p2.phase06 import routes as sig_route
from p2.phase06.osv_advisories import evaluate_malicious_snapshot

AT = datetime(2026, 3, 5, 12, tzinfo=UTC)
PURL = "pkg:npm/eighth-widget"
MAL = "MAL-2099-811"


def selected(result):
    return {(row["purl"], row["advisory_id"]) for row in result["matches"]}


def pkg(name, ecosystem="NuGet", **extra):
    return {"ecosystem": ecosystem, "name": name, **extra}


def selector(name, versions=(), *, ecosystem="NuGet", ranges=(), purl=None):
    return {"package": pkg(name, ecosystem, **({"purl": purl} if purl else {})),
            "versions": list(versions), "ranges": list(ranges)}


def band(left, right, kind="SEMVER"):
    return {"type": kind, "events": [{"introduced": left}, {"fixed": right}]}


def row(identifier, *affected, modified=AT, **extra):
    return dep.Advisory(id=identifier, source=f"https://osv.dev/vulnerability/{identifier}",
                        modified=modified, affected=list(affected), **extra)


def mal(*affected, identifier=MAL, when=AT, **extra):
    return {"id": identifier, "modified": when.isoformat(), "affected": list(affected), **extra}


def approved(monkeypatch, path):
    monkeypatch.setenv("P2_DEPSENTRY_ENABLED", "true")
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT", str(path))
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_ISSUED_AT", datetime.now(UTC).isoformat())


def audited_document(monkeypatch, bom):
    doc = import_cyclonedx(json.dumps(bom).encode())
    monkeypatch.setattr(dep_route, "require_document", lambda *scope: doc)
    monkeypatch.setattr(sig_route, "require_document", lambda *scope: doc)
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    return doc


def component(name, purl=None, version=None, **extra):
    item = {"type": "library", "name": name, **extra}
    if purl is not None:
        item["purl"] = purl
    if version is not None:
        item["version"] = version
    return item


def bom(*components, **extra):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": list(components), **extra}


def sign_feed(monkeypatch, path, prefix, purpose, records, *, issued=None, expires=None):
    issued = issued or datetime.now(UTC) - timedelta(minutes=3)
    expires = expires or issued + timedelta(days=1)
    data = json.dumps({"schema_version": "1.0", "purpose": purpose, "records": records,
                       "issued_at": issued.isoformat(), "expires_at": expires.isoformat()}).encode()
    path.write_bytes(data)
    monkeypatch.setenv(prefix, str(path))
    monkeypatch.setenv(prefix + "_SHA256", hashlib.sha256(data).hexdigest())
    return hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize(("case", "expected"), [
    ({"purl": "pkg:nuget/Company%2ELib@1.0.0", "name": "COMPANY.LIB", "version": "1.0"},
     "pkg:nuget/company.lib@1.0.0"),
    ({"purl": "pkg:npm/%40workspace/tool@2.0.0", "name": "@workspace/tool", "version": "2.0.0"},
     "pkg:npm/%40workspace/tool@2.0.0"),
    ({"purl": "pkg:maven/com.Example/tool@2.0.0", "name": "tool", "group": "com.Example"},
     "pkg:maven/com.Example/tool@2.0.0"),
    ({"purl": "pkg:pypi/Example___Lib@2.0", "name": "example.lib", "version": "2.0.0"},
     "pkg:pypi/example-lib@2.0"),
    ({"purl": "pkg:composer/Firm/Lib@v2.0", "name": "firm/lib", "group": "FIRM", "version": "2.0"},
     "pkg:composer/firm/lib@v2.0"),
    ({"purl": "pkg:gem/tool@2.0"}, "pkg:gem/tool@2.0"),
    ({"purl": "pkg:maven/com.Example/tool@2.0.0", "name": "tool", "group": "com.example"}, "conflicting"),
    ({"purl": "pkg:npm/%40other/tool@2.0.0", "name": "@workspace/tool", "version": "2.0.0"}, "conflicting"),
    ({"purl": "pkg:gem/tool@2.0", "name": "tool", "version": "3.0"}, "conflicting"),
    ({"purl": "pkg:nuget/tool@1.0.0", "name": "decoy", "version": "1.0.0"}, "conflicting"),
    ({"purl": "pkg:npm/tool@2.0.0#source"}, "unsupported"),
    ({"purl": "pkg:maven/com.example/tool@2.0.0?classifier=sources"}, "unsupported"),
    ({"purl": "pkg:npm/%zztool@2.0.0"}, "invalid"),
    ({"name": "tool", "version": "1"}, "missing"),
    ({"purl": "pkg:npm/tool"}, "missing_version"),
])
def test_identity_oracle(case, expected):
    if expected.startswith("pkg:"):
        assert component_package(case, set(OSV_ECOSYSTEMS.values())).to_string() == expected
    else:
        with pytest.raises(IdentityError, match=expected):
            component_package(case, set(OSV_ECOSYSTEMS.values()))


@pytest.mark.parametrize(("declared", "expected"), [
    ("pkg:nuget/CO%2Elib", "accepted"),
    ("pkg:nuget/co.other", "conflicting"),
    ("pkg:gem/co.lib", "conflicting"),
    ("pkg:nuget/co.lib@2.0", "invalid"),
    ("pkg:nuget/co.lib#src", "invalid"),
])
def test_independent_advisory_identity(declared, expected):
    package = pkg("Co.Lib", purl=declared)
    if expected == "accepted":
        assert advisory_package(package, DEPSENTRY_ECOSYSTEMS).to_string() == "pkg:nuget/co.lib"
    else:
        with pytest.raises(IdentityError, match=expected):
            advisory_package(package, DEPSENTRY_ECOSYSTEMS)


@pytest.mark.parametrize("seed", list(range(8800, 8810)))
def test_catalog_identity_and_bound_oracle(seed, tmp_path, monkeypatch):
    rng = random.Random(seed)
    gap_count = rng.randrange(4, 8)
    monkeypatch.setattr(dep, "MAX_NUGET_EXACT_ROWS", 2)
    monkeypatch.setattr(dep, "MAX_CANDIDATE_ROWS", 3)
    values = [
        row("BOUND", selector("aa-overflow", [f"1.0.{i}" for i in range(gap_count)])),
        row("SELECTOR", selector("zz-real", ["1.0.0"], purl="pkg:gem/zz-real")),
        row("REAL", selector("zz-real", ["2.0.0"]), selector("zz-real", ["1.0"], ecosystem="RubyGems")),
    ]
    subjects = ["pkg:nuget/aa-overflow@1.0.0", "pkg:nuget/zz-real@1.0.0",
                "pkg:nuget/zz-real@2.0.0", "pkg:gem/zz-real@1.0", "pkg:nuget/empty@1.0"]
    expected = {("pkg:nuget/aa-overflow@1.0.0", "BOUND"),
                ("pkg:nuget/zz-real@2.0.0", "REAL"), ("pkg:gem/zz-real@1.0", "REAL")}
    for iteration in range(3):
        rng.shuffle(values)
        rng.shuffle(subjects)
        path = tmp_path / f"{iteration}.sqlite"
        dep.index_advisories(path, values)
        data = dep.compare_snapshot(path, subjects)
        assert selected(data) == expected
        assert data["match_state"] == "affected" and data["coverage_state"] == "partial"
        assert data["advisory_identity_gaps"].get("identity_conflicting")


@pytest.mark.parametrize("seed", list(range(8820, 8830)))
def test_revision_policy_oracle(seed):
    rng = random.Random(seed)
    n = rng.randint(2, 7)
    target = f"{PURL}@{n}.0.0"
    unrelated = "pkg:npm/eighth-separate@1.0.0"
    releases = [f"{n}.0.0", f"{n+1}.0.0"]
    older = mal(selector("eighth-widget", releases, ecosystem="npm"))
    equal = mal(*(selector("eighth-widget", [v], ecosystem="npm") for v in reversed(releases)))
    sibling = mal(selector("eighth-separate", ["1.0.0"], ecosystem="npm"), identifier="MAL-2099-812")
    bad = {"id": MAL, "modified": (AT+timedelta(minutes=2)).isoformat(), "affected":{"invalid":True}}
    withdrawn = mal(when=AT+timedelta(minutes=1), withdrawn=(AT+timedelta(minutes=1)).isoformat())
    inputs = {target, f"{PURL}@latest", unrelated}
    for ending, expected in (([], {target, unrelated}), ([withdrawn], {unrelated})):
        values = [older, equal, sibling, bad, *ending]
        for _ in range(3):
            rng.shuffle(values)
            signals, scope = evaluate_malicious_snapshot(values, inputs, issued_at=AT+timedelta(minutes=3))
            assert {signal.product for signal in signals} == expected
            assert scope["state"] == "partial" and scope["malformed_records"] == 1
            assert scope["unsupported_inventory_versions"] == 1
            if target in expected:
                assert next(signal for signal in signals if signal.product==target).observed_at == AT


def test_compatible_exact_partitions_and_real_conflict(tmp_path):
    one = row("SAME", selector("one", ["1.0.0", "2.0.0"]))
    twin = row("SAME", selector("one", ["2.0.0"]), selector("one", ["1.0.0"]))
    other = row("OTHER", selector("other", ["3.0.0"]))
    result = []
    for stage, order in enumerate(itertools.permutations((one,twin,other))):
        path = tmp_path / f"{stage}.sqlite"
        dep.index_advisories(path, list(order))
        result.append(hashlib.sha256(path.read_bytes()).hexdigest())
    assert len(set(result)) == 1
    different = row("SAME", selector("one", ["8.0.0"]))
    rejected = tmp_path / "rejected.sqlite"
    with pytest.raises(ValueError, match="Conflicting revisions"):
        dep.index_advisories(rejected,[one,different,other])
    assert not rejected.exists()
    assert hashlib.sha256((tmp_path/"0.sqlite").read_bytes()).hexdigest()==result[0]


def test_interrupted_write_leaves_approved_snapshot(monkeypatch, tmp_path):
    current=tmp_path/"current.sqlite"
    record=row("ONLY",selector("one", ["1.0.0"]))
    dep.index_advisories(current,[record])
    before=current.read_bytes()
    replacement=tmp_path/"new.sqlite"
    def interrupted(src,dst):
        assert src.is_file() and dst==replacement
        raise OSError("synthetic publication fault")
    monkeypatch.setattr(dep.os,"link",interrupted)
    with pytest.raises(OSError,match="synthetic publication fault"):
        dep.index_advisories(replacement,[record])
    assert current.read_bytes()==before and not replacement.exists()


@pytest.mark.parametrize("failure", ["missing_file","digest","expired","malformed","purpose","timeout"])
def test_unavailable_licence_does_not_erase_current_mal(failure, monkeypatch, tmp_path):
    subject=f"{PURL}@1.0.0"
    doc=audited_document(monkeypatch,bom(component("eighth-widget", subject, "1.0.0")))
    current=datetime.now(UTC)-timedelta(minutes=4)
    mal_pin=sign_feed(monkeypatch,tmp_path/"mal.json","P2_OSV_MALICIOUS_SNAPSHOT","osv_malicious",
             [mal(selector("eighth-widget",["1.0.0"],ecosystem="npm"),when=current)])
    prefix="P2_LICENSE_POLICY"
    path=tmp_path/"licence.json"
    if failure=="expired":
        sign_feed(monkeypatch,path,prefix,"license_policy",[],issued=current-timedelta(days=3),expires=current-timedelta(days=1))
    elif failure=="missing_file":
        monkeypatch.setenv(prefix,str(path))
        monkeypatch.setenv(prefix+"_SHA256","0"*64)
    elif failure=="digest":
        sign_feed(monkeypatch,path,prefix,"license_policy",[])
        monkeypatch.setenv(prefix+"_SHA256","f"*64)
    elif failure=="purpose":
        sign_feed(monkeypatch,path,prefix,"curated_signals",[])
    elif failure=="malformed":
        path.write_text("{",encoding="utf8")
        monkeypatch.setenv(prefix,str(path))
        monkeypatch.setenv(prefix+"_SHA256",hashlib.sha256(path.read_bytes()).hexdigest())
    else:
        before=sig_route.verified_feed
        def read(name,purpose,*,max_age):
            if name==prefix:
                raise TimeoutError("synthetic read timeout")
            return before(name,purpose,max_age=max_age)
        monkeypatch.setattr(sig_route,"verified_feed",read)
    observed=sig_route.signals(1,2,doc.digest,"synthetic-subject")
    assert observed["source_coverage"]["approved_spdx_policy"]=="unavailable"
    assert observed["coverage_state"]=="partial"
    assert [(x["product"],x["snapshot_sha256"]) for x in observed["signals"]]==[(subject,mal_pin)]


def test_all_required_feeds_unavailable(monkeypatch):
    doc=audited_document(monkeypatch,bom(component("eighth-widget",f"{PURL}@1.0.0")))
    monkeypatch.setenv("P2_OSV_MALICIOUS_SNAPSHOT_SHA256","0"*64)
    with pytest.raises(HTTPException) as exc:
        sig_route.signals(1,2,doc.digest,"synthetic-subject")
    assert exc.value.status_code==503


def test_authorized_route_preserves_nested_sibling_and_unknown_version(monkeypatch,tmp_path):
    doc=audited_document(monkeypatch,bom(
        component("eighth-widget",f"{PURL}@latest","latest"),
        metadata={"component":component("eighth-widget",f"{PURL}@1.2.0","1.2.0",
             components=[component("other",f"{PURL}@1.3.0","1.3.0")])}))
    now=datetime.now(UTC)-timedelta(minutes=4)
    sign_feed(monkeypatch,tmp_path/"mal.json","P2_OSV_MALICIOUS_SNAPSHOT","osv_malicious",
              [mal(selector("eighth-widget",ecosystem="npm",ranges=[band("1.0.0","2.0.0")]),when=now)])
    data=sig_route.signals(1,2,doc.digest,"synthetic-subject")
    assert [row["product"] for row in data["signals"]]==[f"{PURL}@1.2.0"]
    assert data["inventory_coverage_gaps"]=={"conflicting":1}
    assert data["osv_malicious_coverage"]["uncomparable_range_inputs"]==1


def test_depsentry_tied_range_union_representation(tmp_path):
    grouped=row("UNION",selector("range-widget",ranges=[band("1.0.0","4.0.0")]))
    divided=row("UNION",selector("range-widget",ranges=[
        band("1.0.0","2.0.0"),band("2.0.0","4.0.0")]))
    unrelated=row("SIBLING",selector("other-widget",["2.0.0"]))
    expected={(f"pkg:nuget/range-widget@{n}.0.0","UNION") for n in range(1,4)}
    expected.add(("pkg:nuget/other-widget@2.0.0","SIBLING"))
    queries=[f"pkg:nuget/range-widget@{n}.0.0" for n in range(5)]+["pkg:nuget/other-widget@2.0.0"]
    for pos, order in enumerate(itertools.permutations((grouped,divided,unrelated))):
        path=tmp_path/f"{pos}.sqlite"
        dep.index_advisories(path,list(order))
        assert selected(dep.compare_snapshot(path, queries))==expected


def test_depsentry_submicrosecond_revision_ordering(tmp_path):
    early=row("PRECISE",selector("clock-widget",["1.0.0"]),modified="2026-03-05T12:00:00.1234561Z")
    late=row("PRECISE",selector("clock-widget",["2.0.0"]),modified="2026-03-05T12:00:00.1234562Z")
    for pos, order in enumerate(((early,late),(late,early))):
        path=tmp_path/f"{pos}.sqlite"
        dep.index_advisories(path,list(order))
        assert selected(dep.compare_snapshot(path,["pkg:nuget/clock-widget@1.0.0","pkg:nuget/clock-widget@2.0.0"]))=={
            ("pkg:nuget/clock-widget@2.0.0","PRECISE")}


@pytest.mark.parametrize("spelling", ["Legacy.Widget","legacy.widget"])
def test_legacy_approved_nuget_request_is_case_independent(spelling, monkeypatch):
    path=Path(os.environ["EIGHTH_LEGACY_SNAPSHOT"])
    doc=audited_document(monkeypatch,bom(component(spelling,f"pkg:nuget/{spelling}@1.2.0","1.2.0")))
    approved(monkeypatch,path)
    observed=dep_route.compare(1,2,doc.digest,"synthetic-subject")
    assert {match["advisory_id"] for match in observed["matches"]}=={"LEGACY-RANGE","LEGACY-EXACT"}
    assert observed["coverage_state"]=="supported_scope"


def test_mal_exact_nuget_versions_follow_registry_normalization(monkeypatch,tmp_path):
    target="pkg:nuget/eighth-widget@1.2.3"
    sibling="pkg:nuget/sibling-widget@2.0.0"
    doc=audited_document(monkeypatch,bom(component("eighth-widget",target,"1.2.3"),component("sibling-widget",sibling,"2.0.0")))
    now=datetime.now(UTC)-timedelta(minutes=5)
    sign_feed(monkeypatch,tmp_path/"mal.json","P2_OSV_MALICIOUS_SNAPSHOT","osv_malicious",
              [mal(selector("eighth-widget",["1.2.3.0"]),selector("sibling-widget",["2.0.0"]),when=now)])
    observed=sig_route.signals(1,2,doc.digest,"synthetic-subject")
    assert {signal["product"] for signal in observed["signals"]}=={target,sibling}

