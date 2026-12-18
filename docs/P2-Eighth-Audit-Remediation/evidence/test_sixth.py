"""Audit-only inert CycloneDX, advisory and review metadata cases."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import itertools
import json

import pytest
from fastapi import HTTPException

from p2.phase01.evidence import import_cyclonedx
from p2.phase05 import routes
from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories
from p2.phase03.paths import dependency_paths
from p2.phase06.sources import evaluate_malicious_snapshot
from test_independent_metadata import AT, DIGEST, OWNER, PROJECT, SCAN, edge, graph, mal, receipt


def component(name, version=None, *, purl=True, children=()):
    row = {"type": "library", "name": name}
    if version:
        row["version"] = version
    if purl:
        row["purl"] = f"pkg:nuget/{name}" + (f"@{version}" if version else "")
    if children:
        row["components"] = list(children)
    return row


def advisory(name, versions, *, ident="AUDIT-SIXTH", ranges=None):
    affected = {"package": {"ecosystem": "NuGet", "name": name}, "versions": versions}
    if ranges is not None:
        affected["ranges"] = ranges
    return Advisory(
        id=ident, source=f"https://osv.dev/vulnerability/{ident}", modified=AT,
        affected=[affected],
    )


def compare_route(tmp_path, monkeypatch, root, children, records):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": root}, "components": children}
    doc = import_cyclonedx(json.dumps(bom).encode())
    db = tmp_path / "approved.sqlite"
    index_advisories(db, records)
    for var, val in {
        "P2_DEPSENTRY_ENABLED": "true", "P2_DEPSENTRY_SNAPSHOT": str(db),
        "P2_DEPSENTRY_SNAPSHOT_SHA256": sha256(db.read_bytes()).hexdigest(),
        "P2_DEPSENTRY_SNAPSHOT_ISSUED_AT": AT.isoformat(),
    }.items():
        monkeypatch.setenv(var, val)
    monkeypatch.setattr(routes, "require_document", lambda *_: doc)
    return routes.compare(PROJECT, SCAN, doc.digest, OWNER)


@pytest.mark.parametrize("kind,scanned,ids,coverage", [
    ("root-and-nested", 2, {"ROOT", "LEAF"}, "supported_scope"),
    ("duplicated-at-depth", 2, {"ROOT", "LEAF"}, "supported_scope"),
    ("root-unaffected", 1, set(), "supported_scope"),
    ("unsupported-ecosystem", 0, set(), "partial"),
    ("missing-version", 0, set(), "partial"),
    ("missing-identity", 0, set(), "partial"),
    ("application-without-purl", 0, set(), "partial"),
    ("conflicting-versions-retained", 2, {"ROOT"}, "supported_scope"),
    ("two-root-advisories", 1, {"ROOT", "ROOT-SECOND"}, "supported_scope"),
    ("nested-16", 1, {"ROOT"}, "supported_scope"),
])
def test_sbom_inventory(tmp_path, monkeypatch, kind, scanned, ids, coverage):
    root = component("root.example", "2.1.0")
    leaf = component("leaf.example", "3.0.0")
    rows = {"ROOT": advisory("root.example", ["2.1.0"], ident="ROOT"),
            "LEAF": advisory("leaf.example", ["3.0.0"], ident="LEAF")}
    top = []
    if kind == "root-and-nested":
        root["components"] = [leaf]
    elif kind == "duplicated-at-depth":
        root["components"] = [leaf]
        top = [component("root.example", "2.1.0", children=[leaf])]
    elif kind == "root-unaffected":
        root = component("root.example", "2.2.0")
    elif kind == "unsupported-ecosystem":
        root["purl"] = "pkg:generic/root.example@2.1.0"
    elif kind == "missing-version":
        root = component("root.example")
    elif kind == "missing-identity":
        root.pop("purl")
    elif kind == "application-without-purl":
        root = {"type": "application", "name": "root.example", "version": "2.1.0"}
    elif kind == "conflicting-versions-retained":
        top = [component("root.example", "2.2.0")]
    elif kind == "two-root-advisories":
        rows["ROOT-SECOND"] = advisory("root.example", ["2.1.0"], ident="ROOT-SECOND")
    elif kind == "nested-16":
        for i in range(16):
            root = {"type": "application", "name": f"wrapper-{i}", "components": [root]}
    result = compare_route(tmp_path, monkeypatch, root, top, list(rows.values()))
    assert result["scanned"] == scanned
    assert {row["advisory_id"] for row in result["matches"]} == ids
    assert result["coverage_state"] == coverage
    assert all("finding_id" not in row for row in result["matches"])


def test_sbom_schema_rejects_malformed_purl(tmp_path, monkeypatch):
    bad = component("root.example", "1.0.0")
    bad["purl"] = "not a Package URL"
    try:
        outcome = compare_route(tmp_path, monkeypatch, bad, [], [])
    except ValueError:
        return
    assert outcome["matches"] == [] and outcome["unsupported"] == 1


def test_sbom_beyond_json_nesting_budget():
    raw = (b'{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":'
           + b'[' * 1100 + b']' * 1100 + b'}')
    with pytest.raises(ValueError, match="not valid JSON|does not satisfy the CycloneDX schema"):
        import_cyclonedx(raw)


@pytest.mark.parametrize("stored,installed,affected", [
    ("1.2.0.0", "01.002.00", True),
    ("2.1.0+publisher", "2.1.0+builder", True),
    ("3.1.0-RC.2", "3.1.0-rc.2", True),
    ("3.1.0-RC.2", "3.1.0-rc.3", False),
    ("3.1.0.1", "3.1.0", False),
    ("4.0.0", "nightly", False),
    ("1.2.3.4.5", "1.2.3.4.5", False),
])
def test_nuget_exact_matrix(tmp_path, stored, installed, affected):
    db = tmp_path / "candidate.sqlite"
    index_advisories(db, [advisory("package.example", [stored])])
    result = compare_snapshot(db, [f"pkg:nuget/package.example@{installed}"])
    assert bool(result["matches"]) is affected, result
    if installed in {"nightly", "1.2.3.4.5"}:
        assert result["unsupported_version_inputs"] == 1
        assert result["match_state"] == "incomplete"


def test_nuget_valid_exact_with_incomplete_advisory_metadata(tmp_path):
    db = tmp_path / "candidate.sqlite"
    index_advisories(db, [
        advisory("package.example", [None, "2.1.0.7", {}, "bad-version"], ident="MIXED",
                 ranges=[{"type":"GIT","events":[{"introduced":"0"}]}]),
        advisory("package.example", "not-an-array", ident="MALFORMED"),
    ])
    result = compare_snapshot(db, ["pkg:nuget/package.example@2.1.0.7"])
    assert [r["advisory_id"] for r in result["matches"]] == ["MIXED"]
    assert result["coverage_state"] == "partial" and result["match_state"] == "affected"
    assert result["invalid_advisory_version_records"] >= 3


@pytest.mark.parametrize("version,wanted", [("1.3.0",True),("2.2.0",False),("3.2.0",True),("3.4.0",False)])
def test_nuget_disjoint_native_intervals(tmp_path, version, wanted):
    db = tmp_path / "candidate.sqlite"
    index_advisories(db, [advisory("interval.example", [], ranges=[
        {"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"2.0.0"}]},
        {"type":"ECOSYSTEM","events":[{"introduced":"3.0.0"},{"fixed":"3.4.0"}]},
    ])])
    result = compare_snapshot(db, [f"pkg:nuget/interval.example@{version}"])
    assert bool(result["matches"]) is wanted


def test_nuget_one_catalog_cap_preserves_other_positive(tmp_path):
    db = tmp_path / "candidate.sqlite"
    index_advisories(db, [
        advisory("aaa.unrelated", [f"1.0.{i}" for i in range(5001)], ident="UNRELATED"),
        advisory("zzz.affected", ["8.1.0"], ident="SIBLING"),
    ])
    second = "pkg:nuget/zzz.affected@8.1.0"
    assert compare_snapshot(db, [second])["match_state"] == "affected"
    combined = compare_snapshot(db, ["pkg:nuget/aaa.unrelated@2.0.0", second])
    assert combined["coverage_state"] == "partial"
    assert [r["advisory_id"] for r in combined["matches"]] == ["SIBLING"], combined


def diamond():
    return [
        edge("ab", "root", "b"), edge("ac", "root", "c"),
        edge("bd", "b", "d"), edge("cd", "c", "d"),
        edge("de", "d", "e"),
    ]


@pytest.mark.parametrize("mode,wanted", [
    ("alternate","validated"), ("both","validated"), ("wrong-order","backed"),
    ("wrong-owner","backed"), ("wrong-project","backed"), ("wrong-scan","backed"),
    ("no-auth-reference","backed"), ("expired","backed"), ("newer-edge","backed"),
    ("snapshot-partial","backed"), ("contradicted","backed"), ("deleted-edge","backed"),
    ("evidence-digest-mismatch","backed"), ("near-depth-limit","validated"),
])
def test_graph_exact_scope_and_variants(mode,wanted):
    edges = diamond()
    snapshot = graph(edges)
    depth = 3
    checks = (receipt(("ac","cd")),)
    if mode == "both":
        checks = (receipt(("ac","cd")), receipt(("ab","bd")))
    elif mode == "wrong-order":
        checks = (receipt(("cd","ac")),)
    elif mode == "wrong-owner":
        checks = (receipt(("ac","cd"), owner="incorrect-owner"),)
    elif mode == "wrong-project":
        checks = (replace(checks[0], project_id=PROJECT+1),)
    elif mode == "wrong-scan":
        checks = (replace(checks[0], scan_id=SCAN+1),)
    elif mode == "no-auth-reference":
        checks = (replace(checks[0], authorization_ref=" "),)
    elif mode == "expired":
        checks = (receipt(("ac","cd"), observed_at=AT-timedelta(days=1)),)
    elif mode == "newer-edge":
        edges[3] = edges[3].model_copy(update={"observed_at": AT+timedelta(minutes=2)})
        snapshot = graph(edges)
    elif mode == "snapshot-partial":
        snapshot = snapshot.model_copy(update={"partial":True})
    elif mode == "contradicted":
        checks += (receipt(("ac","cd"), outcome="contradicted"),)
    elif mode == "deleted-edge":
        snapshot = graph([e for e in edges if e.edge_id!="cd"])
    elif mode == "evidence-digest-mismatch":
        edges[3] = edges[3].model_copy(update={"evidence_ref":"sbom:"+"b"*64+"#cd"})
        snapshot = graph(edges)
    elif mode == "near-depth-limit":
        checks = (receipt(("ac","cd","de")),)
    result, _ = dependency_paths(snapshot,"root",depth,10,receipts=checks,evidence_digest=DIGEST)
    assert (result, _) == dependency_paths(snapshot.model_copy(update={"edges":tuple(reversed(snapshot.edges))}),
                                         "root",depth,10,receipts=checks[::-1],evidence_digest=DIGEST)
    item = next(row for row in result if row["asset_ids"][-1] == ("e" if mode=="near-depth-limit" else "d"))
    assert item["evidence_level"] == (
        "Validated in Authorised Test Environment" if wanted == "validated" else "Evidence-backed Path"
    )
    if mode == "both":
        assert item["edge_ids"] == ("ab","bd")


def test_graph_cycle_duplicate_shortcut_and_limited_output():
    edges = diamond()
    edges.extend([edges[0],edge("cycle","d","root"),edge("shortcut","root","d",parsed=False)])
    result, limited = dependency_paths(graph(edges),"root",3,1,receipts=(receipt(("shortcut",)),),evidence_digest=DIGEST)
    assert len(result)==1 and limited
    result, _ = dependency_paths(graph(edges),"root",3,10,receipts=(receipt(("shortcut",)),),evidence_digest=DIGEST)
    item = next(row for row in result if row["asset_ids"][-1]=="d")
    assert item["evidence_level"] == "Evidence-backed Path"
    assert all(len(row["asset_ids"])==len(set(row["asset_ids"])) for row in result)
    with pytest.raises(ValueError):
        dependency_paths(graph(edges),"root",99,10)


PRODUCT = "pkg:npm/audit-fixture-dependency@1.1.0"
SNAPSHOT = AT + timedelta(minutes=1)
MODIFIED = (AT + timedelta(seconds=20)).isoformat()
WITHDRAWN = (AT + timedelta(seconds=10)).isoformat().replace("+00:00", "Z")


@pytest.mark.parametrize("value", ["date", "2026-02-30T09:00:00Z", False, 0, {}, [], "", "2026-12-05"])
def test_osv_malformed_withdrawal_rejected_before_selection(value):
    active, invalid = mal(), mal(modified=MODIFIED, withdrawn=value)
    for records in itertools.permutations([active,invalid]):
        rows, coverage = evaluate_malicious_snapshot(list(records), {PRODUCT}, issued_at=SNAPSHOT)
        assert {r.product for r in rows} == {PRODUCT}
        assert coverage["invalid_withdrawals"] == 1 and coverage["state"] == "partial"


@pytest.mark.parametrize("withdrawn", [WITHDRAWN, WITHDRAWN.replace("Z","+00:00")])
def test_osv_authoritative_newer_withdrawal_preserved(withdrawn):
    for records in itertools.permutations([mal(),mal(modified=MODIFIED,withdrawn=withdrawn)]):
        rows, coverage = evaluate_malicious_snapshot(list(records), {PRODUCT}, issued_at=SNAPSHOT)
        assert rows == [] and coverage["state"] == "evaluated"


def test_osv_unrelated_record_and_multiple_releases():
    second = "pkg:npm/audit-fixture-dependency@1.2.0"
    valid = mal("MAL-2099-112", affected=[{"package":{"ecosystem":"npm","name":"audit-fixture-dependency"},
                                         "versions":["1.1.0","1.2.0"]}])
    rows, coverage = evaluate_malicious_snapshot(
        [mal(withdrawn=["not-a-date"]), valid], {PRODUCT,second}, issued_at=SNAPSHOT
    )
    assert {r.product for r in rows} == {PRODUCT,second}
    assert all(r.source_url.endswith("MAL-2099-112") for r in rows)
    assert coverage["state"] == "partial"


def test_osv_explicit_null_is_not_an_eligible_active_record():
    rows, coverage = evaluate_malicious_snapshot([mal(withdrawn=None)], {PRODUCT}, issued_at=SNAPSHOT)
    assert not rows and coverage["state"] == "partial", (rows,coverage)


def test_osv_unusable_new_revision_preserves_eligible_earlier_record():
    unusable = mal(modified=MODIFIED, affected={"unexpected":"shape"})
    for records in itertools.permutations([mal(),unusable]):
        rows, coverage = evaluate_malicious_snapshot(list(records), {PRODUCT}, issued_at=SNAPSHOT)
        assert {r.product for r in rows} == {PRODUCT} and coverage["state"] == "partial", (rows,coverage)



def test_osv_equal_time_conflicting_active_rows_withhold_both_orders():
    later_metadata = mal(affected=[{"package":{"ecosystem":"npm","name":"audit-fixture-dependency"},
                                    "versions":["2.0.0"]}])
    for records in itertools.permutations([mal(),later_metadata]):
        rows, coverage = evaluate_malicious_snapshot(list(records), {PRODUCT}, issued_at=SNAPSHOT)
        assert rows == [] and coverage["conflicting_revisions"] == 1


def test_osv_future_withdrawal_cannot_hide_an_eligible_record():
    later_metadata = mal(modified=MODIFIED, withdrawn=(AT+timedelta(hours=1)).isoformat())
    rows, coverage = evaluate_malicious_snapshot([later_metadata,mal()], {PRODUCT}, issued_at=SNAPSHOT)
    assert {r.product for r in rows} == {PRODUCT}
    assert coverage["future_withdrawals"] == 1


@pytest.mark.parametrize("vector", ["unapproved", "null", "unusable-newer"])
def test_osv_case_through_pinned_signal_route(tmp_path,monkeypatch,vector):
    from p2.phase06 import routes as signal_route

    records = {
        "unapproved": [mal()],
        "null": [mal(withdrawn=None)],
        "unusable-newer": [mal(), mal(modified=MODIFIED, affected={"bad":"shape"})],
    }[vector]
    path = tmp_path / "synthetic-osv.json"
    path.write_text(json.dumps({"schema_version":"1.0","purpose":"osv_malicious",
                                "issued_at":SNAPSHOT.isoformat(),
                                "expires_at":(AT+timedelta(hours=2)).isoformat(),
                                "records":records}),encoding="utf8")
    doc = import_cyclonedx(json.dumps({
        "bomFormat":"CycloneDX","specVersion":"1.6","version":1,
        "metadata":{"component":{"type":"library","name":"audit-fixture-dependency",
                                 "version":"1.1.0","purl":PRODUCT}}}).encode())
    monkeypatch.setattr(signal_route,"require_document",lambda *_:doc)
    monkeypatch.setenv("P2_SIGNALS_ENABLED","true")
    monkeypatch.setenv("P2_OSV_MALICIOUS_SNAPSHOT",str(path))
    monkeypatch.setenv("P2_OSV_MALICIOUS_SNAPSHOT_SHA256",
                       "0"*64 if vector=="unapproved" else sha256(path.read_bytes()).hexdigest())
    for key in ("P2_SIGNALS_SNAPSHOT","P2_LICENSE_POLICY","P2_SIGNAL_SOURCE_POLICY","P2_SIGNAL_OBSERVATIONS"):
        monkeypatch.delenv(key,raising=False)
        monkeypatch.delenv(key+"_SHA256",raising=False)
    if vector == "unapproved":
        with pytest.raises(HTTPException) as e:
            signal_route.signals(PROJECT,SCAN,doc.digest,OWNER)
        assert e.value.status_code==503 and str(path) not in e.value.detail
        return
    result = signal_route.signals(PROJECT,SCAN,doc.digest,OWNER)
    wanted = {PRODUCT} if vector=="unusable-newer" else set()
    assert {row["product"] for row in result["signals"]} == wanted, result
    assert result["osv_malicious_coverage"]["state"] == "partial"


