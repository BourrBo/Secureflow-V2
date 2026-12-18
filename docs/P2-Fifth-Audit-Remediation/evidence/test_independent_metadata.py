"""New audit-only functional checks. All artifact metadata is synthetic."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256

import pytest
from fastapi import HTTPException

from p2.phase00.contracts import GraphEdge
from p2.phase00.evidence_feed import VerifiedFeed
from p2.phase01.evidence import import_cyclonedx
from p2.phase02.graph import Node, Snapshot
from p2.phase03.paths import VerifiedPathReceipt, dependency_paths
from p2.phase04.receipts import AssessmentReceipt, FindingScope
from p2.phase04.reachability import OSV_SCANNER_VERSION, Observation
from p2.phase05 import routes as advisory_route
from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories
from p2.phase05.native_versions import native_precedence
from p2.phase06.producers import Scope, SourcePolicy, evaluate_observations
from p2.phase06.sources import malicious_signals

AT = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=5)
DIGEST = "a" * 64
PROJECT = 31
OWNER = "synthetic-account"
SCAN = 43
PRODUCT = "pkg:nuget/fixture.library@2.1.0"


def db_advisory(version):
    return Advisory(
        id="AUDIT5-SYNTHETIC",
        source="https://osv.dev/vulnerability/AUDIT5-SYNTHETIC",
        modified=AT,
        affected=[{"package": {"ecosystem": "NuGet", "name": "fixture.library"}, "versions": [version]}],
    )


def test_depsentry_reads_schema_valid_cyclonedx_metadata_component(tmp_path, monkeypatch):
    import json

    snapshot = tmp_path / "approved.sqlite"
    index_advisories(snapshot, [db_advisory("2.1.0")])
    document = import_cyclonedx(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": "Fixture.Library", "version": "2.1.0", "purl": PRODUCT}},
    }).encode())
    monkeypatch.setenv("P2_DEPSENTRY_ENABLED", "true")
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT", str(snapshot))
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_ISSUED_AT", AT.isoformat())
    monkeypatch.setenv("P2_DEPSENTRY_SNAPSHOT_SHA256", sha256(snapshot.read_bytes()).hexdigest())
    monkeypatch.setattr(advisory_route, "require_document", lambda *_: document)
    result = advisory_route.compare(PROJECT, SCAN, DIGEST, OWNER)
    print("metadata-only root", result["scanned"], result["coverage_state"], result["match_state"])
    assert result["scanned"] == 1 and result["match_state"] == "affected"


def test_unsupported_nuget_release_cannot_simultaneously_be_confirmed_affected(tmp_path):
    snapshot = tmp_path / "approved.sqlite"
    version = "unversioned"
    with pytest.raises(ValueError):
        native_precedence("nuget", version)
    index_advisories(snapshot, [db_advisory(version)])
    result = compare_snapshot(snapshot, [f"pkg:nuget/fixture.library@{version}"])
    print("malformed version", result["unsupported_version_inputs"], result["match_state"], len(result["matches"]))
    assert result["unsupported_version_inputs"] == 1 and result["matches"] == []


def edge(mid, origin, target, *, parsed=True):
    return GraphEdge(
        tenant_id=OWNER, project_id=PROJECT, scan_id=SCAN,
        edge_id=mid, source_asset_id=origin, target_asset_id=target,
        relationship_type="DEPENDS_ON", evidence_type="SBOM_DEPENDENCY",
        evidence_ref=f"sbom:{DIGEST}#{mid}", evidence_level="PARSED" if parsed else "DECLARED",
        evidence_origin="trivy" if parsed else "customer", extractor_version="fixture", observed_at=AT,
    )


def receipt(edges, *, owner=OWNER, observed_at=None, outcome="verified"):
    when = observed_at or AT + timedelta(minutes=1)
    return VerifiedPathReceipt(
        owner, PROJECT, SCAN, edges, "synthetic-authorization",
        "synthetic-review", when, when + timedelta(minutes=8), outcome,
    )


def graph(edges):
    ids = sorted({i for e in edges for i in (e.source_asset_id, e.target_asset_id)})
    return Snapshot(
        nodes=tuple(Node(id=i, kind="package", label=i, identity=i, evidence_refs=()) for i in ids),
        edges=tuple(edges), orphan_refs=(), duplicate_refs=(), skipped_components=0, partial=False,
    )


def test_authorized_alternate_path_can_be_rendered_as_validated():
    edges = [edge("e1","root","branch-a"), edge("e2","root","branch-b"),
             edge("e3","branch-a","target"), edge("e4","branch-b","target")]
    paths, _ = dependency_paths(
        graph(edges), "root", 4, 20, evidence_digest=DIGEST,
        receipts=(receipt(("e2","e4")),),
    )
    target = next(row for row in paths if row["asset_ids"][-1] == "target")
    print("reviewed alternate", target["edge_ids"], target["evidence_level"])
    assert target["evidence_level"] == "Validated in Authorised Test Environment"


@pytest.mark.parametrize("mode", ["wrong-tenant", "stale", "conflict", "declared"])
def test_ineligible_receipts_never_promote_path(mode):
    e = edge("e1", "root", "target", parsed=mode!="declared")
    receipts = {
        "wrong-tenant": (receipt(("e1",), owner="other synthetic owner"),),
        "stale": (receipt(("e1",), observed_at=AT-timedelta(days=2)),),
        "conflict": (receipt(("e1",)), receipt(("e1",), outcome="contradicted")),
        "declared": (receipt(("e1",)),),
    }[mode]
    paths, _ = dependency_paths(graph([e]), "root", 1, 20, evidence_digest=DIGEST, receipts=receipts)
    assert paths[0]["evidence_level"] == ("Potential Lead" if mode=="declared" else "Evidence-backed Path")


def mal(identifier="MAL-2099-934", **extra):
    return {"id": identifier, "modified": AT.isoformat(),
            "affected": [{"package": {"ecosystem": "npm", "name": "audit-fixture-dependency"}, "versions": ["1.1.0"]}],
            **extra}


def test_mal_metadata_future_revision_and_wrong_ecosystem_keep_valid_sibling():
    purl = "pkg:npm/audit-fixture-dependency@1.1.0"
    future = mal(modified=(AT+timedelta(minutes=5)).isoformat(), withdrawn=(AT+timedelta(minutes=5)).isoformat())
    wrong = mal("MAL-2099-935", affected=[{"package":{"ecosystem":{"value":"npm"},"name":"audit-fixture-dependency"}}])
    result=malicious_signals([wrong, future, mal()], {purl}, issued_at=AT+timedelta(minutes=1))
    assert len(result)==1 and result[0].product==purl


def test_malformed_withdrawal_keeps_eligible_known_advisory():
    purl = "pkg:npm/audit-fixture-dependency@1.1.0"
    malformed = mal(modified=(AT+timedelta(seconds=10)).isoformat(), withdrawn="unknown-date")
    result = malicious_signals([mal(), malformed], {purl}, issued_at=AT+timedelta(minutes=1))
    print("malformed withdrawal, retained eligible signals", len(result))
    assert len(result)==1


@pytest.mark.parametrize(("ecosystem","earlier","later"),[
    ("maven","4.2.0-rc7","4.2.0-sp1"),
    ("nuget","10.2.4-alpha.9","10.2.4-alpha.10"),
    ("gem","5.0.0.rc1","5.0.0"),
    ("composer","6.1.0-beta2","6.1.0-RC1"),
])
def test_new_native_version_boundaries(ecosystem, earlier, later):
    assert native_precedence(ecosystem, earlier) < native_precedence(ecosystem, later)


def observation(kind, state, *, product=PRODUCT, hour=0, **extra):
    observed=AT+timedelta(hours=hour)
    return {
        "publisher":kind, "kind":kind, "product":product, "state":state,
        "source_url":f"https://{kind}.example.invalid/observations/item",
        "source_at":observed.isoformat(), "observed_at":observed.isoformat(), **extra,
    }


@pytest.mark.parametrize("mode", ["same-maintainer", "inactive", "foreign-provenance", "stale", "conflicting", "malformed"])
def test_ineligible_signal_evidence_remains_unconfirmed(mode):
    scope=Scope(owner=OWNER, project_id=PROJECT, scan_id=SCAN, sbom_digest=DIGEST)
    product="pkg:nuget/fixture.libraries@2.1.0"
    rules=[
        dict(publisher=role,kind=role,host=f"{role}.example.invalid",path_prefix="/observations/",max_age_hours=24)
        for role in ("registry","reference","recommendation","maintenance","review")
    ]
    rows={
        "same-maintainer": [
            observation("registry","exists",product=product,maintainer="a"*64),
            observation("reference","known",product="pkg:nuget/fixture.librariez@2.1.0",hour=-1,maintainer="a"*64),
        ],
        "inactive":[observation("maintenance","inactive",product=product)],
        "foreign-provenance":[
            observation("recommendation","ai_attested",product=product,hour=-1,scope=scope.model_dump()|{"project_id":PROJECT+1}),
            observation("registry","absent",product=product),
        ],
        "stale":[observation("maintenance","abandoned",product=product,hour=-48)],
        "conflicting":[observation("maintenance","abandoned",product=product),observation("maintenance","active",product=product)],
        "malformed":[observation("maintenance","abandoned",product=product,unknown="synthetic")],
    }[mode]
    signals, _ = evaluate_observations(
        VerifiedFeed(rows,"b"*64,AT+timedelta(seconds=10),AT+timedelta(hours=4)),
        SourcePolicy(version="1.0",rules=rules),scope,{product},AT+timedelta(minutes=1),
    )
    assert not signals


def test_incomplete_negative_go_receipt_is_inconclusive():
    scope=FindingScope(OWNER,PROJECT,SCAN,16,"sca")
    negative=Observation("NOT_REACHED_BY_ANALYSIS","OSV-Scanner", OSV_SCANNER_VERSION, "synthetic-reference",True)
    candidate=AssessmentReceipt(scope,"call_analysis",negative,full_scope=False,language="go")
    assert candidate.observation_for(scope) is None


def test_active_main_container_handler_tag_and_malformed_digest_without_scanning(monkeypatch):
    from models.container_request import ContainerScanRequest
    from routes import container

    calls=[]
    monkeypatch.setenv("P2_CONTEXT_ENABLED","true")
    monkeypatch.setattr(container,"get_or_create_project",lambda *a,**kw:PROJECT)
    monkeypatch.setattr(container,"create_scan",lambda *a,**kw:SCAN)
    def scan(reference,**kwargs):
        calls.append((reference,kwargs.get("include_packages",False)))
        return {"Results":[]}
    for name, substitute in {
        "run_container_scan":scan, "normalize_container_findings":lambda *_:[],
        "build_cyclonedx_sbom":lambda *a,**kw:{}, "drop_false_positives":lambda x:x,
        "insert_findings":lambda *_:None, "save_sbom_document":lambda *_:None,
        "finish_scan":lambda *_:None, "capture_container_evidence":lambda *_:None,
    }.items():
        monkeypatch.setattr(container,name,substitute)
    mutable="registry.example.invalid/synthetic/image:release"
    assert container.scan_container(ContainerScanRequest(image_name=mutable),OWNER)==[]
    assert calls==[(mutable,False)]
    with pytest.raises(HTTPException) as err:
        container.scan_container(ContainerScanRequest(image_name=mutable+"@sha256:invalid"),OWNER)
    assert err.value.status_code==500 and len(calls)==1

