"""Compare the existing bounded path walker on an in-memory reviewed graph."""
import json
import statistics
import sys
import tracemalloc
from datetime import UTC,datetime,timedelta
from time import perf_counter,process_time

from p2.phase00.contracts import GraphEdge
from p2.phase02.graph import Node,Snapshot
from p2.phase03.paths import VerifiedPathReceipt,dependency_paths

count=2500
edge_limit=7471
digest="d"*64
at=datetime.now(UTC)-timedelta(minutes=1)
nodes=tuple(Node(id=str(i),kind="package",label=str(i),identity=str(i),evidence_refs=()) for i in range(count))
edges=[]
receipts=[]

def connect(label,start,end):
    edges.append(GraphEdge(
        tenant_id="fixture-owner",project_id=7,scan_id=9,edge_id=label,
        source_asset_id=str(start),target_asset_id=str(end),relationship_type="DEPENDS_ON",
        evidence_level="PARSED",evidence_ref=f"sbom:{digest}#{label}",evidence_type="SBOM_DEPENDENCY",
        evidence_origin="trivy",extractor_version="fixture",observed_at=at,
    ))

for i in range(64):
    left,right,leaf=3*i+1,3*i+2,3*i+3
    connect(f"{i:02d}-a",0,left)
    connect(f"{i:02d}-b",0,right)
    connect(f"{i:02d}-c",left,leaf)
    connect(f"{i:02d}-d",right,leaf)
    receipts.append(VerifiedPathReceipt(
        "fixture-owner",7,9,(f"{i:02d}-b",f"{i:02d}-d"),"fixture-authority",f"review-{i}",
        at+timedelta(seconds=1),at+timedelta(minutes=30)
    ))
for source in range(193,count):
    for stride in (1,3,7,11):
        target=193+(source-193+stride)%(count-193)
        connect(f"background-{source}-{stride}",source,target)
        if len(edges)==edge_limit:
            break
    if len(edges)==edge_limit:
        break
snapshot=Snapshot(nodes=nodes,edges=tuple(edges),orphan_refs=(),duplicate_refs=(),skipped_components=0,partial=False)

def run():
    return dependency_paths(snapshot,"0",6,500,receipts=tuple(receipts),evidence_digest=digest)

baseline=run()
assert len(baseline[0])==192 and not baseline[1]
validated=sum(bool(row["validation_refs"]) for row in baseline[0])
assert validated==int(sys.argv[1]),validated
timings=[]
for _ in range(4):
    assert run()==baseline
cpu=process_time()
for _ in range(36):
    begin=perf_counter()
    value=run()
    timings.append((perf_counter()-begin)*1000)
    assert value==baseline
cpu=process_time()-cpu
tracemalloc.start()
run()
_,peak_bytes=tracemalloc.get_traced_memory()
tracemalloc.stop()
print(json.dumps(dict(nodes=count,edges=len(edges),authorized_alternate_receipts=len(receipts),
    returned_paths=len(baseline[0]),validated_paths=validated,requests=len(timings),
    p50_ms=statistics.median(timings),p95_ms=statistics.quantiles(timings,n=100,method="inclusive")[94],
    max_ms=max(timings),process_cpu_seconds=cpu,peak_traced_traversal_bytes=peak_bytes)))
