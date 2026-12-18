from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from contextlib import closing
import hashlib, json, sqlite3, statistics, sys, tracemalloc

from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories

def record(key, name, versions=(), ranges=(), observed="2026-12-12T12:00:00.123456778Z"):
    return Advisory(id=key, source=f"https://osv.dev/vulnerability/{key}",
                    modified=observed, affected=[{"package":{"ecosystem":"NuGet","name":name},
                    "versions":list(versions), "ranges":list(ranges)}])

def span(lower, upper):
    return {"type":"ECOSYSTEM","events":[{"introduced":lower},{"fixed":upper}]}

output=[]
for unrelated, large in ((100,100),(600,5200),(1200,6000)):
    with TemporaryDirectory() as t:
        location=Path(t)/"legacy.sqlite"
        records=[record(f"SIB-{i}",f"pkg{i:05d}",[f"1.0.{n}" for n in range(8)]) for i in range(unrelated)]
        records.extend([record("LEGACY-EXACT","Mixed.Legacy",[f"1.0.{i}" for i in range(large)]),
            record("LEGACY-RANGE","Mixed.Legacy",ranges=[span("1.0","2.0")]),
            record("LEGACY-RANGE","Mixed.Legacy",ranges=[span("1.0","1.5"),span("1.5","2.0")],
                   observed="2026-12-12T13:00:00.1234567780+01:00")])
        begin=perf_counter()
        index_advisories(location,records)
        build=(perf_counter()-begin)*1000
        with closing(sqlite3.connect(location)) as db,db:
            db.execute("UPDATE advisories SET purl=replace(purl,'mixed.legacy','MiXeD.Legacy') WHERE id='LEGACY-EXACT'")
            db.execute("UPDATE advisory_ranges SET package='pkg:nuget/Mixed.LEGACY' WHERE id='LEGACY-RANGE'")
            db.execute("UPDATE advisory_coverage SET package='pkg:nuget/MIXED.Legacy' WHERE package='pkg:nuget/mixed.legacy'")
            plan=db.execute("EXPLAIN QUERY PLAN SELECT purl FROM advisories WHERE purl >= ? AND purl < ? ORDER BY purl LIMIT 1",("pkg:nuget/","pkg:nuget0")).fetchall()
        data=location.read_bytes()
        digest=hashlib.sha256(data).hexdigest()
        times=[]
        for spelling in ("mixed.legacy","MIXED.Legacy","Mixed.LegaCY"):
            begin=perf_counter()
            result=compare_snapshot(location,[f"pkg:nuget/{spelling}@1.0.0","pkg:nuget/pkg00000@1.0.0"],verified_bytes=data)
            times.append((perf_counter()-begin)*1000)
            assert {x["advisory_id"] for x in result["matches"]}=={"LEGACY-EXACT","LEGACY-RANGE","SIB-0"}
            assert result["coverage_state"]==("partial" if large>5000 else "supported_scope")
        tracemalloc.start()
        compare_snapshot(location,["pkg:nuget/mixed.legacy@1.0.0","pkg:nuget/pkg00000@1.0.0"],verified_bytes=data)
        _,peak=tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert digest==hashlib.sha256(location.read_bytes()).hexdigest()
        output.append(dict(packages=unrelated+1,revisions=len(records),legacy_exact_rows=large,
           snapshot_bytes=len(data),build_ms=round(build,2),median_ms=round(statistics.median(times),2),
           max_ms=round(max(times),2),peak_python_bytes=peak,query_plan=[row[-1] for row in plan],
           matches=len(result["matches"]),incomplete_catalogs=result["coverage_limits"]["incomplete_catalogs"]))
Path(sys.argv[1]).write_text(json.dumps(output,indent=2)+"\n",encoding="utf8")

