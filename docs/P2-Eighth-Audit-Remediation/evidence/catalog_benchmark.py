"""Bounded synthetic v6 record-count and latency benchmark."""
import json
import statistics
import sys
import tempfile
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path

from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories

def record(name, versions, registry="NuGet"):
    return Advisory(id=f"AUDIT-{name}", source=f"https://osv.dev/vulnerability/AUDIT-{name}",
                    modified=datetime(2026, 12, 12, tzinfo=UTC),
                    affected=[{"package":{"ecosystem":registry,"name":name},"versions":versions}])

summary = []
for catalogs in (1, 8, 12):
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "synthetic.sqlite"
        labels = [f"mid{i:02d}" for i in range(catalogs)]
        versions = [f"1.0.{i}" for i in range(5001)]
        fixtures = [record("aaa",["2.0.0"]), record("zzz",["3.0.0"])]
        fixtures.extend(record(name,versions) for name in labels)
        index_advisories(path, fixtures)
        inputs = ["pkg:nuget/aaa@2.0.0", "pkg:nuget/zzz@3.0.0"]
        # Include one known positive from WITHIN the last capped catalog.
        inside = f"pkg:nuget/{labels[-1]}@1.0.5000"
        inputs += [f"pkg:nuget/{name}@2.0.0" for name in labels] + [inside]
        runs = []
        for n in range(3):
            start = time.perf_counter()
            result = compare_snapshot(path, inputs if n % 2 == 0 else inputs[::-1])
            runs.append((time.perf_counter() - start) * 1000)
            assert {row["purl"] for row in result["matches"]} == {inputs[0], inputs[1], inside}
            assert result["coverage_state"] == "partial"
            assert result["coverage_limits"]["unevaluated_inputs"] == 0
            assert result["coverage_limits"]["candidate_budget_exhausted"] == (catalogs == 12)
        tracemalloc.start()
        memory_result = compare_snapshot(path, inputs)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert memory_result == result
        summary.append({"packages": len(fixtures), "advisories":len(fixtures), "versions":catalogs * 5001 + 2,
                        "max_rows_one_catalog":5001,"snapshot_bytes":path.stat().st_size,
                        "run_ms":[round(x,2) for x in runs],"median_ms":round(statistics.median(runs),2),
                        "python_peak_bytes":peak,"confirmed":len(result["matches"]),
                        "coverage_state":result["coverage_state"],"coverage_limits":result["coverage_limits"],
                        "unexpected":0})
Path(sys.argv[1]).write_text(json.dumps(summary,indent=2)+"\n",encoding="utf8")

