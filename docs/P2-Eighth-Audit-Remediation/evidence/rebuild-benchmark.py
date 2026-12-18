from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
import json
import sys
import tracemalloc

from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories


def advisory(index, versions):
    return Advisory(
        id=f"SYNTH-BUILD-{index}", source=f"https://osv.dev/vulnerability/SYNTH-BUILD-{index}",
        modified=datetime(2026, 12, 12, tzinfo=UTC),
        affected=[{"package":{"ecosystem":"NuGet","name":f"example{index}"},"versions":versions}],
    )


out = []
for count, size in ((3, 400), (8, 1500), (12, 5001)):
    with TemporaryDirectory() as directory:
        label = Path(directory)
        versions = [f"1.0.{version}" for version in range(size)]
        records = [advisory(index, versions) for index in range(count)]
        duplicates = [advisory(index, versions[::-1]) for index in range(count)]
        starts = [perf_counter()]
        original = label / "original.sqlite"
        index_advisories(original, records)
        normal_ms = (perf_counter() - starts[0]) * 1000
        replacement = label / "replacement.sqlite"
        tracemalloc.start()
        start = perf_counter()
        index_advisories(replacement, [*duplicates[::-1], *records])
        duplicate_ms = (perf_counter() - start) * 1000
        _, memory = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert sha256(original.read_bytes()).digest() == sha256(replacement.read_bytes()).digest()
        query = [f"pkg:nuget/example{index}@1.0.0" for index in range(count)]
        observed = compare_snapshot(replacement, query)
        assert len(observed["matches"]) == count
        out.append(dict(packages=count, advisories=count, revisions=count*2,
                        version_selectors=count*size*2, base_wall_ms=round(normal_ms,2),
                        duplicate_traced_wall_ms=round(duplicate_ms,2), rebuild_python_peak_bytes=memory,
                        bytes=replacement.stat().st_size, confirmed=count, coverage=observed["coverage_state"],
                        candidate_budget=observed["coverage_limits"]["candidate_budget_exhausted"]))
Path(sys.argv[1]).write_text(json.dumps(out,indent=2)+"\n",encoding="utf8")

