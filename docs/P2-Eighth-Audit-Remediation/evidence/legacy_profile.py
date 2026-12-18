import sys
from pathlib import Path
from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories

path=Path(sys.argv[1])
def record(advisory, **extra):
    return Advisory(id=advisory,source=f"https://osv.dev/vulnerability/{advisory}",
                    modified="2026-03-05T12:00:00Z",
                    affected=[{"package":{"ecosystem":"NuGet","name":"Legacy.Widget"},**extra}])
index_advisories(path,[
    record("LEGACY-EXACT",versions=["1.2.0"]),
    record("LEGACY-RANGE",ranges=[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"2.0"}]}]),
])
result=compare_snapshot(path,["pkg:nuget/Legacy.Widget@1.2.0"])
assert {row["advisory_id"] for row in result["matches"]}=={"LEGACY-EXACT","LEGACY-RANGE"}
print(result)

