# Finding reproductions and root causes

| Finding | Original reproducible input | v6 observed result and underlying stage | v7 acceptance |
| --- | --- | --- | --- |
| A7-01 · Medium | NuGet name identity-one with version 1.0.0 and optional PURL pkg:nuget/identity-two. A separate agreeing 2.0.0 row. | Snapshot builder ignored the PURL and indexed both versions against identity-one. | The disagreeing row contributes partial coverage. Only the agreeing row matches. |
| A7-02 · Medium | Two timed SEVENTH-DUP records with the same exact releases in reverse order. An unrelated advisory follows. | Raw Pydantic object equality compared the version arrays in order and stopped the build. | Equal normalized selectors rebuild identically. A true tie fails the replacement and preserves the approved file. |
| A7-03 · Medium | Approved MAL range for an inventoried npm package whose installed PURL release is latest. | Applicability loop continued past a failed version parse. No counter changed and the route returned evaluated. | Uncomparable and unsupported counters are visible. Eligible siblings remain. |
| A7-04 · Medium | Two revisions with the same timestamp and identical exact releases. One uses a single affected entry and the other splits the versions. | The set contained entry tuples, which preserve arbitrary grouping, and selection treated the tie as conflict. | Per-package selector union returns the authoritative signal in either order. Real ties stay explicit. |
| A7-05 · Low | Correct approved MAL pin and an unrelated incorrect licence digest. | An exception during licence loading escaped the entire shared legacy-source path and HTTP returned 503. | HTTP returns approved MAL evidence and an unavailable licence state. HTTP 503 remains for the all-unavailable path. |

[Original unchanged fixture](evidence/test_seventh.py) · [Baseline case log](evidence/baseline.log) · [Fresh case log](evidence/replays.log)
