# Resource and performance verification

Separate synthetic benchmarks cover large bounded catalogues, duplicate revisions, timestamp and range equivalence, legacy snapshot casing, and assessed versus partial scope. Results record SQLite query plan, counts, observed timings and traced Python allocations. Existing per-package, candidate, and overall limits are retained. The 226-response graph comparison and independent reviewed alternate path reprojection are separate from advisory runtimes. Local results support engineering verification under synthetic load. Production thresholds remain external.

[Catalogues](evidence/catalog-benchmark.json) · [Rebuilds](evidence/rebuild-benchmark.json) · [Legacy](evidence/legacy-benchmark.json) · [Graph data](evidence/graph-performance.csv) · [64 reviewed paths](evidence/reviewed-64.json)

All 226 expected graph responses matched, including three expected contention conflicts. All 64 exact reviewed alternates survived. At 2,500 nodes, attack-path p95 was 478.92 ms. Legacy profiles measured the covering primary-index lookup while returning exact and native range positives across case spellings. The capped profiles remained explicitly partial.
