# Local graph workload and limits

The workload used 64 and 256 synthetic nodes in sparse chains. The FastAPI test client performed authenticated graph, filtered page, expansion, path and concurrent read/rebuild calls against the disposable local PostgreSQL/Auth stack. Each size ran 26 measured requests, including one deliberate lock-conflict probe. Timing is wall-clock milliseconds, with nearest-rank p95. An HTTP path request is capped at depth six and 100 results. Graph admission, 2,500 nodes, 10,000 edges, bounded response edges, statement timeouts and per-project advisory lock behavior remain in force.

Phase 2's smaller read numbers came from service-level store calls. The Phase 3 timings include API and authentication work and are useful for this fixture only. The prior Phase 7 near-limit sample is a development reference. Hosted, representative capacity and formally agreed thresholds remain Phase 7 acceptance. [Measured request breakdown](PHASE_3_EVIDENCE/phase3-workload.json)

| Nodes | Request            | Count | Median ms | p95 ms | Max ms |
| ----: | ------------------ | ----: | --------: | -----: | -----: |
|    64 | concurrent read    |     1 |    487.42 | 487.42 | 487.42 |
|    64 | concurrent rebuild |     1 |    475.36 | 475.36 | 475.36 |
|    64 | expand             |     5 |    295.08 | 328.95 | 328.95 |
|    64 | expected conflict  |     1 |    266.78 | 266.78 | 266.78 |
|    64 | filtered page      |     5 |    297.55 | 446.48 | 446.48 |
|    64 | initial            |     7 |    280.17 | 299.46 | 299.46 |
|    64 | paths              |     5 |    276.16 | 289.12 | 289.12 |
|    64 | rebuild            |     1 |    553.63 | 553.63 | 553.63 |
|   256 | concurrent read    |     1 |     464.8 |  464.8 |  464.8 |
|   256 | concurrent rebuild |     1 |    495.64 | 495.64 | 495.64 |
|   256 | expand             |     5 |    277.86 | 314.27 | 314.27 |
|   256 | expected conflict  |     1 |    287.55 | 287.55 | 287.55 |
|   256 | filtered page      |     5 |    270.48 |  374.8 |  374.8 |
|   256 | initial            |     7 |    291.65 | 328.38 | 328.38 |
|   256 | paths              |     5 |    282.47 | 292.75 | 292.75 |
|   256 | rebuild            |     1 |    332.45 | 332.45 | 332.45 |
