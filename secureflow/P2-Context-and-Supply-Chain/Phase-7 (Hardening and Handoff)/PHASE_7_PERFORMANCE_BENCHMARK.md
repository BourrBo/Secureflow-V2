# Graph performance and capacity

Authenticated local FastAPI test-client traffic used a disposable PostgreSQL 17.6 fixture on Windows with an AMD Ryzen 7 5800H, 8 physical cores, 16 logical CPUs and 16,541,646,848 bytes of memory. Docker reported 16 logical CPUs and 8,010,985,472 bytes. Each read operation used one warm-up and 12 timed samples across three progressively denser fixtures.

| Nodes | Edges | First page median / p95 | Attack path median / p95 |   Rebuild median / max |
| ----: | ----: | ----------------------: | -----------------------: | ---------------------: |
|   256 |   255 |      306.30 / 317.32 ms |       302.71 / 325.84 ms |     388.31 / 391.29 ms |
| 1,000 | 1,992 |      361.08 / 388.13 ms |       327.70 / 342.64 ms |     590.69 / 598.93 ms |
| 2,500 | 7,473 |      442.80 / 490.77 ms |       424.20 / 488.62 ms | 1,286.04 / 1,321.98 ms |

Of 226 timed requests, three held-lock rebuilds returned expected 409 and the 2,501-node workload returned expected 422. No response deviated from its expected status. Repeated graph views and rebuild counts matched. At 2,500 nodes, six-way concurrent read median was 1,413.93 ms. Filtered, lazy and table p95 values at that size were 478.62, 478.48 and 482.82 ms. Timed sampling supports descriptive p95 values; p99 is withheld at these per-operation sample counts.

The application benchmark process measured 95.125 CPU seconds. Sampled Docker PostgreSQL peak CPU was 65.02%. The launcher RSS did not represent the application process and was excluded. Host resource allocation and database memory samples are retained. The existing admission-before-projection tests passed and the local cap was enforced in the real fixture. Release capacity, reliability and timing targets await owner agreement.

[Plan](verification/BENCHMARK_PLAN.md) · [Raw results](PHASE_7_PERFORMANCE_RAW_RESULTS.csv) · [Bench summary](PHASE_7_EVIDENCE/benchmark-summary.json)
