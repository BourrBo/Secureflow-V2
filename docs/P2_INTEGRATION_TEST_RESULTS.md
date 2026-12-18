# Reconciled P2 integration test results

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_SECOND_AUDIT_TEST_EVIDENCE.md).

| Check | Observed result |
| --- | --- |
| Untouched V2 backend on Windows | 223 passed, 3 failed, 2 skipped. The same baseline was reproduced during reconciliation. |
| Reconciled combined backend and P2 | 362 passed, 3 failed, 2 skipped. All 180 original IDs passed, along with all 138 phase-folder cases. Machine results were joined to collected IDs and compared with the baseline. |
| Deployment toggles and authorization | Every registered P2 method/path shape exercised with an owner session, a different user, missing auth, or a wrong scoped record as applicable. With P2 disabled, the same 15 valid authenticated requests returned 404. A legacy API key and an organization API key were denied. |
| Scanner source and VEX | Pinned public Alpine digest, empty ZIP and lockfile evidence, registry fixture tests, V2 native version isolation, stale review and ambiguous identity regressions. Four CSAF statuses validated against the official cached schema and four OpenVEX exports merged with vexctl. |
| Offline comparison | 18 frozen releases, 75 shared, 5 Depsentry-only, 10 Trivy-only. Withdrawal and supersession tests passed. |
| PostgreSQL | PostgreSQL 17.6 and real local Auth for route and tenant-boundary tests. A separate fresh database in the disposable cluster executed preflight, all eight forward migrations, two protected rollback refusals, four successful down/up steps and the role fixture. Verified unchanged BOM and review ID, exact restored capture state and account-cascade cleanup. |
| Frontend and browser | Build, application and contract TypeScript and targeted lint passed. Full ESLint retained 156 baseline errors and 28 warnings. Enabled and disabled local Chromium smoke passed. |
| Dependency and targeted lint | P2 runtime/test Ruff and dependency checks passed. V2-wide lint still has pre-existing findings. |
| Graph workload | 300 authenticated requests, four workers and two users. 295 HTTP 200 responses, 5 expected rebuild conflicts, zero unexpected results and zero 5xx. |

| Nodes / edges per project | Graph read p95 | Path read p95 | Mixed rebuild/read p95 |
| --- | ---: | ---: | ---: |
| 64 / 63 | 632.3 ms | 658.9 ms | 727.9 ms |
| 512 / 1,021 | 809.8 ms | 728.3 ms | 2,013.5 ms |
| 2,450 / 9,790 | 1,472.3 ms | 1,429.1 ms | 3,321.4 ms |

Results describe this disposable environment and do not establish a production latency target. See the [raw workload](P2_INTEGRATION_GRAPH_WORKLOAD.json), [enabled browser evidence](P2_INTEGRATION_BROWSER.png), and [disabled browser evidence](P2_INTEGRATION_BROWSER_DISABLED.png).
