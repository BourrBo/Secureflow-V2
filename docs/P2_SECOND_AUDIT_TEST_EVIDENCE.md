# Second audit remediation test evidence

This is the historical v2 evidence. The December 4 v3 replay, native reference corpus and service health are recorded in the [final test evidence](P2_FINAL_TEST_EVIDENCE.md).

## Backend and original test IDs

The packaged source replay ran against real disposable Supabase Auth, PostgREST and PostgreSQL with a pinned Trivy executable and frozen database. The final archive is checked against the extracted application bytes used for this run.

| Suite | Total | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: | ---: |
| Combined automated backend and P2 | 370 | 365 | 3 | 2 |
| P2 phase directories | 141 | 141 | 0 | 0 |
| Original remediated-source IDs | 180 | 180 | 0 | 0 |

The same three failures and two skips appear in the second audit's untouched V2 RAR JUnit. Windows lacks POSIX preexec_fn and the test's executable-bit interpretation, and the host denied symlink creation with WinError 1314. The unchanged skips are the POSIX-only memory limit exercise and the opt-in 1.5 GB APK exercise. No new failure occurred in the archive replay. [JUnit](P2_REMEDIATION_EVIDENCE/packaged-final.junit.xml) · [Original case outcomes](P2_REMEDIATION_EVIDENCE/original-180-results.csv) · [Baseline reconciliation](P2_REMEDIATION_EVIDENCE/test-reconciliation.json)

## Database, authorization and migrations

The original eight migrations and the two new migrations applied on a fresh isolated stack. The high-severity regressions covered physical cascade, atomic retention holds, unauthorized owner publication, real role grants, exact reviewed scope and independent native/P2 cleanup. The second recovery drill covered orphan protection, actual competing PostgreSQL insert and deletion, archive preservation, legacy rollback/reapply, a clean publisher down/up and refusal to roll back an issued grant. The live PostgREST regression verified both native tables for owner reads, foreign-user empty reads and denied authenticated mutations.

The publisher lifecycle test exercised expired, future, revoked, wrong-review and wrong-user grants, successful issuance once, namespace rotation, withdrawal and preserved historical responses. Actual production authority and organization scoping remain subject to owner approval. [Migration outcomes](P2_REMEDIATION_EVIDENCE/migration-recovery.log) · [Publisher tests](P2_REMEDIATION_EVIDENCE/publisher-final.log)

## Frontend and activation

Lockfile install, the frontend TypeScript check, the Phase 0 TypeScript contract check and production builds in both modes passed. Prettier reported 156 errors and 28 warnings, matching the untouched V2 baseline count. P2 Ruff passed.

The authenticated browser smoke passed for enabled and disabled modes. The enabled mode exercised actual upload, rebuild, filters, provenance, lazy expansion, the table and native Attack paths. The disabled mode hid the P2 link, made zero P2 page requests and received 404 for a separate authenticated P2 API request. The native page remained available. [Frontend results](P2_REMEDIATION_EVIDENCE/frontend-results-release.json) · [Lint](P2_REMEDIATION_EVIDENCE/lint-release.log) · [Enabled browser](P2_REMEDIATION_EVIDENCE/browser-enabled.log) · [Disabled browser](P2_REMEDIATION_EVIDENCE/browser-disabled.log)

## Scanner, reachability and format interchange

The same scanner digest was run with Trivy 0.73.0 and pinned advisory data. Report IDs and timestamps differed as expected. Package inventory, dependencies, captured content identity and the exact V2 repeat-scan dedup transition passed. The sealed receipt regressions verified stale observation denial, package-specific Go context and non-Go finding fingerprint binding. Unsupported outcomes remained inconclusive.

The frozen Depsentry run reproduced 75 shared, 5 Depsentry-only and 10 Trivy-only matches, with 223 range records outside supported comparison. New runtime snapshots label this coverage explicitly. Strict CycloneDX 1.5/1.6 round-trip and the four CSAF and OpenVEX format checks passed. [Scanner pins](P2_REMEDIATION_EVIDENCE/scanner-sha256.json) · [Raw comparison](P2_REMEDIATION_EVIDENCE/raw-report-comparison.log) · [Frozen comparison](P2_REMEDIATION_EVIDENCE/frozen-comparison.log) · [Format results](P2_REMEDIATION_EVIDENCE/format-verification.log)

## Graph workload

An authenticated two-user, four-worker workload ran 300 requests from the extracted application. HTTP 200 was returned 298 times and two contending rebuilds returned the expected HTTP 409. The three independent foreign-owner requests returned 404. The same-project contention and deadline regressions verified early rejection and consistent stored state.

| Nodes / edges | Graph p95 | Paths p95 | Mixed p95 |
| --- | ---: | ---: | ---: |
| 64 / 63 | 522.6 ms | 490.9 ms | 529.5 ms |
| 512 / 2,038 | 695.6 ms | 596.1 ms | 831.1 ms |
| 2,450 / 9,790 | 1,099.4 ms | 1,093.2 ms | 2,677.0 ms |

The first diagnostic workload completed the request measurements but returned a gateway timeout while cleaning up a synthetic Auth account. The packaged retry completed with exit zero through normal fixture teardown. These results do not establish a production concurrency or latency target. [Packaged workload](P2_REMEDIATION_EVIDENCE/graph-workload.json) · [Workload exit](P2_REMEDIATION_EVIDENCE/graph-workload-release-exit.txt)
