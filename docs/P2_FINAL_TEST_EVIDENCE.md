# Final local test evidence

This document records the v3 run. [Current v4 remediation regression evidence](P2_THIRD_AUDIT_REGRESSION_EVIDENCE.md).

## Original tests and findings

All 180 original collected IDs passed. The original A01–A12 finding regressions also passed, including physical deletion, retention holds, publisher authorization, evidence classification, provenance, route scoping and history pagination. The second-audit enforcement checks for native evidence writes, publisher expiry and revocation, and repeat-scan deduplication passed in the combined run. [Exact original case outcomes](P2_NATIVE_CLOSURE_EVIDENCE/original-180-results.csv) · [Finding-to-test evidence](P2_NATIVE_CLOSURE_EVIDENCE/original-finding-regressions.csv)

## Combined backend and P2

| Suite | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| Combined backend and phases | 366 | 3 | 2 |
| All eight P2 phase folders | 142 | 0 | 0 |
| Phase 5, included above | 7 | 0 | 0 |
| Original test IDs, included above | 180 | 0 | 0 |

The combined run used real disposable Supabase Auth, PostgREST and PostgreSQL, plus Trivy 0.73.0 and frozen scanner databases. The same pinned-image repeat test exercised stored canonical IDs, captured evidence and repeat-scan deduplication. The offline tests exercised withdrawal, revision selection, supersession and retained historical snapshots. The added native corpus test checked 44 independent expectations. [Combined JUnit](P2_NATIVE_CLOSURE_EVIDENCE/combined.junit.xml) · [Combined log](P2_NATIVE_CLOSURE_EVIDENCE/combined.log) · [Native outcomes](P2_DEPSENTRY_REFERENCE_CORPUS.md)

## PostgreSQL authorization and migration rollback

The combined live checks covered owner reads, empty foreign-owner reads, denied writes from authenticated clients, project and scan authorization, publisher grant lifecycle, and tenant boundaries. A separate isolated database drill reapplied the eight phase migrations and migrations 006 and 007, exercised guarded rollback and reapplication, verified physical cleanup and retention, and observed a competing PostgreSQL writer waiting for the deletion transaction. The publisher rollback preserved an issued grant. [Migration drill](P2_NATIVE_CLOSURE_EVIDENCE/migration.log) · [Combined JUnit](P2_NATIVE_CLOSURE_EVIDENCE/combined.junit.xml)

## TypeScript and builds

The frontend and Phase 0 contract TypeScript checks, lockfile install, and production builds for both P2 activation modes succeeded. The P2 Ruff check passed. [Frontend results](P2_NATIVE_CLOSURE_EVIDENCE/frontend-results.json) · [Ruff](P2_NATIVE_CLOSURE_EVIDENCE/ruff.log)

## Authenticated browser

The enabled smoke verified signed-in access, filters, SBOM provenance, evidence, lazy expansion, the table and native Attack Paths. The disabled smoke verified the sidebar, the direct disabled route, zero P2 page requests and a separate authenticated API 404. Native Attack Paths remained accessible. [Enabled](P2_NATIVE_CLOSURE_EVIDENCE/browser-enabled.log) · [Disabled](P2_NATIVE_CLOSURE_EVIDENCE/browser-disabled.log)

## Graph workload

Two authenticated users and four workers exercised 300 requests. All 300 returned HTTP 200 and the separate three foreign-owner probes returned 404. The combined suite separately verified explicit rebuild rejection under same-project contention.

| Nodes / edges | Graph p95 | Paths p95 | Mixed p95 |
| --- | ---: | ---: | ---: |
| 64 / 63 | 519.4 ms | 519.5 ms | 539.8 ms |
| 512 / 2,038 | 686.0 ms | 620.0 ms | 844.9 ms |
| 2,450 / 9,790 | 1,073.1 ms | 1,272.5 ms | 2,980.9 ms |

The workload establishes local observations for the tested scenarios. [Workload data](P2_NATIVE_CLOSURE_EVIDENCE/graph-workload.json)

## Inherited failures, skips and lint

- The three unchanged Windows failures concern POSIX `preexec_fn`, executable-bit semantics and symlink creation denied with WinError 1314.
- The two unchanged skips cover POSIX `RLIMIT_AS` and the opt-in approximately 1.5 GB APK exercise.
- Frontend lint reported 156 formatting errors and 28 warnings, the same counts as v2. [Baseline and current reconciliation](P2_NATIVE_CLOSURE_EVIDENCE/test-reconciliation.json)
