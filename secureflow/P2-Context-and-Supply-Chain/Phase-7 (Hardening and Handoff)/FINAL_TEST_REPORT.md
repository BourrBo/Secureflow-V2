# SecureFlow P2 final local test report

The [closure validation and final test results](MIGRATED_VALIDATION.md) supersede this 135-test snapshot for the latest code and migrated development environment.

December 3, 2026 · Authorized ZIP implementation · Isolated Windows Supabase

| Run | Result | Coverage and limits |
| --- | --- | --- |
| Reproduced starting Python baseline | 110 passed, 3 warnings | Existing backend and P2 tests, actual Supabase Auth and PostgreSQL, real pinned Trivy. |
| Final backend and P2 suites | **135 passed, 3 warnings**, 80.67 s | All files under `backend/tests` and the eight P2 phases. Warnings concern existing Starlette and FastAPI deprecations. Ruff and `pip check` passed. |
| Final full frontend checks | **0 errors, 28 warnings** | Existing ESLint checks, full TypeScript check, Phase 0 contract TypeScript check and loopback-configured production build passed. Existing Fast Refresh, build-tool and chunk size warnings remain. |
| Full source inventory for frontend testing | Browser smoke plus static/build checks | The supplied frontend defines lint, typecheck and build scripts. The browser smoke covers the actual P2 route. The ZIP contains no whole-product browser suite. |
| Browser smoke | Passed | Real local sign-in, project and scan selection, CycloneDX import and graph rebuild, scanner and finding filters, provenance, edge evidence, table fallback, lazy connected assets and declared versus evidence-backed paths. Synthetic user and data were removed. |
| Near-limit graph sample | **556.7 ms p95** | 2,450 nodes, 2,449 edges, 20 sequential authenticated API requests. A second run measured 602.5 ms. Full app authorization and local PostgreSQL were in the request path. Concurrent requests, edge-dense workloads, deployment overhead and production SLA remain unmeasured. |
| Local route isolation | **14 route/method/format cases** | Signed-in owner, second authenticated user, wrong project under the owner and missing session. Owner-disabled states include CSAF, the OpenVEX import switch and missing advisory/signal snapshots. |
| New PostgreSQL migrations | Apply and rollback passed in disposable databases | Five restrictive policies exercised correct owner/project/scan, mismatched project, second user and deleted scan. In a separate disposable PostgreSQL database the OpenVEX archive retained exact bytes, matched the recorded SHA-256, rejected direct authenticated read and preserved normalized reviews on rollback. Local Supabase Auth supplied real sessions. The running database remains at its previous schema. |
| Supabase services | Healthy local configuration retained | Existing application, Auth, PostgreSQL, REST and supporting services remained in place. The [local schema export](<../Phase-0 (Ground Truth and Safety Net)/local/LOCAL_SCHEMA_EXPORT.sql>) represents the running provisional local schema. [Vector and Logflare investigation](OBSERVABILITY_INVESTIGATION.md). |

## Evidence by phase

| Phase | Tests and checks executed | Acceptance result |
| --- | --- | --- |
| 0 | `test_contracts.py`, `test_characterization.py`, `test_local_supabase.py`, TypeScript contract compile, existing ZIP baseline | Fixture round-trip and denial by scope, parser and dedup characterization, real Auth project and scan lifecycle. The CI workflow references the pin and parser checks. Hosted execution remains pending. Trivy 0.73.0 was executed. Checkov 3.3.16 and Semgrep 1.176.1 were checked as pins with parser fixtures. |
| 1 | `test_supply_chain_evidence.py`, `test_finding_links.py`, `test_local_trivy.py`, `test_local_zip_sbom.py`, `test_openvex_import.py` and Phase 7 route test | Real Trivy scanned the same cached public OCI digest twice and reproduced findings and component/dependency content. A real ZIP with no reportable inventory captured the incomplete SBOM. CycloneDX JSON shape, provenance, scan-specific finding link matching, reviewer history, import limits, atomic storage, retries, format-disabled behavior and alternate scope passed. |
| 2 | `test_graph_storage.py`, `test_repository_projection.py`, [SQL policy fixture](fixtures/rls_scope.sql) | Scoped identities, repeatable persistence, orphan and duplicate reconciliation, rejected scanner-only claims on customer documents, depth and snapshot bounds, and restrictive SQL policy rollback. |
| 3 | `test_dependency_paths.py`, `test_verified_path_receipts.py`, both graph HTTP tests and browser smoke | Declared-only and mixed evidence remain Potential Lead. Explicit parsed dependency paths produce Evidence-backed Path. The signed-off receipt input fixture matches exact ordered edges and scope. Mock P1 inputs verify ordering by supplied score and KEV before paging. The local API uses neither mock as live evidence. |
| 4 | `test_reachability.py`, `test_finding_context.py`, pinned binary and help | All six passive scanner contexts and every contract status were tested. Incomplete, failed, ambiguous and unsupported states stay inconclusive. OSV-Scanner 2.7.1 with OSV-Scalibr 0.5.3 reported Go and experimental Rust. Go is the implemented output contract. A trusted live Go analysis and Rust validation were outside this run. [Pinned OSV-Scanner CLI and tagged documentation](https://github.com/google/osv-scanner/releases/tag/v2.7.1) |
| 5 | `test_depsentry.py`, `test_osv_ranges.py`, frozen reference replay via the CLI | Four ecosystems and a read-only SQLite snapshot. Public capture yielded 50 advisories and 164 skipped range records. Offline replay of the four-component fixed corpus gave 46 pairs per engine, 46 shared, zero differences and Jaccard 1.0. The sample records limited corpus agreement. [OSV schema](https://ossf.github.io/osv-schema/) |
| 6 | `test_supply_chain_signals.py` and the scoped signals route test | Exact affected-package OSV and explicit SPDX evidence, version and time validation, source restrictions and reviewed spelling, AI-suggested name and abandonment fixtures. Live provider verification remains external. |
| 7 | `test_local_handoff.py`, `test_route_acceptance.py`, browser fixtures, SQL apply/down and handoff documentation | Scope matrix, resource limits, p95, reviewer import and export state, and rebuild, rollback and handoff. [Acceptance matrix](../P2_ACCEPTANCE_MATRIX.md). |

Public format checks used the bundled strict CycloneDX validator, vexctl 0.4.4 to parse and merge four generated OpenVEX status documents, and the official CSAF 2.0 schema for all four CSAF statuses. [vexctl release](https://github.com/openvex/vexctl/releases/tag/v0.4.4) · [OASIS CSAF 2.0 schema](https://docs.oasis-open.org/csaf/csaf/v2.0/os/schemas/csaf_json_schema.json)

## Frontend formatting investigation

All 21 errors were baseline `prettier/prettier` diagnostics. Only those diagnostics were fixed in shared frontend files.

| File | Fixed |
| --- | ---: |
| `src/components/dashboard/FindingDetailDialog.tsx` | 2 |
| `src/components/dashboard/findingColumns.tsx` | 2 |
| `src/components/dashboard/primitives.tsx` | 3 |
| `src/lib/api.ts` | 3 |
| `src/lib/dastScan.tsx` | 1 |
| `src/lib/queries.ts` | 1 |
| `src/lib/security.ts` | 1 |
| `src/routes/dashboard.compliance.tsx` | 1 |
| `src/routes/dashboard.integrations.tsx` | 7 |

For command and configuration reproduction, use the [local setup runner](<../Phase-0 (Ground Truth and Safety Net)/local/README.md>) in test and build modes, frontend `npm run lint`, the [graph browser harness](smoke_graph.mjs) and the [offline comparison command](<../Phase-5 (Depsentry SCA Engine)/README.md>). Validation used loopback for all app and database operations.
