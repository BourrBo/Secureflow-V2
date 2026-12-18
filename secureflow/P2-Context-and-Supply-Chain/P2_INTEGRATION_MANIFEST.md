# P2 integration manifest

## v6 candidate

v6 retains default-disabled behavior, historical migrations and pending shared patches. The advisory response adds scan/package coverage metadata.

[v6 evidence](../../docs/P2-Sixth-Audit-Remediation/P2_SIXTH_AUDIT_REMEDIATION_REPORT.md)

## Independent audit remediation integration

The [finding register](<Phase-7 (Hardening and Handoff)/REMEDIATION_REGISTER.md>) maps A01–A12 to the repair and its owner. The [changed-file ledger](<Phase-7 (Hardening and Handoff)/REMEDIATION_FILES.md>) records the independent-audit snapshot delta.

| Owning phase | Entry point and cross-phase dependency | Integration detail |
| --- | --- | --- |
| 0 | `backend/p2/phase00/{contracts,evidence_feed}.py` and TypeScript contract | Edge origin is additive and defaults to `unknown` for older payloads. Phases 2, 3, 4 and 6 reuse the trusted operator-file envelope. |
| 0 | Root `.github/workflows/ci.yml` and `backend/Dockerfile` | Shared CI adds `integration/v2`. Docker uses an immutable release archive and architecture checksum. The authorized integrator owns hosted workflow approval. |
| 1 | Evidence API, new isolated Phase 1 migrations, and existing `backend/routes/{findings,projects}.py` | The shared routes return HTTP 409 for the named hold constraint. Existing scanner output and review create/read flows retain their established contracts. CSAF final export now requires exact-scope saved approval. |
| 2 | Phase 2 migration, graph store and Checkov artifact adapter | The scoped application root is a new asset kind. Nodes, edges and source metadata are read from one SQL snapshot. Existing Phase 1 origin controls historical trust labels. |
| 3 | Graph API, path promotion and `ContextGraph.tsx` | The graph uses Phase 4's shared assessment decision and the Phase 0 origin. P1 ranking and environment context remain external dependencies. |
| 4 | Configured native intake and finding assessment | A supplied fixture or approved producer uses the same runtime adapter. P3/P4 own actual authorized review or controlled analysis. |
| 5 | Operational advisory DB index and frozen comparison | Existing immutable offline snapshots continue to match their stored history. New snapshots index current records plus lifecycle state. |
| 6 | Scoped supply-chain signals endpoint | Digest-pinned envelopes add provenance and supersede raw list/policy files. |
| 7 | Closure runner, SQL role fixture, API/browser/performance regression and handoff | Uses Auth 54421, PostgreSQL 54422, API 8014 and UI 5184. Apply and roll back through the [disposable runbook](<Phase-7 (Hardening and Handoff)/REMEDIATION_ROLLBACK.md>). |

Use the [operator configuration](<Phase-7 (Hardening and Handoff)/REMEDIATION_CONFIGURATION.md>) for exact file settings and trust boundaries. P2 runtime additions use the existing `backend/p2/phaseNN` package layout, with phase-local migrations, fixtures, UI and documentation in the eight-phase tree.

Phase numbers follow the dedicated P2 phased plan. Task IDs follow Appendix C of the Unified Four-Person Plan. Paths prefixed with `repo/` are relative to the SecureFlow project root. Other paths are relative to this P2 folder or to the named phase.

| Owner | Task IDs | New files and implementation mapping | Cross-phase or shared dependencies |
| --- | --- | --- | --- |
| Phase 0 | P2-0, U2.4 | `BASELINE_AUDIT.md`, `contracts/p2-v1.ts`, `contracts/tsconfig.json`, `fixtures/contracts-v1.json`, `fixtures/scanner-canaries.json`, `test_contracts.py`, `test_characterization.py`, `test_local_supabase.py`, `local/README.md`, `local/supabase-dev.ps1`, `local/provisional_core.sql`, `local/provisional_auxiliary.sql`, `local/postgres_auth_stub.sql`, `local/LOCAL_SCHEMA_EXPORT.sql`, `repo/backend/p2/phase00/contracts.py`, shared `conftest.py` | Existing Finding, database queries, dedup and scanner parsers. The draft endpoint interface belongs to P3. |
| Phase 1 | U2.2, U2.3, N2.7 | `repo/backend/p2/phase01/access.py`, `capture.py`, `evidence.py`, `routes.py`, `store.py` in that package, `migrations/001_supply_chain.sql`, `test_supply_chain_evidence.py`, `test_local_trivy.py` | Existing project, scan and user IDs, Trivy, and registry credential/metadata adapters. |
| Phase 2 | N2.1, N2.2 | `repo/backend/p2/phase02/identity.py`, `graph.py`, `store.py` in that package, `migrations/001_graph.sql`, `test_graph_storage.py` | Phase 0 graph contract and Phase 1 stored SBOM evidence. Organization assignment remains with P4. |
| Phase 3 | U2.1, N2.3, N2.5 | `ContextGraph.tsx`, `test_dependency_paths.py`, `repo/backend/p2/phase03/routes.py`, `paths.py` in that package, `repo/secureflow/src/routes/dashboard.context.tsx` | Phase 0 graph types, Phase 1 document API, Phase 2 graph, shared dashboard and HTTP client. P1 risk/KEV and P3 endpoint data await their contracts. |
| Phase 4 | N2.4 | `repo/backend/p2/phase04/reachability.py`, `routes.py` in that package, `test_reachability.py` | Phase 0 reachability contract and existing scoped Finding reads. P4 sandbox integration remains pending. |
| Phase 5 | N2.6 | `repo/backend/p2/phase05/depsentry.py`, `routes.py`, `compare_corpus.py` in that package, `test_depsentry.py`, `fixtures/depsentry-corpus.cdx.json` | Phase 1 SBOM inventory, optional operator-provided local advisory snapshot and the public OSV comparison source. |
| Phase 6 | N2.8, N2.9 follow-on | `repo/backend/p2/phase06/signals.py`, `routes.py` in that package, `test_supply_chain_signals.py` | Phase 1 SBOM inventory and optional authoritative signal snapshot. |
| Phase 7 | N2.2, N2.4, N2.5, N2.7 acceptance | `REBUILD_RUNBOOK.md`, `test_local_handoff.py`, `LOCAL_GRAPH_DEMO.png` | Existing P2 phases, actual local Auth/PostgreSQL, pending P4 tenant integration. |

Each of the eight phases owns its `README.md`, `CHANGELOG.md` and `ROLLBACK.md` under the same task IDs. `P2_INTEGRATION_MANIFEST.md` and `P2_PROGRESS.md` track the full P2 program. Python execution packages live under `repo/backend/p2/phaseNN` because the existing backend Docker build uses `backend/` as its context. TypeScript and SQL remain in the descriptive phase folders. The local scripts and synthetic SQL do not load into application startup.

## Existing files modified

| File | Task | Reason and shared ownership |
| --- | --- | --- |
| `repo/backend/main.py` | U2.2, N2.3–N2.8 | Register P2 routers behind one feature flag. The integrator owns application startup and the existing lifecycle. |
| `repo/backend/requirements.txt` | N2.1, N2.7 | Declare and pin the CycloneDX validator and PURL canonicalizer already resolved through the scanner stack. |
| `repo/backend/routes/sca.py`, `repo/backend/scanners/trivy_runner.py` | U2.2, N2.7 | Request a full inventory when P2 is enabled, then call the P2 persistence hook after existing finding storage. |
| `repo/backend/routes/container.py`, `repo/backend/scanners/container_runner.py` | U2.3 | Preserve the existing direct scan and use digest-pinned inventory capture when a valid image digest is available. |
| `repo/backend/integrations/app.py` | U2.3 | Consume the existing registry tag metadata and credentials through the P2 digest adapter. The integrations service still owns registry credentials and authorization. |
| `repo/secureflow/src/lib/api.ts` | N2.5 | Export the existing authenticated request helper for the graph page. |
| `repo/secureflow/src/components/dashboard/AppSidebar.tsx` | N2.5 | Add feature-flagged workspace navigation. |
| `repo/secureflow/src/routeTree.gen.ts` | N2.5 | TanStack-generated route registration for the new graph page. |

The shared Finding model, legacy fingerprints, auth middleware, scan lifecycle and production migration order belong to their current owners. The changes reuse these interfaces. Hosted CI and remote migration registration remain pending.

## Migrations, verification and rollback

Apply `001_supply_chain.sql` before `001_graph.sql` in the separate `sf_p2` PostgreSQL schema. The disposable local core test schema is applied separately. Deployment ordering and foreign-key or deletion coordination with production core tables need the integrator's existing schema and review.

See [local verification](P2_PROGRESS.md) for test evidence and unresolved gates. Runtime rollback begins by disabling the P2 backend and frontend flags. Use the phase rollback notes in reverse dependency order for any separately authorized database cleanup.

## Acceptance audit increment

Use the [changed-file manifest](<Phase-7 (Hardening and Handoff)/CHANGED_FILES.md>) for the complete hash-based delta from the current ZIP implementation. The audit used the existing CI workflow for the pin/parser canaries and declared the existing SEMVER library as a mandatory backend dependency. Shared frontend changes were limited to 21 Prettier diagnostics in nine files. Phase 1's `002_openvex_import.sql` and Phase 2's `002_live_scope.sql` follow their base migrations in a disposable environment. Both remain unapplied to the running development database. Hosted CI and migration review remain pending.

## Closure increment

Phase 1 rechecks recorded finding identifiers. Phase 3 owns graph context, environment/KEV filters and bounded path promotion. Phase 4 owns scoped assessment receipts, the finding read query and the OSV artifact validator. Phase 5 owns version matching and the expanded corpus. Phase 6 owns compound SPDX and published malicious-package interval logic. The only shared dependency change is the explicit `license-expression` 30.4.4 pin for Phase 6, using the version already installed by the CycloneDX stack. Phase 7 owns the disposable CLI scripts, recovery test, browser assets and load report. No original migration file or P1/P3/P4 runtime module was modified for closure.

## Phase 0 follow-up traceability

| Requirement | Checkpoint evidence |
| --- | --- |
| P2-0 | Additive graph node fixture, shape parity, current workspace hashes, provisional schema and Auth recheck, independent finding and owner register |
| U2.4 | Same pinned Trivy, Semgrep and Checkov engines, architecture digest canaries, parser assumptions, P2-only Ruff pin and scoped style gates |
| U2.3, N2.2, N2.8 | Main-route digest and validation, foundational recovery and authoritative producers tracked for later phases |
| U2.2 / N2.7 and owner contracts | S06 preserved as owner decision. P1 explanations, P3 endpoints and P4 sandbox and tenancy remain owner-controlled. |

The historical scope/acceptance records above remain intact. See [Phase 0 reconciliation](<Phase-0 (Ground Truth and Safety Net)/PHASE_0_CLAUDE_FINDINGS_RECONCILIATION.md>).

## Phase 1 follow-up traceability

| Requirement | Current verification |
| --- | --- |
| U2.2 | Existing scan-linked SBOM, VEX review history, exact publisher grants, disabled behavior and scoped evidence verified. |
| U2.3 | Strict P2 digest plan and evidence capture verified using a loopback registry. See the pending shared-route wiring and owner approval. |
| N2.7 | P2 CycloneDX 1.5/1.6, native 1.7, public OpenVEX/CSAF validators and transitive context verified in scope. S06 remains a data-owner decision. |

Historical audit rows above retain their original scope. See the [follow-up matrix](<Phase-1 (Supply Chain Evidence Foundation)/PHASE_1_FINDINGS_RESOLUTION_MATRIX.md>).

## Phase 2 follow-up traceability

| Requirement | Current verification |
| --- | --- |
| N2.1 | Canonical repository/commit, package URL, image, infrastructure and service endpoint identity. Existing user/project scope and P4 adapter behavior were exercised without changing runtime identity. |
| N2.2 | PostgreSQL storage, RLS, parent constraints, evidence, deterministic rebuild, reconciliation, resource limits, bounded concurrency and graph-only safe-forward recovery. Recovery kept the applied migration chain byte-identical. |
| Phase 1 carry-forward | Digest and evidence controls, CycloneDX, OpenVEX, CSAF and publication/retention reran. Shared-route wiring and S06 remain with their owners. |

See the [Phase 2 findings matrix](<Phase-2 (Asset Identity and Graph Storage)/PHASE_2_FINDINGS_RESOLUTION_MATRIX.md>) and [Phase 2 blockers](<Phase-2 (Asset Identity and Graph Storage)/PHASE_2_EXTERNAL_BLOCKERS.md>) for outstanding organization, deployment and release-scale controls.

## Phase 3 follow-up traceability

| Requirement | Current verification |
| --- | --- |
| U2.1 | Original native route/service byte comparison, authenticated current native screens in both modes, finding/score/KEV context and scoped existing SBOM and VEX evidence. |
| N2.3 | Path eligibility, deterministic bounds, evidence ladder, authorized receipt scope and stale/partial/contradiction checks, and recorded V2 ranking. |
| N2.5 | Scoped project, kind, scanner, severity, reachability, evidence, environment and KEV filters. Shared graph/table pages, safe evidence selectors and snapshot-aware lazy expansion. |

See the [Phase 3 matrix](<Phase-3 (Attack Paths API and Graph UI)/PHASE_3_FINDINGS_RESOLUTION_MATRIX.md>) and [external owners](<Phase-3 (Attack Paths API and Graph UI)/PHASE_3_EXTERNAL_BLOCKERS.md>). Historical acceptance decisions retain their original scope.

## Phase 4 follow-up traceability

| Requirement | Verified scope |
| --- | --- |
| N2.4 | Six scanner result vocabularies, exact Go OSV input, passive scanner evidence, cautious stale and partial outcomes, scoped reads and asset/finding matching. |
| N2.3 and N2.5 carry-forward | Existing path promotion gates preserved. The opt-in graph and table display the same reachability result. |
| P1, P3 and P4 integration | Recorded scores remain with P1. P3 endpoint and P4 issuer, sandbox, tenancy and review ownership carry forward. |

[Phase 4 findings](<Phase-4 (Reachability Adapters)/PHASE_4_FINDINGS_RESOLUTION_MATRIX.md>) · [External dependencies](<Phase-4 (Reachability Adapters)/PHASE_4_EXTERNAL_BLOCKERS.md>)

## Phase 5 follow-up traceability

N2.6 verification covers the 400-evaluation public corpus, separate native and synthetic boundary checks, pinned Trivy beside the existing offline comparison, snapshot byte approval and continued T01 ordering. Trivy retains default and fallback selection. The operational feed, exact approval and representative release thresholds remain with their owners. [Phase 5 findings](<Phase-5 (Depsentry SCA Engine)/PHASE_5_FINDINGS_RESOLUTION_MATRIX.md>)


### Phase 6 evidence contract

The existing read-only signals route resolves an authorized SBOM before reading pinned local material. P2 owns the observation/source-policy envelopes, classification and graph presentation. Existing P1 risk, P3 native and P4 membership/deployment responsibilities remain external. Source, privacy and legal owners approve official data and operational use. This local checkpoint requires no shared route or migration change. See the Phase 6 approval guide and blocker register for release requirements.

## Phase 7 cleanup checkpoint

Phase 7 verifies the cumulative local P2 implementation and exposes the remaining owner decisions. The Phase 7 requirements CSV maps all 14 roadmap IDs, test evidence, active wiring and the independent local boundary. N2.9 remains optional and deferred. The updated Phase 7 acceptance report records the current decision. Prior findings and acceptance decisions above are historical.

The fresh independent comprehensive audit remains pending. The legacy verdict F, 0/14 full roadmap acceptance and 0/6 production control clearance remain historical baseline results. The current assessment records audit-ready local handoff evidence and keeps every unfulfilled external gate open.


## v5 fifth-audit remediation

A5-03 (N2.3), A5-01/A5-02 (N2.6) and A5-04 (N2.8) passed local developer remediation verification. The fifth-audit independent 10/13 remains the historical independent result. The developer-assessed 13/13 is pending sixth independent verification. Controlled integration remains F, full roadmap remains 0/14, and production control clearance remains 0/6. The rebased Phase 1 review candidate is unapplied. [Current evidence](../../docs/P2-Fifth-Audit-Remediation/P2_FINAL_LOCAL_ACCEPTANCE_MATRIX.md)
