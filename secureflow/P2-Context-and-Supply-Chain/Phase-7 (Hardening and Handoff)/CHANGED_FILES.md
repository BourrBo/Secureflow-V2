# SecureFlow P2 changed-file manifest

December 3, 2026 · Compared with the working 110-test implementation at audit start.

**32 added, 43 modified, 0 deleted.**

File contents were compared by SHA-256 across the existing backend, frontend source, P2 phase tree and workflow directories. The manifest lists itself as an added deliverable. Generated caches, build outputs and local environment files are excluded.

The shared CI workflow adds the pin/parser canaries. The shared requirements file pins the SEMVER dependency used by the offline matcher. The nine shared frontend files changed only to resolve the identified Prettier diagnostics. The P2 Python implementations run from their numbered packages under the backend build context. No existing database migration was replaced.

| Owner | Audit increment |
| --- | --- |
| Phase 0 | Pin and parser canaries in the existing CI workflow. |
| Phase 1 | Scanner inventory and provenance, exact finding links, OpenVEX import, original artifact retention and rollback. |
| Phase 2 | Canonical graph projection, bounded reads, live scan policies and rollback. |
| Phase 3 | Asset filters, evidence promotion, mock P1 ordering and frontend graph. |
| Phase 4 | Six passive scanner adapters and supported OSV artifact parsing. |
| Phase 5 | Offline advisory ranges, pinned comparison evidence and replay. |
| Phase 6 | Reviewed source checks and license-policy evaluation. |
| Phase 7 | Route isolation, p95 sample, database fixtures, browser evidence and handoff. |

## Added

- `backend/p2/phase01/finding_links.py`
- `backend/p2/phase01/openvex_import.py`
- `backend/p2/phase01/source_metadata.py`
- `backend/p2/phase03/asset_filters.py`
- `backend/p2/phase04/finding_context.py`
- `backend/p2/phase04/osv_artifacts.py`
- `backend/p2/phase05/osv_ranges.py`
- `backend/p2/phase06/sources.py`
- `secureflow/P2-Context-and-Supply-Chain/P2_ACCEPTANCE_MATRIX.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-1 (Supply Chain Evidence Foundation)/migrations/002_openvex_import.sql`
- `secureflow/P2-Context-and-Supply-Chain/Phase-1 (Supply Chain Evidence Foundation)/rollback/002_openvex_import.down.sql`
- `secureflow/P2-Context-and-Supply-Chain/Phase-1 (Supply Chain Evidence Foundation)/test_finding_links.py`
- `secureflow/P2-Context-and-Supply-Chain/Phase-1 (Supply Chain Evidence Foundation)/test_local_zip_sbom.py`
- `secureflow/P2-Context-and-Supply-Chain/Phase-1 (Supply Chain Evidence Foundation)/test_openvex_import.py`
- `secureflow/P2-Context-and-Supply-Chain/Phase-2 (Asset Identity and Graph Storage)/migrations/002_live_scope.sql`
- `secureflow/P2-Context-and-Supply-Chain/Phase-2 (Asset Identity and Graph Storage)/rollback/002_live_scope.down.sql`
- `secureflow/P2-Context-and-Supply-Chain/Phase-2 (Asset Identity and Graph Storage)/test_repository_projection.py`
- `secureflow/P2-Context-and-Supply-Chain/Phase-3 (Attack Paths API and Graph UI)/test_verified_path_receipts.py`
- `secureflow/P2-Context-and-Supply-Chain/Phase-4 (Reachability Adapters)/test_finding_context.py`
- `secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/fixtures/depsentry-reference.json`
- `secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/test_osv_ranges.py`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/AUDIT_ROLLBACK.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/AUDITED_GRAPH_DEMO.png`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/AUDITED_POTENTIAL_LEAD.png`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/CHANGED_FILES.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/EXTERNAL_BLOCKERS.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/FINAL_TEST_REPORT.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/fixtures/rls_scope.sql`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/HANDOFF.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/OBSERVABILITY_INVESTIGATION.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/smoke_graph.mjs`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/test_route_acceptance.py`

## Modified

- `.github/workflows/ci.yml`
- `backend/p2/phase01/capture.py`
- `backend/p2/phase01/evidence.py`
- `backend/p2/phase01/routes.py`
- `backend/p2/phase01/store.py`
- `backend/p2/phase02/graph.py`
- `backend/p2/phase02/identity.py`
- `backend/p2/phase02/store.py`
- `backend/p2/phase03/paths.py`
- `backend/p2/phase03/routes.py`
- `backend/p2/phase04/reachability.py`
- `backend/p2/phase04/routes.py`
- `backend/p2/phase05/compare_corpus.py`
- `backend/p2/phase05/depsentry.py`
- `backend/p2/phase06/routes.py`
- `backend/p2/phase06/signals.py`
- `backend/requirements.txt`
- `secureflow/P2-Context-and-Supply-Chain/P2_INTEGRATION_MANIFEST.md`
- `secureflow/P2-Context-and-Supply-Chain/P2_PROGRESS.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-1 (Supply Chain Evidence Foundation)/README.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-1 (Supply Chain Evidence Foundation)/ROLLBACK.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-1 (Supply Chain Evidence Foundation)/test_local_trivy.py`
- `secureflow/P2-Context-and-Supply-Chain/Phase-2 (Asset Identity and Graph Storage)/README.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-2 (Asset Identity and Graph Storage)/ROLLBACK.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-3 (Attack Paths API and Graph UI)/ContextGraph.tsx`
- `secureflow/P2-Context-and-Supply-Chain/Phase-3 (Attack Paths API and Graph UI)/README.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-3 (Attack Paths API and Graph UI)/test_dependency_paths.py`
- `secureflow/P2-Context-and-Supply-Chain/Phase-4 (Reachability Adapters)/README.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/README.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-6 (Supply Chain Intelligence)/README.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/README.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/REBUILD_RUNBOOK.md`
- `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/test_local_handoff.py`
- `secureflow/src/components/dashboard/findingColumns.tsx`
- `secureflow/src/components/dashboard/FindingDetailDialog.tsx`
- `secureflow/src/components/dashboard/primitives.tsx`
- `secureflow/src/lib/api.ts`
- `secureflow/src/lib/dastScan.tsx`
- `secureflow/src/lib/queries.ts`
- `secureflow/src/lib/security.ts`
- `secureflow/src/routes/dashboard.compliance.tsx`
- `secureflow/src/routes/dashboard.integrations.tsx`
