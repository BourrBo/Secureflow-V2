# Audit remediation changed-file ledger

The independent audit recorded SHA-256 values for 315 paths. Comparing that receipt to the current workspace produced 47 changed baseline files and no missing baseline files. The comparison used filesystem bytes. Earlier handoff files outside these entries remain historical. The current workspace contains pre-existing work outside this remediation's file set.

The table lists modified and added paths. Paths beginning with `backend/` or `.github/` are relative to the SecureFlow project root. The phase-local paths use the eight existing P2 folders.

| Phase | Modified | Added |
| --- | --- | --- |
| 0 | `.github/workflows/ci.yml`, `backend/Dockerfile`, `backend/p2/phase00/contracts.py`, `contracts/p2-v1.ts`, `fixtures/contracts-v1.json`, `test_characterization.py` | `backend/p2/phase00/evidence_feed.py` |
| 1 | `backend/p2/phase01/capture.py`, `evidence.py`, `routes.py`, `store.py` in the same package, shared `backend/routes/projects.py` and `backend/routes/findings.py`, `README.md`, `test_supply_chain_evidence.py` | `backend/p2/phase01/publication.py`, `migrations/003_evidence_lifecycle.sql`, `004_vex_publication.sql`, `005_scan_coverage.sql` and the three corresponding `rollback/*.down.sql` files |
| 2 | `backend/p2/phase02/graph.py`, `identity.py` and `store.py` in the same package, `README.md`, `test_graph_storage.py` | `backend/p2/phase02/asset_source.py`, `migrations/003_application_root.sql`, `rollback/003_application_root.down.sql` |
| 3 | `backend/p2/phase03/asset_filters.py`, `paths.py` and `routes.py` in the same package, `README.md`, `ContextGraph.tsx`, `test_dependency_paths.py`, `test_verified_path_receipts.py` | `backend/p2/phase03/budget.py`, `backend/p2/phase03/validation_source.py` |
| 4 | `backend/p2/phase04/receipts.py`, `routes.py` and `store.py` in the same package, `README.md`, `test_finding_context.py` | `backend/p2/phase04/assessment.py`, `backend/p2/phase04/native_evidence.py` |
| 5 | `backend/p2/phase05/depsentry.py`, `README.md` |  |
| 6 | `backend/p2/phase06/routes.py`, `README.md` |  |
| 7 | `HANDOFF.md`, `bench_graph.py`, `closure-app.ps1`, `closure-schema.ps1`, `fixtures/rls_scope.sql`, `smoke_graph.mjs`, `test_local_handoff.py`, `test_migrated_closure.py`, `test_route_acceptance.py` | `test_audit_remediation.py`, `REMEDIATED_P2_SCHEMA.sql`, `REMEDIATION_CONFIGURATION.md`, `REMEDIATION_FILES.md`, `REMEDIATION_REGISTER.md`, `REMEDIATION_REPORT.md`, `REMEDIATION_ROLLBACK.md`, `REMEDIATION_TESTS.md` and `REMEDIATION_GRAPH_LOAD.json` |
| P2 root | `conftest.py`, `P2_ACCEPTANCE_MATRIX.md`, `P2_INTEGRATION_MANIFEST.md` |  |

Shared route changes are limited to the explicit hold conflict response. The Dockerfile and root workflow are shared Phase 0 canary entry points. The current run performed no Git operations.
