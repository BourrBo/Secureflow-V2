# Closure increment file review

Paths below were modified or created after the prior audit manifest. Generated runtime and build folders are outside the list.

The root backend requirements pin uses the existing SPDX parser dependency. Other runtime changes are inside P2 packages and the Phase 3 UI. Existing application auth, scanning, deduplication, startup, and P1/P3/P4 modules were outside this increment.

| File | Owner |
| --- | --- |
| `backend/p2/phase01/finding_links.py` | Phase 1 |
| `backend/p2/phase01/store.py` | Phase 1 |
| `backend/p2/phase03/context.py` | Phase 3 |
| `backend/p2/phase03/paths.py` | Phase 3 |
| `backend/p2/phase03/routes.py` | Phase 3 |
| `backend/p2/phase04/osv_artifacts.py` | Phase 4 |
| `backend/p2/phase04/receipts.py` | Phase 4 |
| `backend/p2/phase04/routes.py` | Phase 4 |
| `backend/p2/phase04/store.py` | Phase 4 |
| `backend/p2/phase05/compare_corpus.py` | Phase 5 |
| `backend/p2/phase05/depsentry.py` | Phase 5 |
| `backend/p2/phase06/licenses.py` | Phase 6 |
| `backend/p2/phase06/sources.py` | Phase 6 |
| `backend/requirements.txt` | Shared backend, Phase 6 dependency |
| `secureflow/P2-Context-and-Supply-Chain/P2_ACCEPTANCE_MATRIX.md` | P2 coordination |
| `secureflow/P2-Context-and-Supply-Chain/P2_INTEGRATION_MANIFEST.md` | P2 coordination |
| `secureflow/P2-Context-and-Supply-Chain/P2_PROGRESS.md` | P2 coordination |
| `secureflow/P2-Context-and-Supply-Chain/Phase-3 (Attack Paths API and Graph UI)/ContextGraph.tsx` | Phase 3 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-3 (Attack Paths API and Graph UI)/README.md` | Phase 3 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-3 (Attack Paths API and Graph UI)/test_dependency_paths.py` | Phase 3 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-4 (Reachability Adapters)/README.md` | Phase 4 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-4 (Reachability Adapters)/test_finding_context.py` | Phase 4 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-4 (Reachability Adapters)/test_receipts.py` | Phase 4 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/closure-comparison.json` | Phase 5 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/CLOSURE_COMPARISON.md` | Phase 5 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/fixtures/depsentry-closure-corpus.cdx.json` | Phase 5 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/fixtures/depsentry-closure-reference.json` | Phase 5 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/README.md` | Phase 5 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/test_osv_ranges.py` | Phase 5 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-6 (Supply Chain Intelligence)/README.md` | Phase 6 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-6 (Supply Chain Intelligence)/test_supply_chain_signals.py` | Phase 6 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/bench_graph.py` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/closure-app.ps1` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/closure-load.json` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/closure-schema.ps1` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/CLOSURE_FILES.md` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/CLOSURE_REPORT.md` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/FINAL_TEST_REPORT.md` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/HANDOFF.md` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/MIGRATED_GRAPH_DEMO.png` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/MIGRATED_P2_SCHEMA.sql` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/MIGRATED_POTENTIAL_LEAD.png` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/MIGRATED_VALIDATION.md` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/smoke_graph.mjs` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/test_migrated_closure.py` | Phase 7 |
| `secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/test_route_acceptance.py` | Phase 7 |
