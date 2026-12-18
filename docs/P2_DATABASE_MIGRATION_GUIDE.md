# P2 database migration guide

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_MIGRATION_AND_ROLLBACK_GUIDE.md).

Use a fresh disposable Supabase workdir for verification. For this run the distinct project was `secureflow-v2-p2-integration-20261203`, using Auth/API port 54621 and DB port 54622. The Phase 0 provisional core and auxiliary SQL files are test fixtures. The target's full core schema must come from the deployed environment owner.

1. In the disposable test environment, apply `Phase-0 (Ground Truth and Safety Net)/local/provisional_core.sql` and `provisional_auxiliary.sql`. Run the archived V2 `backend/scripts/migrate_dedup_lifecycle.py` against that environment only. Existing deployments must already have equivalent V2 data structures.
2. Run Phase 0 `local/target_preflight.sql` using `psql -X -v ON_ERROR_STOP=1`. It checks the namespace, core and legacy supply-chain schema, UUID ownership, composite scan key, actual cascading deletion keys and V2 risk columns. Inspect existing object and migration history before choosing any migration sequence.
3. Apply the following reviewed phase-local files in order. Each file is transactional. Preserve a migration ledger and stop at the first failure.

| Step | File under the eight-phase tree |
| --- | --- |
| 1 | Phase 1 `migrations/001_supply_chain.sql` |
| 2 | Phase 2 `migrations/001_graph.sql` |
| 3 | Phase 1 `migrations/002_openvex_import.sql` |
| 4 | Phase 2 `migrations/002_live_scope.sql` |
| 5 | Phase 1 `migrations/003_evidence_lifecycle.sql` |
| 6 | Phase 1 `migrations/004_vex_publication.sql` |
| 7 | Phase 1 `migrations/005_scan_coverage.sql` |
| 8 | Phase 2 `migrations/003_application_root.sql` |

4. Run the Phase 7 PostgreSQL role fixture on the disposable instance, followed by authenticated graph, review and deletion regressions. Use private service credentials with the runtime role approved for the deployment. Keep production credentials out of the repository.
5. In local settings enable `P2_CONTEXT_ENABLED=true` and `VITE_P2_CONTEXT_ENABLED=true`. Enable `P2_VEX_IMPORT_ENABLED` only where verified. Publisher identity fields alone cannot grant CSAF approval. See the original Phase 7 remediation configuration for optional feed settings.

For Windows, use a dedicated Supabase CLI workdir and set unique ports in its generated config before starting it. Run `supabase status --workdir <test-workdir>` and transfer the displayed local settings to the test shell without recording credentials. Start the FastAPI server from `backend` and the Vite application from `secureflow`. For the tested non-default frontend port, set `CORS_EXTRA_ORIGINS=http://127.0.0.1:5194`.
