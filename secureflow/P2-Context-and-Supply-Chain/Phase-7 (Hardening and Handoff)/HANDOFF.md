# SecureFlow P2 handoff

The December 3 independent audit remediation supersedes historical closure claims. Start with the [remediation report](REMEDIATION_REPORT.md), [finding register](REMEDIATION_REGISTER.md), [test report](REMEDIATION_TESTS.md), [updated acceptance matrix](../P2_ACCEPTANCE_MATRIX.md), and [integration manifest](../P2_INTEGRATION_MANIFEST.md). The [rollback guide](REMEDIATION_ROLLBACK.md), [configuration](REMEDIATION_CONFIGURATION.md), [changed-file ledger](REMEDIATION_FILES.md), and [disposable schema export](REMEDIATED_P2_SCHEMA.sql) describe the current handoff. A separate independent re-audit determines integration readiness.

## Historical implementation closure

Latest evidence is in the [closure report](CLOSURE_REPORT.md), [migrated validation](MIGRATED_VALIDATION.md) and [expanded Depsentry comparison](<../Phase-5 (Depsentry SCA Engine)/CLOSURE_COMPARISON.md>). The 135-test snapshot and the earlier sequential latency below are historical.

See the [closure file review](CLOSURE_FILES.md) for the current work and the [migrated schema export](MIGRATED_P2_SCHEMA.sql) for the disposable database. The original handoff artifacts remain available for comparison.

Use the [phase-wise acceptance matrix](../P2_ACCEPTANCE_MATRIX.md) as the task-level decision record. It maps the ZIP baseline and final classifications to both roadmap PDFs. The [final test report](FINAL_TEST_REPORT.md), [changed files](CHANGED_FILES.md), [external blockers](EXTERNAL_BLOCKERS.md), [rollback guide](AUDIT_ROLLBACK.md) and [Vector/Logflare investigation](OBSERVABILITY_INVESTIGATION.md) record the local evidence and limits.

The 14 task dispositions include two complete and verified local gates, six partially implemented tasks, four blocked by external dependencies, one implemented task awaiting hosted verification, and one optional deferral. The 135-test final run includes actual local Supabase Auth and PostgreSQL. Both new SQL migrations were verified in disposable databases and kept off the running development schema.

| Deliverable | Location |
| --- | --- |
| Setup, environment, existing core schema versus local reconstruction | [Phase 0 setup](<../Phase-0 (Ground Truth and Safety Net)/local/README.md>) |
| Graph schema and authorization migration | [Phase 2 migrations](<../Phase-2 (Asset Identity and Graph Storage)/migrations>) |
| Immutable SBOM, VEX review and artifact import, public export validation and provenance | [Phase 1](<../Phase-1 (Supply Chain Evidence Foundation)/README.md>) |
| Canonical asset identities and reconciliation | [Phase 2](<../Phase-2 (Asset Identity and Graph Storage)/README.md>) |
| API scopes, limits, path labels and graph rebuild | [Rebuild runbook](REBUILD_RUNBOOK.md) |
| Reachability language and engine support | [Phase 4 support matrix](<../Phase-4 (Reachability Adapters)/README.md>) |
| Fixed offline advisory replay | [Phase 5](<../Phase-5 (Depsentry SCA Engine)/README.md>) |
| Evidence sources and accepted signal types | [Phase 6](<../Phase-6 (Supply Chain Intelligence)/README.md>) |
| Scoped regression and near-limit load tests | [Route test](test_route_acceptance.py), [load test](test_local_handoff.py), [SQL policy check](fixtures/rls_scope.sql) |
| Browser smoke test and screenshots | [Browser test](smoke_graph.mjs), [evidence-backed path](AUDITED_GRAPH_DEMO.png), [declared-only path](AUDITED_POTENTIAL_LEAD.png) |

For the browser smoke test use loopback Supabase, Vite and the P2 API. The script takes an output PNG path and an optional second path for the declared-only fixture, uses a synthetic Auth user and removes its data after testing. It reads the local service-role value from its process environment (`P2_UI_SERVICE_ROLE`) and the existing Playwright package location from `P2_BROWSER_PACKAGE_JSON`. Route requests are confined to loopback. Set `P2_TEST_API_PORT` for a separately launched local backend. Use the existing Vite URL and dashboard route. The live development app continues to use its original backend process.

To demonstrate the evidence ladder, import a fixture with an explicit PURL-backed SBOM dependency, select the source asset, and observe its Evidence-backed Path and evidence reference. The path unit fixtures contrast it with declared-only evidence and wrong-tenant or wrong-chain review records without asserting that either fixture was externally validated. Verified receipt classification is covered by the adapter test.
