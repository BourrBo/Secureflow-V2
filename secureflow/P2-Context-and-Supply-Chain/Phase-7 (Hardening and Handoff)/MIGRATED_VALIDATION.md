# Migrated Supabase and performance validation

December 3, 2026 · Windows 11 · AMD Ryzen 7 5800H, 8 cores and 16 logical processors, 15.4 GiB host RAM. The Docker VM reported 16 logical CPUs and 7.46 GiB available RAM. Supabase CLI 3.5.0 and PostgreSQL 17.12 were used.

The closure stack used a separately named Docker project with loopback gateway 54421, PostgreSQL 54422, frontend 5184 and API 8014. Both isolated P2 migrations were applied on top of the provisional core and earlier P2 schema. No core rows or credentials were copied from the working stack. Vector and Logflare were excluded as in the working environment.

Real Supabase Auth, the existing application lifecycle, RLS through PostgreSQL's authenticated role, graph reads and rebuild, CycloneDX, enabled OpenVEX import, OpenVEX and CSAF exports, non-owner denial and reachability were exercised in the migrated stack. A scoped fixture provider exercises the trusted receipt and risk inputs independently of their external producers.

The recovery drill archived the P2 OpenVEX source table, rolled back both migrations, confirmed the existing reviewer decision still loaded, reapplied both migrations, restored the archive and retried the same source bytes. The original review ID and source digest survived. The archive was disposable.

The browser signed in to the migrated Auth service, imported and rebuilt CycloneDX, tested scanner and finding filters, inspected edge evidence, switched to table view and exercised lazy expansion. Both [evidence-backed](MIGRATED_GRAPH_DEMO.png) and [declared-only](MIGRATED_POTENTIAL_LEAD.png) paths were captured with synthetic fixtures.

After validation the temporary API and frontend were stopped and the named closure Supabase project was stopped with its own volumes retained. The original app login, API OpenAPI route and Studio each returned HTTP 200. Its original PostgreSQL container reported healthy.

## Repeat the tests

The separate CLI project ID is `secureflow-p2-closure`. Generate its own local configuration and offset 5432x ports to 5442x. Set Auth's site URL to port 5184 and choose an unused edge inspector port. Start with Vector and Logflare excluded. Point [closure-schema.ps1](closure-schema.ps1) to that project's CLI work directory and run `base`, `upgrade` and `check`. Use [closure-app.ps1](closure-app.ps1) with the same CLI and work directory. Test, backend, frontend, build, browser and load modes supply the appropriate local environment for the subprocess. Browser mode also needs the existing Playwright package location in `P2_BROWSER_PACKAGE_JSON`. Run the load client after starting the closure backend. Database programs use loopback and Docker bindings specific to the closure project.

The recovery test performs the down/up drill within the disposable project. Keep the import feature disabled during a real rollback and preserve the imported source archive before executing the Phase 1 down file. The [migrated schema-only export](MIGRATED_P2_SCHEMA.sql) describes the disposable `sf_p2` schema and omits evidence rows and grants. [Rollback guide](AUDIT_ROLLBACK.md)

## Final regression results

| Check | Result |
| --- | --- |
| Full backend and all eight P2 phase suites | **163 passed**, three existing framework deprecation warnings, 104.49 seconds. The existing sequential graph test measured 689.5 ms p95 for 2,450 nodes and 2,449 edges. |
| Static and build regression | Backend and P2 Ruff, dependency check, full frontend lint, both TypeScript checks and Vite production build passed. Frontend lint reported zero errors and 28 existing Fast Refresh warnings. |
| Active browser | Migrated Auth + running FastAPI + Vite passed. The API fixture independently exercises environment and KEV filtering with the scoped provider. |
| Reachability support | Pinned OSV-Scanner 2.7.1 and OSV-Scalibr 0.5.3 CLI checked. Go format and scope fixtures passed. Experimental Rust is disabled. Actual external run provenance remains open. |
| Scanner and supply-chain regression | The suite includes the real Trivy public digest pair and ZIP scan and the immutable CycloneDX/OpenVEX/CSAF format and scoped review cases. The 18-release offline comparison was independently replayed without a live scanner or advisory request. |

## Concurrent graph workload

Four concurrent client workers issued requests for two authenticated users with separate projects. Per size the driver sent 60 graph reads, 24 bounded path reads and 16 mixed rebuild/read requests. All 300 normal requests returned HTTP 200. Separate checks rejected a wrong owner, a page over the configured bound, a depth over six and a body over 2 MiB. Returned edges always referred to nodes present in the response. Path requests were limited to 24 results and depth six.

| Nodes / edges per project | Graph reads p50 / p95 / p99 | Path reads p50 / p95 / p99 | Mixed rebuild/read p50 / p95 / p99 |
| --- | ---: | ---: | ---: |
| 64 / 63 | 565 / 644 / 657 ms | 410 / 497 / 500 ms | 436 / 508 / 517 ms |
| 512 / 1,021 | 606 / 713 / 739 ms | 586 / 676 / 693 ms | 772 / 1,067 / 1,134 ms |
| 2,450 / 9,790 | 1,268 / 1,555 / 1,597 ms | 1,314 / 1,629 / 1,640 ms | 3,297 / 4,575 / 5,165 ms |

The backend working set went from approximately 88 MiB to 160 MiB, with a process-reported peak near 184 MiB and about 234 additional CPU seconds across the run. The largest observed PostgreSQL container memory sample was 319.4 MiB and coincided with a 14.05% Docker CPU sample. CPU and database memory are sampled observations. The largest graph fits the configured 2,500-node and 10,000-edge limits. The test used one backend worker on the local Windows stack. It does not set an acceptance latency or establish production concurrency, deployment overhead or external service capacity.

[Machine-readable workload results](closure-load.json) · [Workload source](bench_graph.py)
