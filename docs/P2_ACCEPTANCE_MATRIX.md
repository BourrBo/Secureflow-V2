# V2 P2 roadmap acceptance matrix

> The v3 local assessment is 13/13 mandatory slices, with full roadmap acceptance at 0/14 and production readiness at 0/6. See the [final closure matrix](P2_FINAL_REQUIREMENT_CLOSURE_MATRIX.md) and [v3 report](P2_FINAL_LOCAL_CLOSURE_REPORT.md). The table below preserves the original integration assessment for the other slices.

The source column summarizes the implementation record plus the earlier independent audit. It is historical evidence. The local V2 column is the scope exercised or inspected for this integration. Full delivery additionally requires the Unified Plan sections 13 and 14 gates, including reviewed integration evidence.

| Task | Original P2 status | V2 implementation and local evidence | Final acceptance and remaining evidence |
| --- | --- | --- | --- |
| P2-0 | Fixtures and mock contracts available | Phase 0 Python/TS fixtures and migration preflight. Characterization uses the V2 APIs and scoped risk lookup. The exact ledger retains all 180 original tests. | Local slice verified. Published contract approval and hosted review open. |
| U2.1 | Existing graph evidence and browser tests | V2 `routes/attack_paths.py` and existing dashboard page remain. P2 Phase 3 graph has a browser smoke and scoped risk projection. | Partial. V2 legacy end-to-end evidence mapping and reviewed UI acceptance open. |
| U2.2 | P2 SBOM/VEX and provenance tested | V2 1.7 and P2 Phase 1 verification includes common input fingerprints, scan ownership and scoped VEX version review. | Partial. Canonical record convergence and hosted CI open. |
| U2.3 | Trivy public digest proof and provider fixtures | SCA/container capture hooks and provider compatibility in V2. Public digest regression uses local Auth. | Local public flow verified. Private registry evidence open. |
| U2.4 | Trivy, Checkov and Semgrep pins and canaries | Both backend Dockerfiles use pinned Trivy archives. CI config enrolls the planned branch. | Local fixture verified. Hosted required-check evidence open. |
| N2.1 | Stable scoped identities and application root fix | Phase 2 identity/graph tests cover PURL, declared roots, scoped native IaC data and reconciliation. | Partial. Authoritative endpoint, deployment and organization identities open. |
| N2.2 | Bounded PostgreSQL graph and scoped history | Phase 2 SQL, graph rebuild and role tests on the disposable schema. The read workload uses real HTTP and Postgres. | Local user and organization-boundary denial tested. Authoritative project tenancy and deployed schema open. |
| N2.3 | Evidence ladder and scoped receipt fixtures | P2 Phase 3 strict promotion verified on synthetic topology and reviewed metadata. Uses V2's saved risk version and KEV. | Partial. Active authorized validation excluded and independent evidence producer open. |
| N2.4 | Six passive adapters and trusted Go intake fixtures | Phase 4 parser, receipt and assessment regressions. Graph and finding use the same decision. Unsupported inputs stay inconclusive. A current feed cannot revive stale observations. | Partial. P4 sandbox and authoritative live producer open. |
| N2.5 | Dependency graph filters and browser support | Phase 3 UI checks enabled filters, evidence, lazy expansion and table fallback plus the disabled direct-route behavior. Workload records local graph latency. | Local UI slice verified. Live environment producer and agreed scale limit open. |
| N2.6 | Offline four-ecosystem Depsentry and corpus comparison | Maven, NuGet, RubyGems and Composer OSV release ordering and intervals verified against 44 labeled cases and a frozen Trivy comparison. Withdrawal and offline lifecycle pass. Trivy remains default and fallback. | Local slice complete. Production freshness and comparison criteria open. [Reference results](P2_DEPSENTRY_REFERENCE_CORPUS.md) |
| N2.7 | CycloneDX and OpenVEX import, CSAF round-trip and publication controls | Phase 1 per-review approval, source bytes, history, and export. CSAF schema validation and OpenVEX parser checks passed locally. | Partial. Canonical profile migration, approved publisher and independent review open. |
| N2.8 | Repository, license and curated signal adapters with provenance | Phase 6 fresh/digest-pinned planned-source checks and source/timestamp tests. | Partial. Actual approved live feed and authority evidence open. |
| N2.9 | Deferred optional AI-BOM | No new AI-BOM changes. | Deferred. |

[Detailed local evidence](P2_INTEGRATION_TEST_RESULTS.md) · [Historical P2 acceptance](<../secureflow/P2-Context-and-Supply-Chain/P2_ACCEPTANCE_MATRIX.md>)
