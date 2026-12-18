# P2 remediation test evidence

December 3, 2026. The following tests ran with synthetic data. Database and browser mutation used the disposable Supabase closure stack. PostgreSQL reported 17.12.

## Before and after

Five focused checks ran against the pre-remediation code. All five exposed the reported condition. The remaining baseline checks ran against the independent audit copy.

| Finding | Before | After |
| --- | --- | --- |
| A01 | A privileged count returned one SBOM after deletion of its synthetic scan. | Database count is zero. The role fixture checks graph/review descendants. App tests cover project deletion and workspace holds, and direct deletion of the disposable Auth account row checks the provisional schema's account cascade. |
| A02 | An ordinary project owner could export final CSAF, HTTP 200. | Pending final export returns 409 and approval without authority returns 403. A fixture grant shows the exact-scope archived-source approval flow with real Auth and PostgreSQL. |
| A03 | Customer-only input yielded an Evidence-backed Path. | The same structure yields Potential Lead. Mixed paths and reviewed path outcomes are covered. |
| A04 | A mixed inventory lacked an incomplete composition. | The mixed case reports partial coverage. A forced database write violation rolls back the matching SBOM and accepts a valid retry. |
| A05 | The audited default assessment function returned no provider. | A sealed Go artifact enters the common assessment decision. A sealed path review enters the HTTP path route, remains scope-bound and yields to contradictory review evidence. |
| A06 | A withdrawn fixture advisory produced one active Maven match. | The rebuilt index produces zero. Modified or superseded records preserve the older snapshot and only current applicable records match in the refreshed snapshot. |
| A07 | The legacy snapshot read used a shared row lock without a P2 database deadline or admission limit. | Reads take one bounded consistent snapshot. A controlled duplicate rebuild returns 409, and the workload exercised independent projects. |
| A08 | The old selection admitted a six-year-old synthetic signal with an allowed host. | Expired and altered snapshots yield HTTP 503, and a current scope-matched signal records snapshot provenance. |
| A09 | A CycloneDX application root without a PURL disappeared and its dependency became an orphan. | Application root and declared dependency survive projection. Scoped Checkov artifacts persist detached resources, and the same route excludes the foreign-scoped artifact. |
| A10 | The legacy filter vocabulary omitted the trusted Go state and bypassed the shared resolver. | The graph and detail routes use the same scoped decision. A fixture exercises filter and assessment mode together. |
| A11 | The root workflow omitted the intended integration branch. | Local canary checks the branch configuration and pinned release checksums. Hosted enforcement remains open. |
| A12 | The old history query limited its results to 100 and exposed no cursor. | A real database with 102 reviews returns two stable, non-overlapping pages. A foreign account is denied. |

## Test runs

| Check | Observed result |
| --- | --- |
| Full backend and P2 suite | **180 passed**, 3 FastAPI/Starlette deprecation warnings, 114.56 seconds. This includes real disposable Supabase sign-in, PostgreSQL authorization and app tests. |
| Focused publisher regression after final assertion update | **1 passed** with real disposable Auth and PostgreSQL. The fixture authority offering a grant for the wrong review was denied before the exact-scope approval succeeded. |
| Raw PostgreSQL role fixture and four migration files | Role fixture passed, all four down files passed, all four up files passed, then the role fixture passed again. The SQL export contains only the nine private P2 table definitions and related definitions. |
| Frontend ESLint | Exit 0 with 0 errors and 28 existing React Fast Refresh warnings. |
| Frontend TypeScript and build | Application typecheck and production build passed. The separate Phase 0 TypeScript contract check passed. |
| Frontend formatting | Prettier passed for the modified graph UI and shared P2 TypeScript contract. The full lint run reconfirmed zero errors. |
| Browser | Chromium on the migrated disposable frontend passed sign-in, scanner and finding filters, SBOM provenance, evidence, table fallback and lazy expansion. It confirmed Potential Lead for customer-declared topology. |
| Trivy | Actual 0.73.0 scanner tests repeated a local public Alpine manifest digest and compared results and SBOM. Provider credential flows have fixture coverage. The cache was the local December 2 database snapshot, with updates disabled for repeatability. |
| OSV-Scanner | Installed 2.7.1 printed its version and advertised Go plus experimental Rust with build-script execution. The exercised parser case was a sealed synthetic Go artifact. |
| VEX schema | All four emitted CSAF review statuses validated against the public CSAF 2.0 JSON schema with format checking. The authenticated fixture also covered authorized export and original source attribution. |
| Depsentry replay | Frozen 18-release corpus, **75 shared / 5 Depsentry-only / 10 Trivy-only** advisory-package pairs. Includes the operational withdrawal and supersession regressions outside the frozen reference. |
| Original stack | HTTP 200 for original API health, frontend login, Supabase Auth health and Studio after normal Rancher Desktop restart. |

Sources for the format and tooling checks are the [OASIS CSAF 2.0 schema](https://docs.oasis-open.org/csaf/csaf/v2.0/os/schemas/csaf_json_schema.json), [Trivy 0.73.0 release](https://github.com/aquasecurity/trivy/releases/tag/v0.73.0) and [OSV schema](https://ossf.github.io/osv-schema/).

## Graph performance

Four workers and two authenticated users sent 100 measured requests per row, for 300 total. The final run returned 296 HTTP 200 responses and four expected HTTP 409 responses for concurrent rebuilds of the same project. It returned zero unexpected responses and zero 5xx. The benchmark also checked wrong-user access and invalid bounds. Percentiles include all measured responses. The suite's smaller 20-request sample used a separate single-chain 2,450-node/2,449-edge topology.

| Nodes / edges per project | Graph read p95 / p99 | Path read p95 / p99 | Mixed read/rebuild p95 / p99 | Expected 409 |
| --- | ---: | ---: | ---: | ---: |
| 64 / 63 | 771.3 / 779.0 ms | 633.2 / 657.1 ms | 655.9 / 659.0 ms | 0 |
| 512 / 1,021 | 751.2 / 759.3 ms | 782.7 / 794.5 ms | 1,412.1 / 1,422.9 ms | 1 |
| 2,450 / 9,790 | 1,591.5 / 1,601.7 ms | 1,552.1 / 1,559.7 ms | 3,960.0 / 3,985.5 ms | 3 |

The first remediation run returned 293 HTTP 200 and seven expected conflicts, with near-limit p95s of 1,542.5 ms, 1,485.3 ms and 4,830.9 ms. The final run used rebuild inserts of 500 rows per batch, up from 100, and observed a lower mixed p95 of 3,960.0 ms. The independent audit had measured near-limit p95s of 1,235.5 ms for reads, 1,283.7 ms for paths and 3,169.0 ms for mixed traffic. All three final near-limit p95s were above the independent audit run. These are local measurements and support no causal attribution or production latency target. [Final raw workload](REMEDIATION_GRAPH_LOAD.json)
