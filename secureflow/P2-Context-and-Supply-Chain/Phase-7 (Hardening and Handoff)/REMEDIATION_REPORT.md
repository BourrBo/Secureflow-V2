# SecureFlow P2 remediation handoff

December 3, 2026

The audit's 12 findings now have a P2 implementation change and regression evidence at the relevant local boundary. The two high-severity issues were reproduced before the changes. Deleting a scan left one physical SBOM, and a project owner could export final CSAF without publisher approval. The disposable PostgreSQL test now proves physical cascade deletion and an atomic retention exception. The publisher flow now requires an exact-scope approval before export and defaults to refusal when a trusted authority is unavailable.

The security graph carries customer and scanner evidence origins through persistence, paths and the UI. A customer dependency remains a Potential Lead. Native dependency structure can support promotion, and a higher validation label requires a current authorized review with matching supporting edges. Scanner intake verifies approved artifact scope and, for the supported parser, exact Go module, version and advisory. Missing or incomplete evidence preserves an inconclusive or passive result.

Trivy coverage distinguishes absent, partial, empty and failed evidence. The graph preserves valid application roots and can persist approved Checkov resource observations. Graph reads are consistent across concurrent rebuilds, while admission limits and SQL deadlines bound local work. Depsentry indexes advisory withdrawal and revision state without rewriting historical snapshots. Signal feeds carry exact operator-approved hashes and freshness information. The VEX review API adds scoped cursor pagination.

## Development services

At the initial inspection, the original frontend and API processes had exited and no longer listened on ports 5173 and 8000. The surviving logs do not identify the initiating event. On resumption Docker itself was unavailable because its Windows daemon pipe no longer existed. The installed Rancher Desktop was started normally and restored the existing containers from their volumes. The existing Edge Runtime containers also started again. The original app restarted using its existing Phase 0 scripts. Its login page, API health, Supabase Auth health and Studio each returned HTTP 200. The original database received no remediation migrations. Vector and Logflare remain excluded as documented in [the observability investigation](OBSERVABILITY_INVESTIGATION.md).

## Validation and limits

The checks use the disposable Supabase project and provisional local schema. Local publisher tests use a fixture authority while exercising real Supabase Auth and database persistence. Browser, graph workload, regression, public digest repeatability, frozen Depsentry comparison and SQL-role outcomes are in the [test report](REMEDIATION_TESTS.md). Near-limit latency remains a measured development result. Production limits and admission targets need integration-owner acceptance.

No original deployed schema, private registry account, hosted CI or upstream P1/P3/P4 capability was used. Production accounts and databases were outside this run. P2 remains bounded by identity and evidence available from its existing sources. No integration verdict is assigned here.

## Open integration gates

| Owner | Acceptance still required |
| --- | --- |
| Integrator and database owner | Original schema and composite key, migration sequencing, approval to reconcile historical orphan evidence, deployed account lifecycle, rollback and backups. |
| Publisher authority and P4 | Bind the approved publisher permission provider, establish audit and retention workflow, and verify organization enforcement with the real role contract. |
| P1 and graph data owners | Supply approved score version, KEV and environment information. Reconfirm the original context-view compatibility against the original fixtures. |
| P3 and controlled analysis owners | Provide reviewed endpoint and validation receipts and authoritative native analysis evidence from an approved runner. |
| Private registry owner | Supply sandbox credentials and provider manifest evidence for end-to-end private digest repeatability. |
| Supply-chain data owner | Confirm approved providers, snapshot freshness, explicit supersession authority and the remaining version range and corpus coverage boundaries. |
| Release and platform owners | Run the hosted canaries on the integration branch, verify deployment and define graph concurrency and p95/p99 targets. |

## Handoff artifacts

- [Finding register](REMEDIATION_REGISTER.md) with all A01–A12 dispositions and acceptance conditions.
- [Phase-wise acceptance matrix](../P2_ACCEPTANCE_MATRIX.md) and [integration manifest](../P2_INTEGRATION_MANIFEST.md) for all 14 roadmap tasks.
- [Test evidence](REMEDIATION_TESTS.md), [workload results](REMEDIATION_GRAPH_LOAD.json) and [changed-file ledger](REMEDIATION_FILES.md).
- [Configuration](REMEDIATION_CONFIGURATION.md), [rollback guide](REMEDIATION_ROLLBACK.md) and [sanitized disposable schema](REMEDIATED_P2_SCHEMA.sql).

The handoff is available for a separate independent re-audit.
