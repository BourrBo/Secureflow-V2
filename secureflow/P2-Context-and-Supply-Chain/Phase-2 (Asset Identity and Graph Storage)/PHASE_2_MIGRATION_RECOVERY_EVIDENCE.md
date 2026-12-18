# Migration recovery evidence

The synthetic rehearsal replayed all ten archived migrations in source and destination on compatible PostgreSQL 17.6. It used fresh databases in the task-owned local container and matching owner/scan/evidence fixtures. No production database or original development database was used.

| Step                                          | Result                                                                                                                                                                                  |
| --------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Clean bootstrap and graph 001 plus dependents | Both fixtures applied the Phase 0 core/stub, native dedup extensions, preflight, then Phase 1 and Phase 2 SQL in established order through 007.                                         |
| Seed and preserve                             | Seeded separate native SBOM, native VEX, finding, P2 BOM, review and hold. Graph stored one snapshot, two nodes and one edge.                                                           |
| Backup                                        | PostgreSQL graph-only data dump produced exactly three COPY sections in FK order. SHA-256 recorded in the log.                                                                          |
| Guard negative cases                          | Wrong database, missing required source document, bad expected edge count and populated destination all refused. Failure during import left the destination empty.                      |
| Restore                                       | Exact graph rows, scope, evidence reference and projection history matched source in the compatible clone.                                                                              |
| Rebuild                                       | Existing store reconstructed exactly the original graph and retained the same row set and relationship IDs.                                                                             |
| RLS and protected history                     | Owner/foreign reads and direct authenticated-write denial passed. Source/destination native SBOM/VEX, findings, P2 document/review and holds matched their respective before snapshots. |

The two initial harness attempts stopped on a binding issue in the preflight SQL execution and an invalid fixture-native SBOM format string. The harness was corrected and ran again with newly named synthetic databases. The accepted rehearsal is the final run.

Exact commands and migration order are in the [recovery runbook](PHASE_2_ROLLBACK_AND_RECOVERY_GUIDE.md) and [runnable rehearsal](recovery/rehearse_graph_recovery.py). [Executed results and backup receipt](PHASE_2_EVIDENCE/graph-recovery.log)
