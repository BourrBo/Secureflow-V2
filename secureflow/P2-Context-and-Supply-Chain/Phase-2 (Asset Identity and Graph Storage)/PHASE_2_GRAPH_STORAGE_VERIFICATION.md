# Graph storage integrity

The scope keys in PostgreSQL bind an asset and relationship to the evidence owner, project, scan and BOM digest. Every edge references both existing nodes within that scope. Nodes retain canonical IDs and source references. Snapshot extractor and observation values are joined with evidence provenance when building API edges. Customer evidence remains declared. The single MVCC read prevents mixing row generations during replacement.

| Check                                       | Observed result                                                                                                                                                                                    |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Duplicate edges and orphan references       | Repeated dependency edge collapsed to one. Duplicate component references were withheld and unresolved targets were counted.                                                                       |
| Missing/partial evidence                    | An unavailable scanner inventory produced a partial empty projection. A failed scan with no SBOM could not be rebuilt. Existing owned uploaded history remains evidence scoped to its stored scan. |
| Invalid references and cross-project access | Test DB rejected an edge update to an absent fixture node. Same-owner wrong-project rebuild and unrelated user access were denied by live service.                                                 |
| Deleted scan                                | Removing the synthetic parent scan physically removed graph rows through the existing evidence cascades. The stale document could not rebuild and no graph returned on subsequent read.            |
| Deleted project and retention               | Existing lifecycle regressions preserve physical purge and held evidence semantics.                                                                                                                |
| Repeated and concurrent rebuild             | Atomic replacement, deterministic loaded snapshots and the project lock passed.                                                                                                                    |
| Recovery                                    | Exact restored keys, metadata, values, RLS and native/P2 evidence preservation verified on clone.                                                                                                  |

The runtime graph store and schema are unchanged. [Recovery](PHASE_2_MIGRATION_RECOVERY_EVIDENCE.md) · [Regression results](PHASE_2_REGRESSION_RESULTS.md)
