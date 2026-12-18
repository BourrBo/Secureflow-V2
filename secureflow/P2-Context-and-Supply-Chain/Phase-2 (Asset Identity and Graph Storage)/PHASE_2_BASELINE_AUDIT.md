# Phase 2 baseline audit

**December 4, 2026 · N2.1 and N2.2**

All 674 members of the verified Phase 1 checkpoint matched the integrated working tree before edits. The 27 additional paths were historical v4 remediation receipts already present in the workspace. The filesystem recovery checkpoint contains all 701 eligible pre-change paths. [Baseline hashes](PHASE_2_EVIDENCE/baseline-inventory.json) · [Proposed scope](PHASE_2_EVIDENCE/proposed-changes.txt)

The two original roadmaps define the local asset identity, graph storage and recovery requirements. The Claude follow-up identified incomplete P2-001 recovery, organization plumbing and deployed-schema review. The Phase 0 register distinguishes these from shared P1 migrations. Phase 1's authority and shared-route decision remain external. This checkpoint follows the independent Codex audit baseline and actual migration code.

| Component                | Source and observed behavior                                                                                                                                                                             |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Asset identity           | `backend/p2/phase02/identity.py` uses owner scope and canonical repository+commit, versioned PURL, image digest, source/location/address, and method/path/service. Application roots include project ID. |
| Node and edge projection | `graph.py` derives tenant- and source-attributed edges from explicit SBOM relationships. `asset_source.py` handles scoped Checkov records. Customer topology remains declared.                           |
| PostgreSQL storage       | `store.py` uses composite keys, per-project transaction admission, atomic replacement, and one MVCC result set for reads.                                                                                |
| Migrations               | `migrations/001_graph.sql` creates the graph. 002 adds live-scope RLS including Phase 1 policies. 003 adds application roots. Only 002/003 had discrete down scripts.                                    |
| Organization mapping     | Graph snapshots have a nullable organization column. V2 integration organizations are separate from core owner-scoped projects and scans.                                                                |
| Runtime bounds           | 2,500 nodes, 10,000 edges, depth six, bounded projection work, 8-second rebuild budget and 4-second read statement timeout. Existing Phase 3 callers enforce pages and admission.                        |

The foundational gap was verified by inspecting the old `ROLLBACK.md` and down-file inventory. The old approach manually removed whole graph tables, with no tested graph-only preservation and restoration procedure. [Recovery implementation](PHASE_2_P2_001_RECOVERY_IMPLEMENTATION.md)
