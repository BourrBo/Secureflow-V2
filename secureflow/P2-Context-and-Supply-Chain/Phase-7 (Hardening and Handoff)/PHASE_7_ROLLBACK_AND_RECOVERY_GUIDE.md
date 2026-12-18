# Rollback and recovery guide

Verify both Phase 6 and Phase 7 checkpoint hashes and extract to separate clean paths. Compare the Phase 7 change register and active deployment manifest before reverting. Turn off authorized local P2 environment switches to limit exposure while planning the rollback. Restore only reviewed P2-owned files after preserving independent work and current evidence. No Phase 7 migrations require reversal.

Do not change existing retention, delete unrelated containers or restore shared databases using a provisional schema. A data owner or database operator must approve operational recovery with the real ledger, grants, backup and cutover. The established graph-only Phase 2 P2-001 recovery can be rehearsed through the existing script on empty disposable targets, keeping native evidence, histories and holds.

[Changed files](PHASE_7_CHANGED_FILES.csv) · [Graph rebuild](PHASE_7_GRAPH_REBUILD_RUNBOOK.md)
