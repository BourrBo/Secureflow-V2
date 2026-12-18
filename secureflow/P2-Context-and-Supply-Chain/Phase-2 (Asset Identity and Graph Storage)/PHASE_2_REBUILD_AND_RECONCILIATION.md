# Rebuild and reconciliation

Use the existing scoped graph rebuild from an owned document and live scan. It takes the per-project advisory transaction lock before loading the SBOM or starting projection. Reconciliation records skipped components, ambiguous duplicate references, unresolved dependencies and partial inventory. Only explicit dependencies become edges. Repeat construction preserves sorted IDs, relationships and references. No customer topology gained scanner or independent validation status.

The new main suite tests exercised duplicate and orphan handling, failure/missing inventory and stale-parent denial. The recovery rehearsal separately restored an exact graph-only copy and reconstructed the same graph from the same preserved authoritative document. The rebuild left both the native and P2 evidence records, VEX history and retention hold intact.

Approved Checkov evidence is rechecked for scope and freshness when rebuilding. A stored historical graph is a projection of its documented observation, so the snapshot timestamp and source references remain part of interpretation. Refreshing an eligible graph does not regenerate SBOM or VEX history. [Storage verification](PHASE_2_GRAPH_STORAGE_VERIFICATION.md) · [Recovery rehearsal](PHASE_2_EVIDENCE/graph-recovery.log)
