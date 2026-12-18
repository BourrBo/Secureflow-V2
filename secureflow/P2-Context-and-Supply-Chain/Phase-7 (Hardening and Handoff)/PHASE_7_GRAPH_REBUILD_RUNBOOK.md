# Graph rebuild runbook

1. Verify the checkpoint and migrations in a disposable extraction. Use a synthetic authenticated owner who can see the applicable project and scan. Confirm a current scoped SBOM digest through the document-list endpoint.
2. Submit `POST /api/p2/v1/projects/{project_id}/graph/rebuild/{scan_id}/{digest}` with that owner's session. A successful response reports nodes, edges, partial state and reconciliation counts. Use the existing route with P2 enabled only in the authorized fixture.
3. Query the graph and paths for the same scope. Confirm provenance, deterministic asset IDs and expected reconciliation. Inspect filtered results and pagination before interpreting omissions. An omitted or inconclusive relationship does not establish safety.
4. For 409, verify another rebuild or stale selection and retry only after it clears. For 429 or 503, respect the existing request budget and wait. For 422 bounds, narrow the authorized workload or confirm importer evidence. Preserve original records.
5. Use the guarded Phase 2 P2-001 runbook for controlled recovery. Confirm empty target, exact manifest and scope, review holds/ledger and test restoration on fresh databases before considering cutover.

The current caps are 2,500 nodes, 10,000 edges, traversal depth 6 and 500 output rows per graph expansion. Local benchmark data describe this fixture and can support a separately approved capacity decision.

[Benchmark](PHASE_7_PERFORMANCE_BENCHMARK.md) · [Rollback and recovery](PHASE_7_ROLLBACK_AND_RECOVERY_GUIDE.md)
