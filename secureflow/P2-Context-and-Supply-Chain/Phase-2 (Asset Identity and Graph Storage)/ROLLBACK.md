# Phase 2 recovery update

Use the [guarded safe-forward recovery guide](PHASE_2_ROLLBACK_AND_RECOVERY_GUIDE.md) for the foundational P2-001 migration. It covers a graph-only restore into an empty migrated clone with data-preservation checks and a separately reviewed cutover.

The original notes follow for historical reference. A live teardown requires a separate integrator and database-owner decision.

# Phase 2 rollback

Disable the Phase 3 API before removing its store. In an authorized maintenance window, drop `sf_p2.graph_edges`, `sf_p2.graph_nodes` and then `sf_p2.graph_snapshots`. The Phase 1 SBOMs can be used to rebuild after reapplying the Phase 2 migration.

See the [integration manifest](../P2_INTEGRATION_MANIFEST.md) for ownership and shared registrations.

The audit increment's [002_live_scope.down.sql](rollback/002_live_scope.down.sql) removes the five additional restrictive read policies. Run it before the earlier Phase 2 rollback if the increment was applied. The running development database stayed at the original migration state.
