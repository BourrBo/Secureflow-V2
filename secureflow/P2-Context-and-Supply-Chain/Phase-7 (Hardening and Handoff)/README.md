# Phase 7 (Hardening and Handoff)

The [progress record](../P2_PROGRESS.md) distinguishes verified local behavior from production acceptance. The [local runbook](<../Phase-0 (Ground Truth and Safety Net)/local/README.md>) includes bootstrap, connection and test commands. The [rebuild runbook](REBUILD_RUNBOOK.md) covers graph queries, refresh, limits and reconciliation.

The development performance sample used 1,200 independent synthetic asset records with 1,199 links and 20 sequential authenticated API requests. The sample checks the response bounds and records a p95. It is reproducible through the local test runner.

The local stack exercised two-user Auth, per-user P2 API scope and PostgreSQL row policies. The production gate still requires P4 tenancy, the deployed schema and migration review, a reviewed integration checkout, load targets and hosted CI.

The [graph demo screenshot](LOCAL_GRAPH_DEMO.png) uses an ephemeral fixture account and a synthetic CycloneDX document. The browser smoke test signed in, imported the SBOM, inspected edge evidence, switched to table view and expanded an asset.

The isolated PostgreSQL rollback drill applied both P2 migrations, removed the P2 schema in reverse dependency order and confirmed the provisional project table still existed.

The [audit handoff](HANDOFF.md) supersedes the historical benchmark and indexes the full acceptance matrix, final test report, exact change manifest and remaining blockers. The final sample uses 2,450 nodes, 2,449 edges and authenticated sequential requests. The live stack kept its earlier migration state while the new restrictive read policies and rollback were tested in a separate database.
