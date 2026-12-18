# Phase 2 rollback and recovery guide

## Graph-only restore into a migrated isolated clone

1. Record the source role/RLS catalog and graph counts, then request an authorized snapshot window and preserve the parent project, scan, Phase 1 document and governed evidence histories through the owner's verified backup process. Use an isolated target with the prefix `p2_graph_recovery_` and a unique suffix. Confirm the endpoint/port and verify the target contains only approved synthetic or explicitly authorized clone data.
2. Apply the established forward ledger. On a clean local candidate, use the Phase 0 stub/core/auxiliary setup and native lifecycle extensions, then preflight. Apply Phase 1 001, Phase 2 001, Phase 1 002, Phase 2 002, Phase 1 003 through 005, Phase 2 003 and Phase 1 006 through 007. Preserve deployed ordering authority.
3. Generate a **trusted** graph-only data dump using the same compatible PostgreSQL release. Verify that it contains only data sections for graph snapshots, nodes and edges in parent-first order. Record SHA-256, expected counts, source time, database identity and privileges. Preserve the backup privately. Restore matching Phase 1 parent evidence/native approved inputs separately before graph copy.
4. Verify the dump SHA-256 before calling the provided script. This input must be trusted local `pg_dump` SQL. Start `psql` against the explicitly named isolated clone with the verified graph-only dump and reference counts. The script guards against the wrong DB, populated tables and missing migrated RLS, holds graph table locks, preserves normal constraints, and verifies counts before commit.
5. Compare exact graph rows, grants, known owner and foreign access, and original protected history. Rebuild a known graph through the existing service and compare identity and relationship metadata. Keep the source and backup for review.

Example against owner-selected disposable names, using private PostgreSQL connection settings outside the command line.

```powershell
pg_dump --dbname p2_graph_source_fixture --format=plain --data-only --no-owner --no-privileges --strict-names --table sf_p2.graph_snapshots --table sf_p2.graph_nodes --table sf_p2.graph_edges --file graph-data.sql
Get-FileHash -Algorithm SHA256 -LiteralPath './graph-data.sql'
psql -X --dbname p2_graph_recovery_fixture -v expected_database=p2_graph_recovery_fixture -v graph_dump=graph-data.sql -v expected_snapshots=1 -v expected_nodes=2 -v expected_edges=1 -f recovery/restore_empty_graph.sql
```

The counts in the example are the synthetic fixture's expected values. The Phase 2 executable rehearsal uses equivalent commands via Docker inside the named new local service. For an existing audited database use a reviewed clone and approval, rather than importing into live tables. A mismatch means abort and reconcile the approved ledger and parent data. Back up a populated or unsupported scope and leave it intact when guards refuse it. No bare foundational table drop, cascade or protection-weakening down sequence is part of this procedure.

## Source rollback

Disable the opt-in application flow if required and compare the [changed files ledger](PHASE_2_CHANGED_FILES.csv) against the preserved pre-change filesystem checkpoint. This release adds recovery tooling, tests and traceability around the existing graph. It adds no deployed migration. Keep installed evidence lifecycle, RLS and publication protections intact. [Checkpoint identity](PHASE_2_EVIDENCE/baseline-inventory.json)
