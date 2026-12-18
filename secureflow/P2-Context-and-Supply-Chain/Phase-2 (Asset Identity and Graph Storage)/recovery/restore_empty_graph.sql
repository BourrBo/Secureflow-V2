-- Safe-forward graph data restore. Use psql -X with the reviewed graph-only dump
-- on an isolated, fully migrated clone. Required psql variables are recorded
-- in PHASE_2_ROLLBACK_AND_RECOVERY_GUIDE.md; graph_dump is trusted pg_dump output.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '30s';
SELECT set_config('sf_p2.recovery_database', :'expected_database', true);
SELECT set_config('sf_p2.recovery_snapshots', :'expected_snapshots', true);
SELECT set_config('sf_p2.recovery_nodes', :'expected_nodes', true);
SELECT set_config('sf_p2.recovery_edges', :'expected_edges', true);
DO $$
BEGIN
    IF current_database() <> current_setting('sf_p2.recovery_database')
       OR current_database() !~ '^p2_graph_recovery_[a-z0-9]+$' THEN
        RAISE EXCEPTION 'Graph restore requires the explicitly named isolated recovery database';
    END IF;
END $$;

LOCK TABLE sf_p2.graph_snapshots, sf_p2.graph_nodes, sf_p2.graph_edges
    IN SHARE ROW EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM sf_p2.graph_snapshots)
       OR EXISTS (SELECT 1 FROM sf_p2.graph_nodes)
       OR EXISTS (SELECT 1 FROM sf_p2.graph_edges) THEN
        RAISE EXCEPTION 'Graph restore requires empty graph tables';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_class
        WHERE oid IN ('sf_p2.graph_snapshots'::regclass, 'sf_p2.graph_nodes'::regclass,
                      'sf_p2.graph_edges'::regclass)
          AND (NOT relrowsecurity
               OR has_table_privilege('anon', oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
               OR NOT has_table_privilege('authenticated', oid, 'SELECT')
               OR has_table_privilege('authenticated', oid, 'INSERT,UPDATE,DELETE,TRUNCATE'))
    ) OR (
        SELECT count(*) FROM pg_policies
        WHERE schemaname = 'sf_p2' AND cmd = 'SELECT' AND permissive = 'RESTRICTIVE'
          AND 'authenticated' = ANY(roles)
          AND (tablename, policyname) IN (
              ('graph_snapshots', 'p2_graph_snapshots_live_scope'),
              ('graph_nodes', 'p2_graph_nodes_live_scope'),
              ('graph_edges', 'p2_graph_edges_live_scope'))
    ) <> 3 THEN
        RAISE EXCEPTION 'Graph restore requires migrated graph RLS and read-only client grants';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'sf_p2.graph_nodes'::regclass
          AND conname = 'graph_nodes_kind_check' AND convalidated
          AND pg_get_constraintdef(oid) LIKE '%application%'
    ) THEN
        RAISE EXCEPTION 'Graph restore requires the application-root migration';
    END IF;
END $$;

-- Supply the PG-generated, checksum-verified data-only dump for the three graph tables.
-- Parent scan/document rows must already exist; FK and other triggers stay enabled.
\i :graph_dump

DO $$
BEGIN
    IF (SELECT count(*) FROM sf_p2.graph_snapshots) <>
            current_setting('sf_p2.recovery_snapshots')::bigint
       OR (SELECT count(*) FROM sf_p2.graph_nodes) <>
            current_setting('sf_p2.recovery_nodes')::bigint
       OR (SELECT count(*) FROM sf_p2.graph_edges) <>
            current_setting('sf_p2.recovery_edges')::bigint THEN
        RAISE EXCEPTION 'Restored graph counts differ from the approved backup receipt';
    END IF;
END $$;
COMMIT;
