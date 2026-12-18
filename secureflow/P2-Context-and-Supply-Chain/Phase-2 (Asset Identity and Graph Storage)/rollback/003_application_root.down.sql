BEGIN;
SET LOCAL lock_timeout = '5s';
ALTER TABLE sf_p2.graph_nodes DROP CONSTRAINT graph_nodes_kind_check;
-- Derived snapshots may be rebuilt from the unchanged SBOM after rollback.
DELETE FROM sf_p2.graph_snapshots AS g WHERE EXISTS (
    SELECT 1 FROM sf_p2.graph_nodes AS n
    WHERE (n.user_id,n.project_id,n.scan_id,n.digest)=(g.user_id,g.project_id,g.scan_id,g.digest)
      AND n.kind='application'
);
ALTER TABLE sf_p2.graph_nodes ADD CONSTRAINT graph_nodes_kind_check
    CHECK (kind IN ('package','repository','image','infrastructure','endpoint'));
COMMIT;
