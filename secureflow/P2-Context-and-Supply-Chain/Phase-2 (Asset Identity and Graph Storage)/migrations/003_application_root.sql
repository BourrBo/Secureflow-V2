BEGIN;
SET LOCAL lock_timeout = '5s';
ALTER TABLE sf_p2.graph_nodes DROP CONSTRAINT graph_nodes_kind_check;
ALTER TABLE sf_p2.graph_nodes ADD CONSTRAINT graph_nodes_kind_check
    CHECK (kind IN ('package','repository','image','infrastructure','endpoint','application'));
COMMIT;
