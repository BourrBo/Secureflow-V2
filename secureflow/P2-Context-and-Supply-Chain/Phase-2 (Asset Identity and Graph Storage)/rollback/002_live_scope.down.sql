BEGIN;

SET LOCAL lock_timeout = '3s';

DROP POLICY p2_graph_edges_live_scope ON sf_p2.graph_edges;
DROP POLICY p2_graph_nodes_live_scope ON sf_p2.graph_nodes;
DROP POLICY p2_graph_snapshots_live_scope ON sf_p2.graph_snapshots;
DROP POLICY p2_vex_reviews_live_scope ON sf_p2.vex_reviews;
DROP POLICY p2_sbom_documents_live_scope ON sf_p2.sbom_documents;

COMMIT;
