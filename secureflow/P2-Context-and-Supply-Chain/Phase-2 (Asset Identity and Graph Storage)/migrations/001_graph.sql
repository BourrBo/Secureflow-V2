BEGIN;

CREATE TABLE sf_p2.graph_snapshots (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    organization_id bigint,
    extractor_version text NOT NULL,
    observed_at timestamptz NOT NULL,
    partial boolean NOT NULL,
    reconciliation jsonb NOT NULL,
    PRIMARY KEY (user_id, project_id, scan_id, digest),
    FOREIGN KEY (user_id, project_id, scan_id, digest)
        REFERENCES sf_p2.sbom_documents (user_id, project_id, scan_id, digest) ON DELETE CASCADE
);

CREATE TABLE sf_p2.graph_nodes (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    asset_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('package', 'repository', 'image', 'infrastructure', 'endpoint')),
    label text NOT NULL,
    canonical_identity text NOT NULL,
    evidence_refs text[] NOT NULL CHECK (cardinality(evidence_refs) > 0),
    PRIMARY KEY (user_id, project_id, scan_id, digest, asset_id),
    FOREIGN KEY (user_id, project_id, scan_id, digest)
        REFERENCES sf_p2.graph_snapshots (user_id, project_id, scan_id, digest) ON DELETE CASCADE
);

CREATE TABLE sf_p2.graph_edges (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    edge_id text NOT NULL,
    source_asset_id text NOT NULL,
    target_asset_id text NOT NULL,
    relationship_type text NOT NULL,
    evidence_type text NOT NULL,
    evidence_ref text NOT NULL,
    evidence_level text NOT NULL CHECK (evidence_level IN ('DECLARED', 'PARSED', 'INFERRED', 'VALIDATED')),
    CHECK (source_asset_id <> target_asset_id),
    PRIMARY KEY (user_id, project_id, scan_id, digest, edge_id),
    FOREIGN KEY (user_id, project_id, scan_id, digest, source_asset_id)
        REFERENCES sf_p2.graph_nodes (user_id, project_id, scan_id, digest, asset_id) ON DELETE CASCADE,
    FOREIGN KEY (user_id, project_id, scan_id, digest, target_asset_id)
        REFERENCES sf_p2.graph_nodes (user_id, project_id, scan_id, digest, asset_id) ON DELETE CASCADE
);

CREATE INDEX graph_snapshot_latest ON sf_p2.graph_snapshots
    (user_id, project_id, observed_at DESC, scan_id DESC, digest);
CREATE INDEX graph_edges_outgoing ON sf_p2.graph_edges
    (user_id, project_id, scan_id, digest, source_asset_id, edge_id);
CREATE INDEX graph_edges_incoming ON sf_p2.graph_edges
    (user_id, project_id, scan_id, digest, target_asset_id, edge_id);

ALTER TABLE sf_p2.graph_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE sf_p2.graph_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE sf_p2.graph_edges ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE sf_p2.graph_snapshots, sf_p2.graph_nodes, sf_p2.graph_edges FROM PUBLIC, anon, authenticated;
GRANT SELECT ON sf_p2.graph_snapshots, sf_p2.graph_nodes, sf_p2.graph_edges TO authenticated;
CREATE POLICY p2_graph_snapshot_owner_read ON sf_p2.graph_snapshots
    FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()));
CREATE POLICY p2_graph_node_owner_read ON sf_p2.graph_nodes
    FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()));
CREATE POLICY p2_graph_edge_owner_read ON sf_p2.graph_edges
    FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()));

COMMIT;
