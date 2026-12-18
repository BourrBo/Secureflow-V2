BEGIN;

SET LOCAL lock_timeout = '3s';

CREATE POLICY p2_sbom_documents_live_scope ON sf_p2.sbom_documents
    AS RESTRICTIVE
    FOR SELECT TO authenticated
    USING (EXISTS (
        SELECT 1 FROM public.scans AS scan
        JOIN public.projects AS project
          ON project.id = scan.project_id AND project.user_id::text = scan.user_id::text
        WHERE scan.id = sbom_documents.scan_id
          AND scan.project_id = sbom_documents.project_id
          AND scan.user_id::text = sbom_documents.user_id::text
    ));

CREATE POLICY p2_vex_reviews_live_scope ON sf_p2.vex_reviews
    AS RESTRICTIVE
    FOR SELECT TO authenticated
    USING (EXISTS (
        SELECT 1 FROM public.scans AS scan
        JOIN public.projects AS project
          ON project.id = scan.project_id AND project.user_id::text = scan.user_id::text
        WHERE scan.id = vex_reviews.scan_id
          AND scan.project_id = vex_reviews.project_id
          AND scan.user_id::text = vex_reviews.user_id::text
    ));

CREATE POLICY p2_graph_snapshots_live_scope ON sf_p2.graph_snapshots
    AS RESTRICTIVE
    FOR SELECT TO authenticated
    USING (EXISTS (
        SELECT 1 FROM public.scans AS scan
        JOIN public.projects AS project
          ON project.id = scan.project_id AND project.user_id::text = scan.user_id::text
        WHERE scan.id = graph_snapshots.scan_id
          AND scan.project_id = graph_snapshots.project_id
          AND scan.user_id::text = graph_snapshots.user_id::text
    ));

CREATE POLICY p2_graph_nodes_live_scope ON sf_p2.graph_nodes
    AS RESTRICTIVE
    FOR SELECT TO authenticated
    USING (EXISTS (
        SELECT 1 FROM public.scans AS scan
        JOIN public.projects AS project
          ON project.id = scan.project_id AND project.user_id::text = scan.user_id::text
        WHERE scan.id = graph_nodes.scan_id
          AND scan.project_id = graph_nodes.project_id
          AND scan.user_id::text = graph_nodes.user_id::text
    ));

CREATE POLICY p2_graph_edges_live_scope ON sf_p2.graph_edges
    AS RESTRICTIVE
    FOR SELECT TO authenticated
    USING (EXISTS (
        SELECT 1 FROM public.scans AS scan
        JOIN public.projects AS project
          ON project.id = scan.project_id AND project.user_id::text = scan.user_id::text
        WHERE scan.id = graph_edges.scan_id
          AND scan.project_id = graph_edges.project_id
          AND scan.user_id::text = graph_edges.user_id::text
    ));

COMMIT;
