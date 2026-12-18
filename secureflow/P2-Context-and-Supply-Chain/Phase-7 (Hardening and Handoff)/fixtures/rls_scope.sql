-- Run against the disposable PostgreSQL fixture database after migrations.
BEGIN;
INSERT INTO auth.users(id) VALUES
    ('00000000-0000-4000-8000-000000000001'), ('00000000-0000-4000-8000-000000000002');
INSERT INTO public.projects(id, user_id, name, source_type) VALUES
    (99001, '00000000-0000-4000-8000-000000000001', 'owned', 'upload'),
    (99002, '00000000-0000-4000-8000-000000000002', 'second owner', 'upload'),
    (99003, '00000000-0000-4000-8000-000000000001', 'same user other project', 'upload');
INSERT INTO public.scans(id, user_id, project_id, scan_type, status) VALUES
    (99001, '00000000-0000-4000-8000-000000000001', 99001, 'sca', 'completed'),
    (99002, '00000000-0000-4000-8000-000000000002', 99002, 'sca', 'completed');

INSERT INTO sf_p2.sbom_documents(user_id, project_id, scan_id, digest, input_digest, origin, observed_at, bom) VALUES
    ('00000000-0000-4000-8000-000000000001', 99001, 99001, repeat('a',64), repeat('a',64), 'customer', now(), '{}'),
    ('00000000-0000-4000-8000-000000000002', 99002, 99002, repeat('b',64), repeat('b',64), 'customer', now(), '{}');

DO $$
BEGIN
    INSERT INTO sf_p2.sbom_documents(user_id, project_id, scan_id, digest, input_digest, origin, observed_at, bom)
    VALUES ('00000000-0000-4000-8000-000000000001', 99003, 99001, repeat('c',64), repeat('c',64), 'customer', now(), '{}');
    RAISE EXCEPTION 'Physical scan scope accepted a mismatched project';
EXCEPTION WHEN foreign_key_violation THEN
    NULL;
END $$;

INSERT INTO sf_p2.vex_reviews(user_id, project_id, scan_id, digest, product, vulnerability, status, rationale)
    SELECT user_id, project_id, scan_id, digest, 'pkg:npm/scope@1', 'FIXTURE-1', 'fixed', 'fixture' FROM sf_p2.sbom_documents;
INSERT INTO sf_p2.graph_snapshots(user_id, project_id, scan_id, digest, extractor_version, observed_at, partial, reconciliation)
    SELECT user_id, project_id, scan_id, digest, 'fixture-1', now(), false, '{}' FROM sf_p2.sbom_documents;
INSERT INTO sf_p2.graph_nodes(user_id, project_id, scan_id, digest, asset_id, kind, label, canonical_identity, evidence_refs)
    SELECT user_id, project_id, scan_id, digest, a.id, 'package', a.id, 'pkg:npm/' || a.id || '@1', ARRAY['fixture']
    FROM sf_p2.graph_snapshots CROSS JOIN (VALUES ('a'), ('b')) AS a(id);
INSERT INTO sf_p2.graph_edges(user_id, project_id, scan_id, digest, edge_id, source_asset_id, target_asset_id,
    relationship_type, evidence_type, evidence_ref, evidence_level)
    SELECT user_id, project_id, scan_id, digest, 'ab', 'a', 'b', 'DEPENDS_ON', 'SBOM_DEPENDENCY', 'fixture', 'PARSED'
    FROM sf_p2.graph_snapshots;

SET LOCAL ROLE authenticated;
SELECT set_config('request.jwt.claim.sub', '00000000-0000-4000-8000-000000000001', true);
DO $$
BEGIN
    IF (SELECT array_agg(DISTINCT project_id) FROM sf_p2.sbom_documents) IS DISTINCT FROM ARRAY[99001::bigint]
        OR (SELECT array_agg(DISTINCT project_id) FROM sf_p2.vex_reviews) IS DISTINCT FROM ARRAY[99001::bigint]
        OR (SELECT array_agg(DISTINCT project_id) FROM sf_p2.graph_snapshots) IS DISTINCT FROM ARRAY[99001::bigint]
        OR (SELECT array_agg(DISTINCT project_id) FROM sf_p2.graph_nodes) IS DISTINCT FROM ARRAY[99001::bigint]
        OR (SELECT array_agg(DISTINCT project_id) FROM sf_p2.graph_edges) IS DISTINCT FROM ARRAY[99001::bigint] THEN
        RAISE EXCEPTION 'Owner saw a foreign or mismatched scan/project';
    END IF;
END $$;

RESET ROLE;
DELETE FROM public.scans WHERE id = 99001;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM sf_p2.sbom_documents WHERE scan_id=99001)
        OR EXISTS (SELECT 1 FROM sf_p2.vex_reviews WHERE scan_id=99001)
        OR EXISTS (SELECT 1 FROM sf_p2.graph_snapshots WHERE scan_id=99001)
        OR EXISTS (SELECT 1 FROM sf_p2.graph_nodes WHERE scan_id=99001)
        OR EXISTS (SELECT 1 FROM sf_p2.graph_edges WHERE scan_id=99001) THEN
        RAISE EXCEPTION 'Deleted scan retained physical P2 descendants';
    END IF;
END $$;
SET LOCAL ROLE authenticated;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM sf_p2.sbom_documents)
        OR EXISTS (SELECT 1 FROM sf_p2.vex_reviews)
        OR EXISTS (SELECT 1 FROM sf_p2.graph_snapshots)
        OR EXISTS (SELECT 1 FROM sf_p2.graph_nodes)
        OR EXISTS (SELECT 1 FROM sf_p2.graph_edges) THEN
        RAISE EXCEPTION 'Deleted source scan still visible';
    END IF;
END $$;
ROLLBACK;
