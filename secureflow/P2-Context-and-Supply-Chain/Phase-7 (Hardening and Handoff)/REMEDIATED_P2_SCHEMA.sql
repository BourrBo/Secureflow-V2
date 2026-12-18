-- Disposable SecureFlow P2 schema. Deployed SecureFlow schema was unavailable.

--
-- PostgreSQL database dump
--

\restrict KVa6XaShEvkTamM1TuVQnZjv7jxLzMcj0qya2yiDe2sloyq4XdY8uIAGWDJhDtU

-- Dumped from database version 17.12
-- Dumped by pg_dump version 17.12

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: sf_p2; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA sf_p2;


SET default_table_access_method = heap;

--
-- Name: evidence_holds; Type: TABLE; Schema: sf_p2; Owner: -
--

CREATE TABLE sf_p2.evidence_holds (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    authorization_ref text NOT NULL,
    placed_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT evidence_holds_authorization_ref_check CHECK (((length(btrim(authorization_ref)) >= 1) AND (length(btrim(authorization_ref)) <= 500)))
);


--
-- Name: graph_edges; Type: TABLE; Schema: sf_p2; Owner: -
--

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
    evidence_level text NOT NULL,
    CONSTRAINT graph_edges_check CHECK ((source_asset_id <> target_asset_id)),
    CONSTRAINT graph_edges_evidence_level_check CHECK ((evidence_level = ANY (ARRAY['DECLARED'::text, 'PARSED'::text, 'INFERRED'::text, 'VALIDATED'::text])))
);


--
-- Name: graph_nodes; Type: TABLE; Schema: sf_p2; Owner: -
--

CREATE TABLE sf_p2.graph_nodes (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    asset_id text NOT NULL,
    kind text NOT NULL,
    label text NOT NULL,
    canonical_identity text NOT NULL,
    evidence_refs text[] NOT NULL,
    CONSTRAINT graph_nodes_evidence_refs_check CHECK ((cardinality(evidence_refs) > 0)),
    CONSTRAINT graph_nodes_kind_check CHECK ((kind = ANY (ARRAY['package'::text, 'repository'::text, 'image'::text, 'infrastructure'::text, 'endpoint'::text, 'application'::text])))
);


--
-- Name: graph_snapshots; Type: TABLE; Schema: sf_p2; Owner: -
--

CREATE TABLE sf_p2.graph_snapshots (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    organization_id bigint,
    extractor_version text NOT NULL,
    observed_at timestamp with time zone NOT NULL,
    partial boolean NOT NULL,
    reconciliation jsonb NOT NULL
);


--
-- Name: openvex_imports; Type: TABLE; Schema: sf_p2; Owner: -
--

CREATE TABLE sf_p2.openvex_imports (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    source_digest text NOT NULL,
    source_document bytea NOT NULL,
    review_ids bigint[] NOT NULL,
    imported_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT openvex_imports_review_ids_check CHECK ((cardinality(review_ids) <= 100)),
    CONSTRAINT openvex_imports_source_digest_check CHECK ((source_digest ~ '^[a-f0-9]{64}$'::text)),
    CONSTRAINT openvex_imports_source_document_check CHECK (((octet_length(source_document) >= 1) AND (octet_length(source_document) <= 262144)))
);


--
-- Name: sbom_capture_state; Type: TABLE; Schema: sf_p2; Owner: -
--

CREATE TABLE sf_p2.sbom_capture_state (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    state text NOT NULL,
    observed_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT sbom_capture_state_state_check CHECK ((state = ANY (ARRAY['complete'::text, 'partial'::text, 'unavailable'::text, 'failed'::text])))
);


--
-- Name: sbom_documents; Type: TABLE; Schema: sf_p2; Owner: -
--

CREATE TABLE sf_p2.sbom_documents (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    input_digest text NOT NULL,
    origin text NOT NULL,
    engine_version text,
    observed_at timestamp with time zone NOT NULL,
    bom jsonb NOT NULL,
    CONSTRAINT sbom_documents_bom_check CHECK ((jsonb_typeof(bom) = 'object'::text)),
    CONSTRAINT sbom_documents_check CHECK (((origin <> 'trivy'::text) OR (COALESCE(length(engine_version), 0) > 0))),
    CONSTRAINT sbom_documents_digest_check CHECK ((digest ~ '^[a-f0-9]{64}$'::text)),
    CONSTRAINT sbom_documents_input_digest_check CHECK ((input_digest ~ '^[a-f0-9]{64}$'::text)),
    CONSTRAINT sbom_documents_origin_check CHECK ((origin = ANY (ARRAY['customer'::text, 'trivy'::text]))),
    CONSTRAINT sbom_documents_project_id_check CHECK ((project_id > 0)),
    CONSTRAINT sbom_documents_scan_id_check CHECK ((scan_id > 0))
);


--
-- Name: vex_publications; Type: TABLE; Schema: sf_p2; Owner: -
--

CREATE TABLE sf_p2.vex_publications (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    review_id bigint NOT NULL,
    approved_by uuid NOT NULL,
    authority_ref text NOT NULL,
    publisher_name text NOT NULL,
    publisher_namespace text NOT NULL,
    source_digest text,
    approved_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT vex_publications_authority_ref_check CHECK (((length(btrim(authority_ref)) >= 1) AND (length(btrim(authority_ref)) <= 500))),
    CONSTRAINT vex_publications_source_digest_check CHECK ((source_digest ~ '^[a-f0-9]{64}$'::text))
);


--
-- Name: vex_reviews; Type: TABLE; Schema: sf_p2; Owner: -
--

CREATE TABLE sf_p2.vex_reviews (
    id bigint NOT NULL,
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    product text NOT NULL,
    vulnerability text NOT NULL,
    status text NOT NULL,
    rationale text NOT NULL,
    reviewed_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT vex_reviews_rationale_check CHECK (((length(btrim(rationale)) >= 1) AND (length(btrim(rationale)) <= 2000))),
    CONSTRAINT vex_reviews_status_check CHECK ((status = ANY (ARRAY['affected'::text, 'not_affected'::text, 'fixed'::text, 'under_investigation'::text])))
);


--
-- Name: vex_reviews_id_seq; Type: SEQUENCE; Schema: sf_p2; Owner: -
--

ALTER TABLE sf_p2.vex_reviews ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME sf_p2.vex_reviews_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: evidence_holds evidence_holds_pkey; Type: CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.evidence_holds
    ADD CONSTRAINT evidence_holds_pkey PRIMARY KEY (user_id, project_id, scan_id, digest);


--
-- Name: graph_edges graph_edges_pkey; Type: CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.graph_edges
    ADD CONSTRAINT graph_edges_pkey PRIMARY KEY (user_id, project_id, scan_id, digest, edge_id);


--
-- Name: graph_nodes graph_nodes_pkey; Type: CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.graph_nodes
    ADD CONSTRAINT graph_nodes_pkey PRIMARY KEY (user_id, project_id, scan_id, digest, asset_id);


--
-- Name: graph_snapshots graph_snapshots_pkey; Type: CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.graph_snapshots
    ADD CONSTRAINT graph_snapshots_pkey PRIMARY KEY (user_id, project_id, scan_id, digest);


--
-- Name: openvex_imports openvex_imports_pkey; Type: CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.openvex_imports
    ADD CONSTRAINT openvex_imports_pkey PRIMARY KEY (user_id, project_id, scan_id, digest, source_digest);


--
-- Name: sbom_capture_state sbom_capture_state_pkey; Type: CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.sbom_capture_state
    ADD CONSTRAINT sbom_capture_state_pkey PRIMARY KEY (user_id, project_id, scan_id);


--
-- Name: sbom_documents sbom_documents_pkey; Type: CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.sbom_documents
    ADD CONSTRAINT sbom_documents_pkey PRIMARY KEY (user_id, project_id, scan_id, digest);


--
-- Name: vex_publications vex_publications_pkey; Type: CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.vex_publications
    ADD CONSTRAINT vex_publications_pkey PRIMARY KEY (user_id, project_id, scan_id, digest, review_id);


--
-- Name: vex_reviews vex_review_scoped_id; Type: CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.vex_reviews
    ADD CONSTRAINT vex_review_scoped_id UNIQUE (user_id, project_id, scan_id, digest, id);


--
-- Name: vex_reviews vex_reviews_pkey; Type: CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.vex_reviews
    ADD CONSTRAINT vex_reviews_pkey PRIMARY KEY (id);


--
-- Name: graph_edges_incoming; Type: INDEX; Schema: sf_p2; Owner: -
--

CREATE INDEX graph_edges_incoming ON sf_p2.graph_edges USING btree (user_id, project_id, scan_id, digest, target_asset_id, edge_id);


--
-- Name: graph_edges_outgoing; Type: INDEX; Schema: sf_p2; Owner: -
--

CREATE INDEX graph_edges_outgoing ON sf_p2.graph_edges USING btree (user_id, project_id, scan_id, digest, source_asset_id, edge_id);


--
-- Name: graph_snapshot_latest; Type: INDEX; Schema: sf_p2; Owner: -
--

CREATE INDEX graph_snapshot_latest ON sf_p2.graph_snapshots USING btree (user_id, project_id, observed_at DESC, scan_id DESC, digest);


--
-- Name: vex_reviews_history; Type: INDEX; Schema: sf_p2; Owner: -
--

CREATE INDEX vex_reviews_history ON sf_p2.vex_reviews USING btree (user_id, project_id, scan_id, digest, product, vulnerability, id DESC);


--
-- Name: graph_edges graph_edges_user_id_project_id_scan_id_digest_source_asset_fkey; Type: FK CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.graph_edges
    ADD CONSTRAINT graph_edges_user_id_project_id_scan_id_digest_source_asset_fkey FOREIGN KEY (user_id, project_id, scan_id, digest, source_asset_id) REFERENCES sf_p2.graph_nodes(user_id, project_id, scan_id, digest, asset_id) ON DELETE CASCADE;


--
-- Name: graph_edges graph_edges_user_id_project_id_scan_id_digest_target_asset_fkey; Type: FK CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.graph_edges
    ADD CONSTRAINT graph_edges_user_id_project_id_scan_id_digest_target_asset_fkey FOREIGN KEY (user_id, project_id, scan_id, digest, target_asset_id) REFERENCES sf_p2.graph_nodes(user_id, project_id, scan_id, digest, asset_id) ON DELETE CASCADE;


--
-- Name: graph_nodes graph_nodes_user_id_project_id_scan_id_digest_fkey; Type: FK CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.graph_nodes
    ADD CONSTRAINT graph_nodes_user_id_project_id_scan_id_digest_fkey FOREIGN KEY (user_id, project_id, scan_id, digest) REFERENCES sf_p2.graph_snapshots(user_id, project_id, scan_id, digest) ON DELETE CASCADE;


--
-- Name: graph_snapshots graph_snapshots_user_id_project_id_scan_id_digest_fkey; Type: FK CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.graph_snapshots
    ADD CONSTRAINT graph_snapshots_user_id_project_id_scan_id_digest_fkey FOREIGN KEY (user_id, project_id, scan_id, digest) REFERENCES sf_p2.sbom_documents(user_id, project_id, scan_id, digest) ON DELETE CASCADE;


--
-- Name: openvex_imports openvex_imports_user_id_project_id_scan_id_digest_fkey; Type: FK CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.openvex_imports
    ADD CONSTRAINT openvex_imports_user_id_project_id_scan_id_digest_fkey FOREIGN KEY (user_id, project_id, scan_id, digest) REFERENCES sf_p2.sbom_documents(user_id, project_id, scan_id, digest) ON DELETE CASCADE;


--
-- Name: evidence_holds p2_evidence_hold_restrict; Type: FK CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.evidence_holds
    ADD CONSTRAINT p2_evidence_hold_restrict FOREIGN KEY (user_id, project_id, scan_id, digest) REFERENCES sf_p2.sbom_documents(user_id, project_id, scan_id, digest) ON DELETE RESTRICT;


--
-- Name: sbom_documents p2_sbom_live_scan_fk; Type: FK CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.sbom_documents
    ADD CONSTRAINT p2_sbom_live_scan_fk FOREIGN KEY (user_id, project_id, scan_id) REFERENCES public.scans(user_id, project_id, id) ON DELETE CASCADE;


--
-- Name: sbom_capture_state sbom_capture_state_user_id_project_id_scan_id_fkey; Type: FK CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.sbom_capture_state
    ADD CONSTRAINT sbom_capture_state_user_id_project_id_scan_id_fkey FOREIGN KEY (user_id, project_id, scan_id) REFERENCES public.scans(user_id, project_id, id) ON DELETE CASCADE;


--
-- Name: vex_publications vex_publications_user_id_project_id_scan_id_digest_review__fkey; Type: FK CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.vex_publications
    ADD CONSTRAINT vex_publications_user_id_project_id_scan_id_digest_review__fkey FOREIGN KEY (user_id, project_id, scan_id, digest, review_id) REFERENCES sf_p2.vex_reviews(user_id, project_id, scan_id, digest, id) ON DELETE CASCADE;


--
-- Name: vex_reviews vex_reviews_user_id_project_id_scan_id_digest_fkey; Type: FK CONSTRAINT; Schema: sf_p2; Owner: -
--

ALTER TABLE ONLY sf_p2.vex_reviews
    ADD CONSTRAINT vex_reviews_user_id_project_id_scan_id_digest_fkey FOREIGN KEY (user_id, project_id, scan_id, digest) REFERENCES sf_p2.sbom_documents(user_id, project_id, scan_id, digest) ON DELETE CASCADE;


--
-- Name: evidence_holds; Type: ROW SECURITY; Schema: sf_p2; Owner: -
--

ALTER TABLE sf_p2.evidence_holds ENABLE ROW LEVEL SECURITY;

--
-- Name: graph_edges; Type: ROW SECURITY; Schema: sf_p2; Owner: -
--

ALTER TABLE sf_p2.graph_edges ENABLE ROW LEVEL SECURITY;

--
-- Name: graph_nodes; Type: ROW SECURITY; Schema: sf_p2; Owner: -
--

ALTER TABLE sf_p2.graph_nodes ENABLE ROW LEVEL SECURITY;

--
-- Name: graph_snapshots; Type: ROW SECURITY; Schema: sf_p2; Owner: -
--

ALTER TABLE sf_p2.graph_snapshots ENABLE ROW LEVEL SECURITY;

--
-- Name: openvex_imports; Type: ROW SECURITY; Schema: sf_p2; Owner: -
--

ALTER TABLE sf_p2.openvex_imports ENABLE ROW LEVEL SECURITY;

--
-- Name: graph_edges p2_graph_edge_owner_read; Type: POLICY; Schema: sf_p2; Owner: -
--

CREATE POLICY p2_graph_edge_owner_read ON sf_p2.graph_edges FOR SELECT TO authenticated USING ((user_id = ( SELECT auth.uid() AS uid)));


--
-- Name: graph_edges p2_graph_edges_live_scope; Type: POLICY; Schema: sf_p2; Owner: -
--

CREATE POLICY p2_graph_edges_live_scope ON sf_p2.graph_edges AS RESTRICTIVE FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM (public.scans scan
     JOIN public.projects project ON (((project.id = scan.project_id) AND ((project.user_id)::text = (scan.user_id)::text))))
  WHERE ((scan.id = graph_edges.scan_id) AND (scan.project_id = graph_edges.project_id) AND ((scan.user_id)::text = (graph_edges.user_id)::text)))));


--
-- Name: graph_nodes p2_graph_node_owner_read; Type: POLICY; Schema: sf_p2; Owner: -
--

CREATE POLICY p2_graph_node_owner_read ON sf_p2.graph_nodes FOR SELECT TO authenticated USING ((user_id = ( SELECT auth.uid() AS uid)));


--
-- Name: graph_nodes p2_graph_nodes_live_scope; Type: POLICY; Schema: sf_p2; Owner: -
--

CREATE POLICY p2_graph_nodes_live_scope ON sf_p2.graph_nodes AS RESTRICTIVE FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM (public.scans scan
     JOIN public.projects project ON (((project.id = scan.project_id) AND ((project.user_id)::text = (scan.user_id)::text))))
  WHERE ((scan.id = graph_nodes.scan_id) AND (scan.project_id = graph_nodes.project_id) AND ((scan.user_id)::text = (graph_nodes.user_id)::text)))));


--
-- Name: graph_snapshots p2_graph_snapshot_owner_read; Type: POLICY; Schema: sf_p2; Owner: -
--

CREATE POLICY p2_graph_snapshot_owner_read ON sf_p2.graph_snapshots FOR SELECT TO authenticated USING ((user_id = ( SELECT auth.uid() AS uid)));


--
-- Name: graph_snapshots p2_graph_snapshots_live_scope; Type: POLICY; Schema: sf_p2; Owner: -
--

CREATE POLICY p2_graph_snapshots_live_scope ON sf_p2.graph_snapshots AS RESTRICTIVE FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM (public.scans scan
     JOIN public.projects project ON (((project.id = scan.project_id) AND ((project.user_id)::text = (scan.user_id)::text))))
  WHERE ((scan.id = graph_snapshots.scan_id) AND (scan.project_id = graph_snapshots.project_id) AND ((scan.user_id)::text = (graph_snapshots.user_id)::text)))));


--
-- Name: sbom_documents p2_sbom_documents_live_scope; Type: POLICY; Schema: sf_p2; Owner: -
--

CREATE POLICY p2_sbom_documents_live_scope ON sf_p2.sbom_documents AS RESTRICTIVE FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM (public.scans scan
     JOIN public.projects project ON (((project.id = scan.project_id) AND ((project.user_id)::text = (scan.user_id)::text))))
  WHERE ((scan.id = sbom_documents.scan_id) AND (scan.project_id = sbom_documents.project_id) AND ((scan.user_id)::text = (sbom_documents.user_id)::text)))));


--
-- Name: sbom_documents p2_sbom_owner_read; Type: POLICY; Schema: sf_p2; Owner: -
--

CREATE POLICY p2_sbom_owner_read ON sf_p2.sbom_documents FOR SELECT TO authenticated USING ((user_id = ( SELECT auth.uid() AS uid)));


--
-- Name: vex_reviews p2_vex_owner_read; Type: POLICY; Schema: sf_p2; Owner: -
--

CREATE POLICY p2_vex_owner_read ON sf_p2.vex_reviews FOR SELECT TO authenticated USING ((user_id = ( SELECT auth.uid() AS uid)));


--
-- Name: vex_reviews p2_vex_reviews_live_scope; Type: POLICY; Schema: sf_p2; Owner: -
--

CREATE POLICY p2_vex_reviews_live_scope ON sf_p2.vex_reviews AS RESTRICTIVE FOR SELECT TO authenticated USING ((EXISTS ( SELECT 1
   FROM (public.scans scan
     JOIN public.projects project ON (((project.id = scan.project_id) AND ((project.user_id)::text = (scan.user_id)::text))))
  WHERE ((scan.id = vex_reviews.scan_id) AND (scan.project_id = vex_reviews.project_id) AND ((scan.user_id)::text = (vex_reviews.user_id)::text)))));


--
-- Name: sbom_capture_state; Type: ROW SECURITY; Schema: sf_p2; Owner: -
--

ALTER TABLE sf_p2.sbom_capture_state ENABLE ROW LEVEL SECURITY;

--
-- Name: sbom_documents; Type: ROW SECURITY; Schema: sf_p2; Owner: -
--

ALTER TABLE sf_p2.sbom_documents ENABLE ROW LEVEL SECURITY;

--
-- Name: vex_publications; Type: ROW SECURITY; Schema: sf_p2; Owner: -
--

ALTER TABLE sf_p2.vex_publications ENABLE ROW LEVEL SECURITY;

--
-- Name: vex_reviews; Type: ROW SECURITY; Schema: sf_p2; Owner: -
--

ALTER TABLE sf_p2.vex_reviews ENABLE ROW LEVEL SECURITY;

--
-- Name: SCHEMA sf_p2; Type: ACL; Schema: -; Owner: -
--

GRANT USAGE ON SCHEMA sf_p2 TO authenticated;


--
-- Name: TABLE graph_edges; Type: ACL; Schema: sf_p2; Owner: -
--

GRANT SELECT ON TABLE sf_p2.graph_edges TO authenticated;


--
-- Name: TABLE graph_nodes; Type: ACL; Schema: sf_p2; Owner: -
--

GRANT SELECT ON TABLE sf_p2.graph_nodes TO authenticated;


--
-- Name: TABLE graph_snapshots; Type: ACL; Schema: sf_p2; Owner: -
--

GRANT SELECT ON TABLE sf_p2.graph_snapshots TO authenticated;


--
-- Name: TABLE sbom_documents; Type: ACL; Schema: sf_p2; Owner: -
--

GRANT SELECT ON TABLE sf_p2.sbom_documents TO authenticated;


--
-- Name: TABLE vex_reviews; Type: ACL; Schema: sf_p2; Owner: -
--

GRANT SELECT ON TABLE sf_p2.vex_reviews TO authenticated;


--
-- PostgreSQL database dump complete
--

\unrestrict KVa6XaShEvkTamM1TuVQnZjv7jxLzMcj0qya2yiDe2sloyq4XdY8uIAGWDJhDtU

