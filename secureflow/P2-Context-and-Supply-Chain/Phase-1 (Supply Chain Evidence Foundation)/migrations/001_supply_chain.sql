BEGIN;

CREATE SCHEMA sf_p2;
REVOKE ALL ON SCHEMA sf_p2 FROM PUBLIC, anon, authenticated;
GRANT USAGE ON SCHEMA sf_p2 TO authenticated;

CREATE TABLE sf_p2.sbom_documents (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL CHECK (project_id > 0),
    scan_id bigint NOT NULL CHECK (scan_id > 0),
    digest text NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
    input_digest text NOT NULL CHECK (input_digest ~ '^[a-f0-9]{64}$'),
    origin text NOT NULL CHECK (origin IN ('customer', 'trivy')),
    engine_version text,
    observed_at timestamptz NOT NULL,
    bom jsonb NOT NULL CHECK (jsonb_typeof(bom) = 'object'),
    CHECK (origin <> 'trivy' OR coalesce(length(engine_version), 0) > 0),
    PRIMARY KEY (user_id, project_id, scan_id, digest)
);

CREATE TABLE sf_p2.vex_reviews (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    product text NOT NULL,
    vulnerability text NOT NULL,
    status text NOT NULL CHECK (status IN ('affected', 'not_affected', 'fixed', 'under_investigation')),
    rationale text NOT NULL CHECK (length(btrim(rationale)) BETWEEN 1 AND 2000),
    reviewed_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (user_id, project_id, scan_id, digest)
        REFERENCES sf_p2.sbom_documents (user_id, project_id, scan_id, digest) ON DELETE CASCADE
);

CREATE INDEX vex_reviews_history ON sf_p2.vex_reviews
    (user_id, project_id, scan_id, digest, product, vulnerability, id DESC);
ALTER TABLE sf_p2.sbom_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE sf_p2.vex_reviews ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE sf_p2.sbom_documents, sf_p2.vex_reviews FROM PUBLIC, anon, authenticated;
GRANT SELECT ON sf_p2.sbom_documents, sf_p2.vex_reviews TO authenticated;
CREATE POLICY p2_sbom_owner_read ON sf_p2.sbom_documents
    FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()));
CREATE POLICY p2_vex_owner_read ON sf_p2.vex_reviews
    FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()));

COMMIT;
