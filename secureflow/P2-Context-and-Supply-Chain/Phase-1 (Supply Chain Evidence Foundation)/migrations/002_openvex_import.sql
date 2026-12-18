BEGIN;

CREATE TABLE sf_p2.openvex_imports (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    source_digest text NOT NULL CHECK (source_digest ~ '^[a-f0-9]{64}$'),
    source_document bytea NOT NULL CHECK (octet_length(source_document) BETWEEN 1 AND 262144),
    review_ids bigint[] NOT NULL CHECK (cardinality(review_ids) <= 100),
    imported_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, project_id, scan_id, digest, source_digest),
    FOREIGN KEY (user_id, project_id, scan_id, digest)
        REFERENCES sf_p2.sbom_documents (user_id, project_id, scan_id, digest) ON DELETE CASCADE
);

ALTER TABLE sf_p2.openvex_imports ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE sf_p2.openvex_imports FROM PUBLIC, anon, authenticated;

COMMIT;
