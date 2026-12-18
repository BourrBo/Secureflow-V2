BEGIN;
SET LOCAL lock_timeout = '5s';
ALTER TABLE sf_p2.vex_reviews ADD CONSTRAINT vex_review_scoped_id
    UNIQUE (user_id, project_id, scan_id, digest, id);

CREATE TABLE sf_p2.vex_publications (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    review_id bigint NOT NULL,
    approved_by uuid NOT NULL,
    authority_ref text NOT NULL CHECK (length(btrim(authority_ref)) BETWEEN 1 AND 500),
    publisher_name text NOT NULL,
    publisher_namespace text NOT NULL,
    source_digest text CHECK (source_digest ~ '^[a-f0-9]{64}$'),
    approved_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, project_id, scan_id, digest, review_id),
    FOREIGN KEY (user_id, project_id, scan_id, digest, review_id)
        REFERENCES sf_p2.vex_reviews (user_id, project_id, scan_id, digest, id) ON DELETE CASCADE
);
ALTER TABLE sf_p2.vex_publications ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE sf_p2.vex_publications FROM PUBLIC, anon, authenticated;
COMMIT;
