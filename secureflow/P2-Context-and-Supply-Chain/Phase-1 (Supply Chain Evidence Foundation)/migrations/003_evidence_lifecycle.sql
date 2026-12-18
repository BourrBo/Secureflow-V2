BEGIN;
SET LOCAL lock_timeout = '5s';

-- Validating this constraint deliberately fails on existing unmatched evidence.
-- Reconcile or quarantine those rows under an approved retention decision first.
ALTER TABLE sf_p2.sbom_documents
    ADD CONSTRAINT p2_sbom_live_scan_fk
    FOREIGN KEY (user_id, project_id, scan_id)
    REFERENCES public.scans (user_id, project_id, id) ON DELETE CASCADE;

CREATE TABLE sf_p2.evidence_holds (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    authorization_ref text NOT NULL CHECK (length(btrim(authorization_ref)) BETWEEN 1 AND 500),
    placed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, project_id, scan_id, digest),
    CONSTRAINT p2_evidence_hold_restrict FOREIGN KEY (user_id, project_id, scan_id, digest)
        REFERENCES sf_p2.sbom_documents (user_id, project_id, scan_id, digest) ON DELETE RESTRICT
);
ALTER TABLE sf_p2.evidence_holds ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE sf_p2.evidence_holds FROM PUBLIC, anon, authenticated;

COMMIT;
