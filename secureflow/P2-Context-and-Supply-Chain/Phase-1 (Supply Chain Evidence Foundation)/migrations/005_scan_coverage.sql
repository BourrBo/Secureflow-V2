BEGIN;
SET LOCAL lock_timeout = '5s';
CREATE TABLE sf_p2.sbom_capture_state (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    state text NOT NULL CHECK (state IN ('complete','partial','unavailable','failed')),
    observed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, project_id, scan_id),
    FOREIGN KEY (user_id, project_id, scan_id)
        REFERENCES public.scans (user_id, project_id, id) ON DELETE CASCADE
);
ALTER TABLE sf_p2.sbom_capture_state ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE sf_p2.sbom_capture_state FROM PUBLIC, anon, authenticated;
COMMIT;
