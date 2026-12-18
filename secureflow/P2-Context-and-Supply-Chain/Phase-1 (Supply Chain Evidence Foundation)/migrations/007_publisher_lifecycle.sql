BEGIN;
SET LOCAL lock_timeout = '5s';

CREATE TABLE sf_p2.publisher_grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    review_id bigint NOT NULL,
    publisher_name text NOT NULL CHECK (length(btrim(publisher_name)) BETWEEN 1 AND 200),
    publisher_namespace text NOT NULL,
    authority_ref text NOT NULL CHECK (length(btrim(authority_ref)) BETWEEN 1 AND 500),
    starts_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (expires_at > starts_at AND expires_at <= starts_at + interval '30 days'),
    FOREIGN KEY (user_id, project_id, scan_id, digest, review_id)
        REFERENCES sf_p2.vex_reviews (user_id, project_id, scan_id, digest, id) ON DELETE CASCADE
);
CREATE INDEX publisher_grants_review ON sf_p2.publisher_grants
    (user_id, project_id, scan_id, digest, review_id, publisher_namespace, expires_at)
    WHERE revoked_at IS NULL;
ALTER TABLE sf_p2.vex_publications ADD COLUMN publisher_grant_id uuid;

CREATE TABLE sf_p2.vex_publication_withdrawals (
    user_id uuid NOT NULL,
    project_id bigint NOT NULL,
    scan_id bigint NOT NULL,
    digest text NOT NULL,
    review_id bigint NOT NULL,
    withdrawn_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 500),
    PRIMARY KEY (user_id, project_id, scan_id, digest, review_id),
    FOREIGN KEY (user_id, project_id, scan_id, digest, review_id)
        REFERENCES sf_p2.vex_publications (user_id, project_id, scan_id, digest, review_id) ON DELETE CASCADE
);
ALTER TABLE sf_p2.publisher_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE sf_p2.vex_publication_withdrawals ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON sf_p2.publisher_grants, sf_p2.vex_publication_withdrawals FROM PUBLIC, anon, authenticated;

CREATE FUNCTION sf_p2.check_publisher_grant() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    grant_row sf_p2.publisher_grants%ROWTYPE;
    approved_time timestamptz;
BEGIN
    SELECT grant_record.* INTO grant_row FROM sf_p2.publisher_grants AS grant_record
    WHERE grant_record.id = NEW.publisher_grant_id
      AND (grant_record.user_id, grant_record.project_id, grant_record.scan_id,
           grant_record.digest, grant_record.review_id) =
          (NEW.user_id, NEW.project_id, NEW.scan_id, NEW.digest, NEW.review_id)
      AND grant_record.publisher_name = NEW.publisher_name
      AND grant_record.publisher_namespace = NEW.publisher_namespace
    FOR UPDATE;
    approved_time := clock_timestamp();
    IF grant_row.id IS NULL OR NEW.approved_by <> NEW.user_id OR grant_row.revoked_at IS NOT NULL
        OR approved_time < grant_row.starts_at OR approved_time >= grant_row.expires_at THEN
        RAISE EXCEPTION 'An active scoped publisher grant is required' USING ERRCODE = '42501';
    END IF;
    NEW.authority_ref := grant_row.authority_ref;
    NEW.approved_at := approved_time;
    RETURN NEW;
END;
$$;
REVOKE EXECUTE ON FUNCTION sf_p2.check_publisher_grant() FROM PUBLIC, anon, authenticated;
CREATE TRIGGER p2_check_publisher_grant BEFORE INSERT ON sf_p2.vex_publications
    FOR EACH ROW EXECUTE FUNCTION sf_p2.check_publisher_grant();

CREATE FUNCTION sf_p2.prevent_grant_retargeting() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF (to_jsonb(OLD) - 'revoked_at') IS DISTINCT FROM (to_jsonb(NEW) - 'revoked_at')
        OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION 'A publisher grant can only be revoked' USING ERRCODE = '23514';
    END IF;
    NEW.revoked_at := clock_timestamp();
    RETURN NEW;
END;
$$;
REVOKE EXECUTE ON FUNCTION sf_p2.prevent_grant_retargeting() FROM PUBLIC, anon, authenticated;
CREATE TRIGGER p2_preserve_grant_scope BEFORE UPDATE ON sf_p2.publisher_grants
    FOR EACH ROW EXECUTE FUNCTION sf_p2.prevent_grant_retargeting();
COMMIT;
