BEGIN;
SET LOCAL lock_timeout = '5s';
LOCK TABLE sf_p2.vex_publications, sf_p2.publisher_grants, sf_p2.vex_publication_withdrawals
    IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM sf_p2.publisher_grants)
       OR EXISTS (SELECT 1 FROM sf_p2.vex_publications WHERE publisher_grant_id IS NOT NULL)
       OR EXISTS (SELECT 1 FROM sf_p2.vex_publication_withdrawals) THEN
        RAISE EXCEPTION 'Publisher lifecycle records require an approved archival decision before rollback';
    END IF;
END;
$$;
DROP TRIGGER p2_check_publisher_grant ON sf_p2.vex_publications;
DROP FUNCTION sf_p2.check_publisher_grant();
DROP TRIGGER IF EXISTS p2_preserve_grant_scope ON sf_p2.publisher_grants;
DROP FUNCTION IF EXISTS sf_p2.prevent_grant_retargeting();
DROP TABLE sf_p2.vex_publication_withdrawals, sf_p2.publisher_grants;
ALTER TABLE sf_p2.vex_publications DROP COLUMN publisher_grant_id;
COMMIT;
