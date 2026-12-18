BEGIN;
SET LOCAL lock_timeout = '5s';
LOCK TABLE sf_p2.vex_publications IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM sf_p2.vex_publications) THEN
        RAISE EXCEPTION 'Publication records require an approved archival decision before rollback';
    END IF;
END
$$;
DROP TABLE sf_p2.vex_publications;
ALTER TABLE sf_p2.vex_reviews DROP CONSTRAINT vex_review_scoped_id;
COMMIT;
