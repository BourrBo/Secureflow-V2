BEGIN;
SET LOCAL lock_timeout = '5s';
LOCK TABLE sf_p2.evidence_holds IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM sf_p2.evidence_holds) THEN
        RAISE EXCEPTION 'Active evidence holds prevent lifecycle rollback';
    END IF;
END
$$;
DROP TABLE sf_p2.evidence_holds;
ALTER TABLE sf_p2.sbom_documents DROP CONSTRAINT p2_sbom_live_scan_fk;
COMMIT;
