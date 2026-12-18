BEGIN;
SET LOCAL lock_timeout = '5s';
DROP TABLE sf_p2.openvex_imports;
COMMIT;
