-- Read-only check. Run against a reviewed schema copy before any P2 migration.
BEGIN READ ONLY;
DO $$
BEGIN
    IF to_regnamespace('sf_p2') IS NOT NULL THEN
        RAISE EXCEPTION 'sf_p2 already exists. Compare applied migrations before proceeding.';
    END IF;
    IF to_regclass('public.projects') IS NULL
       OR to_regclass('public.scans') IS NULL
       OR to_regclass('public.findings') IS NULL
       OR to_regclass('public.sbom_documents') IS NULL
       OR to_regclass('public.finding_vex') IS NULL
       OR to_regclass('auth.users') IS NULL
       OR to_regprocedure('auth.uid()') IS NULL
       OR to_regrole('authenticated') IS NULL
       OR to_regrole('anon') IS NULL THEN
        RAISE EXCEPTION 'V2 core, supply-chain, and Supabase Auth schema must already be present.';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM (VALUES ('projects'), ('scans'), ('findings')) AS core(name)
        WHERE NOT EXISTS (
            SELECT 1 FROM information_schema.columns AS c
            WHERE c.table_schema='public' AND c.table_name=core.name
              AND c.column_name='user_id' AND c.udt_name='uuid'
              AND c.is_nullable='NO'
        )
    ) THEN
        RAISE EXCEPTION 'P2 requires non-null UUID ownership on V2 projects, scans, and findings.';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_index AS i
        WHERE i.indrelid='public.scans'::regclass AND i.indisunique
          AND i.indisvalid AND i.indimmediate AND i.indpred IS NULL
          AND i.indnkeyatts=3
          AND ARRAY(
              SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)
              JOIN pg_attribute AS a ON a.attrelid=i.indrelid AND a.attnum=k.attnum
              WHERE k.ord <= i.indnkeyatts ORDER BY a.attname
          )=ARRAY['id','project_id','user_id']
    ) THEN
        RAISE EXCEPTION 'P2 requires a non-deferrable unique scan identity on (user_id, project_id, id).';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='public.projects'::regclass AND confrelid='auth.users'::regclass
          AND contype='f' AND confdeltype='c' AND convalidated
          AND pg_get_constraintdef(oid) LIKE 'FOREIGN KEY (user_id) REFERENCES auth.users(id)%'
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='public.scans'::regclass AND confrelid='public.projects'::regclass
          AND contype='f' AND confdeltype='c' AND convalidated
          AND pg_get_constraintdef(oid) LIKE 'FOREIGN KEY (user_id, project_id) REFERENCES projects(user_id, id)%'
    ) THEN
        RAISE EXCEPTION 'Verify the native account/project deletion chain before enrolling P2 evidence.';
    END IF;
    IF EXISTS (
        SELECT 1 FROM unnest(ARRAY['risk_score','risk_score_version','kev_status']) AS needed(name)
        WHERE NOT EXISTS (
            SELECT 1 FROM information_schema.columns AS c
            WHERE c.table_schema='public' AND c.table_name='findings'
              AND c.column_name=needed.name
        )
    ) THEN
        RAISE EXCEPTION 'Apply V2 risk schema before enrolling P2 graph.';
    END IF;
END $$;
COMMIT;
