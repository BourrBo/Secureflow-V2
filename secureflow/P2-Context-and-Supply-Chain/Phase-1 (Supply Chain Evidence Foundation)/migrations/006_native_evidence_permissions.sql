BEGIN;
SET LOCAL lock_timeout = '5s';

REVOKE ALL ON public.sbom_documents, public.finding_vex FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.sbom_documents_id_seq, public.finding_vex_id_seq
    FROM PUBLIC, anon, authenticated;
GRANT SELECT ON public.sbom_documents, public.finding_vex TO authenticated;

DROP POLICY IF EXISTS sbom_documents_user_isolation ON public.sbom_documents;
DROP POLICY IF EXISTS finding_vex_user_isolation ON public.finding_vex;
CREATE POLICY sbom_documents_user_isolation ON public.sbom_documents
    FOR SELECT TO authenticated USING (
        user_id = (SELECT auth.uid())::text AND EXISTS (
            SELECT 1 FROM public.scans AS s
            JOIN public.projects AS p ON p.id = s.project_id AND p.user_id = s.user_id
            WHERE s.id = sbom_documents.scan_id AND s.project_id = sbom_documents.project_id
              AND s.user_id = (SELECT auth.uid())
        )
    );
CREATE POLICY finding_vex_user_isolation ON public.finding_vex
    FOR SELECT TO authenticated USING (
        user_id = (SELECT auth.uid())::text AND EXISTS (
            SELECT 1 FROM public.findings AS f
            JOIN public.scans AS s ON (s.id, s.project_id, s.user_id) = (f.scan_id, f.project_id, f.user_id)
            JOIN public.projects AS p ON p.id = s.project_id AND p.user_id = s.user_id
            WHERE f.id = finding_vex.finding_id AND f.project_id = finding_vex.project_id
              AND f.user_id = (SELECT auth.uid())
        )
    );

CREATE FUNCTION sf_p2.check_native_sbom_scope() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM 1 FROM public.scans AS scan
    JOIN public.projects AS project ON project.id = scan.project_id AND project.user_id = scan.user_id
    WHERE scan.id = NEW.scan_id AND scan.project_id = NEW.project_id
      AND scan.user_id::text = NEW.user_id
    FOR KEY SHARE OF scan, project;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Native SBOM requires a matching live scan and owner' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION sf_p2.check_native_vex_scope() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM 1 FROM public.findings AS f
    JOIN public.scans AS s ON (s.id, s.project_id, s.user_id) = (f.scan_id, f.project_id, f.user_id)
    JOIN public.projects AS p ON p.id = s.project_id AND p.user_id = s.user_id
    WHERE f.id = NEW.finding_id AND f.project_id = NEW.project_id AND f.user_id::text = NEW.user_id
      AND f.duplicate_of IS NULL AND NEW.created_by = NEW.user_id
      AND f.cve = NEW.cve AND f.title = NEW.finding_title
      AND f.installed_version IS NOT DISTINCT FROM NEW.installed_version
    FOR KEY SHARE OF f, s, p;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Native VEX requires a matching canonical finding and version' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE EXECUTE ON FUNCTION sf_p2.check_native_sbom_scope(), sf_p2.check_native_vex_scope()
    FROM PUBLIC, anon, authenticated;
CREATE TRIGGER p2_native_sbom_scope BEFORE INSERT OR UPDATE OF user_id, project_id, scan_id
    ON public.sbom_documents FOR EACH ROW EXECUTE FUNCTION sf_p2.check_native_sbom_scope();
CREATE TRIGGER p2_native_vex_scope
    BEFORE INSERT OR UPDATE OF user_id, project_id, finding_id, cve, finding_title, installed_version, created_by
    ON public.finding_vex FOR EACH ROW EXECUTE FUNCTION sf_p2.check_native_vex_scope();
COMMIT;
