"""
scripts/migrate_dedup_lifecycle.py

Adds every column needed for:
  - Cross-engine deduplication: fingerprint, unique_id_from_tool, duplicate_of
  - Finding lifecycle: status, owner, notes, first_seen_at, last_seen_at
  - VAPT report / EPSS / priority-score fields that models.finding.Finding
    already declared but that were never persisted: cvss_vector,
    epss_percentile, epss_risk_level, affected_location, affected_path,
    affected_parameter, additional_observations, revalidation_status,
    new_or_repeat, priority_score, priority_basis, priority_risk_level,
    reference_links (the model's `references` field -- stored under a
    different column name because REFERENCES is a reserved SQL keyword),
    CISA KEV enrichment and versioned SecureFlow risk-score fields.

Safe to re-run -- every statement is IF NOT EXISTS / has a guard. Previously
applied schema changes are no-ops; the KEV and risk-score columns added here
still need to be applied in each environment. The script supports local
PostgreSQL and Supabase via the configured DATABASE_URL.

Run once from the backend/ folder, with DATABASE_URL set the same way the
app itself needs it:
    python scripts/migrate_dedup_lifecycle.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import psycopg2
from dotenv import load_dotenv

from services.db_transport import postgres_connect_options

load_dotenv()

DATABASE_URL = os.environ.get("DATABASE_URL")

STATEMENTS = [
    """CREATE TABLE IF NOT EXISTS sbom_documents (
         id BIGSERIAL PRIMARY KEY,
         user_id TEXT NOT NULL,
         project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
         scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
         format TEXT NOT NULL CHECK (format IN ('cyclonedx-1.7')),
         document JSONB NOT NULL,
         created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
         UNIQUE (user_id, scan_id, format)
       )""",
    """CREATE TABLE IF NOT EXISTS finding_vex (
         id BIGSERIAL PRIMARY KEY,
         user_id TEXT NOT NULL,
         project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
         finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
         cve TEXT NOT NULL,
         finding_title TEXT NOT NULL,
         installed_version TEXT,
         status TEXT NOT NULL CHECK (status IN ('affected','not_affected','under_investigation','fixed')),
         justification TEXT,
         statement TEXT NOT NULL CHECK (length(trim(statement)) >= 3),
         created_by TEXT NOT NULL,
         created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
         superseded_at TIMESTAMPTZ
       )""",
    "CREATE INDEX IF NOT EXISTS idx_sbom_documents_project_latest ON sbom_documents (user_id, project_id, created_at DESC)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_vex_current ON finding_vex (user_id, finding_id) WHERE superseded_at IS NULL",
    "CREATE INDEX IF NOT EXISTS idx_finding_vex_project_current ON finding_vex (user_id, project_id, cve) WHERE superseded_at IS NULL",
    "ALTER TABLE sbom_documents ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE finding_vex ENABLE ROW LEVEL SECURITY",
    """DO $$ BEGIN
         IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'sbom_documents' AND policyname = 'sbom_documents_user_isolation') THEN
           CREATE POLICY sbom_documents_user_isolation ON sbom_documents FOR ALL
           USING (user_id = (SELECT auth.uid())::text)
           WITH CHECK (user_id = (SELECT auth.uid())::text);
         END IF;
         IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'finding_vex' AND policyname = 'finding_vex_user_isolation') THEN
           CREATE POLICY finding_vex_user_isolation ON finding_vex FOR ALL
           USING (user_id = (SELECT auth.uid())::text)
           WITH CHECK (user_id = (SELECT auth.uid())::text);
         END IF;
       END $$""",
    """DO $$ BEGIN
         IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
           EXECUTE 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON sbom_documents, finding_vex FROM authenticated';
           EXECUTE 'REVOKE ALL ON SEQUENCE sbom_documents_id_seq, finding_vex_id_seq FROM authenticated';
           EXECUTE 'GRANT SELECT ON sbom_documents, finding_vex TO authenticated';
         END IF;
       END $$""",
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS environment TEXT NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS internet_exposure TEXT NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS business_criticality TEXT NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS data_sensitivity TEXT NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS owner_team TEXT",
    # Dedup + lifecycle
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS fingerprint TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS unique_id_from_tool TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS duplicate_of INTEGER REFERENCES findings(id) ON DELETE SET NULL",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'Open'",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS owner TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS notes TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()",
    # status is constrained at the application layer (see
    # db_service.VALID_FINDING_STATUS) rather than a DB CHECK constraint, so
    # adding a new lifecycle state later doesn't require another migration.

    # VAPT / EPSS / priority-score fields (previously declared on the model,
    # never persisted -- see module docstring above)
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_vector TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS epss_percentile TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS epss_risk_level TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS affected_location TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS affected_path TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS affected_parameter TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS additional_observations TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS revalidation_status TEXT NOT NULL DEFAULT 'Open'",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS new_or_repeat TEXT NOT NULL DEFAULT 'New'",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS priority_score NUMERIC",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS priority_basis TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS priority_risk_level TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS kev_status TEXT NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS kev_date_added DATE",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS kev_due_date DATE",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS kev_known_ransomware_use TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_score NUMERIC",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_score_version TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_factors JSONB NOT NULL DEFAULT '{}'::jsonb",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS reference_links TEXT[] DEFAULT '{}'",

    # Indexes
    "CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings (user_id, project_id, fingerprint)",
    "CREATE INDEX IF NOT EXISTS idx_findings_unique_id_from_tool ON findings (user_id, project_id, unique_id_from_tool)",
    "CREATE INDEX IF NOT EXISTS idx_findings_duplicate_of ON findings (duplicate_of)",
    "CREATE INDEX IF NOT EXISTS idx_findings_status ON findings (user_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_findings_canonical_lookup ON findings (user_id, project_id, duplicate_of) WHERE duplicate_of IS NULL",
    "CREATE INDEX IF NOT EXISTS idx_findings_duplicate_of_lookup ON findings (duplicate_of) WHERE duplicate_of IS NOT NULL",
]


def main():
    if not DATABASE_URL:
        print("DATABASE_URL is not set -- copy it into your .env first.", file=sys.stderr)
        sys.exit(1)

    conn = psycopg2.connect(
        DATABASE_URL,
        **postgres_connect_options(DATABASE_URL),
    )
    try:
        with conn, conn.cursor() as cur:
            for stmt in STATEMENTS:
                print(f"-> {stmt}")
                cur.execute(stmt)
        print(f"Migration complete: {len(STATEMENTS)} statements applied (or already present).")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
