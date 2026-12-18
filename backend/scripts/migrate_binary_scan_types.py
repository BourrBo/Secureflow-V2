"""
scripts/migrate_binary_scan_types.py

Allows the new 'apk' and 'exe' scan types in the `scans.scan_type` column.

If `scans.scan_type` has a CHECK constraint that only lists the original types
(sast/sca/iac/secrets/container/dast), inserting an APK or EXE scan would fail
with a constraint violation. This drops any such CHECK constraint and replaces it
with one that includes 'apk' and 'exe'. If there is no such constraint (the
column is unconstrained), it does nothing.

Safe to re-run. Run once from the backend/ folder with DATABASE_URL set:
    python scripts/migrate_binary_scan_types.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import psycopg2
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.environ.get("DATABASE_URL")

FIND_SQL = """
SELECT c.conname, pg_get_constraintdef(c.oid) AS def
FROM pg_constraint c
JOIN pg_class t ON t.oid = c.conrelid
JOIN pg_namespace n ON n.oid = t.relnamespace
WHERE t.relname = 'scans' AND n.nspname = 'public' AND c.contype = 'c'
  AND pg_get_constraintdef(c.oid) ILIKE '%scan_type%'
"""

NEW_CONSTRAINT = (
    "ALTER TABLE scans ADD CONSTRAINT scans_scan_type_check CHECK "
    "(scan_type IN ('sast','sca','iac','secrets','container','dast','apk','exe'))"
)


def main():
    if not DATABASE_URL:
        print("DATABASE_URL is not set -- copy it into your .env first.", file=sys.stderr)
        sys.exit(1)

    conn = psycopg2.connect(DATABASE_URL)
    try:
        with conn, conn.cursor() as cur:
            cur.execute(FIND_SQL)
            existing = cur.fetchall()
            if not existing:
                print("No CHECK constraint on scans.scan_type -- nothing to change.")
                return
            if any("'apk'" in row[1] and "'exe'" in row[1] for row in existing):
                print("scans.scan_type already allows 'apk' and 'exe' -- nothing to change.")
                return
            for name, definition in existing:
                print(f"-> dropping constraint {name}: {definition}")
                cur.execute(f'ALTER TABLE scans DROP CONSTRAINT "{name}"')
            print(f"-> {NEW_CONSTRAINT}")
            cur.execute(NEW_CONSTRAINT)
        print("Migration complete.")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
