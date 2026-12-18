"""Refresh existing findings with CISA KEV and SecureFlow risk score v2.0.

Run after applying the schema migration:
    python scripts/backfill_risk_scores.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
import psycopg2.extras

load_dotenv()

from services.db_service import get_db
from services.kev_service import catalog_available, get_kev_entries
from services.risk_service import compute_risk


def main():
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT f.id, f.user_id, f.project_id, f.cve, f.severity, f.cvss,
                      f.epss_score, p.environment, p.internet_exposure,
                      p.business_criticality, p.data_sensitivity
               FROM findings f JOIN projects p ON p.id = f.project_id
               WHERE f.duplicate_of IS NULL"""
        )
        findings = [dict(row) for row in cur.fetchall()]
        kev_entries = get_kev_entries([
            str(row.get("cve") or "").upper() for row in findings
            if str(row.get("cve") or "").upper().startswith("CVE-")
        ])
        has_catalog = catalog_available()
        updates = []
        for row in findings:
            cve = str(row.get("cve") or "").upper()
            kev = kev_entries.get(cve)
            status = "listed" if kev else ("not_listed" if has_catalog and cve.startswith("CVE-") else "unknown")
            values = {**row, "kev_status": status}
            score = compute_risk(values, row)
            updates.append((
                status,
                (kev or {}).get("date_added"),
                (kev or {}).get("due_date"),
                (kev or {}).get("known_ransomware_use"),
                score["risk_score"],
                score["risk_score_version"],
                json.dumps(score["risk_factors"]),
                row["id"], row["user_id"], row["project_id"],
            ))
        if updates:
            with conn.cursor() as cur:
                psycopg2.extras.execute_batch(
                    cur,
                    """UPDATE findings
                       SET kev_status = %s, kev_date_added = %s, kev_due_date = %s,
                           kev_known_ransomware_use = %s, risk_score = %s,
                           risk_score_version = %s, risk_factors = %s::jsonb
                       WHERE id = %s AND user_id = %s AND project_id = %s""",
                    updates,
                    page_size=500,
                )
    print(f"Updated {len(updates)} canonical finding records (KEV snapshot available: {has_catalog}).")


if __name__ == "__main__":
    main()
