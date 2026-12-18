"""Correlate legacy potential leads with independently scoped P2 evidence."""

from p2.phase01 import store
from p2.phase01.finding_links import finding_inventory
from services.attack_path_service import build_project_attack_paths
from services.db_service import get_db


def legacy_with_evidence(user_id: str, project: dict) -> dict:
    legacy = build_project_attack_paths(user_id, project)
    candidates = [item["finding_id"] for item in legacy["paths"]]
    if not candidates:
        return {**legacy, "evidence_by_finding": {}}
    project_id = project["id"]
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT f.id, f.scan_id, f.cve, f.risk_score_version, f.kev_status,
                      d.digest, d.input_digest, d.engine_version, d.observed_at
               FROM public.findings AS f
               JOIN public.scans AS s ON (s.user_id,s.project_id,s.id)=(f.user_id,f.project_id,f.scan_id)
               LEFT JOIN LATERAL (
                    SELECT digest, input_digest, engine_version, observed_at
                    FROM sf_p2.sbom_documents
                    WHERE (user_id,project_id,scan_id)=(f.user_id,f.project_id,f.scan_id)
                      AND origin='trivy'
                    ORDER BY observed_at DESC, digest LIMIT 1
               ) AS d ON true
               WHERE f.user_id=%s AND f.project_id=%s AND f.id=ANY(%s)""",
            (user_id, project_id, candidates),
        )
        rows = [dict(row) for row in cur.fetchall()]
    evidence = {}
    inventories = {}
    for row in rows:
        scan, digest = row["scan_id"], row["digest"]
        result = {
            "scan_id": scan,
            "score_version": row["risk_score_version"],
            "kev_status": row["kev_status"],
            "sbom": None,
            "reviews": [],
        }
        if digest is not None:
            key = scan, digest
            if key not in inventories:
                document = store.get_document(user_id, project_id, scan, digest)
                inventories[key] = finding_inventory(document) if document else {}
            products = sorted(
                product
                for product, findings in inventories[key].items()
                if row["id"] in findings
            )
            if len(products) == 1:
                result["sbom"] = {
                    "digest": digest,
                    "input_digest": row["input_digest"],
                    "origin": "trivy",
                    "engine_version": row["engine_version"],
                    "observed_at": row["observed_at"],
                    "product": products[0],
                }
                result["reviews"] = [
                    review
                    for review in store.latest_product_reviews(
                        user_id, project_id, scan, digest, products[0]
                    )
                    if review["vulnerability"] == row["cve"]
                ]
        evidence[row["id"]] = result
    return {**legacy, "evidence_by_finding": evidence}
