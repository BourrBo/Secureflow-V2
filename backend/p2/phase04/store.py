from p2.phase01 import store as evidence_store
from p2.phase01.evidence import digest_pinned_reference
from p2.phase01.finding_links import finding_inventory
from services.db_service import get_db


def scoped_finding(user_id: str, project_id: int, finding_id: int) -> dict | None:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT f.id, f.scan_id, f.scanner, f.title, f.installed_version,
                      f.cve, f.rule, f.file, f.fingerprint, s.finished_at AS scan_finished_at
               FROM public.findings AS f
               JOIN public.scans AS s ON s.id=f.scan_id AND s.project_id=f.project_id
                                    AND s.user_id=f.user_id
               JOIN public.projects AS p ON p.id=s.project_id AND p.user_id=s.user_id
               WHERE f.id=%s AND f.user_id=%s AND f.project_id=%s""",
            (finding_id, user_id, project_id),
        )
        row = cur.fetchone()
        return dict(row) if row else None


def recorded_image_digest(
    user_id: str, project_id: int, scan_id: int, finding_id: int, sbom_digest: str
) -> str | None:
    document = evidence_store.get_document(user_id, project_id, scan_id, sbom_digest)
    if document is None or not any(
        finding_id in ids for ids in finding_inventory(document).values()
    ):
        return None
    references = {
        prop["value"]
        for prop in document.bom.get("metadata", {}).get("properties", ())
        if prop["name"] == "secureflow:image:reference"
    }
    if len(references) != 1:
        return None
    (reference,) = references
    try:
        return digest_pinned_reference(reference, []).rpartition("@")[2]
    except ValueError:
        return None
