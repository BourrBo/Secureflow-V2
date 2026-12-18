from psycopg2.extensions import cursor
from psycopg2.extras import Json

from p2.phase01.evidence import EvidenceDocument, VexReview
from p2.phase01.openvex_import import VexImport
from services.db_service import get_db


def scanned_finding_identifiers(
    user_id: str, project_id: int, scan_id: int, scanner: str
) -> list[dict]:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id, scan_id, file, ecosystem, cve, title, installed_version, severity, scanner, rule, fingerprint FROM public.findings
               WHERE user_id=%s AND project_id=%s AND scan_id=%s AND scanner=%s
               ORDER BY id LIMIT 5000""",
            (user_id, project_id, scan_id, scanner),
        )
        return [dict(row) for row in cur.fetchall()]


def live_finding_ids(
    user_id: str, project_id: int, scan_id: int, ids: list[int]
) -> list[int]:
    if not ids:
        return []
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id FROM public.findings
               WHERE user_id=%s AND project_id=%s AND scan_id=%s AND id=ANY(%s)
               ORDER BY id""",
            (user_id, project_id, scan_id, ids),
        )
        return [row["id"] for row in cur.fetchall()]


def save_document(
    user_id: str,
    project_id: int,
    scan_id: int,
    document: EvidenceDocument,
    *,
    capture_state: str | None = None,
) -> bool:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT 1 FROM public.scans WHERE user_id = %s AND project_id = %s AND id = %s FOR SHARE",
            (user_id, project_id, scan_id),
        )
        if cur.fetchone() is None:
            return False
        cur.execute(
            """INSERT INTO sf_p2.sbom_documents
               (user_id, project_id, scan_id, digest, input_digest, origin, engine_version, observed_at, bom)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (user_id, project_id, scan_id, digest) DO NOTHING""",
            (
                user_id,
                project_id,
                scan_id,
                document.digest,
                document.input_digest,
                document.origin,
                document.engine_version,
                document.observed_at,
                Json(document.bom),
            ),
        )
        if capture_state is not None:
            _write_capture_state(cur, user_id, project_id, scan_id, capture_state)
    return True


def get_document(
    user_id: str, project_id: int, scan_id: int, digest: str
) -> EvidenceDocument | None:
    with get_db() as conn, conn.cursor() as cur:
        return read_document(cur, user_id, project_id, scan_id, digest)


def read_document(
    cur: cursor, user_id: str, project_id: int, scan_id: int, digest: str
) -> EvidenceDocument | None:
    cur.execute(
        """SELECT d.digest, d.input_digest, d.origin, d.engine_version, d.observed_at, d.bom
           FROM sf_p2.sbom_documents AS d
           JOIN public.scans AS s ON (s.user_id,s.project_id,s.id)=(d.user_id,d.project_id,d.scan_id)
           JOIN public.projects AS p ON (p.user_id,p.id)=(s.user_id,s.project_id)
           WHERE (d.user_id,d.project_id,d.scan_id,d.digest)=(%s,%s,%s,%s)""",
        (user_id, project_id, scan_id, digest),
    )
    row = cur.fetchone()
    return EvidenceDocument.model_validate(dict(row)) if row else None


def record_capture_state(
    user_id: str, project_id: int, scan_id: int, state: str
) -> None:
    with get_db() as conn, conn.cursor() as cur:
        _write_capture_state(cur, user_id, project_id, scan_id, state)


def _write_capture_state(
    cur: cursor, user_id: str, project_id: int, scan_id: int, state: str
) -> None:
    # Preserve capture on installations that have the older SBOM schema.
    cur.execute(
        "SELECT to_regclass('sf_p2.sbom_capture_state') IS NOT NULL AS installed"
    )
    if not cur.fetchone()["installed"]:
        return
    cur.execute(
        """INSERT INTO sf_p2.sbom_capture_state(user_id,project_id,scan_id,state)
           SELECT user_id,project_id,id,%s FROM public.scans
           WHERE user_id=%s AND project_id=%s AND id=%s
           ON CONFLICT (user_id,project_id,scan_id) DO UPDATE
           SET state=EXCLUDED.state, observed_at=now()""",
        (state, user_id, project_id, scan_id),
    )


def get_capture_state(user_id: str, project_id: int, scan_id: int) -> dict:
    with get_db() as conn, conn.cursor() as cur:
        # Older installations can continue to show the existing SBOM collection.
        cur.execute(
            "SELECT to_regclass('sf_p2.sbom_capture_state') IS NOT NULL AS installed"
        )
        if cur.fetchone()["installed"]:
            cur.execute(
                """SELECT state, observed_at FROM sf_p2.sbom_capture_state
                   WHERE user_id=%s AND project_id=%s AND scan_id=%s""",
                (user_id, project_id, scan_id),
            )
            row = cur.fetchone()
            if row:
                return dict(row)
        return {"state": "not_recorded"}


def list_documents(user_id: str, project_id: int, scan_id: int) -> list[dict]:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT digest, input_digest, origin, engine_version, observed_at
               FROM sf_p2.sbom_documents WHERE user_id = %s AND project_id = %s AND scan_id = %s
               ORDER BY observed_at DESC, digest LIMIT 100""",
            (user_id, project_id, scan_id),
        )
        return [dict(row) for row in cur.fetchall()]


def native_capture_comparison(user_id: str, project_id: int, scan_id: int) -> str:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """WITH native AS (
                   SELECT prop->>'value' AS input_digest
                   FROM public.sbom_documents AS b
                   CROSS JOIN LATERAL jsonb_array_elements(
                       CASE WHEN jsonb_typeof(b.document #> '{metadata,properties}') = 'array'
                            THEN b.document #> '{metadata,properties}' ELSE '[]'::jsonb END
                   ) AS prop
                   WHERE (b.user_id,b.project_id,b.scan_id)=(%s,%s,%s)
                     AND prop->>'name'='secureflow:input:sha256'
               ), p2 AS (
                   SELECT input_digest FROM sf_p2.sbom_documents
                   WHERE (user_id,project_id,scan_id)=(%s,%s,%s) AND origin='trivy'
               )
               SELECT CASE
                  WHEN NOT EXISTS (SELECT 1 FROM native) THEN 'native_hash_unavailable'
                  WHEN NOT EXISTS (SELECT 1 FROM p2) THEN 'p2_capture_unavailable'
                  WHEN (SELECT count(*) FROM native) = 1
                       AND EXISTS (SELECT 1 FROM native JOIN p2 USING (input_digest))
                      THEN 'matching_input'
                  ELSE 'different_input'
               END AS state""",
            (user_id, project_id, scan_id, user_id, project_id, scan_id),
        )
        return cur.fetchone()["state"]


def add_review(
    user_id: str, project_id: int, scan_id: int, digest: str, review: VexReview
) -> dict:
    with get_db() as conn, conn.cursor() as cur:
        return _insert_review(cur, (user_id, project_id, scan_id, digest), review)


def _insert_review(cur, scope: tuple[str, int, int, str], review: VexReview) -> dict:
    cur.execute(
        """INSERT INTO sf_p2.vex_reviews
           (user_id, project_id, scan_id, digest, product, vulnerability, status, rationale)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
           RETURNING id, reviewed_at""",
        (*scope, review.product, review.vulnerability, review.status, review.rationale),
    )
    return dict(cur.fetchone())


def save_vex_import(
    user_id: str, project_id: int, scan_id: int, digest: str, artifact: VexImport
) -> list[int] | None:
    scope = (user_id, project_id, scan_id, digest)
    key = (*scope, artifact.digest)
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT 1 FROM public.scans
               WHERE user_id=%s AND project_id=%s AND id=%s FOR SHARE""",
            scope[:3],
        )
        if cur.fetchone() is None:
            return None
        cur.execute(
            """INSERT INTO sf_p2.openvex_imports
               (user_id, project_id, scan_id, digest, source_digest, source_document, review_ids)
               VALUES (%s,%s,%s,%s,%s,%s,'{}')
               ON CONFLICT DO NOTHING RETURNING source_digest""",
            (*key, artifact.source),
        )
        if cur.fetchone() is None:
            cur.execute(
                """SELECT review_ids FROM sf_p2.openvex_imports
                   WHERE user_id=%s AND project_id=%s AND scan_id=%s AND digest=%s AND source_digest=%s""",
                key,
            )
            row = cur.fetchone()
            return row["review_ids"] if row else None
        ids = [_insert_review(cur, scope, review)["id"] for review in artifact.reviews]
        cur.execute(
            """UPDATE sf_p2.openvex_imports SET review_ids=%s
               WHERE user_id=%s AND project_id=%s AND scan_id=%s AND digest=%s AND source_digest=%s""",
            (ids, *key),
        )
        return ids


def list_reviews(
    user_id: str,
    project_id: int,
    scan_id: int,
    digest: str,
    before_id: int | None = None,
    limit: int = 100,
) -> tuple[list[dict], int | None]:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id, product, vulnerability, status, rationale, reviewed_at
               FROM sf_p2.vex_reviews WHERE user_id = %s AND project_id = %s AND scan_id = %s AND digest = %s
               AND (%s::bigint IS NULL OR id < %s)
               ORDER BY id DESC LIMIT %s""",
            (user_id, project_id, scan_id, digest, before_id, before_id, limit + 1),
        )
        rows = [dict(row) for row in cur.fetchall()]
        return rows[:limit], rows[limit - 1]["id"] if len(rows) > limit else None


def approve_publication(
    scope: tuple[str, int, int, str, int],
    publisher: str,
    namespace: str,
) -> dict | None:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO sf_p2.vex_publications
                  (user_id,project_id,scan_id,digest,review_id,approved_by,authority_ref,
                   publisher_name,publisher_namespace,source_digest,publisher_grant_id)
               SELECT v.user_id, v.project_id, v.scan_id, v.digest, v.id,
                      v.user_id, g.authority_ref, g.publisher_name, g.publisher_namespace,
                      (SELECT i.source_digest FROM sf_p2.openvex_imports AS i
                       WHERE (i.user_id,i.project_id,i.scan_id,i.digest)=
                             (v.user_id,v.project_id,v.scan_id,v.digest)
                         AND v.id=ANY(i.review_ids)),
                      g.id
               FROM sf_p2.vex_reviews AS v
               JOIN public.scans AS s ON (s.user_id,s.project_id,s.id)=(v.user_id,v.project_id,v.scan_id)
               JOIN LATERAL (
                   SELECT id, authority_ref, publisher_name, publisher_namespace
                   FROM sf_p2.publisher_grants
                   WHERE (user_id,project_id,scan_id,digest,review_id)=
                         (v.user_id,v.project_id,v.scan_id,v.digest,v.id)
                     AND publisher_name=%s AND publisher_namespace=%s
                     AND revoked_at IS NULL AND starts_at <= clock_timestamp()
                     AND expires_at > clock_timestamp()
                   ORDER BY expires_at DESC, id LIMIT 1
               ) AS g ON true
               WHERE (v.user_id,v.project_id,v.scan_id,v.digest,v.id)=(%s,%s,%s,%s,%s)
               ON CONFLICT DO NOTHING
               RETURNING approved_at, source_digest""",
            (publisher, namespace, *scope),
        )
        row = cur.fetchone()
        return dict(row) if row else None


def get_publication(scope: tuple[str, int, int, str, int]) -> dict | None:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT p.approved_at, p.publisher_name, p.publisher_namespace, p.source_digest,
                      p.publisher_grant_id, w.withdrawn_at
               FROM sf_p2.vex_publications AS p
               LEFT JOIN sf_p2.vex_publication_withdrawals AS w
                   USING (user_id,project_id,scan_id,digest,review_id)
               WHERE (p.user_id,p.project_id,p.scan_id,p.digest,p.review_id)=(%s,%s,%s,%s,%s)""",
            scope,
        )
        row = cur.fetchone()
        return dict(row) if row else None


def latest_product_reviews(
    user_id: str,
    project_id: int,
    scan_id: int,
    digest: str,
    product: str,
) -> list[dict]:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT DISTINCT ON (vulnerability) id, vulnerability, status, reviewed_at
               FROM sf_p2.vex_reviews
               WHERE user_id=%s AND project_id=%s AND scan_id=%s AND digest=%s AND product=%s
               ORDER BY vulnerability, id DESC LIMIT 100""",
            (user_id, project_id, scan_id, digest, product),
        )
        return [dict(row) for row in cur.fetchall()]


def get_review(
    user_id: str, project_id: int, scan_id: int, digest: str, review_id: int
) -> dict | None:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id, product, vulnerability, status, rationale, reviewed_at
               FROM sf_p2.vex_reviews
               WHERE user_id = %s AND project_id = %s AND scan_id = %s AND digest = %s AND id = %s""",
            (user_id, project_id, scan_id, digest, review_id),
        )
        row = cur.fetchone()
        return dict(row) if row else None
