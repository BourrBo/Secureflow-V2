import os
from typing import Annotated, Literal
from uuid import NAMESPACE_URL, uuid5

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from psycopg2 import OperationalError
from psycopg2.errors import InsufficientPrivilege, UndefinedColumn, UndefinedTable

from p2.phase01 import store
from p2.phase01.access import owned_scan, p2_session
from p2.phase01.evidence import (
    DOCUMENT_LIMIT,
    VexReview,
    csaf_vex,
    import_cyclonedx,
    openvex,
)
from p2.phase01.openvex_import import OPENVEX_LIMIT, bom_products, parse_openvex
from p2.phase01.publication import configured_publisher

router = APIRouter(
    prefix="/api/p2/v1/projects/{project_id}/scans/{scan_id}/sboms", tags=["p2-sbom"]
)
Session = Annotated[str, Depends(p2_session)]
RecordId = Annotated[int, Path(gt=0)]
Digest = Annotated[str, Path(pattern=r"^[a-f0-9]{64}$")]


def require_document(user_id: str, project_id: int, scan_id: int, digest: str):
    owned_scan(user_id, project_id, scan_id)
    document = store.get_document(user_id, project_id, scan_id, digest)
    if document is None:
        raise HTTPException(404, "SBOM not found")
    return document


@router.get("")
def documents(project_id: RecordId, scan_id: RecordId, user_id: Session):
    owned_scan(user_id, project_id, scan_id)
    return {
        "schema_version": "1.0",
        "documents": store.list_documents(user_id, project_id, scan_id),
        "scanner_capture": store.get_capture_state(user_id, project_id, scan_id),
        "native_capture_comparison": store.native_capture_comparison(
            user_id, project_id, scan_id
        ),
    }


@router.post("", status_code=201)
async def import_document(
    project_id: RecordId, scan_id: RecordId, user_id: Session, request: Request
):
    await run_in_threadpool(owned_scan, user_id, project_id, scan_id)
    raw = await _bounded_upload(request, DOCUMENT_LIMIT, "SBOM")
    try:
        document = await run_in_threadpool(import_cyclonedx, raw)
    except (RecursionError, ValueError) as exc:
        raise HTTPException(
            422,
            str(exc) if isinstance(exc, ValueError) else "SBOM nesting exceeds limits",
        ) from exc
    if not await run_in_threadpool(
        store.save_document, user_id, project_id, scan_id, document
    ):
        raise HTTPException(404, "Scan not found")
    return {"digest": document.digest}


async def _bounded_upload(request: Request, limit: int, label: str) -> bytes:
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > limit:
            raise HTTPException(413, f"{label} exceeds the size limit")
        raw.extend(chunk)
    return bytes(raw)


@router.get("/{digest}")
def export_document(
    project_id: RecordId, scan_id: RecordId, digest: Digest, user_id: Session
) -> Response:
    document = require_document(user_id, project_id, scan_id, digest)
    return JSONResponse(document.bom, media_type="application/vnd.cyclonedx+json")


@router.get("/{digest}/vex")
def review_history(
    project_id: RecordId,
    scan_id: RecordId,
    digest: Digest,
    user_id: Session,
    before_id: Annotated[int | None, Query(gt=0)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
):
    require_document(user_id, project_id, scan_id, digest)
    reviews, next_before_id = store.list_reviews(
        user_id, project_id, scan_id, digest, before_id, limit
    )
    return {
        "schema_version": "1.0",
        "reviews": reviews,
        "next_before_id": next_before_id,
    }


@router.post("/{digest}/vex", status_code=201)
def review_document(
    project_id: RecordId,
    scan_id: RecordId,
    digest: Digest,
    user_id: Session,
    review: VexReview,
):
    document = require_document(user_id, project_id, scan_id, digest)
    if review.product not in bom_products(document.bom):
        raise HTTPException(422, "VEX product is missing from the SBOM")
    return store.add_review(user_id, project_id, scan_id, digest, review)


@router.post("/{digest}/vex/imports", status_code=201)
async def import_vex(
    project_id: RecordId,
    scan_id: RecordId,
    digest: Digest,
    user_id: Session,
    request: Request,
):
    document = await run_in_threadpool(
        require_document, user_id, project_id, scan_id, digest
    )
    if os.getenv("P2_VEX_IMPORT_ENABLED", "").lower() != "true":
        raise HTTPException(409, "OpenVEX import is disabled")
    raw = await _bounded_upload(request, OPENVEX_LIMIT, "OpenVEX")
    try:
        artifact = await run_in_threadpool(
            lambda: parse_openvex(raw, bom_products(document.bom))
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    ids = await run_in_threadpool(
        store.save_vex_import, user_id, project_id, scan_id, digest, artifact
    )
    if ids is None:
        raise HTTPException(404, "Scan not found")
    return {"source_digest": artifact.digest, "review_ids": ids}


@router.post("/{digest}/vex/{review_id}/publication", status_code=201)
def publish_vex(
    project_id: RecordId,
    scan_id: RecordId,
    digest: Digest,
    review_id: RecordId,
    user_id: Session,
):
    require_document(user_id, project_id, scan_id, digest)
    identity = configured_publisher()
    if identity is None:
        raise HTTPException(403, "Publisher approval authority is required")
    key = (user_id, project_id, scan_id, digest, review_id)
    try:
        publication = store.approve_publication(key, *identity)
        if publication is None and store.get_publication(key):
            raise HTTPException(409, "VEX review is already published")
    except InsufficientPrivilege as exc:
        raise HTTPException(403, "Publisher approval authority is required") from exc
    except (OperationalError, UndefinedColumn, UndefinedTable) as exc:
        raise HTTPException(503, "Publisher approval authority is unavailable") from exc
    if publication is None:
        raise HTTPException(403, "Publisher approval authority is required")
    return {"state": "published", **publication}


@router.get("/{digest}/vex/{review_id}/{export_format}")
def export_vex(
    project_id: RecordId,
    scan_id: RecordId,
    digest: Digest,
    review_id: RecordId,
    export_format: Literal["openvex", "csaf", "csaf-history"],
    user_id: Session,
    response: Response,
):
    require_document(user_id, project_id, scan_id, digest)
    row = store.get_review(user_id, project_id, scan_id, digest, review_id)
    if not row:
        raise HTTPException(404, "VEX review not found")
    review = VexReview.model_validate({key: row[key] for key in VexReview.model_fields})
    document_id = f"urn:uuid:{uuid5(NAMESPACE_URL, f'{user_id}/{project_id}/{scan_id}/{digest}/{review_id}')}"
    key = (user_id, project_id, scan_id, digest, review_id)
    if export_format != "openvex":
        try:
            publication = store.get_publication(key)
        except (
            OperationalError,
            InsufficientPrivilege,
            UndefinedColumn,
            UndefinedTable,
        ) as exc:
            raise HTTPException(
                503, "Publisher approval authority is unavailable"
            ) from exc
        if not publication:
            raise HTTPException(409, "Approved VEX publication is required")
        identity = publication["publisher_name"], publication["publisher_namespace"]
        document = csaf_vex(
            document_id,
            *identity,
            publication["approved_at"],
            review,
        )
        if export_format == "csaf-history":
            response.headers["X-SecureFlow-VEX-State"] = "historical"
            return {
                "state": "historical",
                "withdrawn_at": publication["withdrawn_at"],
                "source_digest": publication["source_digest"],
                "document": document,
            }
        if (
            configured_publisher() != identity
            or publication["publisher_grant_id"] is None
            or publication["withdrawn_at"] is not None
        ):
            raise HTTPException(409, "Current VEX publication is unavailable")
        response.headers["X-SecureFlow-VEX-State"] = "published"
        if publication["source_digest"]:
            response.headers["X-SecureFlow-VEX-Source-SHA256"] = publication[
                "source_digest"
            ]
        return document
    response.headers["X-SecureFlow-VEX-State"] = "draft"
    return openvex(document_id, f"urn:uuid:{user_id}", row["reviewed_at"], 1, review)
