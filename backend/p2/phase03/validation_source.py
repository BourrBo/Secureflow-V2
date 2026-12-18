"""Consume authorized review outcomes without running tests against targets."""

from datetime import timedelta
from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field, ValidationError

from p2.phase00.evidence_feed import verified_feed
from p2.phase03.context import GraphScope
from p2.phase03.paths import VerifiedPathReceipt
from p2.phase03.references import public_reference


class PathRecord(BaseModel):
    user_id: str
    project_id: int = Field(gt=0, strict=True)
    scan_id: int = Field(gt=0, strict=True)
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    edge_ids: tuple[str, ...] = Field(min_length=1, max_length=6)
    authorization_ref: str = Field(min_length=1, max_length=500)
    receipt_ref: str = Field(min_length=1, max_length=500)
    observed_at: AwareDatetime
    expires_at: AwareDatetime
    outcome: Literal["verified", "contradicted"]


def reviewed_paths(scope: GraphScope) -> tuple[VerifiedPathReceipt, ...]:
    try:
        feed = verified_feed(
            "P2_PATH_REVIEW_FEED", "path_review", max_age=timedelta(days=1)
        )
        if not feed:
            return ()
        records = [PathRecord.model_validate(record) for record in feed.records]
    except (ValueError, OSError, RecursionError, ValidationError):
        return ()
    return tuple(
        VerifiedPathReceipt(
            scope.user_id,
            scope.project_id,
            scope.scan_id,
            row.edge_ids,
            row.authorization_ref,
            public_reference(f"sha256:{feed.digest}#{row.receipt_ref}"),
            row.observed_at,
            row.expires_at,
            row.outcome,
        )
        for row in records
        if (row.user_id, row.project_id, row.scan_id, row.digest)
        == (scope.user_id, scope.project_id, scope.scan_id, scope.digest)
        and row.observed_at <= feed.issued_at
        and row.receipt_ref.strip()
    )
