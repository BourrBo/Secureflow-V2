from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from p2.phase01.routes import RecordId, Session
from p2.phase04.assessment import assessment_details
from p2.phase04.receipts import AssessmentSource, assessment_source
from p2.phase04.store import scoped_finding

router = APIRouter(
    prefix="/api/p2/v1/projects/{project_id}/findings", tags=["p2-reachability"]
)


@router.get("/{finding_id}/reachability")
def reachability(
    project_id: RecordId,
    finding_id: RecordId,
    user_id: Session,
    source: Annotated[AssessmentSource | None, Depends(assessment_source)],
):
    finding = scoped_finding(user_id, project_id, finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    result, mode, evidence = assessment_details(finding, user_id, project_id, source)
    if result is None:
        return {
            "schema_version": "1.0",
            "result": None,
            "reason": "Scanner type is unsupported.",
            "mode": "inconclusive",
            "evidence": evidence,
        }
    return {
        "schema_version": "1.0",
        "result": result,
        "mode": mode,
        "evidence": evidence,
    }
