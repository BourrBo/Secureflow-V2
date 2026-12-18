"""
routes/gate.py

The actual "CI/CD Decision Gate" the product doc promised and nothing in
the codebase implemented until now. SecureFlow itself never performs a
deployment (that's the pipeline's job) -- what it CAN do, and does here,
is give a pipeline step a clear pass/fail verdict plus SARIF output, so
the pipeline's own `fail-on: critical,high` step (Jenkins/GitLab CI/
GitHub Actions -- any of them) can block a merge or a deploy on it.

POST /api/gate/evaluate
  Body: { project_id, fail_on: "critical,high", commit_sha?, scan_id? }
  Evaluates that project's OPEN findings against the threshold. If
  `scan_id` is given, only that scan's findings are evaluated (typical
  CI use: "gate on the scan that just ran"); otherwise all of the
  project's currently-open findings are evaluated.
  Returns pass/fail + the blocking findings, and persists a gate_runs
  row so the dashboard's Pipeline page has real history to show.

GET /api/gate/runs?project_id=...
  Powers the Pipeline page -- recent gate evaluations, newest first.

GET /api/gate/sarif?project_id=...&scan_id=...
  SARIF 2.1.0 export of the same finding set a gate/evaluate call would
  check -- this is what a GitHub Actions / GitLab CI step uploads so
  findings show up as inline PR annotations.
"""

import json
import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from services.auth_service import (
    Principal,
    enforce_project_access,
    require_project_scope,
)
from services.db_service import (
    RESOLVED_FINDING_STATUSES,
    get_project,
    get_scan,
    get_scans_for_project,
    list_findings,
    list_gate_runs,
    record_gate_run,
)
from services.policy_service import (
    CURRENT_POLICY_VERSION,
    evaluate_policy,
    resolve_policy,
)
from services.sarif_service import findings_to_sarif

router = APIRouter(prefix="/api/gate", tags=["gate"])

logger = logging.getLogger(__name__)

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def _parse_fail_on(fail_on: str) -> set[str]:
    severities = {s.strip().upper() for s in fail_on.split(",") if s.strip()}
    invalid = severities - VALID_SEVERITIES
    if invalid:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid severity in fail_on: {', '.join(sorted(invalid))}. "
            f"Valid values: {', '.join(sorted(VALID_SEVERITIES))}.",
        )
    if not severities:
        raise HTTPException(status_code=400, detail="fail_on must list at least one severity")
    return severities


def _validate_scan_project(
    principal: Principal,
    project_id: int,
    scan_id: int,
) -> None:
    scan = get_scan(principal.user_id, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    enforce_project_access(principal, scan["project_id"])
    if scan["project_id"] != project_id:
        raise HTTPException(status_code=400, detail="Scan does not belong to this project")


class GateEvaluateRequest(BaseModel):
    project_id: int
    fail_on: str = "critical,high"
    scan_id: int | None = None
    commit_sha: str | None = None
    triggered_by: str | None = None
    risk_threshold: float | None = Field(default=None, ge=0, le=100)
    fail_if_kev: bool = False
    pipeline: str | None = None
    dry_run: bool = False
    policy_version: str = CURRENT_POLICY_VERSION
    organization_id: int | None = None
    environment: str | None = None
    # Kept for request compatibility, but never trusted as an approval signal.
    manual_review_approved: bool = False
    policy: dict | None = None
    policies: list[dict] | None = None


def _extra_gate_blocking(findings: list[dict], request: "GateEvaluateRequest", already: set) -> list[dict]:
    """Risk-score and CISA KEV criteria (V2), evaluated on top of the policy engine."""
    extra = []
    for finding in findings:
        hits = []
        if request.risk_threshold is not None:
            if finding.get("risk_score") is None:
                hits.append("risk_score_unknown")
            elif float(finding["risk_score"]) >= request.risk_threshold:
                hits.append("risk_threshold")
        if request.fail_if_kev:
            if finding.get("kev_status") == "listed":
                hits.append("cisa_kev")
            elif str(finding.get("cve") or "").upper().startswith("CVE-") and finding.get("kev_status") == "unknown":
                hits.append("kev_status_unknown")
        if hits and finding.get("id") not in already:
            extra.append({
                "id": finding.get("id"),
                "title": finding.get("title"),
                "severity": finding.get("severity"),
                "scanner": finding.get("scanner"),
                "file": finding.get("file") or finding.get("file_path"),
                "risk_score": finding.get("risk_score"),
                "kev_status": finding.get("kev_status"),
                "reason": ",".join(hits),
                "reasons": hits,
            })
    return extra


def _secret_scan_available(
    principal: Principal,
    project_id: int,
    scan_id: int | None,
) -> bool:
    if scan_id is not None:
        scan = get_scan(principal.user_id, scan_id)
        return bool(
            scan
            and str(scan.get("scan_type") or "").lower() == "secrets"
            and str(scan.get("status") or "").lower() == "completed"
        )
    scans = get_scans_for_project(principal.user_id, project_id)
    return any(
        str(scan.get("scan_type") or "").lower() == "secrets"
        and str(scan.get("status") or "").lower() == "completed"
        for scan in scans
    )


@router.post("/evaluate")
def evaluate_gate(
    request: GateEvaluateRequest,
    principal: Principal = Depends(require_project_scope("scans:run")),
):
    fail_on_severities = _parse_fail_on(request.fail_on)
    enforce_project_access(principal, request.project_id)
    if request.scan_id is not None:
        _validate_scan_project(principal, request.project_id, request.scan_id)
    project = get_project(principal.user_id, request.project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    if request.policy_version != CURRENT_POLICY_VERSION:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported policy version '{request.policy_version}'. Supported: {CURRENT_POLICY_VERSION}",
        )

    findings, total = list_findings(
        principal.user_id,
        project_id=request.project_id,
        scan_id=request.scan_id,
        limit=None,
        # A finding a reviewer closed (Fixed / Accepted risk / False Positive)
        # must not fail the pipeline -- that is what triage is for.
        exclude_statuses=list(RESOLVED_FINDING_STATUSES),
    )
    repository = project.get("repo_url")

    try:
        policy, matched_scope = resolve_policy(
            project_id=request.project_id,
            repository=repository,
            organization_id=request.organization_id,
            environment=request.environment,
            policy_payload=request.policy,
            policy_list=request.policies,
            fail_on=request.fail_on,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    policy_result = evaluate_policy(
        findings=findings,
        policy=policy,
        fail_on_severities=fail_on_severities,
        secret_scans_available=_secret_scan_available(
            principal,
            request.project_id,
            request.scan_id,
        ),
    )
    blocking = list(policy_result["blocking_findings"])
    extra_blocking = _extra_gate_blocking(findings, request, {b.get("id") for b in blocking})
    blocking.extend(extra_blocking)
    unknown_conditions = policy_result["unknown_conditions"]
    would_block = policy_result["evaluation_status"] != "pass" or bool(extra_blocking)
    blocked = bool(would_block and not request.dry_run)
    passed = not blocked
    blocking_count = len(blocking) + len(unknown_conditions)
    gate_policy = request.fail_on
    if request.risk_threshold is not None:
        gate_policy += f",risk>={request.risk_threshold:g}"
    if request.fail_if_kev:
        gate_policy += ",cisa-kev"

    run = record_gate_run(
        principal.user_id,
        project_id=request.project_id,
        fail_on=gate_policy,
        passed=passed,
        blocking_count=blocking_count,
        total_findings=total,
        scan_id=request.scan_id,
        commit_sha=request.commit_sha,
        triggered_by=request.triggered_by or "api",
        pipeline=request.pipeline,
        dry_run=request.dry_run,
        policy_version=CURRENT_POLICY_VERSION,
        policy_scope=matched_scope,
        policy_passed=policy_result["policy_passed"],
        evaluation_status=policy_result["evaluation_status"],
        blocked=blocked,
        unknown_count=len(unknown_conditions),
    )

    return {
        **run,
        "passed": passed,
        "timestamp": run.get("created_at"),
        "dry_run": request.dry_run,
        "blocked": blocked,
        "would_block": would_block,
        "enforcement_passed": passed,
        "policy_passed": policy_result["policy_passed"],
        "evaluation_status": policy_result["evaluation_status"],
        "unknown_count": len(unknown_conditions),
        "policy_version": CURRENT_POLICY_VERSION,
        "policy_scope": matched_scope,
        "matched_rules": policy_result["matched_rules"],
        "evidence": policy_result["evidence"],
        "exceptions_applied": policy_result["exceptions_applied"],
        "exceptions_ignored": policy_result["exceptions_ignored"],
        "unknown_conditions": unknown_conditions,
        "policy_versioning_limitation": policy_result["policy_versioning_limitation"],
        "reasons": policy_result["reasons"],
        "blocking_findings": blocking[:50],
        "criteria": {
            "severity": sorted(fail_on_severities),
            "risk_threshold": request.risk_threshold,
            "fail_if_kev": request.fail_if_kev,
        },
    }


@router.get("/runs")
def get_gate_runs(
    project_id: int | None = Query(default=None),
    limit: int = Query(default=50, le=200),
    principal: Principal = Depends(require_project_scope("scans:read")),
):
    project_id = enforce_project_access(principal, project_id)
    return {"runs": list_gate_runs(principal.user_id, project_id=project_id, limit=limit)}


@router.get("/sarif")
def get_gate_sarif(
    project_id: int = Query(...),
    scan_id: int | None = Query(default=None),
    principal: Principal = Depends(require_project_scope("scans:read")),
):
    enforce_project_access(principal, project_id)
    if scan_id is not None:
        _validate_scan_project(principal, project_id, scan_id)
    findings, _total = list_findings(
        principal.user_id,
        project_id=project_id,
        scan_id=scan_id,
        limit=None,
        exclude_statuses=["False Positive"],
    )
    sarif = findings_to_sarif(findings)
    return Response(content=json.dumps(sarif), media_type="application/sarif+json")
