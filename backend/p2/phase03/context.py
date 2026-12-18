"""Consume scoped environment and P1 risk records when a trusted source is present."""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from math import isfinite
from typing import Protocol

from pydantic import AwareDatetime, BaseModel, Field, ValidationError

from p2.phase00.evidence_feed import verified_feed
from p2.phase01 import store
from p2.phase01.finding_links import finding_inventory
from p2.phase02.graph import Snapshot
from p2.phase03.paths import FindingRisk
from p2.phase03.references import public_reference
from services.db_service import get_db


@dataclass(frozen=True)
class GraphScope:
    user_id: str
    project_id: int
    scan_id: int
    digest: str


@dataclass(frozen=True)
class EnvironmentObservation:
    name: str
    evidence_ref: str
    observed_at: datetime | None = None


class EnvironmentRecord(BaseModel):
    user_id: str
    project_id: int = Field(gt=0, strict=True)
    scan_id: int = Field(gt=0, strict=True)
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    asset_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    name: str = Field(min_length=1, max_length=80)
    reference: str = Field(min_length=1, max_length=500)
    observed_at: AwareDatetime


def configured_environments(scope: GraphScope) -> dict[str, EnvironmentObservation]:
    age = timedelta(days=1)
    try:
        feed = verified_feed(
            "P2_GRAPH_ENVIRONMENT_FEED", "graph_environment", max_age=age
        )
        if feed is None:
            return {}
        records = [EnvironmentRecord.model_validate(record) for record in feed.records]
    except (OSError, ValueError, RecursionError, ValidationError):
        return {}
    earliest = datetime.now(UTC) - age
    result = {}
    seen = set()
    for record in records:
        if (
            GraphScope(record.user_id, record.project_id, record.scan_id, record.digest)
            != scope
        ):
            continue
        if record.asset_id in seen:
            result.pop(record.asset_id, None)
            continue
        seen.add(record.asset_id)
        if (
            earliest <= record.observed_at <= feed.issued_at
            and record.reference.strip()
            and record.name.strip()
        ):
            result[record.asset_id] = EnvironmentObservation(
                record.name.strip(),
                public_reference(f"sha256:{feed.digest}#{record.reference}"),
                record.observed_at,
            )
    return result


@dataclass(frozen=True)
class GraphContext:
    scope: GraphScope
    risks: tuple[FindingRisk, ...] = ()
    environments: dict[str, EnvironmentObservation] = field(default_factory=dict)
    risk_expires_at: datetime | None = None


class GraphContextSource(Protocol):
    def for_snapshot(self, scope: GraphScope) -> GraphContext | None: ...


class TargetRiskSource:
    """Read V2's recorded P1 score, version and KEV state under the scan owner."""

    def for_snapshot(self, scope: GraphScope) -> GraphContext:
        with get_db() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT id, risk_score, risk_score_version, kev_status
                   FROM public.findings
                   WHERE user_id=%s AND project_id=%s AND scan_id=%s
                     AND (risk_score IS NOT NULL OR kev_status IN ('listed', 'not_listed'))
                   ORDER BY id LIMIT 5000""",
                (scope.user_id, scope.project_id, scope.scan_id),
            )
            rows = cur.fetchall()
        kev_status = {"listed": True, "not_listed": False}
        return GraphContext(
            scope=scope,
            environments=configured_environments(scope),
            risks=tuple(
                FindingRisk(
                    finding_id=row["id"],
                    risk_score=float(row["risk_score"])
                    if row["risk_score"] is not None
                    else None,
                    score_version=row["risk_score_version"],
                    cisa_kev=kev_status.get(row["kev_status"]),
                )
                for row in rows
            ),
        )


def graph_context_source() -> GraphContextSource:
    return TargetRiskSource()


def verified_context(
    source: GraphContextSource | None,
    scope: GraphScope,
    snapshot: Snapshot,
) -> tuple[dict[str, EnvironmentObservation], dict[str, tuple[FindingRisk, ...]]]:
    if source is None:
        return {}, {}
    context = source.for_snapshot(scope)
    if context is None or context.scope != scope:
        return {}, {}
    environments = {
        node.id: observation
        for node in snapshot.nodes
        if (observation := context.environments.get(node.id))
        and 0 < len(observation.name.strip()) <= 80
        and observation.evidence_ref.strip()
    }
    expires = context.risk_expires_at
    if expires is not None and (
        expires.utcoffset() is None or expires <= datetime.now(UTC)
    ):
        return environments, {}
    risk_by_finding = {}
    for item in context.risks:
        score, version = item.risk_score, item.score_version
        kev = item.cisa_kev if type(item.cisa_kev) is bool else None
        valid_score = (
            isinstance(score, (int, float))
            and not isinstance(score, bool)
            and isfinite(score)
            and 0 <= score <= 100
            and isinstance(version, str)
            and bool(version.strip())
        )
        if valid_score or kev is not None:
            risk_by_finding[item.finding_id] = FindingRisk(
                item.finding_id,
                float(score) if valid_score else None,
                version.strip() if valid_score else None,
                kev,
            )
    if not risk_by_finding:
        return environments, {}
    document = store.get_document(
        scope.user_id, scope.project_id, scope.scan_id, scope.digest
    )
    if document is None:
        return environments, {}
    inventory = finding_inventory(document)
    links = {
        node.id: risk_by_finding.keys() & inventory.get(node.identity, set())
        for node in snapshot.nodes
        if node.kind == "package"
    }
    requested = sorted(set().union(*links.values()))
    valid = set(
        store.live_finding_ids(
            scope.user_id, scope.project_id, scope.scan_id, requested
        )
    )
    return environments, {
        asset: tuple(risk_by_finding[finding] for finding in sorted(ids & valid))
        for asset, ids in links.items()
        if ids & valid
    }
