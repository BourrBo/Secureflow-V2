"""Version 1.0 P2 contracts for the graph, reachability and endpoint evidence."""

from pathlib import Path
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

RecordId = Annotated[int, Field(strict=True, gt=0)]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ProjectScope(Contract):
    tenant_id: str
    project_id: RecordId


class GraphEdge(ProjectScope):
    edge_id: str
    source_asset_id: str
    target_asset_id: str
    relationship_type: str
    evidence_type: str
    evidence_ref: str
    scan_id: RecordId
    evidence_level: Literal["DECLARED", "PARSED", "INFERRED", "VALIDATED"]
    evidence_origin: Literal["customer", "trivy", "unknown"] = "unknown"
    extractor_version: str
    observed_at: AwareDatetime


Scanner = Literal["sast", "sca", "iac", "secrets", "dast", "container"]

REACHABILITY_STATUSES = {
    "sast": {
        "SOURCE_TO_SINK",
        "NO_PATH_IN_SUPPORTED_ANALYSIS",
        "UNKNOWN",
        "NOT_SUPPORTED",
    },
    "sca": {
        "PRESENT",
        "REFERENCED",
        "REACHABLE",
        "NOT_REACHED_BY_ANALYSIS",
        "UNKNOWN",
        "NOT_SUPPORTED",
    },
    "iac": {"DECLARED_PUBLIC", "CONNECTED_BY_CONFIG", "PRIVATE_BY_CONFIG", "UNKNOWN"},
    "secrets": {"PRESENT", "MASKED", "CUSTOMER_VALIDATED", "UNKNOWN"},
    "dast": {"REPRODUCED", "NOT_REPRODUCED_IN_TEST", "NEEDS_REVIEW", "UNKNOWN"},
    "container": {
        "IMAGE_COMPONENT_PRESENT",
        "DEPLOYED_AS",
        "RUNTIME_EVIDENCE_AVAILABLE",
        "UNKNOWN",
    },
}


class Reachability(ProjectScope):
    finding_id: RecordId
    scanner: Scanner
    status: str
    engine: str | None
    engine_version: str | None
    language: str | None
    evidence_ref: str | None
    limitations: tuple[str, ...]

    @model_validator(mode="after")
    def validate_status(self) -> "Reachability":
        if self.status not in REACHABILITY_STATUSES[self.scanner]:
            raise ValueError("Status is invalid for the scanner")
        if self.status in {"UNKNOWN", "NOT_SUPPORTED", "NEEDS_REVIEW"}:
            if not any(reason.strip() for reason in self.limitations):
                raise ValueError("An inconclusive assessment requires a limitation")
        elif not self.evidence_ref or not self.evidence_ref.strip():
            raise ValueError("A conclusive assessment requires an evidence reference")
        return self


class Endpoint(ProjectScope):
    """Fixture for the P3-owned endpoint inventory contract."""

    endpoint_id: str
    spec_id: str
    service: str
    method: str
    path: str
    auth_state: Literal["UNKNOWN", "REQUIRED", "PUBLIC"]
    coverage_status: Literal[
        "NOT_TESTED",
        "TESTED",
        "PARTIALLY_TESTED",
        "BLOCKED_BY_AUTHENTICATION",
        "EXCLUDED_BY_SCOPE",
        "TEST_FAILED",
    ]


class ProjectContext(ProjectScope):
    schema_version: Literal["1.0"]
    edges: tuple[GraphEdge, ...]
    reachability: tuple[Reachability, ...]
    endpoints: tuple[Endpoint, ...]

    @model_validator(mode="after")
    def validate_scope(self) -> "ProjectContext":
        for record in (*self.edges, *self.reachability, *self.endpoints):
            if (record.tenant_id, record.project_id) != (
                self.tenant_id,
                self.project_id,
            ):
                raise ValueError("Record belongs to a different tenant or project")
        return self


class MockContextSource:
    """Read-only test adapter. The calling test provides a trusted project scope."""

    def __init__(self, fixture: Path):
        context = ProjectContext.model_validate_json(fixture.read_bytes())
        self._scope = ProjectScope(
            tenant_id=context.tenant_id, project_id=context.project_id
        )
        self._context = context

    def get_project(self, scope: ProjectScope) -> ProjectContext | None:
        return self._context if scope == self._scope else None
