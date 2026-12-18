import json
import re
from pathlib import Path
from typing import get_args

import pytest
from pydantic import ValidationError

from p2.phase00.contracts import (
    REACHABILITY_STATUSES,
    GraphEdge,
    MockContextSource,
    ProjectContext,
    ProjectScope,
    Reachability,
)
from p2.phase02.graph import Node
from p2.phase02.identity import AssetKind

FIXTURE = Path(__file__).with_name("fixtures") / "contracts-v1.json"


def test_fixture_round_trips_through_versioned_models():
    raw = FIXTURE.read_text(encoding="utf-8")
    context = ProjectContext.model_validate_json(raw)

    assert json.loads(context.model_dump_json()) == json.loads(raw)


def test_mock_source_requires_matching_tenant_and_project():
    source = MockContextSource(FIXTURE)
    scope = ProjectScope(tenant_id="fixture-tenant-a", project_id=17)

    assert source.get_project(scope) is not None
    assert (
        source.get_project(ProjectScope(tenant_id="fixture-tenant-b", project_id=17))
        is None
    )
    assert (
        source.get_project(ProjectScope(tenant_id="fixture-tenant-a", project_id=18))
        is None
    )


@pytest.mark.parametrize("collection", ["edges", "reachability", "endpoints"])
def test_fixture_rejects_records_from_other_scopes(collection):
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    raw[collection][0]["tenant_id"] = "fixture-tenant-b"

    with pytest.raises(ValidationError, match="different tenant or project"):
        ProjectContext.model_validate(raw)


def test_fixture_rejects_unknown_version():
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    raw["schema_version"] = "2.0"

    with pytest.raises(ValidationError, match="schema_version"):
        ProjectContext.model_validate(raw)


@pytest.mark.parametrize(
    ("updates", "error"),
    [
        ({"status": "SAFE"}, "invalid for the scanner"),
        ({"status": "SOURCE_TO_SINK"}, "invalid for the scanner"),
        ({"status": "NOT_REACHED_BY_ANALYSIS"}, "requires an evidence reference"),
        ({"limitations": []}, "requires a limitation"),
    ],
)
def test_failed_or_unsupported_analysis_cannot_claim_safety(updates, error):
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))["reachability"][0]
    raw.update(updates)

    with pytest.raises(ValidationError, match=error):
        Reachability.model_validate(raw)


def test_graph_node_fixture_matches_runtime_and_typescript():
    phase = FIXTURE.parent.parent
    fixture = json.loads(
        (phase / "fixtures" / "graph-node-v1.json").read_text(encoding="utf-8")
    )
    assert fixture["schema_version"] == "1.0"
    assert (
        Node.model_validate(fixture["node"]).model_dump(mode="json") == fixture["node"]
    )

    typescript = (phase / "contracts" / "p2-v1.ts").read_text(encoding="utf-8")
    node = typescript.split("export interface GraphNode {", 1)[1].split("}", 1)[0]
    edge = typescript.split("export interface GraphEdge extends ProjectScope {", 1)[
        1
    ].split("}", 1)[0]
    kind = typescript.split("export type AssetKind =", 1)[1].split(";", 1)[0]
    assert set(re.findall(r"readonly (\w+)\??:", node)) == set(Node.model_fields)
    assert set(re.findall(r"readonly (\w+)\??:", edge)) == set(
        GraphEdge.model_fields
    ) - set(ProjectScope.model_fields)
    assert set(re.findall(r'"([^"]+)"', kind)) == set(get_args(AssetKind))


def test_reachability_scanner_statuses_match_typescript():
    typescript = (FIXTURE.parent.parent / "contracts" / "p2-v1.ts").read_text(
        encoding="utf-8"
    )
    by_scanner = typescript.split("type StatusByScanner = {", 1)[1].split("}", 1)[0]
    actual = {
        name: set(re.findall(r'"([^"]+)"', values))
        for name, values in re.findall(r"(\w+):([^;]+);", by_scanner)
    }
    assert actual == REACHABILITY_STATUSES
