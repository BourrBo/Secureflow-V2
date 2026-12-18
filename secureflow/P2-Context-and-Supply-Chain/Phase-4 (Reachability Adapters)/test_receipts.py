from dataclasses import replace

import pytest

from p2.phase04.reachability import OSV_SCANNER_VERSION, Observation
from p2.phase04.receipts import RECEIPT_TYPES, AssessmentReceipt, FindingScope


@pytest.mark.parametrize(
    ("scanner", "status", "kind"),
    [
        (scanner, status, kind)
        for scanner, statuses in RECEIPT_TYPES.items()
        for status, kind in statuses.items()
    ],
)
def test_adapter_receipt_produces_only_completed_scoped_evidence(scanner, status, kind):
    scope = FindingScope("tenant", 2, 3, 4, scanner)
    engine, version, language = (
        ("OSV-Scanner", OSV_SCANNER_VERSION, "go")
        if kind == "call_analysis"
        else ("verified-fixture", "1", None)
    )
    observation = Observation(status, engine, version, "fixture:receipt", True)
    receipt = AssessmentReceipt(
        scope,
        kind,
        observation,
        full_scope=True,
        authorization_ref="fixture:approval",
        language=language,
    )
    assert receipt.observation_for(scope) == observation
    for mismatch in (
        replace(scope, user_id="other"),
        replace(scope, scan_id=10),
        replace(scope, project_id=11),
    ):
        assert receipt.observation_for(mismatch) is None
    assert replace(receipt, evidence_kind="declaration").observation_for(scope) is None
    assert (
        replace(
            receipt, observation=replace(observation, completed=False)
        ).observation_for(scope)
        is None
    )
    if scanner == "dast":
        assert replace(receipt, authorization_ref="").observation_for(scope) is None
    if kind == "call_analysis":
        assert replace(receipt, language="rust").observation_for(scope) is None


def test_negative_receipt_requires_full_scope():
    scope = FindingScope("tenant", 2, 3, 4, "sca")
    observation = Observation(
        "NOT_REACHED_BY_ANALYSIS", "OSV-Scanner", "2.7.1", "fixture:receipt", True
    )
    assert (
        AssessmentReceipt(
            scope, "call_analysis", observation, language="go"
        ).observation_for(scope)
        is None
    )
