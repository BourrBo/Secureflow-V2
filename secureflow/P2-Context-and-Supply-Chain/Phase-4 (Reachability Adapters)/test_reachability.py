from unittest.mock import Mock

import pytest

from p2.phase00.contracts import REACHABILITY_STATUSES
from p2.phase04.reachability import (
    OSV_SCANNER_VERSION,
    Observation,
    assess,
    osv_go_assessment,
)


@pytest.mark.parametrize(
    ("scanner", "status"),
    [
        (scanner, status)
        for scanner, statuses in REACHABILITY_STATUSES.items()
        for status in sorted(statuses)
    ],
)
def test_status_preserves_only_completed_referenced_evidence(scanner, status):
    result = assess(
        tenant="test",
        project=10,
        finding=11,
        scanner=scanner,
        observation=Observation(status, "fixture", "1", "fixture:evidence", True),
    )
    assert result.status == status


def test_osv_adapter_preserves_unknown_and_unsupported():
    runner = Mock()
    runner.collect.return_value = Observation(
        "NOT_REACHED_BY_ANALYSIS",
        "OSV-Scanner",
        OSV_SCANNER_VERSION,
        "fixture:evidence",
        False,
    )
    assert osv_go_assessment("test", 17, 19, "python", runner).status == "NOT_SUPPORTED"
    runner.collect.assert_not_called()
    failed = osv_go_assessment("test", 17, 19, "go", runner)
    assert failed.status == "UNKNOWN"
    assert failed.evidence_ref is None
    runner.collect.return_value = Observation(
        "REACHABLE", "OSV-Scanner", "unverified", "fixture:evidence", True
    )
    assert osv_go_assessment("test", 17, 19, "go", runner).status == "UNKNOWN"
