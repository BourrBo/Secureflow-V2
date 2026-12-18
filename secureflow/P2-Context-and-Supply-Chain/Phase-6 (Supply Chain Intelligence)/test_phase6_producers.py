"""Synthetic labelled replay and regression checks for Phase 6."""

import json
import runpy
from pathlib import Path

import pytest

PHASE = Path(__file__).resolve().parent
CORPUS = json.loads((PHASE / "fixtures" / "synthetic-corpus.json").read_bytes())
EVALUATE = runpy.run_path(str(PHASE / "verification" / "replay_signals.py"))["evaluate"]


@pytest.mark.parametrize(
    "case",
    CORPUS["cases"],
    ids=[row["category"] + "-" + row["id"] for row in CORPUS["cases"]],
)
def test_phase6_labelled_case_is_reproducible(case):
    assert EVALUATE(case, CORPUS) == case["expected"]
    assert EVALUATE(case, CORPUS, reverse=True) == case["expected"]
