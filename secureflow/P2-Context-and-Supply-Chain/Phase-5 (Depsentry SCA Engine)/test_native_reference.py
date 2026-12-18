"""Offline evaluation against frozen specification and advisory expectations."""

import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories

FIXTURE = Path(__file__).with_name("fixtures") / "depsentry-native-reference.json"


def evaluate(snapshot: Path) -> dict:
    fixture = json.loads(FIXTURE.read_bytes())
    assert fixture["schema_version"] == 1
    groups = fixture["groups"]
    skipped = index_advisories(
        snapshot,
        [
            Advisory(
                id=group["id"],
                modified="2026-12-04T00:00:00Z",
                source=f"https://osv.dev/vulnerability/{group['id']}",
                affected=[
                    {
                        "package": {
                            "ecosystem": group["ecosystem"],
                            "name": group["package"],
                        },
                        "ranges": group["ranges"],
                    }
                ],
            )
            for group in groups
        ],
    )
    counts = Counter()
    cases = []
    for group in groups:
        for case in group["cases"]:
            result = compare_snapshot(snapshot, [case["purl"]])
            observed = any(
                match["advisory_id"] == group["id"] for match in result["matches"]
            )
            expected = case["expected"]
            if expected is None:
                verdict = (
                    "unsupported"
                    if not observed and result["coverage_state"] == "partial"
                    else "unsupported_misclassified"
                )
            elif observed:
                verdict = "correct_match" if expected else "incorrect_match"
            else:
                verdict = "missed_match" if expected else "correct_exclusion"
            counts[verdict] += 1
            cases.append(
                {
                    **case,
                    "fixture": group["id"],
                    "oracle": group["oracle"],
                    "verdict": verdict,
                }
            )
    return {
        "case_count": len(cases),
        "unsupported_range_records": skipped,
        "counts": counts,
        "cases": cases,
    }


def test_frozen_native_reference_matches_ecosystem_ordering_and_advisories(tmp_path):
    results = evaluate(tmp_path / "native.sqlite")
    assert results["unsupported_range_records"] == 2
    assert results["counts"] == {
        "correct_match": 21,
        "correct_exclusion": 19,
        "unsupported": 4,
    }, [
        case
        for case in results["cases"]
        if case["verdict"]
        in {
            "incorrect_match",
            "missed_match",
            "unsupported_misclassified",
        }
    ]


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        print(json.dumps(evaluate(Path(directory) / "native.sqlite"), indent=2))
