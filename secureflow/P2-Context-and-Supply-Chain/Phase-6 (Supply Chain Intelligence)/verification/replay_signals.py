"""Reproduce labelled outcomes from the checked-in corpus without network access."""

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path

from p2.phase00.evidence_feed import VerifiedFeed
from p2.phase06.producers import Scope, SourcePolicy, evaluate_observations
from p2.phase06.sources import LicensePolicy, license_policy_signals, malicious_signals

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic-corpus.json"


def prohibit_network(event, _args):
    if event.startswith("socket."):
        raise RuntimeError("Phase 6 offline replay prohibits socket operations")


def evaluate(case, corpus, *, reverse=False):
    anchor = datetime.fromisoformat(corpus["anchor"])
    records = case["records"]
    verified_digest = sha256(json.dumps(records, sort_keys=True).encode()).hexdigest()
    records = list(reversed(records)) if reverse else records
    if case["category"] == "malicious_package":
        rows = malicious_signals(records, set(case["products"]))
        return "authoritative" if rows else "none"
    if case["category"] == "license_policy":
        policy = LicensePolicy(
            source_url="https://policy.example.invalid/rules",
            observed_at=anchor,
            denied_ids={
                "GPL-3.0-only",
                "AGPL-3.0-only",
                "GPL-2.0-only WITH Classpath-exception-2.0",
            },
        )
        return "policy_match" if license_policy_signals(records, policy) else "none"
    rows, _ = evaluate_observations(
        VerifiedFeed(records, verified_digest, anchor, anchor + timedelta(days=1)),
        SourcePolicy.model_validate(corpus["policy"]),
        Scope.model_validate(corpus["scope"]),
        set(case["products"]),
        anchor,
    )
    return next(
        (row.classification for row in rows if row.signal.kind == case["category"]),
        "none",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("summary", type=Path)
    args = parser.parse_args()
    sys.addaudithook(prohibit_network)
    corpus = json.loads(FIXTURE.read_bytes())
    counts = defaultdict(Counter)
    with args.csv.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(
            (
                "category",
                "case",
                "evidence_class",
                "expected",
                "observed",
                "match",
                "reverse_match",
            )
        )
        for case in corpus["cases"]:
            result = evaluate(case, corpus)
            matches = result == case["expected"]
            reverse_matches = result == evaluate(case, corpus, reverse=True)
            counts[case["category"]].update(
                {
                    "total": 1,
                    "expected_" + case["expected"]: 1,
                    "observed_" + result: 1,
                    "matches": int(matches),
                    "reverse_matches": int(reverse_matches),
                }
            )
            writer.writerow(
                (
                    case["category"],
                    case["id"],
                    case["evidence_class"],
                    case["expected"],
                    result,
                    matches,
                    reverse_matches,
                )
            )
    result = {
        "categories": counts,
        "corpus_sha256": sha256(FIXTURE.read_bytes()).hexdigest(),
        "evidence_class": "synthetic",
        "socket_guard": True,
    }
    args.summary.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return int(
        any(
            row["matches"] != row["total"] or row["reverse_matches"] != row["total"]
            for row in counts.values()
        )
    )


if __name__ == "__main__":
    sys.exit(main())
