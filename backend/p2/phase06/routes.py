import json
import os
from datetime import timedelta
from hashlib import sha256

from fastapi import APIRouter, HTTPException
from pydantic import TypeAdapter, ValidationError

from p2.advisory_identity import OSV_ECOSYSTEMS, advisory_inventory
from p2.phase00.evidence_feed import (
    FeedNotYetEffective,
    feed_evaluation_time,
    feed_reads_at,
    verified_feed,
)
from p2.phase01.routes import Digest, RecordId, Session, require_document
from p2.phase05.osv_metadata import timestamp_isoformat
from p2.phase06.producers import Scope, SourcePolicy, evaluate_observations
from p2.phase06.signals import Signal, select_signals, source_host
from p2.phase06.sources import (
    LicensePolicy,
    evaluate_license_policy,
    evaluate_malicious_snapshot,
)

router = APIRouter(
    prefix="/api/p2/v1/projects/{project_id}/scans/{scan_id}/sboms", tags=["p2-signals"]
)
MAX_AGE = timedelta(days=30)
MAX_RESULTS = 500


def _with_snapshot(row: Signal, feed) -> dict:
    return {
        **row.model_dump(),
        "observed_at": row.exact_observation(),
        "snapshot_sha256": feed.digest,
        "snapshot_issued_at": timestamp_isoformat(
            (feed.issued_at, feed.issued_at_fraction_tail)
        )
        if feed.issued_at_fraction_tail
        else feed.issued_at,
        "snapshot_expires_at": timestamp_isoformat(
            (feed.expires_at, feed.expires_at_fraction_tail)
        )
        if feed.expires_at_fraction_tail
        else feed.expires_at,
        "authority": "operator_approved_snapshot",
        "source_at": row.exact_observation(),
        "freshness": "current_snapshot",
    }


def _approved_source(prefix, purpose, evaluate):
    try:
        feed = verified_feed(prefix, purpose, max_age=MAX_AGE)
        if feed is None:
            return None, [], {"state": "not_configured"}
        rows, coverage = evaluate(feed)
        return feed, rows, coverage
    except FeedNotYetEffective:
        return None, [], {"state": "unavailable", "reason": "not_yet_effective"}
    except (OSError, ValueError, RecursionError, ValidationError):
        return None, [], {"state": "unavailable"}


def _trusted_hosts():
    return TypeAdapter(dict[str, set[str]]).validate_python(
        json.loads(os.getenv("P2_SIGNALS_TRUSTED_HOSTS", "{}"))
    )


def _read_legacy(inventory, now):
    purls = inventory.purls
    earliest = now - MAX_AGE

    def curated(feed):
        rows = TypeAdapter(list[Signal]).validate_python(feed.records)
        current = [
            row
            for row in rows
            if earliest <= row.observed_at <= feed.issued_at
            and row.kind != "malicious_package"
        ]
        return select_signals(current, purls, _trusted_hosts(), now), {
            "state": "partial" if len(current) < len(rows) else "evaluated",
        }

    def licence(feed):
        if len(feed.records) != 1:
            raise ValueError("Expected a single license policy")
        rule = LicensePolicy.model_validate(feed.records[0])
        if not earliest <= rule.observed_at <= feed.issued_at:
            raise ValueError("License policy observation is stale")
        hosts = _trusted_hosts()
        if source_host(rule.source_url) not in hosts.get("license_policy", set()):
            return [], {"state": "unavailable", "reason": "unapproved_host"}
        rows, unknown = evaluate_license_policy(inventory.components, rule)
        return select_signals(rows, purls, hosts, now), {
            "state": "partial" if unknown else "evaluated",
            "rule_version": rule.version,
            "unknown_products": unknown,
        }

    def malicious(feed):
        rows, coverage = evaluate_malicious_snapshot(
            feed.records,
            purls,
            issued_at=feed.issued_at,
            issued_at_fraction_tail=feed.issued_at_fraction_tail,
        )
        return select_signals(
            rows,
            purls,
            {},
            now,
            malicious_pairs={(row.product, row.source_url) for row in rows},
        ), coverage

    sources = {}
    origins = {}
    for prefix, source_id, purpose, evaluator, classification, version in (
        (
            "P2_SIGNALS_SNAPSHOT",
            "legacy_curated_record",
            "curated_signals",
            curated,
            "declared",
            "legacy/1.0",
        ),
        (
            "P2_LICENSE_POLICY",
            "approved_spdx_policy",
            "license_policy",
            licence,
            "policy_match",
            None,
        ),
        (
            "P2_OSV_MALICIOUS_SNAPSHOT",
            "osv_malicious",
            "osv_malicious",
            malicious,
            "authoritative",
            "osv-range/1.0",
        ),
    ):
        feed, rows, scope = _approved_source(prefix, purpose, evaluator)
        if inventory.gaps and scope["state"] == "evaluated":
            scope["state"] = "partial"
        sources[source_id] = scope
        origins.update(
            (row, (feed, classification, source_id, version or scope["rule_version"]))
            for row in rows
        )

    malicious_coverage = sources["osv_malicious"]
    latest = {}
    for row in origins:
        key = row.product, row.kind, row.source_url
        previous = latest.get(key)
        if previous is None or (row.observed_at, row.evidence) > (
            previous.observed_at,
            previous.evidence,
        ):
            latest[key] = row
    selected = [latest[key] for key in sorted(latest)]
    output = []
    for row in selected:
        snapshot, classification, source_id, rule_version = origins[row]
        serialized = row.model_dump_json()
        if isinstance(row.exact_observation(), str):
            serialized += "#" + row.exact_observation()
        selector = sha256(serialized.encode()).hexdigest()
        output.append(
            {
                **_with_snapshot(row, snapshot),
                "classification": classification,
                "source_id": source_id,
                "rule_version": rule_version,
                "evidence_refs": [f"sha256:{snapshot.digest}#sha256:{selector}"],
                "limitations": {
                    "legacy_curated_record": [
                        "Legacy record carries an operator declaration."
                    ],
                    "approved_spdx_policy": [
                        "The policy applies to declared SBOM licence expressions."
                    ],
                    "osv_malicious": [
                        "Coverage is limited to the verified advisory snapshot."
                    ]
                    + (
                        [
                            "Some revisions were withheld. An eligible earlier revision may retain its original timestamp and provenance."
                        ]
                        if malicious_coverage.get("retained_earlier_revisions")
                        else []
                    ),
                }[source_id],
            }
        )
    states = {scope["state"] for scope in sources.values()}
    available = bool(states & {"evaluated", "partial"})
    aggregate = (
        ("partial" if states & {"partial", "unavailable"} else "evaluated")
        if available
        else ("unavailable" if "unavailable" in states else "not_configured")
    )
    return output, aggregate, sources


def _read_observations(scope, purls, now):
    try:
        approved = verified_feed(
            "P2_SIGNAL_SOURCE_POLICY", "signal_source_policy", max_age=MAX_AGE
        )
        observed = verified_feed(
            "P2_SIGNAL_OBSERVATIONS", "signal_observations", max_age=MAX_AGE
        )
        if approved is None and observed is None:
            return [], {"state": "not_configured"}
        if approved is None or observed is None or len(approved.records) != 1:
            raise ValueError("Expected an approved policy and observation snapshot")
        rule = SourcePolicy.model_validate(approved.records[0])
        rows, coverage = evaluate_observations(observed, rule, scope, purls, now)
    except (OSError, ValueError, RecursionError, ValidationError):
        return [], {"state": "unavailable"}
    output = [
        {
            **_with_snapshot(row.signal, observed),
            "classification": row.classification,
            "source_id": row.publisher,
            "source_at": row.source_at,
            "evidence_refs": row.evidence_refs,
            "rule_version": row.rule_version,
            "source_policy_sha256": approved.digest,
            "limitations": row.limitations,
        }
        for row in rows
    ]
    gaps = any(
        coverage[key]
        for key in (
            "malformed",
            "unapproved",
            "stale",
            "conflicting",
            "unsupported_products",
            "truncated",
        )
    )
    gaps |= any(
        states.get("not_assessed", 0) or states.get("unknown", 0)
        for states in coverage["categories"].values()
    )
    return output, {**coverage, "state": "partial" if gaps else "evaluated"}


@router.get("/{digest}/signals")
def signals(project_id: RecordId, scan_id: RecordId, digest: Digest, user_id: Session):
    if os.getenv("P2_SIGNALS_ENABLED", "").lower() != "true":
        raise HTTPException(404, "Supply-chain signals are disabled")
    document = require_document(user_id, project_id, scan_id, digest)
    now = feed_evaluation_time()
    inventory = advisory_inventory(document.bom, set(OSV_ECOSYSTEMS.values()))
    with feed_reads_at(now):
        legacy, legacy_state, sources = _read_legacy(inventory, now)
        derived, coverage = _read_observations(
            Scope(
                owner=user_id,
                project_id=project_id,
                scan_id=scan_id,
                sbom_digest=digest,
            ),
            inventory.purls,
            now,
        )
    if inventory.gaps and coverage["state"] == "evaluated":
        coverage["state"] = "partial"
    no_evaluation = legacy_state in {"not_configured", "unavailable"} and coverage[
        "state"
    ] in {"not_configured", "unavailable"}
    if no_evaluation and not any(
        source.get("reason") == "not_yet_effective" for source in sources.values()
    ):
        raise HTTPException(503, "Supply-chain signal snapshot is unavailable")
    selected = {
        (row["product"], row["kind"], row["source_url"]): row
        for row in (*legacy, *derived)
    }
    output = [selected[key] for key in sorted(selected)]
    truncated = len(output) > MAX_RESULTS or coverage.get("truncated", False)
    states = {legacy_state, coverage["state"]}
    overall = (
        "partial"
        if truncated or inventory.gaps or states & {"partial", "unavailable"}
        else "evaluated"
    )
    if no_evaluation:
        overall = "unavailable"
    return {
        "schema_version": "1.0",
        "signals": output[:MAX_RESULTS],
        "truncated": truncated,
        "coverage_state": overall,
        "producer_coverage": coverage,
        "legacy_coverage": legacy_state,
        "osv_malicious_coverage": sources["osv_malicious"],
        "license_policy_coverage": sources["approved_spdx_policy"],
        "source_coverage": {name: scope["state"] for name, scope in sources.items()},
        "inventory_coverage_gaps": inventory.gaps,
    }
