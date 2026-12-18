"""Project detached resource observations from a trusted, scoped Checkov report."""

import re
from datetime import timedelta

from p2.phase00.evidence_feed import verified_feed
from p2.phase02.graph import Node
from p2.phase02.identity import infrastructure_id


def checkov_nodes(
    user_id: str, project_id: int, report: dict | list, ref: str, *, check_budget=None
) -> tuple[Node, ...]:
    nodes = {}
    for framework in report if isinstance(report, list) else [report]:
        if not isinstance(framework, dict) or not isinstance(
            framework.get("results"), dict
        ):
            continue
        results = framework["results"]
        checks = (
            check
            for bucket in ("passed_checks", "failed_checks")
            if isinstance(results.get(bucket), list)
            for check in results[bucket]
        )
        for check in checks:
            if check_budget:
                check_budget()
            if not isinstance(check, dict):
                continue
            path, resource = check.get("repo_file_path"), check.get("resource")
            if (
                not isinstance(path, str)
                or not isinstance(resource, str)
                or len(path) > 500
            ):
                continue
            if not re.fullmatch(r'[A-Za-z0-9_.\[\]"-]{1,500}', resource):
                continue
            try:
                node_id = infrastructure_id(
                    user_id, f"project:{project_id}", path, resource
                )
            except ValueError:
                continue
            nodes[node_id] = Node(
                id=node_id,
                kind="infrastructure",
                label=resource,
                identity=f"{path.replace(chr(92), '/').removeprefix('./')}:{resource}",
                evidence_refs=(ref,),
            )
    return tuple(nodes[key] for key in sorted(nodes))


def observed_assets(
    user_id: str, project_id: int, scan_id: int, digest: str, *, check_budget=None
) -> tuple[Node, ...]:
    try:
        feed = verified_feed(
            "P2_ASSET_OBSERVATION_FEED", "asset_observations", max_age=timedelta(days=1)
        )
    except (OSError, ValueError, RecursionError):
        return ()
    if not feed:
        return ()
    nodes = {}
    for index, record in enumerate(feed.records):
        if check_budget:
            check_budget()
        if not isinstance(record, dict) or not isinstance(
            record.get("report"), (dict, list)
        ):
            continue
        if (
            record.get("user_id"),
            record.get("project_id"),
            record.get("scan_id"),
            record.get("digest"),
            record.get("engine"),
        ) != (user_id, project_id, scan_id, digest, "Checkov"):
            continue
        for node in checkov_nodes(
            user_id,
            project_id,
            record["report"],
            f"sha256:{feed.digest}#record-{index}",
            check_budget=check_budget,
        ):
            nodes[node.id] = node
    return tuple(nodes[key] for key in sorted(nodes))
