"""Bounded, evidence-linked attack-path candidates for a single project."""

from services.db_service import list_findings

_HIGH_IMPACT = {"CRITICAL", "HIGH"}
_MAX_FINDINGS = 500
_MAX_PATHS = 25


def build_project_attack_paths(user_id: str, project: dict) -> dict:
    project_id = project["id"]
    findings, total = list_findings(
        user_id,
        project_id=project_id,
        limit=_MAX_FINDINGS,
        exclude_statuses=["Fixed", "Accepted", "False Positive"],
    )
    project_node = {
        "id": f"project:{project_id}", "type": "project", "label": project.get("name") or f"Project {project_id}",
        "environment": project.get("environment", "unknown"),
        "business_criticality": project.get("business_criticality", "unknown"),
        "data_sensitivity": project.get("data_sensitivity", "unknown"),
        "internet_exposure": project.get("internet_exposure", "unknown"),
    }
    internet_node = {"id": "source:internet", "type": "entry_point", "label": "Public internet"}
    nodes = {project_node["id"]: project_node}
    edges = []
    if project.get("internet_exposure") == "public":
        nodes[internet_node["id"]] = internet_node
        edges.append({"source": internet_node["id"], "target": project_node["id"], "relationship": "declared_public_exposure"})

    candidates = sorted(
        (f for f in findings if (f.get("severity") or "").upper() in _HIGH_IMPACT
         or f.get("kev_status") == "listed" or (f.get("risk_score") is not None and float(f["risk_score"]) >= 70)),
        key=lambda f: (f.get("kev_status") == "listed", float(f.get("risk_score") or 0)),
        reverse=True,
    )
    paths = []
    for finding in candidates:
        finding_id = f"finding:{finding['id']}"
        finding_node = {
            "id": finding_id, "type": "finding", "label": finding.get("title") or "Security finding",
            "severity": finding.get("severity"), "risk_score": finding.get("risk_score"),
            "kev_status": finding.get("kev_status", "unknown"), "scanner": finding.get("scanner"),
        }
        nodes[finding_id] = finding_node
        component_node_id = None
        is_dependency = finding.get("scanner") in {"trivy", "container"} and finding.get("title")
        if is_dependency:
            component_node_id = f"component:{finding['id']}"
            nodes[component_node_id] = {
                "id": component_node_id, "type": "component",
                "label": finding["title"], "version": finding.get("installed_version"),
                "ecosystem": finding.get("ecosystem"),
            }
            edges.append({"source": project_node["id"], "target": component_node_id, "relationship": "contains_component"})
            edges.append({"source": component_node_id, "target": finding_id, "relationship": "affected_by"})
        else:
            edges.append({"source": project_node["id"], "target": finding_id, "relationship": "has_finding"})

        if project.get("internet_exposure") == "public":
            path_nodes = ["source:internet", project_node["id"]]
            if component_node_id:
                path_nodes.append(component_node_id)
            path_nodes.append(finding_id)
            if project.get("data_sensitivity") in {"confidential", "restricted"}:
                data_id = f"data:{project_id}"
                nodes[data_id] = {
                    "id": data_id, "type": "data_impact",
                    "label": f"{project['data_sensitivity'].title()} data (declared)",
                }
                edges.append({"source": finding_id, "target": data_id, "relationship": "potential_business_impact"})
                path_nodes.append(data_id)
            paths.append({
                "id": f"path:{finding['id']}", "nodes": path_nodes,
                "risk_score": finding.get("risk_score"), "kev_status": finding.get("kev_status", "unknown"),
                "severity": finding.get("severity"), "finding_id": finding["id"],
                "basis": "Declared public project exposure connected to an active scanner finding; validate deployment and runtime reachability.",
            })
        if len(paths) >= _MAX_PATHS:
            break

    return {
        "project": project_node,
        "nodes": list(nodes.values()),
        "edges": edges,
        "paths": paths,
        "finding_count": len(findings),
        "total_findings": total,
        "truncated": total > _MAX_FINDINGS or len(paths) >= _MAX_PATHS,
    }
