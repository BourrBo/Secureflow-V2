"""Interpret completed OSV-Scanner 2.7.1 Go call-analysis artifacts.

A trusted runner supplies completion and scan identity separately from this JSON.
No process execution or repository access happens in the adapter.
"""

from p2.phase04.reachability import OSV_SCANNER_VERSION, Observation


def _list_of_objects(record: dict, field: str) -> list[dict]:
    value = record.get(field, [])
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError("Malformed OSV artifact")
    return value


def _ids(value: object) -> set[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("Malformed OSV identifiers")
    return set(value)


def _matching_calls(
    report: dict, module: str, version: str, advisory: str
) -> list[bool | None]:
    calls: list[bool | None] = []
    for result in _list_of_objects(report, "results"):
        for entry in _list_of_objects(result, "packages"):
            package = entry.get("package")
            if not isinstance(package, dict):
                raise ValueError("Malformed OSV package")
            if (
                package.get("ecosystem"),
                package.get("name"),
                package.get("version"),
            ) != ("Go", module, version):
                continue
            aliases = {advisory}
            for record in _list_of_objects(entry, "vulnerabilities"):
                identifier = record.get("id")
                if not isinstance(identifier, str):
                    raise ValueError("Malformed OSV advisory")
                ids = {identifier} | _ids(record.get("aliases", []))
                if advisory in ids:
                    aliases.update(ids)
            start = len(calls)
            for group in _list_of_objects(entry, "groups"):
                ids = _ids(group.get("ids", []))
                if not ids.intersection(aliases):
                    continue
                analyses = group.get("experimentalAnalysis", {})
                if not isinstance(analyses, dict):
                    raise ValueError("Malformed OSV call-analysis result")
                values = [
                    analyses[key].get("called")
                    if isinstance(analyses.get(key), dict)
                    else None
                    for key in ids.intersection(aliases)
                ]
                calls.extend(
                    value if isinstance(value, bool) else None
                    for value in (values or [None])
                )
            if len(calls) == start:
                calls.append(None)
    return calls


def read_go_observation(
    report: dict,
    *,
    module: str,
    version: str,
    advisory: str,
    engine_version: str,
    evidence_ref: str,
    completed: bool,
    full_scope: bool,
) -> Observation:
    calls: list[bool | None] = []
    if completed and engine_version == OSV_SCANNER_VERSION and isinstance(report, dict):
        try:
            calls = _matching_calls(report, module, version, advisory)
        except ValueError:
            completed = False
    status = "UNKNOWN"
    limitations = ("No complete matching Go call analysis was recorded.",)
    if any(called is True for called in calls):
        status, limitations = "REACHABLE", ()
    elif full_scope and calls and all(called is False for called in calls):
        status, limitations = "NOT_REACHED_BY_ANALYSIS", ()
    return Observation(
        status,
        "OSV-Scanner",
        engine_version,
        evidence_ref if status != "UNKNOWN" else None,
        completed,
        limitations,
    )
