"""Compare the offline engine with Trivy on a public SBOM corpus."""

import argparse
import json
import subprocess
import tempfile
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import httpx

from p2.phase01.evidence import canonical_purl, import_cyclonedx
from p2.phase05.depsentry import Advisory, agreement, compare_snapshot, index_advisories


def run(
    corpus: Path,
    cache: Path | None,
    trivy: str,
    *,
    fixture: Path | None = None,
    freeze: Path | None = None,
    details: bool = False,
    native_ranges: bool | None = None,
) -> dict:
    raw_corpus = corpus.read_bytes()
    bom = import_cyclonedx(raw_corpus).bom
    digest = sha256(
        json.dumps(bom, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    purls = sorted(
        {canonical_purl(component["purl"]) for component in bom["components"]}
    )
    if fixture is not None:
        reference = json.loads(fixture.read_bytes())
        if reference["schema_version"] != 1 or reference["corpus_sha256"] != digest:
            raise ValueError("The frozen reference does not belong to this corpus")
    else:
        if cache is None:
            raise ValueError("A Trivy cache is required when collecting a reference")
        reference = capture_reference(purls, corpus, cache, trivy)
        reference.update(
            schema_version=1,
            corpus_sha256=digest,
            captured_at=datetime.now(UTC).isoformat(),
            range_profile="native" if native_ranges is not False else "historical",
        )
        if freeze is not None:
            with freeze.open("x", encoding="utf-8") as file:
                json.dump(reference, file, indent=2, sort_keys=True)
                file.write("\n")

    records = reference["advisories"]
    if native_ranges is None:
        native_ranges = reference.get("range_profile") == "native"
    aliases = _advisory_aliases(records)
    with tempfile.TemporaryDirectory() as temporary:
        snapshot = Path(temporary) / "advisories.sqlite"
        skipped = index_advisories(
            snapshot,
            [
                Advisory(
                    id=row["id"],
                    source=f"https://osv.dev/vulnerability/{row['id']}",
                    modified=row["modified"],
                    affected=row["affected"],
                    withdrawn=row.get("withdrawn"),
                    superseded_by=row.get("superseded_by"),
                )
                for row in records
            ],
            native_ranges=native_ranges,
        )
        candidate = compare_snapshot(snapshot, purls)
    if candidate["truncated"]:
        raise ValueError("The corpus exceeded the offline matcher bounds")
    depsentry = {
        (match["purl"], aliases.get(match["advisory_id"], match["advisory_id"]))
        for match in candidate["matches"]
    }
    trivy_findings = {
        (purl, aliases.get(identifier, identifier))
        for purl, identifier in reference["trivy_pairs"]
    }
    summary = {
        "components": len(purls),
        "queried_advisories": len(records),
        "skipped_range_records": skipped,
        "unmapped_trivy_records": reference["unmapped_trivy_records"],
        "trivy_findings": len(trivy_findings),
        "depsentry_findings": len(depsentry),
        **agreement(depsentry, trivy_findings),
    }
    if details:
        local = Counter(purl for purl, _ in depsentry)
        reference_counts = Counter(purl for purl, _ in trivy_findings)
        modified = sorted(record["modified"] for record in records)
        summary.update(
            depsentry_only_pairs=sorted(depsentry - trivy_findings),
            trivy_only_pairs=sorted(trivy_findings - depsentry),
            per_release={
                purl: {"depsentry": local[purl], "trivy": reference_counts[purl]}
                for purl in purls
            },
            unsupported_packages=candidate["unsupported"],
            fetched_at=reference.get("captured_at"),
            trivy_database_metadata=reference["trivy_database_metadata"],
            advisory_modified_bounds=[modified[0], modified[-1]] if modified else [],
        )
    return summary


def _advisory_aliases(records: list[dict]) -> dict[str, str]:
    groups: dict[str, set[str]] = {}
    for record in records:
        ids = {record["id"], *record["aliases"]}
        merged = ids.union(*(groups.get(identifier, ()) for identifier in ids))
        for identifier in merged:
            groups[identifier] = merged
    return {
        identifier: min(ids, key=lambda value: (not value.startswith("CVE-"), value))
        for identifier, ids in groups.items()
    }


def capture_reference(purls: list[str], corpus: Path, cache: Path, trivy: str) -> dict:
    records = {}
    with httpx.Client(timeout=30.0) as client:
        for purl in purls:
            response = client.post(
                "https://api.osv.dev/v1/query",
                json={"package": {"purl": purl}},
            )
            response.raise_for_status()
            for advisory in response.json().get("vulns", []):
                if not advisory.get("withdrawn"):
                    records[advisory["id"]] = {
                        "id": advisory["id"],
                        "modified": advisory["modified"],
                        "aliases": advisory.get("aliases", []),
                        "affected": [
                            {
                                key: entry[key]
                                for key in ("package", "versions", "ranges")
                                if key in entry
                            }
                            for entry in advisory.get("affected", [])
                        ],
                    }
    result = subprocess.run(
        [
            trivy,
            "--cache-dir",
            str(cache),
            "sbom",
            str(corpus),
            "--scanners",
            "vuln",
            "--skip-db-update",
            "--skip-java-db-update",
            "--disable-telemetry",
            "--skip-version-check",
            "--format",
            "json",
        ],
        check=True,
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )
    trivy_findings = set()
    unmapped = 0
    for result_item in json.loads(result.stdout).get("Results", []):
        for vulnerability in result_item.get("Vulnerabilities") or []:
            purl = (vulnerability.get("PkgIdentifier") or {}).get("PURL")
            if not purl:
                unmapped += 1
                continue
            identifier = vulnerability["VulnerabilityID"]
            trivy_findings.add((canonical_purl(purl), identifier))
    return {
        "advisories": [records[key] for key in sorted(records)],
        "trivy_pairs": sorted(trivy_findings),
        "unmapped_trivy_records": unmapped,
        "trivy_database_metadata": json.loads(
            (cache / "db" / "metadata.json").read_bytes()
        ),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--trivy", default="trivy")
    parser.add_argument("--details", action="store_true")
    parser.add_argument(
        "--native-ranges",
        action="store_true",
        default=None,
        help="Evaluate legacy frozen inputs with the current native range profile",
    )
    reference = parser.add_mutually_exclusive_group()
    reference.add_argument(
        "--fixture",
        type=Path,
        help="Replay a frozen reference without networking or Trivy",
    )
    reference.add_argument(
        "--freeze",
        type=Path,
        help="Collect a new reference for an approved public corpus",
    )
    args = parser.parse_args()
    print(
        json.dumps(
            run(
                args.corpus,
                args.cache,
                args.trivy,
                fixture=args.fixture,
                freeze=args.freeze,
                details=args.details,
                native_ranges=args.native_ranges,
            ),
            indent=2,
        )
    )
