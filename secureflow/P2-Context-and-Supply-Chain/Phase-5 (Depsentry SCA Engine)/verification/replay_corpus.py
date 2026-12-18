"""Rebuild the reviewed fixture offline and compare only independently labelled pairs."""

import argparse
import csv
import json
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from packageurl import PackageURL

from p2.phase05.compare_corpus import _advisory_aliases
from p2.phase05.depsentry import Advisory, agreement, compare_snapshot, index_advisories


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as file:
        table = csv.DictWriter(file, fieldnames=list(rows[0]))
        table.writeheader()
        table.writerows(rows)


def normalized_purl(raw):
    p = PackageURL.from_string(raw)
    namespace, name, release = p.namespace, p.name, p.version
    if p.type == "nuget":
        name = name.casefold()
    if p.type == "composer":
        namespace, name, release = (
            namespace.casefold(),
            name.casefold(),
            release.lstrip("vV"),
        )
    return PackageURL(
        type=p.type, namespace=namespace, name=name, version=release
    ).to_string()


def collect_trivy(report, accepted, metadata, digest):
    seen, issues = set(), Counter()
    scanner_records = Counter()
    for group in report.get("Results", []):
        scanner_records[group["Type"]] += len(group.get("Vulnerabilities") or [])
        for item in group.get("Vulnerabilities") or []:
            raw = (item.get("PkgIdentifier") or {}).get("PURL")
            try:
                package = normalized_purl(raw) if raw else None
            except (ValueError, AttributeError):
                package = None
            if package not in accepted:
                issues["outside_input" if package else "unmapped"] += 1
                continue
            seen.add((package, item["VulnerabilityID"]))
    return {
        "pairs": sorted(seen),
        "trivy_version": "0.73.0",
        "database_metadata": metadata,
        "database_sha256": digest,
        "normalization_issues": dict(issues),
        "raw_candidate_records_by_scanner_type": dict(scanner_records),
    }


def deny_network(event, args):
    if event.startswith("socket."):
        raise PermissionError("Network disabled for the offline replay process")


def check_network_guard():
    import socket

    sys.addaudithook(deny_network)
    try:
        socket.socket()
    except PermissionError:
        print("Verified that socket creation is blocked in this replay process.")
    else:
        raise AssertionError("Network guard did not activate")


def source_ids(record, row):
    kind = {
        "maven": "Maven",
        "nuget": "NuGet",
        "rubygems": "RubyGems",
        "composer": "Packagist",
    }
    key = (
        row["package"].casefold()
        if row["ecosystem"] in {"nuget", "composer"}
        else row["package"]
    )
    for affected in record.get("affected", ()):
        package = affected.get("package") or {}
        name = package.get("name", "")
        if row["ecosystem"] in {"nuget", "composer"}:
            name = name.casefold()
        if package.get("ecosystem") == kind[row["ecosystem"]] and name == key:
            return bool(affected.get("versions") or affected.get("ranges"))
    return False


def measurement(rows, field):
    counts = Counter(row[field] for row in rows)
    tp, fp, tn, fn = (counts[k] for k in ("TP", "FP", "TN", "FN"))
    positives = sum(row["expected_affected"] is True for row in rows)
    return {
        "labelled": len(rows),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "unknown": counts["unknown"],
        "unsupported": counts["unsupported"],
        "known_positive_labels": positives,
        "precision_assessed": tp / (tp + fp) if tp + fp else None,
        "recall_assessed": tp / (tp + fn) if tp + fn else None,
        "recall_all_labelled_positives": tp / positives if positives else None,
        "supported_coverage": (tp + fp + tn + fn) / len(rows),
        "unsupported_rate": counts["unsupported"] / len(rows),
        "unknown_rate": counts["unknown"] / len(rows),
        "osv_advisory_input_coverage": sum(row["advisory_in_input"] for row in rows)
        / len(rows),
    }


def verdict(expected, detected):
    return (
        "TP"
        if detected and expected
        else "FP"
        if detected
        else "FN"
        if expected
        else "TN"
    )


def run(fixtures, destination):
    rows = read(fixtures / "phase5-public-labels.json")
    osv = read(fixtures / "phase5-public-osv.json")
    receipts = read(fixtures / "phase5-osv-receipts.json")
    frozen = read(fixtures / "phase5-trivy-pairs.json")
    manifest = read(fixtures / "phase5-corpus-manifest.json")
    for name, expected in manifest.items():
        assert sha256((fixtures / name).read_bytes()).hexdigest() == expected, name
    feed = {row["id"]: row for row in osv}
    aliases = _advisory_aliases(
        osv
        + [{"id": row["advisory_id"], "aliases": row["label_aliases"]} for row in rows]
    )
    wanted = {normalized_purl(row["purl"]) for row in rows}
    trivy = {
        (purl, aliases.get(identifier, identifier))
        for purl, identifier in frozen["pairs"]
    }
    assert all(purl in wanted for purl, _ in trivy)
    results, provenance, detections = [], [], set()

    with TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / "reference.sqlite"
        rebuilt = Path(tmp) / "rebuild.sqlite"
        models = [
            Advisory(
                id=item["id"],
                source=f"https://osv.dev/vulnerability/{item['id']}",
                modified=item["modified"],
                affected=item["affected"],
                withdrawn=item.get("withdrawn"),
            )
            for item in osv
        ]
        skipped = index_advisories(snapshot, models)
        index_advisories(rebuilt, list(reversed(models)))
        data = snapshot.read_bytes()
        snapshot_digest = sha256(data).hexdigest()
        assert rebuilt.read_bytes() == data
        for row in rows:
            package = normalized_purl(row["purl"])
            identifier = aliases.get(row["advisory_id"], row["advisory_id"])
            analysis = compare_snapshot(snapshot, [row["purl"]], verified_bytes=data)
            assert not analysis["truncated"]
            named = {
                (package, aliases.get(hit["advisory_id"], hit["advisory_id"]))
                for hit in analysis["matches"]
            }
            detections.update(named)
            comparison_pair = (package, identifier)
            expected = row["expected_affected"]
            present = source_ids(feed.get(row["advisory_id"], {}), row)
            detected = comparison_pair in named
            first = verdict(expected, detected)
            if not detected and not present:
                first = "unknown"
            elif not detected and (
                analysis["unsupported"]
                or analysis["unsupported_version_inputs"]
                or analysis["unsupported_range_records"]
                or analysis.get("invalid_advisory_version_records")
            ):
                first = "unsupported"
            elif not detected and analysis["coverage_state"] != "supported_scope":
                first = "unknown"
            other = comparison_pair in trivy
            results.append(
                {
                    "ecosystem": row["ecosystem"],
                    "package": row["package"],
                    "version": row["version"],
                    "purl": row["purl"],
                    "advisory_id": row["advisory_id"],
                    "canonical_advisory": identifier,
                    "expected_affected": expected,
                    "advisory_in_input": present,
                    "depsentry_detected": detected,
                    "depsentry_verdict": first,
                    "trivy_detected": other,
                    "trivy_verdict": verdict(expected, other),
                    "coverage_state": analysis["coverage_state"],
                    "unsupported_range_records": analysis["unsupported_range_records"],
                    "invalid_advisory_version_records": analysis.get(
                        "invalid_advisory_version_records"
                    ),
                    "packages_missing_from_snapshot": analysis.get(
                        "packages_missing_from_snapshot"
                    ),
                }
            )
            origin = receipts.get(row["advisory_id"], {})
            provenance.append(
                {
                    "ecosystem": row["ecosystem"],
                    "package": row["package"],
                    "purl": row["purl"],
                    "version": row["version"],
                    "advisory_id": row["advisory_id"],
                    "aliases": "|".join(row["label_aliases"]),
                    "source": "GitHub reviewed advisory via REST",
                    "source_url": row["label_source"],
                    "advisory_modified": row["label_modified_at"],
                    "label_capture_at": row["label_receipt"]["retrieved_at"],
                    "label_source_sha256": row["label_receipt"]["sha256"],
                    "registry_url": row["registry_receipt"]["url"],
                    "registry_sha256": row["registry_receipt"]["sha256"],
                    "registry_capture_at": row["registry_receipt"]["retrieved_at"],
                    "reference_comparator": row["comparator"],
                    "expected_affected": expected,
                    "expected_basis": json.dumps(
                        row["criteria"], separators=(",", ":")
                    ),
                    "engine_source_url": origin.get("url"),
                    "engine_source_sha256": origin.get("sha256"),
                    "engine_capture_at": origin.get("retrieved_at"),
                    "evaluated_snapshot_sha256": snapshot_digest,
                    "limitations": "Selected published stable releases; one reviewed advisory per package; source coverage is limited.",
                }
            )

    labels = {
        (normalized_purl(row["purl"]), row["canonical_advisory"]): row
        for row in results
    }
    input_advisories = {aliases.get(row["id"], row["id"]) for row in osv}
    differences = []
    for purl, identifier in sorted(detections | trivy):
        hit1 = (purl, identifier) in detections
        hit2 = (purl, identifier) in trivy
        label = labels.get((purl, identifier))
        if hit1 and hit2:
            disposition = "shared"
        elif label:
            disposition = (
                "labelled_affected_depsentry_only"
                if hit1 and label["expected_affected"]
                else "labelled_affected_trivy_only"
                if hit2 and label["expected_affected"]
                else "labelled_excluded_depsentry_only"
                if hit1
                else "labelled_excluded_trivy_only"
            )
        elif hit2 and identifier not in input_advisories:
            disposition = "trivy_only_outside_selected_osv_advisory_set"
        else:
            disposition = "unadjudicated_unlabelled_pair"
        differences.append(
            {
                "purl": purl,
                "canonical_advisory": identifier,
                "depsentry": hit1,
                "trivy": hit2,
                "independently_labelled": label is not None,
                "expected_affected": label["expected_affected"] if label else "",
                "osv_selected_id": identifier in input_advisories,
                "classification": disposition,
            }
        )
    summary = {
        "public_evaluations": len(results),
        "public_packages": len({(r["ecosystem"], r["package"]) for r in results}),
        "snapshot_sha256": snapshot_digest,
        "reproducible_bytes": True,
        "osv_records": len(osv),
        "unsupported_range_records_indexed": skipped,
        "trivy_raw_results": frozen["raw_candidate_records_by_scanner_type"],
        "trivy_normalization_issues": frozen["normalization_issues"],
        "full_agreement": agreement(detections, trivy),
        "labelled_agreement": agreement(
            detections & labels.keys(), trivy & labels.keys()
        ),
        "dispositions": dict(Counter(item["classification"] for item in differences)),
        "metrics": {},
    }
    for name in ("all", "maven", "nuget", "rubygems", "composer"):
        subset = [r for r in results if name == "all" or r["ecosystem"] == name]
        summary["metrics"][name] = {
            "packages": len({(r["ecosystem"], r["package"]) for r in subset}),
            "depsentry": measurement(subset, "depsentry_verdict"),
            "trivy": measurement(subset, "trivy_verdict"),
        }
    destination.mkdir(parents=True, exist_ok=True)
    write(destination / "phase5-corpus-metrics.json", summary)
    write_csv(destination / "PHASE_5_CORPUS_PROVENANCE.csv", provenance)
    write_csv(destination / "PHASE_5_REFERENCE_CORPUS_RESULTS.csv", results)
    write_csv(destination / "PHASE_5_TRIVY_COMPARISON_RESULTS.csv", differences)
    print(json.dumps(summary, sort_keys=True))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--trivy-raw", type=Path)
    args = parser.parse_args()
    check_network_guard()
    directory = args.fixtures
    if args.trivy_raw:
        labels = read(directory / "phase5-public-labels.json")
        trivy = collect_trivy(
            read(args.trivy_raw),
            {normalized_purl(row["purl"]) for row in labels},
            read(directory / "trivy-corpus-db-metadata.json"),
            (directory / "trivy-corpus-db.sha256")
            .read_text(encoding="utf-8-sig")
            .strip()
            .lower(),
        )
        write(directory / "phase5-trivy-pairs.json", trivy)
        names = (
            "phase5-public-labels.json",
            "phase5-public-corpus.cdx.json",
            "phase5-public-osv.json",
            "phase5-osv-receipts.json",
            "phase5-trivy-pairs.json",
        )
        write(
            directory / "phase5-corpus-manifest.json",
            {
                name: sha256((directory / name).read_bytes()).hexdigest()
                for name in names
            },
        )
    run(directory, args.destination)


if __name__ == "__main__":
    main()
