"""Capture public advisory intervals, registry release lists and the OSV inputs.

Only minimized, attributed release facts are emitted as corpus artifacts. Raw
public downloads are checkpointed in a disposable cache, alongside their hashes.
"""

import argparse
import concurrent.futures as cf
import hashlib
import itertools
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree

ECOSYSTEMS = {
    "maven": ("Maven", "maven"),
    "nuget": ("NuGet", "nuget"),
    "rubygems": ("RubyGems", "gem"),
    "composer": ("Packagist", "composer"),
}
RELEASE = re.compile(r"[vV]?\d{1,10}(?:\.\d{1,10}){0,3}\Z")
CLAUSE = re.compile(r"(<=|>=|<|>|=)?\s*([vV]?\d{1,10}(?:\.\d{1,10}){0,3})\Z")
COMPARATORS = {
    "maven": "Apache Maven ComparableVersion 3.9.11",
    "nuget": "NuGet.Versioning 6.14.0",
    "rubygems": "RubyGems Gem::Version and Gem::Requirement",
    "composer": "Composer Semver 3.4.4",
}


def get(url, cache):
    key = hashlib.sha256(url.encode()).hexdigest()
    path = cache / f"{key}.bin"
    stamp = path.with_suffix(".json")
    if path.exists() and stamp.exists():
        return path.read_bytes(), json.loads(stamp.read_bytes())
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json"
            if "api.github.com" in url
            else "*/*",
            "User-Agent": "SecureFlow-P2-offline-corpus-qualification",
        },
    )
    with urllib.request.urlopen(req, timeout=9) as response:
        data = response.read(12_000_001)
    if len(data) > 12_000_000:
        raise ValueError("Public data source exceeded capture budget")
    metadata = {
        "url": url,
        "sha256": hashlib.sha256(data).hexdigest(),
        "retrieved_at": datetime.now(UTC).isoformat(),
    }
    path.write_bytes(data)
    stamp.write_text(json.dumps(metadata), encoding="utf-8")
    return data, metadata


def version_key(version):
    return tuple(int(token) for token in version.lstrip("vV").split(".")) + (0,) * (
        4 - len(version.split("."))
    )


def clauses(text):
    parts = [CLAUSE.fullmatch(part.strip()) for part in text.split(",")]
    return [(part[1] or "=", part[2]) for part in parts] if all(parts) else None


def matches(value, comparison):
    import operator

    ops = {
        "<": operator.lt,
        ">": operator.gt,
        "=": operator.eq,
        ">=": operator.ge,
        "<=": operator.le,
    }
    return all(
        ops[op](version_key(value), version_key(bound)) for op, bound in comparison
    )


def releases(ecosystem, name, cache):
    q = urllib.parse.quote
    if ecosystem == "maven":
        group, artifact = name.split(":")
        url = (
            "https://repo.maven.apache.org/maven2/"
            + "/".join(map(q, (*group.split("."), artifact)))
            + "/maven-metadata.xml"
        )
        data, source = get(url, cache)
        return [
            elem.text
            for elem in ElementTree.fromstring(data).findall(
                "./versioning/versions/version"
            )
        ], source
    if ecosystem == "nuget":
        url = f"https://api.nuget.org/v3-flatcontainer/{q(name.lower())}/index.json"
        data, source = get(url, cache)
        return json.loads(data)["versions"], source
    if ecosystem == "rubygems":
        url = f"https://rubygems.org/api/v1/versions/{q(name)}.json"
        data, source = get(url, cache)
        return [v["number"] for v in json.loads(data)], source
    url = f"https://repo.packagist.org/p2/{q(name, safe='/')}.json"
    data, source = get(url, cache)
    return [v["version"] for v in json.loads(data)["packages"][name]], source


def evaluate_candidate(ecosystem, item, cache):
    advisory, name, ranges, query = item
    try:
        versions, registry = releases(ecosystem, name, cache)
    except (OSError, ValueError, TypeError, KeyError, ElementTree.ParseError):
        return None
    values = {}
    for value in sorted(v for v in versions if v and RELEASE.fullmatch(v)):
        values.setdefault(version_key(value), value)
    ordered = [values[k] for k in sorted(values)]
    classes = [
        (value, any(matches(value, interval) for interval in ranges))
        for value in ordered
    ]
    positives = [i for i, (_, hit) in enumerate(classes) if hit]
    negatives = [i for i, (_, hit) in enumerate(classes) if not hit]
    if not positives or not negatives or len(classes) < 4:
        return None
    # Prefer release neighbors on both sides of the affected range where present.
    below = [i for i in negatives if i < min(positives)]
    above = [i for i in negatives if i > max(positives)]
    pos_count = min(len(positives), max(2, 4 - len(negatives)))
    if pos_count == 1:
        selected_pos = positives
    elif pos_count == 2:
        selected_pos = [positives[0], positives[-1]]
    else:
        selected_pos = [positives[0], *positives[-(pos_count - 1) :]]
    neg_count = 4 - len(selected_pos)
    if below and above and neg_count == 2:
        selected_neg = [below[-1], above[0]]
    else:
        selected_neg = sorted(
            negatives, key=lambda i: min(abs(i - j) for j in positives)
        )[:neg_count]
    records = []
    for i in sorted((*selected_pos, *selected_neg)):
        version, expected = classes[i]
        records.append(
            {
                "advisory_id": advisory["ghsa_id"],
                "ecosystem": ecosystem,
                "package": name,
                "version": version,
                "expected_affected_provisional": expected,
                "criteria": ranges,
                "label_source": advisory["html_url"],
                "label_modified_at": advisory["updated_at"],
                "label_receipt": query,
                "registry_receipt": registry,
                "label_aliases": sorted(
                    {
                        x["value"]
                        for x in advisory.get("identifiers", [])
                        if x["value"] != advisory["ghsa_id"]
                    }
                ),
            }
        )
    return records


def pool(ecosystem, cache, pages, target):
    candidates = []
    keeper = set()
    base = (
        "https://api.github.com/advisories?type=reviewed&ecosystem="
        f"{ecosystem}&per_page=100&sort=published&direction=desc"
    )
    urls = [base + f"&page={page}" for page in range(1, pages + 1)]
    if ecosystem == "rubygems":
        urls += [
            base + "&published=" + span
            for span in (
                "2018-01-01..2020-12-31",
                "2021-01-01..2022-12-31",
                "2023-01-01..2024-12-31",
            )
        ]
    for url in urls:
        try:
            data, source = get(url, cache)
        except (OSError, ValueError) as e:
            print(ecosystem, "advisory page unavailable", type(e).__name__, flush=True)
            continue
        for advisory in json.loads(data):
            if advisory.get("withdrawn_at"):
                continue
            group = {}
            for match in advisory.get("vulnerabilities") or []:
                package = match.get("package") or {}
                if package.get("ecosystem") != ecosystem:
                    continue
                name = package.get("name")
                if not name:
                    continue
                version_range = match.get("vulnerable_version_range")
                group.setdefault(name, []).append(
                    clauses(version_range) if version_range else None
                )
            for name, ranges in sorted(group.items()):
                identity = name.lower() if ecosystem in {"nuget", "composer"} else name
                if identity in keeper or not all(ranges):
                    continue
                if not re.fullmatch(r"[A-Za-z0-9_./:+-]{1,140}", name):
                    continue
                keeper.add(identity)
                candidates.append((advisory, name, ranges, source))
    with cf.ThreadPoolExecutor(max_workers=16) as worker:
        results = worker.map(
            lambda row: evaluate_candidate(ecosystem, row, cache), candidates
        )
        good = list(itertools.islice((row for row in results if row), target))
    print(ecosystem, "candidates", len(candidates), "selected", len(good), flush=True)
    return list(itertools.chain.from_iterable(good))


def source_record(identifier, cache):
    url = f"https://api.osv.dev/v1/vulns/{identifier}"
    try:
        data, meta = get(url, cache)
        original = json.loads(data)
    except urllib.error.HTTPError as e:
        return identifier, None, {"url": url, "http_status": e.code}
    except (OSError, ValueError) as e:
        return identifier, None, {"url": url, "error": type(e).__name__}
    if original.get("id") != identifier:
        raise ValueError("OSV response did not match requested advisory")
    record = {
        k: original[k]
        for k in ("id", "modified", "aliases", "withdrawn")
        if k in original
    }
    record["aliases"] = sorted(set(record.get("aliases", [])))
    record["affected"] = []
    for entry in original.get("affected", []):
        reduced = {key: entry[key] for key in ("package", "versions") if key in entry}
        if "ranges" in entry:
            reduced["ranges"] = [
                {key: variant[key] for key in ("type", "events") if key in variant}
                for variant in entry["ranges"]
            ]
        record["affected"].append(reduced)
    return identifier, record, meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pages", type=int, default=2)
    parser.add_argument("--target", type=int, default=25)
    options = parser.parse_args()
    output = options.output
    cache = output / "public-cache"
    cache.mkdir(parents=True, exist_ok=True)
    with cf.ThreadPoolExecutor(max_workers=4) as worker:
        rows = list(
            itertools.chain.from_iterable(
                worker.map(
                    lambda eco: pool(eco, cache, options.pages, options.target),
                    ECOSYSTEMS,
                )
            )
        )
    ids = sorted(set(row["advisory_id"] for row in rows))
    with cf.ThreadPoolExecutor(max_workers=16) as fetch:
        captures = list(
            fetch.map(lambda identifier: source_record(identifier, cache), ids)
        )
    records = [row for _, row, _ in captures if row]
    receipts = {id_: meta for id_, _, meta in captures}
    for name, item in (
        ("corpus-label-input.json", rows),
        ("corpus-osv-input.json", records),
        ("corpus-osv-receipts.json", receipts),
    ):
        (output / name).write_text(
            json.dumps(item, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print("TOTAL", len(rows), "OSV records", len(records), "of", len(ids), flush=True)


if __name__ == "__main__":
    main()
