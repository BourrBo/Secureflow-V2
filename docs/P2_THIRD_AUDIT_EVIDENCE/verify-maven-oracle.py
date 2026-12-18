"""Regenerate the offline comparator receipt and compare with Maven 3.9.11."""

import argparse
import hashlib
import json
import random
import subprocess
from itertools import combinations
from pathlib import Path

from p2.phase05.native_versions import native_precedence

ORACLE_SHA256 = "0bfd1c121f907642344311d81e4dfd93eba6c24dc712cc0aeae273eb22833022"
AUDIT_VERSIONS = (
    "1 1.0 1.0.0 1-alpha1 1-a1 1.beta2 1-b2 1.0-m2 1.0-rc1 1.0-cr1 "
    "1.0-snapshot 1.0-ga 1.0-final 1.0-release 1.0-sp 1.0-sp1 1.0-foo "
    "1.0.0-1 1.0.1 1.0.0.1 1.0.0-foo.0.0 1.0.0-foo 1.0.0-0.0.0 "
    "1.0.0-foo.0.1 1-1 1.1 1.0+build 1.0-foo0 1.0-foo-0 1.0.0.0.0 "
    "1-alpha-1 1-alpha-2 1-alpha-10 1-alpha2 1-alpha1.0 1-alpha.1 1.0.release.1"
).split()
EXTRA_VERSIONS = (
    "0 01.00 1.0.GA 1.0.FINAL 1.0.RELEASE 1.0-ALPHA 1.0-alpha 1.beta 1b2 "
    "1.0.0.X1 1.0.0-X1 1.0.0-X2 1.0.0.X2 1.0.0-M1 1.0.0-m1 "
    "1.0.RC2 1.0-RC3 1.0.RC2.0 1.0.0.CR2 1.0-sp-2 1.0--rc "
    "1.0.0--1 1..1 1.1.0-0 1.0_2 1-foo 1-foo-0.1 1-foo.0.1 1-beta10 "
    "1-999999999 1-1000000000 1-999999999999999999 1-1000000000000000000 "
    "1.0000000000000000000.1 1.000000000000000000.1 1.0.1-0 1.1.1"
).split()


def reference(jar, pairs):
    payload = "".join(f"{left}\t{right}\n" for left, right in pairs)
    process = subprocess.run(
        ["java", "-cp", str(jar), str(Path(__file__).with_name("MavenAudit.java"))],
        input=payload, capture_output=True, text=True, check=True, timeout=60,
    )
    return [int(sign) for sign in process.stdout.splitlines()]


def compare(jar, pairs, label):
    expected = reference(jar, pairs)
    for (left, right), sign in zip(pairs, expected, strict=True):
        a, b = (native_precedence("maven", value) for value in (left, right))
        actual = (a > b) - (a < b)
        if actual != sign:
            raise AssertionError(f"{label}: {left} vs {right}: expected {sign}, got {actual}")
    print(f"{label}: {len(pairs)} comparisons, zero mismatches")
    return expected


def generated_pairs():
    rng = random.Random(2717)
    atoms = ("0", "1", "01", "100", "alpha", "b", "snapshot", "RELEASE",
             "rc", "SP", "x", "0000000000000000000", "1000000000000000000")
    separators = ("", ".", "-", ".", ".", "--", "+", "_")
    pairs = []
    for _ in range(8192):
        parts = [rng.choice(atoms) for _ in range(rng.randint(1, 8))]
        parts[0] = rng.choice(("0", "1", "01", "2"))
        left = "".join(part + sep for part, sep in zip(
            parts, [rng.choice(separators) for _ in parts[:-1]] + [""], strict=True
        ))
        last = parts[-1]
        right = left + rng.choice(("-0", ".0", "-rc1", "")) if rng.randrange(2) else (
            left.removesuffix(last) + rng.choice(atoms)
        )
        if not any(ch.isdigit() for ch in right):
            right += "1"
        pairs.append((left, right))
    return pairs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("jar", type=Path)
    parser.add_argument("--write-fixture", type=Path)
    args = parser.parse_args()
    actual_hash = hashlib.sha256(args.jar.read_bytes()).hexdigest()
    if actual_hash != ORACLE_SHA256:
        raise ValueError(f"Unexpected Maven reference JAR SHA-256 {actual_hash}")
    print(f"Apache Maven 3.9.11 maven-artifact SHA-256 {actual_hash}")
    compare(args.jar, list(combinations(AUDIT_VERSIONS, 2)), "Exact third-audit differential")
    versions = AUDIT_VERSIONS + EXTRA_VERSIONS
    expected = compare(args.jar, list(combinations(versions, 2)), "Frozen curated corpus")
    compare(args.jar, generated_pairs(), "Seeded separator and qualifier differential")
    if args.write_fixture:
        symbols = iter("<=>"[sign + 1] for sign in expected)
        receipt = {
            "oracle": "Apache Maven ComparableVersion 3.9.11",
            "jar_sha256": ORACLE_SHA256,
            "versions": versions,
            "order": [
                "".join(next(symbols) for _ in range(len(versions) - index - 1))
                for index in range(len(versions) - 1)
            ],
        }
        args.write_fixture.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
