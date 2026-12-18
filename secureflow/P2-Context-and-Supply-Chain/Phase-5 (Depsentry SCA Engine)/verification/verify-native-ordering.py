"""Execute pinned upstream release comparators and label selected public facts."""

import argparse
import csv
import hashlib
import itertools
import json
import subprocess
from pathlib import Path

from p2.phase05.native_versions import native_precedence

RUBY = "ruby@sha256:218e5df19efda62fdee39a6f9b016d277a5f0c6e3e89345047ac83c88b97b203"
PHP = "php@sha256:d64c04fbee7a93c48226fe40380b5e121856d90739dadb7c74574f9995338700"
TYPES = {"maven": "maven", "nuget": "nuget", "rubygems": "gem", "composer": "composer"}
REFERENCES = {
    "maven": "Apache Maven ComparableVersion 3.9.11",
    "nuget": "NuGet.Versioning 6.14.0 VersionRelease",
    "rubygems": "RubyGems 3.5.22 Gem::Version",
    "composer": "Composer Semver 3.4.4 VersionParser and Comparator",
}
CURATED = {
    "maven": "1 1.0 1.0.0 1-ga 1-final 1-release 1-alpha1 1.beta2 1-b2 1-rc1 1.cr1 1-sp1 1-SNAPSHOT 1.0-1 1.0.1 1.redhat 1.9 1.10 1.10.0".split(),
    "nuget": "1 01.0 1.0 1.0.0 1.0.0.0 1.0.0.2 1.0.0.12 1.0.1 1.9 1.10 1.01.0 1.0.0+foo 1.0.0+bar 1.0.0-alpha 1.0.0-ALPHA 1.0.0-beta.2 1.0.0-beta.10 1.0.0-rc1 1.0.0-rc.1 1.0.0-rc.10 1.0.0-BETA.02 2.0.0".split(),
    "rubygems": "1 1.0.0 1.0 1.0.0.0 1.0.1 1.9 1.10 1.0.0.1 1.0.0.a 1.0.0.a.1 1.0.0.a.02 1.0.0.a.10 1.0.0-alpha1 1.0.0-rc1 1.0.0.rc1 1.0.0.RC1 1.0.0.pre 1.0.0.preview 1.0.0.pre.2 2.0.0".split(),
    "composer": "1 1.0.0 v1.0.0 V1.0.0 1.0.0.0 1.0.0.2 1.0.1 1.9 1.10 1.0.0+foo 1.0.0+bar 1.0.0-dev 1.0.0-a1 1.0.0-alpha1 1.0.0-beta.2 1.0.0-beta.10 1.0.0-RC1 1.0.0-rc.1 1.0.0-RC1-dev 1.0.0-stable 1.0.0-p1 1.0.0-pl1 1.0.0-patch2 2.0.0".split(),
}


def sign(lhs, rhs):
    return int(lhs > rhs) - int(lhs < rhs)


def invoke(args, pairs):
    completed = subprocess.run(
        args,
        input="".join(f"{a}\t{b}\n" for a, b in pairs),
        capture_output=True,
        encoding="utf-8",
        check=True,
        timeout=120,
    )
    result = [
        int(line) if line != "unsupported" else None
        for line in completed.stdout.splitlines()
    ]
    assert len(result) == len(pairs), (len(result), len(pairs))
    return dict(zip(pairs, result, strict=True))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def commands(here, args):
    assert (
        digest(args.maven_jar)
        == "0bfd1c121f907642344311d81e4dfd93eba6c24dc712cc0aeae273eb22833022"
    )
    assert digest(args.nuget_dll) == args.nuget_hash
    container = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "-i",
        "--mount",
        f"type=bind,source={here},target=/verify,readonly",
    ]
    return {
        "maven": ["java", "-cp", str(args.maven_jar), str(here / "MavenOracle.java")],
        "nuget": [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(here / "nuget-oracle.ps1"),
            str(args.nuget_dll),
        ],
        "rubygems": [*container, RUBY, "ruby", "/verify/rubygems-oracle.rb"],
        "composer": [
            *container,
            "--mount",
            f"type=bind,source={args.composer},target=/refs/composer,readonly",
            PHP,
            "php",
            "/verify/composer-oracle.php",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--maven-jar", type=Path, required=True)
    parser.add_argument("--nuget-dll", type=Path, required=True)
    parser.add_argument("--nuget-hash", required=True)
    parser.add_argument("--composer", type=Path, required=True)
    args = parser.parse_args()
    path = args.directory
    here = Path(__file__).resolve().parent
    command = commands(here, args)
    public = json.loads((path / "corpus-label-input.json").read_bytes())
    checked, rows = [], []
    for eco, kind in TYPES.items():
        releases = CURATED[eco]
        synthetic_pairs = list(itertools.combinations_with_replacement(releases, 2))
        eco_public = [row for row in public if row["ecosystem"] == eco]
        public_pairs = [
            (row["version"], bound)
            for row in eco_public
            for clauses in row["criteria"]
            for _, bound in clauses
        ]
        ordered = list(dict.fromkeys((*synthetic_pairs, *public_pairs)))
        answer = invoke(command[eco], ordered)
        for lhs, rhs in synthetic_pairs:
            expected = answer[(lhs, rhs)]
            try:
                actual = sign(
                    native_precedence(kind, lhs), native_precedence(kind, rhs)
                )
            except (ValueError, TypeError):
                actual = None
            checked.append(
                (
                    eco,
                    lhs,
                    rhs,
                    expected,
                    actual,
                    "agreed"
                    if expected == actual
                    else "profile_difference"
                    if None in (expected, actual)
                    else "ordering_difference",
                )
            )
        for row in eco_public:

            def clause(op, bound):
                cmp = answer[(row["version"], bound)]
                assert cmp is not None, (eco, row["version"], bound)
                return {
                    "<": cmp < 0,
                    ">": cmp > 0,
                    "=": cmp == 0,
                    "<=": cmp <= 0,
                    ">=": cmp >= 0,
                }[op]

            expected = any(
                all(clause(op, bound) for op, bound in rule) for rule in row["criteria"]
            )
            assert expected == row.pop("expected_affected_provisional"), row
            rows.append(
                {**row, "expected_affected": expected, "comparator": REFERENCES[eco]}
            )
        selected = [row[-1] for row in checked if row[0] == eco]
        print(
            eco,
            "pairs",
            len(selected),
            "agreed",
            selected.count("agreed"),
            "profile",
            selected.count("profile_difference"),
            "ordering",
            selected.count("ordering_difference"),
            "public labels",
            len(eco_public),
        )

    with (path / "comparator-differential.csv").open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.writer(file)
        writer.writerow(
            (
                "ecosystem",
                "left",
                "right",
                "upstream_sign",
                "depsentry_sign",
                "classification",
            )
        )
        writer.writerows(checked)
    (path / "corpus-labelled.json").write_text(
        json.dumps(rows, indent=2) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
