"""
utils/dependency_locator.py

Trivy tells us WHICH package is vulnerable and in WHICH file
("zod 3.22.0 in secureflow/package-lock.json") but never the line. For an SCA
report the useful "vulnerable code" is exactly that declaration: the line in
the lockfile / manifest that pulls the vulnerable version in, so the reader can
open the file and change it.

Best effort and deliberately conservative: returns 0 ("not found") rather than
guessing a wrong line.
"""

from __future__ import annotations

import os
import re

_LOCKFILE_MAX_BYTES = 8_000_000      # skip absurdly large generated files


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _version_near(lines: list[str], idx: int, version: str, span: int = 8) -> bool:
    if not version:
        return False
    needle = version.lower()
    return any(needle in lines[j].lower() for j in range(idx, min(len(lines), idx + span)))


def _package_lock(lines, name, version):
    key = re.compile(r'^\s*"(?:[^"]*/)?node_modules/' + re.escape(name) + r'"\s*:\s*\{')
    legacy = re.compile(r'^\s*"' + re.escape(name) + r'"\s*:\s*\{')       # lockfileVersion 1
    first = 0
    for i, line in enumerate(lines):
        if name in line and (key.match(line) or legacy.match(line)):
            first = first or i + 1
            if _version_near(lines, i + 1, version, span=4):
                return i + 1
    return first


def _bun_lock(lines, name, version):
    exact = f'"{name}@{version}"' if version else None
    first = 0
    for i, line in enumerate(lines):
        if name in line and f'"{name}@' in line:
            first = first or i + 1
            if exact and exact in line:
                return i + 1
    return first


def _yarn_lock(lines, name, version):
    head = re.compile(r'^"?' + re.escape(name) + r'@')
    first = 0
    for i, line in enumerate(lines):
        if head.match(line):
            first = first or i + 1
            if _version_near(lines, i + 1, version, span=3):
                return i + 1
    return first


def _requirements(lines, name, version):
    want = _norm_py(name)
    pat = re.compile(r'^\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:[=<>!~]=?|;|@|$)')
    for i, line in enumerate(lines):
        m = pat.match(line)
        if m and not line.lstrip().startswith("#") and _norm_py(m.group(1)) == want:
            return i + 1
    return 0


def _generic(lines, name, version):
    name_l = name.lower()
    ver_l = (version or "").lower()
    boundary = re.compile(r'(?:^|[\s"\'/:=@\-,(\[])' + re.escape(name_l) + r'(?:$|[\s"\'@:=,/)\]\-])')
    first = 0
    for i, line in enumerate(lines):
        low = line.lower()
        if name_l in low and boundary.search(low):
            first = first or i + 1
            if ver_l and ver_l in low:
                return i + 1
            if ver_l and _version_near(lines, i + 1, version, span=3):
                return i + 1
    return first


def find_dependency_line(lines: list[str], target_file: str, name: str, version: str | None) -> int:
    """1-based line of the declaration of `name` (at `version`) in `lines`, or 0."""
    if not lines or not name:
        return 0
    base = os.path.basename(target_file or "").lower()
    version = version or ""
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        return _package_lock(lines, name, version) or _generic(lines, name, version)
    if base in ("bun.lock",):
        return _bun_lock(lines, name, version) or _generic(lines, name, version)
    if base in ("yarn.lock",):
        return _yarn_lock(lines, name, version) or _generic(lines, name, version)
    if base.startswith("requirements") and base.endswith(".txt"):
        return _requirements(lines, name, version) or _generic(lines, name, version)
    return _generic(lines, name, version)


def max_lockfile_bytes() -> int:
    return _LOCKFILE_MAX_BYTES
