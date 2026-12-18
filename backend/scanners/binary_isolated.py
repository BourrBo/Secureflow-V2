"""
scanners/binary_isolated.py

Runs an analyzer (apk_scanner / exe_scanner) in a short-lived child process.

Why: APKs and PEs are untrusted, attacker-controlled input fed to complex
parsers. Running them in a child process means a parser crash, runaway memory
use, or infinite loop is contained: the child is killed on timeout and (on
Linux/Docker) memory-capped, and the API process never notices.

The child only ever reads the file as bytes. Nothing uploaded is executed.
"""

import functools
import json
import logging
import math
import os
import subprocess
import sys
import tempfile

logger = logging.getLogger(__name__)

_BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))



def _env_int(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    try:
        value = int(raw) if raw else default
    except ValueError:
        logger.warning("%s=%r is not an integer — using the default of %d", name, raw, default)
        return default
    return value if value > 0 else default


# A 1.5 GB APK takes seconds on a fast disk but minutes through a Docker Desktop bind mount.
_TIMEOUT_SECONDS = _env_int("BINARY_SCAN_TIMEOUT_SECONDS", 900)
# Address-space cap for the child. androguard reads the whole APK into memory (≈1× the file size),
# so the cap scales with the file: max(BINARY_SCAN_MEMORY_MB, file size + BINARY_SCAN_MEMORY_OVERHEAD_MB).
# BINARY_SCAN_MEMORY_MB is therefore the floor used for small files.
_MEMORY_LIMIT_MB = _env_int("BINARY_SCAN_MEMORY_MB", 3072)
_MEMORY_OVERHEAD_MB = _env_int("BINARY_SCAN_MEMORY_OVERHEAD_MB", 2048)

_MODULES = {
    "apk": "scanners.apk_scanner",
    "exe": "scanners.exe_scanner",
}


_CHILD_BOOTSTRAP = (
    "import importlib, sys; "
    "sys.exit(importlib.import_module(sys.argv[1]).main(['analyzer', sys.argv[2], sys.argv[3]]))"
)


class BinaryScanError(RuntimeError):
    """The analyzer could not process the file (invalid format, timeout, crash)."""


def memory_limit_mb(path: str) -> int:
    """Address-space cap (MB) for the analyzer child processing `path`."""
    try:
        size_mb = math.ceil(os.path.getsize(path) / (1024 * 1024))
    except OSError:
        size_mb = 0
    return max(_MEMORY_LIMIT_MB, size_mb + _MEMORY_OVERHEAD_MB)


def _limit_resources(limit_mb: int):  # pragma: no cover - runs in the child, POSIX only
    try:
        import resource

        limit = limit_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except Exception:
        pass


def run_isolated(kind: str, path: str) -> dict:
    """Returns {"meta": {...}, "findings": [raw finding dicts]} or raises BinaryScanError."""
    module = _MODULES[kind]
    with tempfile.TemporaryDirectory(prefix="sf_bin_") as tmp:
        out_path = os.path.join(tmp, "result.json")
        kwargs = {}
        if os.name == "posix":
            kwargs["preexec_fn"] = functools.partial(_limit_resources, memory_limit_mb(path))
        try:
            proc = subprocess.run(
                # `-c` + import (not `-m`) so this also works in the Nuitka-compiled protected image,
                # where scanners/*.py are .so modules that runpy cannot execute as __main__.
                [sys.executable, "-c", _CHILD_BOOTSTRAP, module, path, out_path],
                cwd=_BACKEND_DIR,
                capture_output=True,
                timeout=_TIMEOUT_SECONDS,
                **kwargs,
            )
        except subprocess.TimeoutExpired as e:
            raise BinaryScanError(
                f"{kind.upper()} analysis exceeded the {_TIMEOUT_SECONDS}s limit and was stopped "
                "(raise BINARY_SCAN_TIMEOUT_SECONDS for very large files)."
            ) from e

        if not os.path.exists(out_path):
            tail = (proc.stderr or b"").decode("utf-8", "ignore")[-400:].strip()
            logger.error("%s analyzer produced no result (exit %s): %s", kind, proc.returncode, tail)
            hint = (
                " It may have hit the memory cap — raise BINARY_SCAN_MEMORY_MB / BINARY_SCAN_MEMORY_OVERHEAD_MB."
                if "MemoryError" in tail or proc.returncode in (-9, -11)
                else ""
            )
            raise BinaryScanError(
                f"{kind.upper()} analyzer crashed on this file (it may be corrupt or malformed)." + hint
                + (f" Detail: {tail}" if tail else "")
            )

        with open(out_path, "r", encoding="utf-8") as f:
            payload = json.load(f)

    if not payload.get("ok"):
        err = payload.get("error") or f"{kind.upper()} analysis failed."
        if err.startswith("MemoryError"):
            err = (
                f"{kind.upper()} analysis ran out of memory (cap {memory_limit_mb(path)} MB). "
                "Raise BINARY_SCAN_MEMORY_MB / BINARY_SCAN_MEMORY_OVERHEAD_MB and make sure Docker has that much RAM."
            )
        raise BinaryScanError(err)
    return payload
