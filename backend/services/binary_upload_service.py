"""
services/binary_upload_service.py

Safe intake for uploaded .apk / .exe (PE) files.

Hard rules:
  * The upload is written to a fixed, server-chosen filename inside a private
    temp dir — the client-supplied name is never used as a path.
  * The file is validated by extension AND magic bytes, and size-capped while
    streaming (no unbounded writes).
  * Nothing is ever executed, installed, or loaded. The file is only read as
    bytes by the isolated analyzer subprocess.
  * The temp dir is deleted when the scan finishes (and by the startup sweep).
"""

import errno
import logging
import os
import shutil
import tempfile

from services.git_service import _clear_readonly_and_retry
from services.upload_service import _TMP_ROOT

logger = logging.getLogger(__name__)



def _env_int(name: str, default: int) -> int:
    """Positive int from the environment; blank / invalid / <=0 falls back to the default."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        logger.warning("%s=%r is not an integer — using the default of %d", name, raw, default)
        return default
    if value <= 0:
        logger.warning("%s=%d must be positive — using the default of %d", name, value, default)
        return default
    return value


# Defaults: APKs can legitimately be very large (games, bundled assets); PEs rarely exceed a few
# hundred MB. Both are env-configurable. NOTE: a reverse proxy in front (Cloudflare free plan ≈ 100 MB,
# Caddy `request_body max_size`) can impose its own, lower cap.
_MAX_MB = {
    "apk": _env_int("MAX_UPLOAD_APK_MB", 1536),
    "exe": _env_int("MAX_UPLOAD_EXE_MB", 512),
}
# Refuse an upload when the temp volume would be left with less free space than this.
_MIN_FREE_DISK_MB = _env_int("BINARY_SCAN_MIN_FREE_DISK_MB", 512)
_COPY_CHUNK = 4 * 1024 * 1024
_ALLOWED_EXTS = {
    "apk": {".apk"},
    "exe": {".exe", ".dll", ".sys", ".scr", ".ocx"},
}
_MAGIC = {
    "apk": b"PK\x03\x04",
    "exe": b"MZ",
}
_STORED_NAME = {"apk": "sample.apk", "exe": "sample.bin"}


class InvalidBinaryUpload(ValueError):
    """Rejected before any analysis (wrong type, too big, bad header)."""


class BinaryStorageError(RuntimeError):
    """The server has no room to store the upload (not the user's fault → HTTP 507)."""


def _fmt_mb(mb: float) -> str:
    return f"{mb / 1024:.1f} GB" if mb >= 1024 else f"{mb:.0f} MB"


def _limit_message(kind: str, size_bytes: int | None = None) -> str:
    limit_mb = _MAX_MB[kind]
    got = f"File is {_fmt_mb(size_bytes / (1024 * 1024))}, which exceeds" if size_bytes else "File exceeds"
    return f"{got} the {_fmt_mb(limit_mb)} limit for {kind.upper()} uploads. Set MAX_UPLOAD_{kind.upper()}_MB to raise it."


def _check_free_disk(expected_bytes: int | None) -> None:
    try:
        free = shutil.disk_usage(_TMP_ROOT).free
    except OSError:
        return  # can't tell — the ENOSPC handler below still protects us
    needed = (expected_bytes or 0) + _MIN_FREE_DISK_MB * 1024 * 1024
    if free < needed:
        raise BinaryStorageError(
            f"Not enough free disk space on the server to store this upload "
            f"({_fmt_mb(free / (1024 * 1024))} free, {_fmt_mb(needed / (1024 * 1024))} needed). "
            "Free up space (Docker Desktop: prune images/volumes, or enlarge the WSL disk) and retry."
        )


def save_binary_upload(uploaded_file, kind: str) -> tuple[str, str]:
    """Returns (stored_file_path, temp_dir). Caller must pass temp_dir to cleanup_binary_upload()."""
    filename = (getattr(uploaded_file, "filename", "") or "").strip()
    ext = os.path.splitext(filename.lower())[1]
    if ext not in _ALLOWED_EXTS[kind]:
        raise InvalidBinaryUpload(
            f"Unsupported file type '{ext or filename}'. Upload a {', '.join(sorted(_ALLOWED_EXTS[kind]))} file."
        )

    limit = _MAX_MB[kind] * 1024 * 1024

    # Fail fast, before writing a single byte, when the framework already knows the size.
    declared = getattr(uploaded_file, "size", None)
    declared = declared if isinstance(declared, int) and declared > 0 else None
    if declared is not None and declared > limit:
        raise InvalidBinaryUpload(_limit_message(kind, declared))
    _check_free_disk(declared)

    temp_dir = tempfile.mkdtemp(dir=_TMP_ROOT, prefix=f"{kind}_")
    dest = os.path.join(temp_dir, _STORED_NAME[kind])
    try:
        written = 0
        try:
            with open(dest, "wb") as out:
                while True:
                    chunk = uploaded_file.file.read(_COPY_CHUNK)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > limit:
                        raise InvalidBinaryUpload(_limit_message(kind))
                    out.write(chunk)
        except OSError as e:
            if e.errno == errno.ENOSPC:
                raise BinaryStorageError(
                    "The server ran out of disk space while storing the upload. Free up space and retry."
                ) from e
            raise
        if written == 0:
            raise InvalidBinaryUpload("Uploaded file is empty.")
        with open(dest, "rb") as f:
            head = f.read(len(_MAGIC[kind]))
        if head != _MAGIC[kind]:
            raise InvalidBinaryUpload(
                "File content does not match its extension "
                + ("(an APK must be a ZIP container)." if kind == "apk" else "(a PE file must start with 'MZ').")
            )
        os.chmod(dest, 0o600)  # never executable
        return dest, temp_dir
    except Exception:
        cleanup_binary_upload(temp_dir)
        raise


def cleanup_binary_upload(temp_dir: str | None) -> None:
    if not temp_dir:
        return
    tmp_root = os.path.abspath(_TMP_ROOT)
    target = os.path.abspath(temp_dir)
    if os.path.dirname(target) != tmp_root:
        logger.warning("cleanup_binary_upload: %s is not directly under %s — refusing to delete it", target, tmp_root)
        return
    try:
        shutil.rmtree(target, onerror=_clear_readonly_and_retry)
    except FileNotFoundError:
        pass
