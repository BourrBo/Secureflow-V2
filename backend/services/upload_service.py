import logging
import ntpath
import os
import stat
import tempfile
import zipfile

from services.git_service import cleanup_repo

logger = logging.getLogger(__name__)

# Same fix as git_service.py — keep temp folders on the backend's own drive.
_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_TMP_ROOT = os.path.join(_BASE_DIR, "..", "tmp_scans")
os.makedirs(_TMP_ROOT, exist_ok=True)

# Uploaded ZIPs are untrusted input. Bound compressed bytes, decompressed
# bytes, and archive entries independently to limit disk and metadata
# exhaustion; deployments can adjust these limits for their workload.
_MAX_ZIP_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_ZIP_MB", "200")) * 1024 * 1024
_MAX_EXTRACTED_BYTES = int(os.environ.get("MAX_UPLOAD_EXTRACTED_MB", "1000")) * 1024 * 1024
_MAX_ARCHIVE_FILES = int(os.environ.get("MAX_UPLOAD_ARCHIVE_FILES", "50000"))


def _copy_within_budget(src, dst, remaining_budget: list[int]) -> None:
    """Stream-copy src -> dst, raising once the shared decompression budget
    (tracked in remaining_budget[0], a one-item list so every call across
    the whole archive shares and decrements the same counter) is exceeded.
    Checked against actual bytes written, not the zip entry's declared
    (attacker-controlled) size, so a mismatched/lying header can't bypass
    this."""
    chunk_size = 1024 * 1024
    while True:
        chunk = src.read(chunk_size)
        if not chunk:
            return
        remaining_budget[0] -= len(chunk)
        if remaining_budget[0] < 0:
            raise RuntimeError(
                "Uploaded archive decompresses to more than "
                f"{_MAX_EXTRACTED_BYTES // (1024 * 1024)}MB and was "
                "rejected (decompression-bomb protection). Set "
                "MAX_UPLOAD_EXTRACTED_MB to raise this limit if your "
                "repos are legitimately larger."
            )
        dst.write(chunk)


def _copy_upload_with_limit(src, dst) -> None:
    copied = 0
    while True:
        chunk = src.read(1024 * 1024)
        if not chunk:
            return
        copied += len(chunk)
        if copied > _MAX_ZIP_UPLOAD_BYTES:
            raise RuntimeError(
                "Uploaded file exceeds the "
                f"{_MAX_ZIP_UPLOAD_BYTES // (1024 * 1024)}MB upload limit."
            )
        dst.write(chunk)


def _archive_member_target(extract_path: str, member_name: str) -> str:
    normalized_name = member_name.replace("\\", "/")
    drive, _ = ntpath.splitdrive(normalized_name.replace("/", "\\"))
    parts = normalized_name.split("/")
    if (
        not normalized_name
        or normalized_name.startswith("/")
        or drive
        or any(part == ".." for part in parts)
        or any(not part for part in parts[:-1])
    ):
        raise RuntimeError("Uploaded archive contains an unsafe path")

    parts = [part for part in parts if part and part != "."]
    if not parts:
        return os.path.abspath(extract_path)
    root = os.path.normcase(os.path.abspath(extract_path))
    target_path = os.path.abspath(os.path.join(extract_path, *parts))
    target = os.path.normcase(target_path)
    try:
        common = os.path.commonpath((root, target))
    except ValueError as exc:
        raise RuntimeError("Uploaded archive contains an unsafe path") from exc
    if common != root:
        raise RuntimeError("Uploaded archive contains an unsafe path")
    return target_path


def _win_long_path(path: str) -> str:
    """Windows silently truncates or refuses to write any path over
    MAX_PATH (260 characters) unless it's prefixed with \\\\?\\ to opt into
    the OS's extended-length path support — zipfile.extractall() never did
    this. A repo with deeply nested paths (DVWA's vulnerabilities/ tree is
    a good real example) extracted under our already-long
    tmp_scans/<tmpname>/extracted/ prefix could silently end up with most
    files missing on Windows: no exception raised, just an incomplete
    tree — which is exactly why scanning the SAME code succeeds via
    `git clone` (a shorter path, no /extracted/ segment) but returned 0
    findings via ZIP upload. No-op on any other OS, or a path that's
    already prefixed."""
    if os.name != "nt" or path.startswith("\\\\?\\"):
        return path
    return "\\\\?\\" + os.path.abspath(path)


def save_and_extract_zip(uploaded_file) -> str:
    temp_dir = tempfile.mkdtemp(prefix="tmp-upload-", dir=_TMP_ROOT)
    try:
        return _extract_zip_to_temp_dir(uploaded_file, temp_dir)
    except BaseException:
        cleanup_repo(temp_dir)
        raise


def _extract_zip_to_temp_dir(uploaded_file, temp_dir: str) -> str:
    zip_path = os.path.join(temp_dir, "upload.zip")

    with open(zip_path, "wb") as f:
        _copy_upload_with_limit(uploaded_file.file, f)

    if os.path.getsize(zip_path) > _MAX_ZIP_UPLOAD_BYTES:
        raise RuntimeError(
            "Uploaded file exceeds the "
            f"{_MAX_ZIP_UPLOAD_BYTES // (1024 * 1024)}MB upload limit. Set "
            "MAX_UPLOAD_ZIP_MB to raise this if needed."
        )

    extract_path = os.path.join(temp_dir, "extracted")
    os.makedirs(_win_long_path(extract_path), exist_ok=True)

    # Extracted by hand (not zip_ref.extractall()) so every path can go
    # through _win_long_path above. That means this loop also has to
    # rebuild extractall()'s own path-traversal ("zip slip") protection
    # itself — a malicious archive entry named e.g. "../../evil.sh" or
    # given an absolute path would otherwise write outside extract_path.
    failed_count = 0
    remaining_budget = [_MAX_EXTRACTED_BYTES]  # shared, decremented across every entry below
    with zipfile.ZipFile(zip_path, "r") as zip_ref:
        members = zip_ref.infolist()
        if len(members) > _MAX_ARCHIVE_FILES:
            raise RuntimeError(
                "Uploaded archive contains more than "
                f"{_MAX_ARCHIVE_FILES} entries and was rejected."
            )
        declared_extracted_bytes = sum(
            member.file_size for member in members if not member.is_dir()
        )
        if declared_extracted_bytes > _MAX_EXTRACTED_BYTES:
            raise RuntimeError(
                "Uploaded archive exceeds the decompressed-size limit."
            )
        for member in members:
            target_abs = _archive_member_target(extract_path, member.filename)
            if stat.S_ISLNK(member.external_attr >> 16):
                raise RuntimeError("Uploaded archive contains a symbolic link")
            if member.is_dir():
                os.makedirs(_win_long_path(target_abs), exist_ok=True)
                continue
            try:
                os.makedirs(_win_long_path(os.path.dirname(target_abs)), exist_ok=True)
                with zip_ref.open(member) as src, open(_win_long_path(target_abs), "wb") as dst:
                    _copy_within_budget(src, dst, remaining_budget)
            except OSError:
                failed_count += 1

    os.remove(zip_path)  # don't need the zip anymore, just the extracted code

    if failed_count:
        # Something stopped these files from being written (Windows path
        # length is the most likely cause — see _win_long_path). Surface
        # this loudly instead of silently scanning an incomplete tree and
        # reporting a clean-looking 0-findings result.
        raise RuntimeError(
            f"{failed_count} file(s) in the uploaded archive could not be extracted "
            "(path too long or invalid)"
        )

    # GitHub's "Download ZIP" (and GitLab's/Bitbucket's equivalents) always
    # wraps a repo's contents in a single top-level <repo>-<branch>/
    # folder. Point the scanner at that folder directly instead of at
    # "extracted" itself — a GitHub-URL scan and a ZIP-upload scan of the
    # exact same repo should show the same file paths in their findings,
    # and this is what a user visually expects after opening the extracted
    # folder. On its own this wrapper wasn't why ZIP uploads returned 0
    # findings (semgrep/Trivy scan recursively either way) — the actual
    # fix for that is the long-path handling above — but it's still worth
    # doing for consistency between the two scan methods.
    entries = [e for e in os.listdir(extract_path) if not e.startswith(".")]
    if len(entries) == 1 and os.path.isdir(os.path.join(extract_path, entries[0])):
        extract_path = os.path.join(extract_path, entries[0])

    return extract_path


def cleanup_upload(extract_path: str):
    # Walk up from extract_path to the directory directly under _TMP_ROOT
    # and remove that -- not just dirname(extract_path). When extract_path
    # was descended into a single wrapper folder (see save_and_extract_zip
    # above), a single dirname() hop only reaches temp_dir/extracted, not
    # temp_dir itself, leaving an empty directory behind (harmless --
    # git_service.sweep_orphaned_scans() would clear it out within 24h
    # regardless -- but there's no reason to wait for the safety net when
    # cleanup can just do it correctly the first time).
    if not extract_path:
        return
    tmp_root = os.path.normcase(os.path.abspath(_TMP_ROOT))
    current = os.path.normcase(os.path.abspath(extract_path))
    temp_dir = None
    while True:
        parent = os.path.dirname(current)
        if parent == tmp_root:
            temp_dir = current
            break
        if current == parent:  # reached filesystem root without finding it
            break
        current = parent

    if temp_dir is None:
        logger.warning("cleanup_upload: %s is not under %s -- refusing to delete it", extract_path, tmp_root)
        return

    cleanup_repo(temp_dir)
