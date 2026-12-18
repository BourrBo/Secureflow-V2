import ipaddress
import logging
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from services.process_environment import scanner_process_environment
from utils.ssrf_guard import resolve_git_clone_target

logger = logging.getLogger(__name__)

# Anchor temp clones to a folder inside the backend itself, on the same drive
# the backend is running from. Windows' default system temp folder (usually C:)
# can differ from the drive the project lives on (e.g. D:), and several tools
# (Checkov's progress bar, among others) call os.path.relpath() internally,
# which fails with "path is on mount 'C:', start on mount 'D:'" when the two
# differ. Keeping everything on one drive avoids that entire class of bug.
_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_TMP_ROOT = os.path.join(_BASE_DIR, "..", "tmp_scans")
os.makedirs(_TMP_ROOT, exist_ok=True)

# A stuck `git clone` (huge repo, network stall, or — for a private repo
# someone pointed us at without credentials — git silently hanging on an
# interactive auth prompt that will never be answered) used to block the
# request forever. Bounded the same way the scanner subprocesses are.
_CLONE_TIMEOUT_SECS = 300

# cleanup_repo's shutil.rmtree used to pass ignore_errors=True with no
# logging at all, so a failed cleanup (most commonly a Windows file lock —
# antivirus or the search indexer briefly holding a handle open right after
# a large clone) was completely invisible: tmp_scans/ would just quietly
# accumulate orphaned directories over time. This keeps the same
# best-effort, never-raise behavior (a cleanup failure should never fail
# the scan that triggered it) but now retries once after a short delay —
# long enough for a transient lock to clear — and logs a warning if it
# still can't be removed, so the growth is at least visible in the logs
# instead of silent.
_CLEANUP_RETRY_DELAY_SECS = 2


def _create_git_askpass() -> str:
    suffix = ".cmd" if os.name == "nt" else ".py"
    descriptor, path = tempfile.mkstemp(prefix="tmp-git-askpass-", suffix=suffix, dir=_TMP_ROOT)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as script:
            if os.name == "nt":
                python_code = (
                    "import os,sys; "
                    "print(os.environ['GIT_ASKPASS_USERNAME'] "
                    "if 'sername' in (sys.argv[1] if len(sys.argv) > 1 else '') "
                    "else os.environ['GIT_ASKPASS_PASSWORD'])"
                )
                script.write(
                    "@echo off\r\n"
                    f'"{sys.executable}" -c "{python_code}" %*\r\n'
                )
            else:
                script.write(
                    f"#!{sys.executable}\n"
                    "import os\n"
                    "import sys\n"
                    "prompt = sys.argv[1] if len(sys.argv) > 1 else ''\n"
                    "print(os.environ['GIT_ASKPASS_USERNAME'] if 'sername' in prompt else os.environ['GIT_ASKPASS_PASSWORD'])\n"
                )
        if os.name != "nt":
            os.chmod(path, 0o700)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return path


def clone_repo(
    repo_url: str,
    *,
    log_url: str | None = None,
    auth_token: str | None = None,
    auth_provider: str | None = None,
):
    """Clone `repo_url`, optionally supplying provider credentials to Git.

    `log_url` — a credential-free URL — is used in log/error messages
    instead of `repo_url` so an authenticated clone never leaks a token
    into logs or exception text.
    """
    # Validate BEFORE any temp dir exists or any credentials are embedded --
    # raises SSRFValidationError (a ValueError subclass) if repo_url isn't a
    # safe https:// external target. See utils/ssrf_guard.py for why.
    target = resolve_git_clone_target(repo_url)
    repo_url = target.url

    safe_url = log_url or repo_url
    temp_dir = tempfile.mkdtemp(dir=_TMP_ROOT)
    askpass_path = None
    command = [
        "git",
        "-c",
        "http.sslVerify=true",
        "-c",
        "http.followRedirects=false",
        "-c",
        "http.proxy=",
    ]
    try:
        ipaddress.ip_address(target.hostname)
        hostname_is_ip = True
    except ValueError:
        hostname_is_ip = False
    resolved_address = target.address
    if ipaddress.ip_address(resolved_address).version == 6:
        resolved_address = f"[{resolved_address}]"
    if not hostname_is_ip:
        command.extend([
            "-c",
            f"http.curloptResolve={target.hostname}:{target.port}:{resolved_address}",
        ])
    command.extend([
        "clone",
        "--depth",
        "1",
        repo_url,
        temp_dir,
    ])
    subprocess_env = scanner_process_environment()
    for key in list(subprocess_env):
        if key.upper() in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}:
            subprocess_env.pop(key)
    subprocess_env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ALLOW_PROTOCOL": "https",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    if auth_token:
        usernames = {"github": "x-access-token", "gitlab": "oauth2", "bitbucket": "x-token-auth"}
        username = usernames.get(auth_provider or "")
        if not username:
            cleanup_repo(temp_dir)
            raise ValueError("Unsupported authenticated clone provider")
        try:
            askpass_path = _create_git_askpass()
        except BaseException:
            cleanup_repo(temp_dir)
            raise
        command = [
            "git",
            "-c",
            "http.sslVerify=true",
            "-c",
            "http.followRedirects=false",
            "-c",
            "http.proxy=",
        ]
        if not hostname_is_ip:
            command.extend([
                "-c",
                f"http.curloptResolve={target.hostname}:{target.port}:{resolved_address}",
            ])
        command.extend([
            "-c",
            f"credential.username={username}",
            "-c",
            "credential.helper=",
            "clone",
            "--depth",
            "1",
            repo_url,
            temp_dir,
        ])
        subprocess_env.update(
            {
                "GIT_ASKPASS": askpass_path,
                "GIT_ASKPASS_USERNAME": username,
                "GIT_ASKPASS_PASSWORD": auth_token,
                "GIT_TERMINAL_PROMPT": "0",
            }
        )

    try:
        subprocess.run(
            command,
            check=True,
            text=True,
            timeout=_CLONE_TIMEOUT_SECS,
            capture_output=True,
            env=subprocess_env,
        )
    except subprocess.TimeoutExpired:
        cleanup_repo(temp_dir)
        raise RuntimeError(
            f"git clone of {safe_url} did not finish within {_CLONE_TIMEOUT_SECS}s "
            "and was killed. This usually means a very large repo, a network "
            "stall, or a private repo that needs credentials this backend doesn't have."
        ) from None
    except subprocess.CalledProcessError as exc:
        cleanup_repo(temp_dir)
        # Re-raised as a plain RuntimeError with a credential-free message.
        # The subprocess argv no longer contains the private token.
        stderr = (exc.stderr or b"").decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        raise RuntimeError(f"git clone of {safe_url} failed: {stderr.strip()[-500:]}") from None
    except BaseException:
        cleanup_repo(temp_dir)
        raise
    finally:
        if askpass_path:
            try:
                os.remove(askpass_path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                logger.warning("Could not remove temporary Git askpass helper: %s", type(exc).__name__)

    return temp_dir


def _clear_readonly_and_retry(func, path, exc_info):
    """`onerror` handler for shutil.rmtree.

    This is the actual, deterministic reason temp clone directories piled
    up on Windows (not an antivirus/indexer lock, despite what the retry
    logic below originally assumed): git marks files under `.git/objects/`
    and `.git/refs/` read-only on Windows as part of its normal object-
    database behavior. `shutil.rmtree` then fails with `PermissionError:
    [WinError 5] Access is denied` on every single clone, deterministically
    — sleeping and retrying does nothing for a permissions error, only for
    a transient lock, which is why the retry below alone wasn't preventing
    the buildup. This clears the read-only bit and retries the specific
    failed operation.
    """
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        # Best-effort — outer cleanup_repo() still retries/logs on failure.
        # Narrowed from a blanket `except Exception` (ruff BLE001) since
        # every real failure mode here (chmod/unlink/rmdir on a locked or
        # already-gone file) is an OSError subclass; anything else is a
        # genuine bug that should surface, not be swallowed.
        logger.debug("Could not clear read-only bit / remove %s", path, exc_info=True)


def cleanup_repo(repo_path: str):
    """Best-effort cleanup — every existing call site (sast.py, sca.py,
    secrets.py) calls this fire-and-forget after a scan and never checks
    a return value, so this must never raise. Clears git's read-only file
    attributes (see _clear_readonly_and_retry) on every attempt, since that
    was the actual, deterministic cause of temp directories accumulating —
    then retries once after a short delay for the much rarer case of a
    genuine transient lock (antivirus/indexer), and logs a warning if it
    still can't be removed, so any remaining growth is at least visible
    instead of silent."""
    try:
        shutil.rmtree(repo_path, onerror=_clear_readonly_and_retry)
        if not os.path.exists(repo_path):
            return
    except FileNotFoundError:
        return
    except OSError:
        pass

    logger.debug("First cleanup attempt left %s behind — retrying once", repo_path)
    time.sleep(_CLEANUP_RETRY_DELAY_SECS)
    try:
        shutil.rmtree(repo_path, onerror=_clear_readonly_and_retry)
        if os.path.exists(repo_path):
            logger.warning(
                "Could not fully remove temp scan directory %s after retry. "
                "It will be left behind — safe to delete manually.",
                repo_path,
            )
    except FileNotFoundError:
        return
    except OSError as exc2:
        logger.warning(
            "Could not remove temp scan directory %s after retry (%s). "
            "It will be left behind — safe to delete manually.",
            repo_path, exc2,
        )


def sweep_orphaned_scans(max_age_hours: float = 1) -> int:
    """Delete old tmp_scans workspaces (tmp*, apk_*, exe_*) and Git askpass helpers left by interrupted work.

    Call once at backend startup. This is a safety net, not the primary
    fix — cleanup_repo()/cleanup_upload() clearing git's read-only bit
    should mean scans stop leaving anything behind at all — but it also
    clears out whatever's already accumulated from before this fix, and
    covers any future cleanup failure (crash mid-scan, disk issue, etc.)
    that fire-and-forget cleanup can't catch. Returns the number of
    workspace directories removed.
    """
    if not os.path.isdir(_TMP_ROOT):
        return 0
    cutoff = time.time() - (max_age_hours * 3600)
    removed = 0
    removed_helpers = 0
    for entry in os.scandir(_TMP_ROOT):
        try:
            if entry.is_file(follow_symlinks=False) and entry.name.startswith("tmp-git-askpass-"):
                if entry.stat(follow_symlinks=False).st_mtime > cutoff:
                    continue
                os.remove(entry.path)
                removed_helpers += 1
                continue
            if not entry.is_dir(follow_symlinks=False) or not entry.name.startswith(("tmp", "apk_", "exe_")):
                continue
            if entry.stat(follow_symlinks=False).st_mtime > cutoff:
                continue
            shutil.rmtree(entry.path, onerror=_clear_readonly_and_retry)
            if not os.path.exists(entry.path):
                removed += 1
        except OSError as exc:
            logger.warning("Could not sweep orphaned scan directory %s (%s)", entry.path, exc)
    if removed or removed_helpers:
        logger.info(
            "Swept %d orphaned workspace director%s and %d Git helper file(s) from tmp_scans on startup",
            removed,
            "y" if removed == 1 else "ies",
            removed_helpers,
        )
    return removed