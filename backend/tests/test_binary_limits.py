"""
Tests for the large-upload handling of the APK / EXE scanners: size limits, disk-space
handling, the memory cap that scales with the file, orphan sweeping and entropy sampling.
Nothing here executes a binary.

Opt-in heavy test (writes ~1.5 GB to disk):  SF_LARGE_TESTS=1 pytest tests/test_binary_limits.py -k large
"""
import errno
import io
import os
import random
import sys
import time
import zipfile
from collections import namedtuple

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pe_builder as pb  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
APK_FIXTURE = os.path.join(FIXTURES, "TestActivity.apk")
MB = 1024 * 1024


class _Up:
    """Minimal UploadFile stand-in; `size` mimics Starlette's UploadFile.size."""

    def __init__(self, name, data=b"", size=None, file=None):
        self.filename = name
        self.file = file if file is not None else io.BytesIO(data)
        if size is not None:
            self.size = size


def _tmp_dirs():
    from services.upload_service import _TMP_ROOT

    return set(os.listdir(_TMP_ROOT))


# ───────────────────────────── Upload limits ───────────────────────────────

class TestUploadLimits:
    def test_env_int_parsing(self, monkeypatch):
        from services.binary_upload_service import _env_int

        monkeypatch.delenv("X_LIMIT", raising=False)
        assert _env_int("X_LIMIT", 7) == 7
        for bad in ("", "  ", "abc", "0", "-5", "1.5"):
            monkeypatch.setenv("X_LIMIT", bad)
            assert _env_int("X_LIMIT", 7) == 7, bad
        monkeypatch.setenv("X_LIMIT", " 1536 ")
        assert _env_int("X_LIMIT", 7) == 1536

    def test_default_limits_are_1_5gb_apk_and_512mb_exe(self):
        import services.binary_upload_service as svc

        if not os.environ.get("MAX_UPLOAD_APK_MB"):
            assert svc._MAX_MB["apk"] == 1536
        if not os.environ.get("MAX_UPLOAD_EXE_MB"):
            assert svc._MAX_MB["exe"] == 512

    def test_declared_size_over_limit_rejected_before_any_write(self, monkeypatch):
        import services.binary_upload_service as svc

        monkeypatch.setitem(svc._MAX_MB, "apk", 1536)
        before = _tmp_dirs()
        up = _Up("big.apk", b"PK\x03\x04", size=int(1.9 * 1024 * MB))
        with pytest.raises(svc.InvalidBinaryUpload) as e:
            svc.save_binary_upload(up, "apk")
        msg = str(e.value)
        assert "1.9 GB" in msg and "1.5 GB" in msg and "MAX_UPLOAD_APK_MB" in msg
        assert _tmp_dirs() == before  # nothing created

    def test_declared_size_at_limit_is_accepted(self, monkeypatch):
        import services.binary_upload_service as svc

        monkeypatch.setitem(svc._MAX_MB, "exe", 1)
        up = _Up("a.exe", b"MZ" + b"\x00" * 1000, size=MB)  # exactly at the limit
        p, d = svc.save_binary_upload(up, "exe")
        svc.cleanup_binary_upload(d)
        assert p.endswith("sample.bin")

    def test_streaming_limit_message_is_accurate(self, monkeypatch):
        import services.binary_upload_service as svc

        monkeypatch.setitem(svc._MAX_MB, "apk", 2)
        before = _tmp_dirs()
        with pytest.raises(svc.InvalidBinaryUpload) as e:
            svc.save_binary_upload(_Up("x.apk", b"PK\x03\x04" + b"\x00" * (3 * MB)), "apk")
        assert "2 MB limit" in str(e.value) and "MAX_UPLOAD_APK_MB" in str(e.value)
        assert _tmp_dirs() == before  # partial file cleaned up

    def test_not_enough_free_disk_rejected_with_storage_error(self, monkeypatch):
        import services.binary_upload_service as svc

        usage = namedtuple("usage", "total used free")
        monkeypatch.setattr(svc.shutil, "disk_usage", lambda p: usage(10 * MB, 9 * MB, 1 * MB))
        before = _tmp_dirs()
        with pytest.raises(svc.BinaryStorageError, match="free disk space"):
            svc.save_binary_upload(_Up("a.apk", b"PK\x03\x04", size=100 * MB), "apk")
        assert _tmp_dirs() == before

    def test_free_disk_reserve_applies_even_when_size_unknown(self, monkeypatch):
        import services.binary_upload_service as svc

        usage = namedtuple("usage", "total used free")
        monkeypatch.setattr(svc.shutil, "disk_usage", lambda p: usage(10 * MB, 9 * MB, 1 * MB))
        with pytest.raises(svc.BinaryStorageError):
            svc.save_binary_upload(_Up("a.apk", b"PK\x03\x04"), "apk")

    def test_enospc_while_writing_becomes_storage_error_and_cleans_up(self):
        import services.binary_upload_service as svc

        class Boom(io.BytesIO):
            def read(self, n=-1):
                raise OSError(errno.ENOSPC, "No space left on device")

        before = _tmp_dirs()
        with pytest.raises(svc.BinaryStorageError, match="ran out of disk space"):
            svc.save_binary_upload(_Up("a.apk", file=Boom(b"PK\x03\x04")), "apk")
        assert _tmp_dirs() == before

    def test_other_oserrors_are_not_masked(self):
        import services.binary_upload_service as svc

        class Boom(io.BytesIO):
            def read(self, n=-1):
                raise OSError(errno.EIO, "I/O error")

        with pytest.raises(OSError) as e:
            svc.save_binary_upload(_Up("a.apk", file=Boom(b"PK")), "apk")
        assert not isinstance(e.value, svc.BinaryStorageError)


# ───────────────────────────── Memory / timeout ────────────────────────────

class TestIsolationLimits:
    def test_defaults(self):
        import scanners.binary_isolated as iso

        if not os.environ.get("BINARY_SCAN_TIMEOUT_SECONDS"):
            assert iso._TIMEOUT_SECONDS == 900
        if not os.environ.get("BINARY_SCAN_MEMORY_MB"):
            assert iso._MEMORY_LIMIT_MB == 3072

    def test_memory_cap_scales_with_file_size(self, tmp_path, monkeypatch):
        import scanners.binary_isolated as iso

        monkeypatch.setattr(iso, "_MEMORY_LIMIT_MB", 3072)
        monkeypatch.setattr(iso, "_MEMORY_OVERHEAD_MB", 2048)
        small = tmp_path / "small.apk"
        small.write_bytes(b"PK\x03\x04")
        assert iso.memory_limit_mb(str(small)) == 3072  # floor for small files
        big = tmp_path / "big.apk"
        with open(big, "wb") as f:  # sparse: no real disk use
            f.truncate(1536 * MB)
        assert iso.memory_limit_mb(str(big)) == 1536 + 2048
        assert iso.memory_limit_mb(str(tmp_path / "missing.apk")) == 3072

    def test_child_gets_the_scaled_cap(self, tmp_path, monkeypatch):
        import scanners.binary_isolated as iso

        monkeypatch.setattr(iso, "_MEMORY_LIMIT_MB", 100)
        monkeypatch.setattr(iso, "_MEMORY_OVERHEAD_MB", 50)
        f = tmp_path / "a.apk"
        with open(f, "wb") as fh:
            fh.truncate(400 * MB)
        seen = {}

        def fake_run(cmd, **kw):
            seen["limit"] = kw["preexec_fn"].args[0]
            raise iso.subprocess.TimeoutExpired(cmd, 1)

        monkeypatch.setattr(iso.subprocess, "run", fake_run)
        with pytest.raises(iso.BinaryScanError, match="BINARY_SCAN_TIMEOUT_SECONDS"):
            iso.run_isolated("apk", str(f))
        if os.name == "posix":
            assert seen["limit"] == 450

    def test_memory_error_in_child_gives_actionable_message(self, tmp_path, monkeypatch):
        import json

        import scanners.binary_isolated as iso

        f = tmp_path / "a.exe"
        f.write_bytes(pb.build_pe())

        def fake_run(cmd, **kw):
            with open(cmd[-1], "w", encoding="utf-8") as fh:
                json.dump({"ok": False, "error": "MemoryError: "}, fh)
            return iso.subprocess.CompletedProcess(cmd, 1, b"", b"")

        monkeypatch.setattr(iso.subprocess, "run", fake_run)
        with pytest.raises(iso.BinaryScanError, match="ran out of memory.*BINARY_SCAN_MEMORY_MB"):
            iso.run_isolated("exe", str(f))

    def test_real_child_is_actually_memory_capped(self, tmp_path, monkeypatch):
        """Prove the cap bites: a 3 GB-cap child cannot allocate 4 GB, and the API process survives."""
        if os.name != "posix":
            pytest.skip("RLIMIT_AS is POSIX only")
        import scanners.binary_isolated as iso

        monkeypatch.setattr(iso, "_MEMORY_LIMIT_MB", 600)
        monkeypatch.setattr(iso, "_MEMORY_OVERHEAD_MB", 1)
        monkeypatch.setitem(iso._MODULES, "exe", "tests._hog_analyzer")
        f = tmp_path / "a.exe"
        f.write_bytes(pb.build_pe())
        with pytest.raises(iso.BinaryScanError, match="out of memory|crashed"):
            iso.run_isolated("exe", str(f))


# ───────────────────────────── 507 mapping ─────────────────────────────────

@pytest.fixture
def limits_client(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    import routes.binary as rb

    calls = {"finished": []}
    monkeypatch.setattr(rb, "get_or_create_project", lambda uid, name, source_type, **k: 7)
    monkeypatch.setattr(rb, "create_scan", lambda uid, pid, kind: 42)
    monkeypatch.setattr(rb, "finish_scan", lambda uid, sid, status: calls["finished"].append(status))
    monkeypatch.setattr(rb, "insert_findings", lambda uid, sid, pid, f: None)
    app = FastAPI()
    app.include_router(rb.router)
    for route in rb.router.routes:
        for dep in route.dependant.dependencies:
            app.dependency_overrides[dep.call] = lambda: "user-1"
    c = TestClient(app)
    c.calls = calls
    return c


class TestRouteErrors:
    def test_oversize_upload_is_400_with_accurate_message(self, limits_client, monkeypatch):
        import services.binary_upload_service as svc

        monkeypatch.setitem(svc._MAX_MB, "exe", 1)
        r = limits_client.post("/api/exe/scan-local", files={"file": ("a.exe", b"MZ" + b"\x00" * (2 * MB))})
        assert r.status_code == 400
        assert "limit" in r.json()["detail"] and "MAX_UPLOAD_EXE_MB" in r.json()["detail"]
        assert limits_client.calls["finished"] == ["failed"]

    def test_no_disk_space_is_507_not_400(self, limits_client, monkeypatch):
        import services.binary_upload_service as svc

        usage = namedtuple("usage", "total used free")
        monkeypatch.setattr(svc.shutil, "disk_usage", lambda p: usage(10 * MB, 9 * MB, 1 * MB))
        r = limits_client.post("/api/apk/scan-local", files={"file": ("a.apk", b"PK\x03\x04" + b"\x00" * 100)})
        assert r.status_code == 507
        assert "disk space" in r.json()["detail"]
        assert limits_client.calls["finished"] == ["failed"]


# ───────────────────────────── Orphan sweep ────────────────────────────────

class TestOrphanSweep:
    def test_sweep_removes_old_binary_upload_dirs_but_not_fresh_or_unrelated(self, tmp_path, monkeypatch):
        import services.git_service as gs

        monkeypatch.setattr(gs, "_TMP_ROOT", str(tmp_path))
        old = time.time() - 48 * 3600
        for name in ("apk_old1", "exe_old2", "tmpold3", "keep_me"):
            d = tmp_path / name
            d.mkdir()
            (d / "sample.bin").write_bytes(b"x")
            os.utime(d, (old, old))
        (tmp_path / "apk_fresh").mkdir()
        removed = gs.sweep_orphaned_scans(max_age_hours=24)
        left = {p.name for p in tmp_path.iterdir()}
        assert removed == 3
        assert left == {"keep_me", "apk_fresh"}


# ───────────────────────────── EXE entropy sampling ────────────────────────

class TestEntropySampling:
    def _analyze(self, tmp_path, data):
        from scanners.exe_scanner import analyze_pe

        p = tmp_path / "t.exe"
        p.write_bytes(data)
        return analyze_pe(str(p))

    def test_high_entropy_still_detected_with_sampling(self, tmp_path, monkeypatch):
        import scanners.exe_scanner as ex

        monkeypatch.setattr(ex, "_ENTROPY_SAMPLE_BYTES", 4096)
        rnd = random.Random(99)
        blob = bytes(rnd.getrandbits(8) for _ in range(16384))
        r = self._analyze(tmp_path, pb.build_pe(sections=[(".text", b"\xC3" * 32, pb.SCN_CODE_EXEC_READ),
                                                          (".blob", blob, pb.SCN_DATA_R)]))
        f = [x for x in r["findings"] if x["rule"] == "exe-high-entropy"]
        assert f and ".blob" in f[0]["affected_path"]

    def test_sample_is_bounded_and_low_entropy_head_not_flagged(self, tmp_path, monkeypatch):
        import scanners.exe_scanner as ex

        monkeypatch.setattr(ex, "_ENTROPY_SAMPLE_BYTES", 2048)
        rnd = random.Random(7)
        # Low-entropy head, random tail: with a 2 KB sample only the head is examined.
        data = b"\x00" * 4096 + bytes(rnd.getrandbits(8) for _ in range(8192))
        r = self._analyze(tmp_path, pb.build_pe(sections=[(".text", b"\xC3" * 32, pb.SCN_CODE_EXEC_READ),
                                                          (".mix", data, pb.SCN_DATA_R)]))
        assert "exe-high-entropy" not in {x["rule"] for x in r["findings"]}

    def test_get_data_never_asked_for_more_than_the_sample(self, tmp_path, monkeypatch):
        import pefile

        import scanners.exe_scanner as ex

        monkeypatch.setattr(ex, "_ENTROPY_SAMPLE_BYTES", 1024)
        lengths = []
        orig = pefile.SectionStructure.get_data

        def spy(self, start=None, length=None, ignore_padding=False):
            lengths.append(length)
            return orig(self, start, length, ignore_padding)

        monkeypatch.setattr(pefile.SectionStructure, "get_data", spy)
        self._analyze(tmp_path, pb.build_pe(sections=[(".text", b"\x90" * 8192, pb.SCN_CODE_EXEC_READ)]))
        assert lengths and all(n is not None and n <= 1024 for n in lengths)


# ───────────────────────────── Opt-in: ~1.5 GB end to end ──────────────────

@pytest.mark.skipif(not os.environ.get("SF_LARGE_TESTS"), reason="set SF_LARGE_TESTS=1 (writes ~1.5 GB)")
def test_large_apk_end_to_end(tmp_path):
    """Upload intake + isolated analysis of a ~1.5 GB APK: no truncation, no OOM, temp dir cleaned."""
    import services.binary_upload_service as svc
    from scanners.binary_isolated import run_isolated

    big = tmp_path / "big.apk"
    with open(APK_FIXTURE, "rb") as src, open(big, "wb") as dst:
        dst.write(src.read())
    with zipfile.ZipFile(big, "a", zipfile.ZIP_STORED) as z:
        zi = zipfile.ZipInfo("assets/blob.bin")
        zi.compress_type = zipfile.ZIP_STORED
        chunk = b"\x00" * MB
        with z.open(zi, "w", force_zip64=True) as f:
            for _ in range(1500):
                f.write(chunk)
    size = os.path.getsize(big)
    assert size > 1500 * MB

    with open(big, "rb") as fh:
        stored, d = svc.save_binary_upload(_Up("big.apk", file=fh, size=size), "apk")
    try:
        assert os.path.getsize(stored) == size  # nothing truncated
        result = run_isolated("apk", stored)
        assert result["meta"]["package"] == "tests.androguard"
        assert result["findings"]
    finally:
        svc.cleanup_binary_upload(d)
    assert not os.path.exists(d)
