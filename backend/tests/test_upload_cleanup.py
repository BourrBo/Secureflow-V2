import logging
import os
import stat
import zipfile
from io import BytesIO
from types import SimpleNamespace

import pytest

from services import git_service, upload_service


def _zip_bytes(entries):
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, contents in entries:
            archive.writestr(name, contents)
    return buffer.getvalue()


def _upload(contents):
    return SimpleNamespace(file=BytesIO(contents))


def test_invalid_zip_is_removed_after_extraction_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_service, "_TMP_ROOT", str(tmp_path))

    with pytest.raises(zipfile.BadZipFile):
        upload_service.save_and_extract_zip(_upload(b"not a zip"))

    assert list(tmp_path.iterdir()) == []


def test_oversized_zip_is_removed(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_service, "_TMP_ROOT", str(tmp_path))
    monkeypatch.setattr(upload_service, "_MAX_ZIP_UPLOAD_BYTES", 4)

    with pytest.raises(RuntimeError, match="upload limit"):
        upload_service.save_and_extract_zip(_upload(b"12345"))

    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "member_name",
    ["../{escape}", "..\\{escape}", "C:\\{escape}"],
)
def test_unsafe_zip_paths_are_rejected_and_cleaned(tmp_path, monkeypatch, member_name):
    monkeypatch.setattr(upload_service, "_TMP_ROOT", str(tmp_path))
    escape_path = tmp_path.parent / f"{tmp_path.name}-escape.txt"
    archive = _zip_bytes([(member_name.format(escape=escape_path.name), b"outside")])

    with pytest.raises(RuntimeError, match="unsafe path"):
        upload_service.save_and_extract_zip(_upload(archive))

    assert not escape_path.exists()
    assert list(tmp_path.iterdir()) == []


def test_zip_symbolic_links_are_rejected_and_cleaned(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_service, "_TMP_ROOT", str(tmp_path))
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(link, "../outside.txt")
        archive.writestr("link/escaped.txt", "not written")

    with pytest.raises(RuntimeError, match="symbolic link"):
        upload_service.save_and_extract_zip(_upload(buffer.getvalue()))

    assert not (tmp_path.parent / "outside.txt").exists()
    assert list(tmp_path.iterdir()) == []


def test_archive_entry_count_limit_is_enforced_and_cleaned(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_service, "_TMP_ROOT", str(tmp_path))
    monkeypatch.setattr(upload_service, "_MAX_ARCHIVE_FILES", 2)
    archive = _zip_bytes([("one.txt", b"1"), ("two.txt", b"2"), ("three.txt", b"3")])

    with pytest.raises(RuntimeError, match="entries"):
        upload_service.save_and_extract_zip(_upload(archive))

    assert list(tmp_path.iterdir()) == []


def test_decompressed_size_limit_is_enforced_and_cleaned(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_service, "_TMP_ROOT", str(tmp_path))
    monkeypatch.setattr(upload_service, "_MAX_EXTRACTED_BYTES", 4)
    archive = _zip_bytes([("large.txt", b"12345")])

    with pytest.raises(RuntimeError, match="decompressed-size"):
        upload_service.save_and_extract_zip(_upload(archive))

    assert list(tmp_path.iterdir()) == []


def test_each_upload_gets_a_distinct_workspace_and_cleanup_removes_it(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_service, "_TMP_ROOT", str(tmp_path))
    archive = _zip_bytes([("./repo/source.py", b"print('isolated')")])

    first = upload_service.save_and_extract_zip(_upload(archive))
    second = upload_service.save_and_extract_zip(_upload(archive))
    first_workspace = os.path.dirname(os.path.dirname(first))
    second_workspace = os.path.dirname(os.path.dirname(second))

    assert first_workspace != second_workspace
    assert os.path.basename(first_workspace).startswith("tmp-upload-")
    assert os.path.basename(second_workspace).startswith("tmp-upload-")
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(first_workspace).st_mode) == 0o700

    upload_service.cleanup_upload(first)
    upload_service.cleanup_upload(second)
    assert list(tmp_path.iterdir()) == []


def test_cancellation_during_extraction_cleans_workspace(tmp_path, monkeypatch):
    class ScanCancelled(BaseException):
        pass

    monkeypatch.setattr(upload_service, "_TMP_ROOT", str(tmp_path))

    def cancel(*_args):
        raise ScanCancelled()

    monkeypatch.setattr(upload_service, "_extract_zip_to_temp_dir", cancel)

    with pytest.raises(ScanCancelled):
        upload_service.save_and_extract_zip(_upload(b"archive"))

    assert list(tmp_path.iterdir()) == []


def test_cleanup_failure_is_logged_and_does_not_mask_scan_result(
    tmp_path,
    monkeypatch,
    caplog,
):
    monkeypatch.setattr(upload_service, "_TMP_ROOT", str(tmp_path))
    monkeypatch.setattr(git_service, "_CLEANUP_RETRY_DELAY_SECS", 0)
    extract_path = tmp_path / "tmp-upload-locked" / "extracted"
    extract_path.mkdir(parents=True)

    def deny_removal(*_args, **_kwargs):
        raise PermissionError("locked")

    monkeypatch.setattr(git_service.shutil, "rmtree", deny_removal)

    with caplog.at_level(logging.WARNING):
        upload_service.cleanup_upload(str(extract_path))

    assert extract_path.exists()
    assert "Could not remove temp scan directory" in caplog.text
