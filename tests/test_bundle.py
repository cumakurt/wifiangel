"""Offline tests for evidence bundle planning, writing and verification."""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path
from unittest.mock import patch

import pytest

from reports.bundle import BundleItem, BundlePlan, plan_bundle, verify_bundle, write_bundle


def _write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def test_plan_hashes_files_and_computes_relative_arcnames(tmp_path):
    root = tmp_path / "root"
    first = _write(root / "logs" / "main.log", b"hello")
    second = _write(root / "capture.cap", b"capture-bytes")

    plan = plan_bundle([root], root=root)

    by_name = {item.arcname: item for item in plan.entries}
    assert set(by_name) == {"logs/main.log", "capture.cap"}
    assert by_name["logs/main.log"].source == first
    assert by_name["capture.cap"].source == second
    assert plan.total_bytes == len(b"hello") + len(b"capture-bytes")
    assert plan.skipped == ()


def test_plan_skips_symlinks_and_records_file_limit(tmp_path):
    root = tmp_path / "root"
    _write(root / "a.txt", b"a")
    _write(root / "b.txt", b"b")
    link = root / "link.txt"
    try:
        link.symlink_to(root / "a.txt")
    except (OSError, NotImplementedError):
        link = None

    plan = plan_bundle([root], root=root, max_files=1)
    names = [item.arcname for item in plan.entries]

    assert len(names) == 1
    assert any(str(root / "a.txt") == skipped or str(root / "b.txt") == skipped for skipped in plan.skipped)
    if link is not None:
        assert str(link) in plan.skipped
    # The unreadable-file path is exercised by the explicit hash failure below.


def test_plan_skips_unreadable_files_without_raising(tmp_path):
    root = tmp_path / "root"
    path = _write(root / "broken.txt", b"data")

    with patch("reports.bundle._sha256", side_effect=OSError("cannot read")):
        plan = plan_bundle([root], root=root)

    assert plan.entries == ()
    assert plan.skipped == (str(path),)


def test_plan_honours_the_byte_limit(tmp_path):
    root = tmp_path / "root"
    _write(root / "a.bin", b"1234")
    _write(root / "b.bin", b"5678")

    plan = plan_bundle([root], root=root, max_bytes=5)

    assert len(plan.entries) == 1
    assert len(plan.skipped) == 1
    assert plan.total_bytes == 4


def test_write_creates_private_archive_with_sums_and_manifest(tmp_path):
    root = tmp_path / "root"
    _write(root / "logs" / "main.log", b"hello")
    plan = plan_bundle([root], root=root)
    destination = tmp_path / "out" / "bundle.tar.gz"

    written = write_bundle(plan, destination)

    assert written == destination
    assert destination.stat().st_mode & 0o777 == 0o600
    with tarfile.open(destination, "r:gz") as archive:
        names = set(archive.getnames())
        assert {"logs/main.log", "SHA256SUMS", "bundle_manifest.json"} <= names
        manifest = json.loads(archive.extractfile("bundle_manifest.json").read())
        sums = archive.extractfile("SHA256SUMS").read().decode("utf-8")

    assert manifest["file_count"] == 1
    assert manifest["total_bytes"] == 5
    assert manifest["entries"][0]["arcname"] == "logs/main.log"
    assert plan.entries[0].sha256 in sums


def test_write_refuses_to_overwrite(tmp_path):
    root = tmp_path / "root"
    _write(root / "a.txt", b"a")
    plan = plan_bundle([root], root=root)
    destination = _write(tmp_path / "bundle.tar.gz", b"existing")

    with pytest.raises(FileExistsError):
        write_bundle(plan, destination)

    assert destination.read_bytes() == b"existing"


def test_write_removes_partial_file_on_failure(tmp_path):
    root = tmp_path / "root"
    source = _write(root / "a.txt", b"a")
    plan = plan_bundle([root], root=root)
    destination = tmp_path / "bundle.tar.gz"
    source.unlink()

    with pytest.raises(OSError):
        write_bundle(plan, destination)

    assert not destination.exists()


def test_verify_passes_for_fresh_bundle_and_fails_after_tampering(tmp_path):
    root = tmp_path / "root"
    _write(root / "a.txt", b"original")
    plan = plan_bundle([root], root=root)
    destination = write_bundle(plan, tmp_path / "bundle.tar.gz")

    assert verify_bundle(destination) == (True, ())

    _replace_member(destination, "a.txt", b"tampered")
    ok, problems = verify_bundle(destination)

    assert ok is False
    assert any("a.txt" in problem for problem in problems)


def test_verify_reports_a_missing_member(tmp_path):
    source = _write(tmp_path / "a", b"x")
    plan = BundlePlan(
        root=tmp_path,
        entries=(BundleItem(source, "a", 1, "0" * 64),),
        total_bytes=1,
        skipped=(),
    )
    destination = write_bundle(plan, tmp_path / "bundle.tar.gz")
    _replace_member(destination, "SHA256SUMS", b"0" * 64 + b"  missing-file\n")

    ok, problems = verify_bundle(destination)

    assert ok is False
    assert any("missing-file" in problem for problem in problems)


def _replace_member(archive_path: Path, name: str, data: bytes) -> None:
    """Rewrite one archive member while keeping every other member intact."""
    with tarfile.open(archive_path, "r:gz") as archive:
        members = {
            member.name: archive.extractfile(member).read()
            for member in archive.getmembers()
        }
    members[name] = data
    temporary = archive_path.with_suffix(".tmp")
    with tarfile.open(temporary, "w:gz") as archive:
        for member_name, payload in members.items():
            info = tarfile.TarInfo(member_name)
            info.size = len(payload)
            info.mode = 0o600
            archive.addfile(info, io.BytesIO(payload))
    temporary.replace(archive_path)
