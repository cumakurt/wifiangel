"""Evidence bundle planning and writing for authorized-session handoff.

A bundle is a single ``.tar.gz`` written next to the session logs. Planning is
read-only: it collects regular files, hashes each one and records anything it
skips so a full disk or a broken symlink never aborts a handoff silently.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import tarfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

_DEFAULT_MAX_FILES = 2000
_DEFAULT_MAX_BYTES = 2 * 1024 * 1024 * 1024
_CHUNK_SIZE = 1024 * 1024
_SUMS_NAME = "SHA256SUMS"
_MANIFEST_NAME = "bundle_manifest.json"


@dataclass(frozen=True)
class BundleItem:
    source: Path
    arcname: str
    size: int
    sha256: str


@dataclass(frozen=True)
class BundlePlan:
    root: Path
    entries: tuple[BundleItem, ...]
    total_bytes: int
    skipped: tuple[str, ...]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _candidate_paths(sources: Iterable[Path]) -> list[Path]:
    candidates: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path) -> None:
        if path not in seen:
            seen.add(path)
            candidates.append(path)

    for source in sources:
        path = Path(source)
        if path.is_symlink():
            # Symlinks are recorded and skipped; never follow them.
            add(path)
            continue
        if path.is_dir():
            for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
                dirnames.sort()
                filenames.sort()
                for name in list(dirnames):
                    child = Path(dirpath) / name
                    if child.is_symlink():
                        add(child)
                        dirnames.remove(name)
                for name in filenames:
                    add(Path(dirpath) / name)
        else:
            add(path)
    return sorted(candidates, key=str)


def _arcname(path: Path, root: Path) -> str:
    try:
        relative = path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        relative = Path(path.name)
    return relative.as_posix()


def plan_bundle(
    sources: Iterable[Path],
    *,
    root: Path,
    max_files: int = _DEFAULT_MAX_FILES,
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> BundlePlan:
    """Collect existing regular files and hash them, respecting hard limits."""
    root = Path(root)
    entries: list[BundleItem] = []
    skipped: list[str] = []
    total_bytes = 0
    limit_hit = False
    arcnames: set[str] = set()

    for path in _candidate_paths(sources):
        if limit_hit or len(entries) >= max_files:
            limit_hit = True
            skipped.append(str(path))
            continue
        if path.is_symlink() or not path.is_file():
            skipped.append(str(path))
            continue
        try:
            size = path.stat().st_size
        except OSError:
            skipped.append(str(path))
            continue
        if total_bytes + size > max_bytes:
            limit_hit = True
            skipped.append(str(path))
            continue
        arcname = _arcname(path, root)
        if not arcname or arcname in arcnames:
            skipped.append(str(path))
            continue
        try:
            digest = _sha256(path)
        except OSError:
            skipped.append(str(path))
            continue
        arcnames.add(arcname)
        entries.append(BundleItem(source=path, arcname=arcname, size=size, sha256=digest))
        total_bytes += size

    return BundlePlan(
        root=root,
        entries=tuple(entries),
        total_bytes=total_bytes,
        skipped=tuple(skipped),
    )


def _manifest(plan: BundlePlan) -> str:
    payload = {
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(plan.root),
        "file_count": len(plan.entries),
        "total_bytes": plan.total_bytes,
        "entries": [
            {"arcname": item.arcname, "size": item.size, "sha256": item.sha256}
            for item in plan.entries
        ],
        "skipped": list(plan.skipped),
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _sums(plan: BundlePlan) -> str:
    lines = [
        f"{item.sha256}  {item.arcname}\n"
        for item in sorted(plan.entries, key=lambda entry: entry.arcname)
    ]
    return "".join(lines)


def _add_bytes(archive: tarfile.TarFile, name: str, data: str) -> None:
    payload = data.encode("utf-8")
    info = tarfile.TarInfo(name=name)
    info.size = len(payload)
    info.mode = 0o600
    info.mtime = 0
    archive.addfile(info, io.BytesIO(payload))


def write_bundle(plan: BundlePlan, destination: Path) -> Path:
    """Write a new ``.tar.gz``; refuse to overwrite and never leave a partial file."""
    destination = Path(destination)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    created = False
    try:
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
        with os.fdopen(fd, "wb") as raw:
            with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT) as archive:
                    for item in plan.entries:
                        archive.add(str(item.source), arcname=item.arcname, recursive=False)
                    _add_bytes(archive, _SUMS_NAME, _sums(plan))
                    _add_bytes(archive, _MANIFEST_NAME, _manifest(plan))
        os.chmod(destination, 0o600)
        return destination
    except BaseException:
        if created:
            try:
                destination.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def verify_bundle(path: Path) -> tuple[bool, tuple[str, ...]]:
    """Re-read the archive and check every ``SHA256SUMS`` entry."""
    problems: list[str] = []
    try:
        with tarfile.open(Path(path), "r:gz") as archive:
            names = set(archive.getnames())
            try:
                sums_member = archive.getmember(_SUMS_NAME)
            except KeyError:
                return False, (f"{_SUMS_NAME} is missing",)
            stream = archive.extractfile(sums_member)
            if stream is None:
                return False, (f"{_SUMS_NAME} is unreadable",)
            content = stream.read().decode("utf-8", errors="replace")
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                parts = line.split(None, 1)
                if len(parts) != 2:
                    problems.append(f"malformed checksum line: {line}")
                    continue
                expected, arcname = parts[0].lower(), parts[1].strip()
                if arcname not in names:
                    problems.append(f"missing member: {arcname}")
                    continue
                member = archive.getmember(arcname)
                member_stream = archive.extractfile(member)
                if member_stream is None:
                    problems.append(f"unreadable member: {arcname}")
                    continue
                digest = hashlib.sha256()
                while True:
                    chunk = member_stream.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    digest.update(chunk)
                if digest.hexdigest() != expected:
                    problems.append(f"checksum mismatch: {arcname}")
    except (OSError, tarfile.TarError, EOFError, UnicodeError) as exc:
        return False, (str(exc),)
    return (not problems, tuple(problems))


__all__ = [
    "BundleItem",
    "BundlePlan",
    "plan_bundle",
    "verify_bundle",
    "write_bundle",
]
