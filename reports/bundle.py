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
import re
import stat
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
    arcnames = {_MANIFEST_NAME, _SUMS_NAME}

    for path in _candidate_paths(sources):
        if limit_hit or len(entries) >= max_files:
            limit_hit = True
            skipped.append(str(path))
            continue
        if (
            path.is_symlink()
            or not path.is_file()
            or path.name.endswith((".tar.gz", ".tgz", ".tar"))
            or any(p.is_symlink() for p in path.parents)
        ):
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
        if not _valid_name(arcname) or arcname in arcnames:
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
            {"arcname": item.arcname, "size": item.size, "sha256": item.sha256} for item in plan.entries
        ],
        "skipped": list(plan.skipped),
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _sums(plan: BundlePlan) -> str:
    lines = [
        f"{item.sha256}  {item.arcname}\n" for item in sorted(plan.entries, key=lambda entry: entry.arcname)
    ]
    return "".join(lines)


def _add_bytes(archive: tarfile.TarFile, name: str, data: str) -> None:
    payload = data.encode("utf-8")
    info = tarfile.TarInfo(name=name)
    info.size = len(payload)
    info.mode = 0o600
    info.mtime = 0
    archive.addfile(info, io.BytesIO(payload))


def _valid_name(name: str) -> bool:
    return bool(
        name
        and name == name.strip()
        and not name.startswith("/")
        and not any(ord(c) < 32 for c in name)
        and all(part not in ("", ".", "..") for part in name.split("/"))
    )


def _add_item(archive, item):
    if not _valid_name(item.arcname) or any(p.is_symlink() for p in item.source.parents):
        raise ValueError("Invalid bundle source")
    with os.fdopen(os.open(item.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != item.size:
            raise ValueError("Bundle source changed after preview")
        member = tarfile.TarInfo(item.arcname)
        member.size = item.size
        member.mode = 0o600
        member.mtime = int(info.st_mtime)
        archive.addfile(member, stream)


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
                        _add_item(archive, item)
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


def _checksums(data: bytes) -> dict[str, str]:
    sums = {}
    for line in data.decode("utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        if (
            not separator
            or not re.fullmatch("[0-9a-f]{64}", digest)
            or not _valid_name(name)
            or name in sums
        ):
            raise ValueError("Malformed or duplicate checksum entry")
        sums[name] = digest
    if not sums:
        raise ValueError("Empty checksum list")
    return sums


def _verify_metadata(metadata, actual):
    if set(metadata) != {_SUMS_NAME, _MANIFEST_NAME}:
        raise ValueError("Missing bundle metadata")
    sums = _checksums(metadata[_SUMS_NAME])
    for name, digest in sums.items():
        if name not in actual:
            raise ValueError(f"missing member: {name}")
        if actual[name]["sha256"] != digest:
            raise ValueError(f"checksum mismatch: {name}")
    if set(sums) != set(actual):
        raise ValueError("Archive contains unlisted files")
    _verify_manifest(json.loads(metadata[_MANIFEST_NAME]), actual)


def _verify_manifest(manifest, actual):
    if not isinstance(manifest, dict) or not isinstance(manifest.get("entries"), list):
        raise ValueError("Invalid bundle manifest")
    entries = manifest["entries"]
    if (
        manifest.get("file_count") != len(actual)
        or len(entries) != len(actual)
        or manifest.get("total_bytes") != sum(item["size"] for item in actual.values())
    ):
        raise ValueError("Bundle totals do not match")
    seen = set()
    for row in entries:
        if not isinstance(row, dict):
            raise ValueError("Invalid manifest entry")
        name = row.get("arcname")
        if not isinstance(name, str) or name in seen or actual.get(name) != row:
            raise ValueError(f"Manifest mismatch: {name}")
        seen.add(name)


def verify_bundle(path: Path) -> tuple[bool, tuple[str, ...]]:
    """Require a one-to-one match between regular files, manifest and checksums."""
    actual, metadata = {}, {}
    total = 0
    try:
        with tarfile.open(Path(path), "r|gz") as archive:
            for member in archive:
                name = member.name
                if (
                    not member.isfile()
                    or not _valid_name(name)
                    or member.size < 0
                    or name in actual
                    or name in metadata
                ):
                    raise ValueError(f"Unsafe or duplicate member: {name}")
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError(f"Unreadable member: {name}")
                with stream:
                    if name in {_MANIFEST_NAME, _SUMS_NAME}:
                        if member.size > 8 * _CHUNK_SIZE:
                            raise ValueError("Bundle metadata exceeds limit")
                        metadata[name] = stream.read()
                        continue
                    total += member.size
                    if total > _DEFAULT_MAX_BYTES or len(actual) >= _DEFAULT_MAX_FILES:
                        raise ValueError("Bundle exceeds limits")
                    digest = hashlib.sha256()
                    while chunk := stream.read(_CHUNK_SIZE):
                        digest.update(chunk)
                    actual[name] = {"arcname": name, "size": member.size, "sha256": digest.hexdigest()}
        _verify_metadata(metadata, actual)
    except (OSError, tarfile.TarError, EOFError, ValueError, RecursionError) as exc:
        return False, (str(exc),)
    return True, ()


__all__ = [
    "BundleItem",
    "BundlePlan",
    "plan_bundle",
    "verify_bundle",
    "write_bundle",
]
