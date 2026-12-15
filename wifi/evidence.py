"""Evidence manifests for capture directories.

The helpers in this module are deterministic and never raise on unreadable
files. They describe what a capture directory contained at one point in time
so a later report can prove the artifacts were not altered.
"""

from __future__ import annotations

import hashlib
import json
import re
from tempfile import TemporaryDirectory
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from app.privacy import write_private
from app.publication import publish_new
from wifi.artifacts import SUPPORTED_ARTIFACT_SUFFIXES, sha256_file

EVIDENCE_FILENAME = "capture_manifest.evidence.json"
MANIFEST_VERSION = 1


@dataclass(frozen=True)
class EvidenceEntry:
    """One hashed artifact relative to the evidence root."""

    relpath: str
    sha256: str
    size: int
    kind: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "relpath": self.relpath,
            "sha256": self.sha256,
            "size": self.size,
            "kind": self.kind,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "EvidenceEntry":
        if not isinstance(data, dict):
            raise ValueError("Evidence entry must be an object")
        relpath = data.get("relpath")
        if (
            not isinstance(relpath, str)
            or not relpath
            or Path(relpath).is_absolute()
            or ".." in Path(relpath).parts
            or not re.fullmatch("[0-9a-f]{64}", str(data.get("sha256")))
            or type(data.get("size")) is not int
            or data["size"] < 0
        ):
            raise ValueError("Invalid evidence entry")
        return cls(
            relpath=str(data["relpath"]),
            sha256=str(data["sha256"]),
            size=int(data["size"]),
            kind=str(data.get("kind", "")),
        )


@dataclass(frozen=True)
class EvidenceManifest:
    """Ordered snapshot of every artifact that existed under a root."""

    created: str
    session_id: str
    root: str
    entries: tuple[EvidenceEntry, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": MANIFEST_VERSION,
            "created": self.created,
            "session_id": self.session_id,
            "root": self.root,
            "entries": [entry.to_dict() for entry in self.entries],
        }

    @classmethod
    def from_dict(cls, data: Any) -> "EvidenceManifest":
        if not isinstance(data, dict):
            raise ValueError("Evidence manifest must be an object")
        if data.get("version") != MANIFEST_VERSION or not all(
            isinstance(data.get(key), str) for key in ("created", "session_id", "root")
        ):
            raise ValueError("Invalid evidence manifest header")
        raw_entries = data.get("entries")
        if not isinstance(raw_entries, list):
            raise ValueError("Evidence entries must be a list")
        entries = tuple(EvidenceEntry.from_dict(item) for item in raw_entries)
        if len({item.relpath for item in entries}) != len(entries):
            raise ValueError("Duplicate evidence entry")
        return cls(
            created=str(data.get("created", "")),
            session_id=str(data.get("session_id", "")),
            root=str(data.get("root", "")),
            entries=entries,
        )


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of re-hashing a directory against a manifest."""

    matched: int
    missing: tuple[str, ...]
    changed: tuple[str, ...]
    extra: tuple[str, ...]
    ok: bool


def _relpath(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _entry_for(path: Path, root: Path) -> EvidenceEntry | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        stat = path.stat()
        digest = sha256_file(path)
    except (OSError, ValueError):
        return None
    suffix = path.suffix.lower()
    return EvidenceEntry(
        relpath=_relpath(path, root),
        sha256=digest,
        size=stat.st_size,
        kind=suffix.lstrip(".") or "file",
    )


def evidence_files(root: Path, sources: Iterable[Path], suffixes=SUPPORTED_ARTIFACT_SUFFIXES):
    """Walk selected sources only, without following symbolic links."""
    root = root.absolute()
    wanted = set(suffixes)

    def visit(path):
        if path.is_symlink():
            return
        if path.is_dir():
            for child in sorted(path.iterdir()):
                yield from visit(child)
        elif path.suffix.lower() in wanted and path.is_file():
            yield path

    seen = set()
    for source in sorted(sources):
        source = source.absolute()
        if (
            not source.is_relative_to(root)
            or ".." in source.parts
            or any(p.is_symlink() for p in source.parents)
        ):
            continue
        for path in visit(source):
            if path not in seen:
                seen.add(path)
                yield path


def build_evidence_entries(
    root: Path,
    *,
    suffixes: Iterable[str] = SUPPORTED_ARTIFACT_SUFFIXES,
    paths: Iterable[Path] | None = None,
) -> tuple[EvidenceEntry, ...]:
    """Hash every supported artifact under root, sorted by relative path."""
    root = Path(root)
    wanted = {suffix.lower() for suffix in suffixes}
    if not root.is_dir() or root.is_symlink():
        return ()
    entries: dict[str, EvidenceEntry] = {}
    try:
        candidates = evidence_files(root, (root,) if paths is None else paths, wanted)
        for path in candidates:
            entry = _entry_for(path, root.absolute())
            if entry is not None:
                entries[entry.relpath] = entry
    except OSError:
        # A partially readable tree still yields the entries seen so far.
        pass
    return tuple(entries[name] for name in sorted(entries))


def manifest_digest(manifest: EvidenceManifest) -> str:
    """Stable digest over sorted (relpath, sha256) pairs."""
    hasher = hashlib.sha256()
    for relpath, digest in sorted((entry.relpath, entry.sha256) for entry in manifest.entries):
        hasher.update(relpath.encode("utf-8", errors="replace"))
        hasher.update(b"\0")
        hasher.update(digest.encode("utf-8", errors="replace"))
        hasher.update(b"\n")
    return hasher.hexdigest()


def write_manifest(path: Path, manifest: EvidenceManifest) -> None:
    """Write the manifest owner-only; the parent directory must exist."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = json.dumps(manifest.to_dict(), indent=2, sort_keys=True) + "\n"
    # Publish once. Even a concurrent writer cannot replace the baseline.
    if len(payload.encode("utf-8")) > 8 * 1024 * 1024:
        raise ValueError("Evidence manifest exceeds 8 MiB")
    with TemporaryDirectory(dir=path.parent) as directory:
        staged = Path(directory) / "manifest"
        write_private(staged, payload)
        publish_new(staged, path)


def read_manifest(path: Path) -> EvidenceManifest | None:
    """Return the stored manifest, or None when it is missing or malformed."""
    try:
        path = Path(path)
        if path.is_symlink() or not path.is_file():
            return None
        limit = 8 * 1024 * 1024
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            return None
        payload = json.loads(raw.decode("utf-8"))
        return EvidenceManifest.from_dict(payload)
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError, KeyError, RecursionError):
        return None


def verify_manifest(
    manifest: EvidenceManifest,
    root: Path,
    *,
    suffixes: Iterable[str] = SUPPORTED_ARTIFACT_SUFFIXES,
) -> VerificationResult:
    """Compare the live tree with the manifest without modifying anything."""
    expected = {entry.relpath: entry for entry in manifest.entries}
    kinds = {f".{entry.kind}" for entry in manifest.entries if entry.kind}
    live = {
        entry.relpath: entry for entry in build_evidence_entries(Path(root), suffixes=set(suffixes) | kinds)
    }
    missing = tuple(sorted(relpath for relpath in expected if relpath not in live))
    extra = tuple(sorted(relpath for relpath in live if relpath not in expected))
    changed = tuple(
        sorted(
            relpath
            for relpath, entry in expected.items()
            if relpath in live and live[relpath].sha256 != entry.sha256
        )
    )
    matched = sum(1 for relpath in expected if relpath in live and relpath not in changed)
    return VerificationResult(
        matched=matched,
        missing=missing,
        changed=changed,
        extra=extra,
        ok=not changed and not missing,
    )


def build_manifest(
    root: Path, *, session_id: str = "", paths: Iterable[Path] | None = None
) -> EvidenceManifest:
    """Create a manifest for root using the current clock."""
    root = Path(root)
    return EvidenceManifest(
        created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        session_id=session_id or root.name,
        root=str(root),
        entries=build_evidence_entries(root, paths=paths),
    )
