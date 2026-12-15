"""Retention planning and explicit, confirmed deletion for lab artifacts.

Planning is read-only: it walks session directories, sizes them and flags what
is too old. Nothing is deleted until a caller passes ``confirmed=True``, and
even then protected sessions, symbolic links and paths outside the allowed
roots are refused.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ARTIFACT_SUFFIXES = {".cap", ".pcap", ".pcapng", ".22000", ".16800", ".hash", ".hc22000"}
MANIFEST_NAMES = ("capture_manifest.evidence.json", "capture_manifest.json")
SCOPE_FILENAME = "scope.json"
JOB_STORE_FILENAME = "hashcat_jobs.json"

_PENDING_STATUSES = {"queued", "pending", "running", "paused", "started"}
_TERMINAL_STATUSES = {"completed", "cracked", "exhausted", "failed", "cancelled", "canceled", "done"}
_MAX_METADATA_BYTES = 1024 * 1024


@dataclass(frozen=True)
class RetentionCandidate:
    """One old session directory or loose artifact considered for deletion."""

    path: Path
    kind: str
    size: int
    modified: float
    reason: str
    protected: bool


@dataclass(frozen=True)
class RetentionResult:
    """Outcome of a confirmed deletion pass; individual failures never raise."""

    removed: tuple[Path, ...] = ()
    failed: tuple[tuple[Path, str], ...] = ()
    freed_bytes: int = 0


@dataclass
class _Entry:
    path: Path
    kind: str
    size: int
    modified: float
    reasons: list[str] = field(default_factory=list)


def _read_small_json(path: Path) -> Any:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > _MAX_METADATA_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, TypeError):
        return None


def _dir_size(path: Path) -> int:
    total = 0
    for current, directories, files in os.walk(path, followlinks=False):
        # Never descend through a symlinked directory.
        directories[:] = [name for name in directories if not os.path.islink(os.path.join(current, name))]
        for name in files:
            full = Path(current) / name
            try:
                if full.is_symlink():
                    continue
                total += full.stat(follow_symlinks=False).st_size
            except OSError:
                continue
    return total


def _root_entries(root: Path) -> list[_Entry]:
    entries: list[_Entry] = []
    try:
        children = sorted(root.iterdir())
    except OSError:
        return entries
    for child in children:
        try:
            if child.is_symlink():
                continue
            if child.is_dir():
                entries.append(
                    _Entry(
                        path=child,
                        kind="directory",
                        size=_dir_size(child),
                        modified=child.stat(follow_symlinks=False).st_mtime,
                    )
                )
            elif child.is_file() and child.suffix.lower() in ARTIFACT_SUFFIXES:
                entries.append(
                    _Entry(
                        path=child,
                        kind="file",
                        size=child.stat(follow_symlinks=False).st_size,
                        modified=child.stat(follow_symlinks=False).st_mtime,
                    )
                )
        except OSError:
            continue
    return entries


def _hashcat_pending(directory: Path) -> bool:
    manifests = [_read_small_json(directory / name) for name in MANIFEST_NAMES]
    for payload in manifests:
        if not isinstance(payload, Mapping):
            continue
        job_id = str(payload.get("hashcat_job_id") or "").strip()
        if not job_id:
            continue
        status = str(payload.get("status") or "").strip().lower()
        if status and status in _TERMINAL_STATUSES:
            continue
        return True

    jobs = _read_small_json(directory / JOB_STORE_FILENAME)
    if not isinstance(jobs, list):
        return False
    for job in jobs:
        if not isinstance(job, Mapping):
            continue
        status = str(job.get("status") or "").strip().lower()
        if status not in _PENDING_STATUSES:
            continue
        hash_file = job.get("hash_file")
        if not isinstance(hash_file, str) or not hash_file:
            return True
        try:
            if Path(hash_file).resolve().is_relative_to(directory.resolve()):
                return True
        except (OSError, RuntimeError, ValueError):
            return True
    return False


def _manifest_reason(directory: Path) -> str:
    for name in MANIFEST_NAMES:
        if (directory / name).is_file():
            return f"referenced by {name}"
    if (directory / SCOPE_FILENAME).is_file():
        return f"referenced by {SCOPE_FILENAME}"
    return ""


def _protected_by_paths(path: Path, protected: Iterable[Path]) -> bool:
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return True
    for item in protected:
        try:
            candidate = Path(item).resolve()
        except (OSError, RuntimeError):
            continue
        if resolved == candidate or resolved.is_relative_to(candidate) or candidate.is_relative_to(resolved):
            return True
    return False


def plan_retention(
    roots: Mapping[str, Path],
    *,
    older_than_days: int,
    now: float | None = None,
    protected_paths: Iterable[Path] = (),
    min_keep: int = 0,
) -> tuple[RetentionCandidate, ...]:
    """Return old sessions that would be deleted, flagging protected ones."""
    timestamp = time.time() if now is None else float(now)
    cutoff = timestamp - max(0, int(older_than_days)) * 86400
    protected = tuple(Path(item) for item in protected_paths)
    keep = max(0, int(min_keep))
    candidates: list[RetentionCandidate] = []

    for root in roots.values():
        entries = _root_entries(Path(root))
        newest = {entry.path for entry in sorted(entries, key=lambda item: item.modified, reverse=True)[:keep]}
        for entry in entries:
            if entry.modified >= cutoff:
                continue
            reasons: list[str] = []
            if entry.path in newest:
                reasons.append(f"newest {keep} kept")
            manifest_reason = _manifest_reason(entry.path) if entry.kind == "directory" else ""
            if manifest_reason:
                reasons.append(manifest_reason)
            if entry.kind == "directory" and _hashcat_pending(entry.path):
                reasons.append("hashcat job pending")
            if _protected_by_paths(entry.path, protected):
                reasons.append("explicitly protected")
            reason = "; ".join(reasons) if reasons else f"older than {older_than_days} days"
            candidates.append(
                RetentionCandidate(
                    path=entry.path,
                    kind=entry.kind,
                    size=entry.size,
                    modified=entry.modified,
                    reason=reason,
                    protected=bool(reasons),
                )
            )

    candidates.sort(key=lambda item: (item.modified, str(item.path)))
    return tuple(candidates)


def summarize(candidates: Iterable[RetentionCandidate]) -> dict[str, int]:
    items = tuple(candidates)
    deletable = [item for item in items if not item.protected]
    protected = [item for item in items if item.protected]
    return {
        "total": len(items),
        "deletable": len(deletable),
        "protected": len(protected),
        "total_bytes": sum(item.size for item in items),
        "deletable_bytes": sum(item.size for item in deletable),
        "protected_bytes": sum(item.size for item in protected),
    }


def _within_roots(path: Path, roots: tuple[Path, ...]) -> bool:
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return False
    for root in roots:
        if resolved == root:
            return False
        if resolved.is_relative_to(root):
            return True
    return False


def delete_candidates(
    candidates: Iterable[RetentionCandidate],
    *,
    confirmed: bool,
    roots: Iterable[Path] = (),
) -> RetentionResult:
    """Delete only confirmed, unprotected candidates inside the allowed roots."""
    if not confirmed:
        return RetentionResult()

    allowed = tuple(Path(root).resolve() for root in roots)
    removed: list[Path] = []
    failed: list[tuple[Path, str]] = []
    freed = 0

    ordered = sorted(
        candidates,
        key=lambda item: (len(Path(item.path).parts), str(item.path)),
        reverse=True,
    )
    for candidate in ordered:
        path = Path(candidate.path)
        try:
            if candidate.protected:
                continue
            if path.is_symlink():
                raise OSError("refusing to follow a symbolic link")
            if allowed and not _within_roots(path, allowed):
                raise OSError("path is outside the allowed roots")
            if path.is_dir():
                size = _dir_size(path)
                shutil.rmtree(path)
            elif path.is_file():
                size = path.stat(follow_symlinks=False).st_size
                path.unlink()
            else:
                raise OSError("path disappeared before deletion")
        except OSError as exc:
            failed.append((path, str(exc)))
            continue
        removed.append(path)
        freed += size

    return RetentionResult(removed=tuple(removed), failed=tuple(failed), freed_bytes=freed)
