"""Retention planning and explicit, confirmed deletion for lab artifacts.

Planning is read-only: it walks session directories, sizes them and flags what
is too old. Nothing is deleted until a caller passes ``confirmed=True``, and
even then protected sessions, symbolic links and paths outside the allowed
roots are refused.
"""

from __future__ import annotations

import hashlib
import json
import stat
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

_TERMINAL_STATUSES = {"completed", "cracked", "exhausted", "failed", "cancelled", "canceled", "done"}
_MAX_METADATA_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class RetentionCandidate:
    """One old session directory or loose artifact considered for deletion."""

    path: Path
    kind: str
    size: int
    modified: float
    reason: str
    protected: bool
    fingerprint: bytes = b""
    min_keep: int = 0
    reference_roots: tuple[Path, ...] = ()
    job_store: Path | None = None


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
    fingerprint: bytes
    reasons: list[str] = field(default_factory=list)


def _read_small_json(path: Path) -> Any:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > _MAX_METADATA_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        return None


def _walk_error(error):
    raise error


def _snapshot(path: Path) -> _Entry:
    """Include nested changes and replacements even if the total size is unchanged."""
    root = path.lstat()
    kind = "directory" if stat.S_ISDIR(root.st_mode) else "file"
    digest = hashlib.sha256()
    size = 0
    reasons = set()

    def add(item, info):
        nonlocal size
        metadata = (
            str(item),
            info.st_dev,
            info.st_ino,
            info.st_mode,
            info.st_mtime_ns,
            info.st_ctime_ns,
            info.st_size,
        )
        digest.update(repr(metadata).encode())
        if stat.S_ISREG(info.st_mode):
            size += info.st_size
        if item.name in (*MANIFEST_NAMES, SCOPE_FILENAME):
            reasons.add(f"referenced by {item.name}")

    add(path, root)
    if kind == "directory":
        for current, dirs, files in os.walk(path, onerror=_walk_error, followlinks=False):
            dirs.sort()
            for name in sorted(dirs + files):
                child = Path(current) / name
                add(child, child.lstat())
    return _Entry(path, kind, size, root.st_mtime, digest.digest(), sorted(reasons))


def _root_entries(root: Path) -> list[_Entry]:
    if root.is_symlink() or any(p.is_symlink() for p in root.parents):
        raise OSError(f"Refusing symbolic link root {root}")
    try:
        children = sorted(root.iterdir())
    except FileNotFoundError:
        return []
    return [
        _snapshot(child)
        for child in children
        if not child.is_symlink()
        and (child.is_dir() or (child.is_file() and child.suffix.lower() in ARTIFACT_SUFFIXES))
    ]


def _job_references(path: Path) -> set[Path]:
    try:
        path.lstat()
    except FileNotFoundError:
        return set()
    jobs = _read_small_json(path)
    if not isinstance(jobs, list):
        raise ValueError(f"Cannot verify job references in {path}")
    refs = set()
    for job in jobs:
        if not isinstance(job, Mapping):
            raise ValueError(f"Invalid job record in {path}")
        if str(job.get("status", "")).strip().lower() in _TERMINAL_STATUSES:
            continue
        target = job.get("hash_file")
        if not isinstance(target, str) or not target:
            raise ValueError(f"Missing job reference in {path}")
        refs.add(Path(target).resolve())
    return refs


def _references(roots: tuple[Path, ...], store: Path | None) -> set[Path]:
    refs = _job_references(store) if store else set()
    for root in roots:
        if root.is_symlink():
            raise OSError(f"Refusing symbolic link root {root}")
        if not root.exists():
            continue
        for current, dirs, files in os.walk(root, onerror=_walk_error, followlinks=False):
            if MANIFEST_NAMES[1] in files:
                refs.update(_capture_references(Path(current)))
            if set(dirs).intersection((*MANIFEST_NAMES, JOB_STORE_FILENAME, SCOPE_FILENAME)):
                raise ValueError(f"Unexpected directory in protection records under {current}")
            if JOB_STORE_FILENAME in files:
                refs.update(_job_references(Path(current) / JOB_STORE_FILENAME))
            if MANIFEST_NAMES[0] not in files:
                continue
            refs.update(_evidence_references(Path(current)))
    return refs


def _capture_references(current: Path):
    path = current / MANIFEST_NAMES[1]
    payload = _read_small_json(path)
    if not isinstance(payload, dict):
        raise ValueError(f"Cannot verify capture references in {path}")
    target = payload.get("hash_file")
    return {Path(target).resolve()} if isinstance(target, str) and target else set()


def _evidence_references(current: Path):
    refs = set()
    path = Path(current) / MANIFEST_NAMES[0]
    data = _read_small_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("entries", []), list):
        raise ValueError(f"Cannot verify evidence references in {path}")
    base = Path(data.get("root") or current)
    for row in data.get("entries", []):
        if not isinstance(row, dict) or not isinstance(row.get("relpath"), str):
            raise ValueError(f"Invalid evidence reference in {path}")
        refs.add((base / row["relpath"]).resolve())
    return refs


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

    return False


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
        if (
            resolved == candidate
            or resolved.is_relative_to(candidate)
            or candidate.is_relative_to(resolved)
        ):
            return True
    return False


def plan_retention(
    roots: Mapping[str, Path],
    *,
    older_than_days: int,
    now: float | None = None,
    protected_paths: Iterable[Path] = (),
    min_keep: int = 0,
    reference_roots: Iterable[Path] | None = None,
    job_store: Path | None = None,
) -> tuple[RetentionCandidate, ...]:
    """Return old sessions that would be deleted, flagging protected ones."""
    timestamp = time.time() if now is None else float(now)
    cutoff = timestamp - max(0, int(older_than_days)) * 86400
    from config.defaults import TMP_DIR
    from app.session_paths import offline_logs

    extra = (offline_logs(Path(".")),) if reference_roots is None else reference_roots
    sources = tuple(dict.fromkeys(Path(root) for root in (*roots.values(), *extra)))
    store = job_store if job_store is not None else TMP_DIR / JOB_STORE_FILENAME
    protected = tuple(Path(item) for item in protected_paths) + tuple(_references(sources, store))
    keep = max(0, int(min_keep))
    candidates: list[RetentionCandidate] = []

    for root in dict.fromkeys(roots.values()):
        entries = _root_entries(Path(root))
        newest = {
            entry.path for entry in sorted(entries, key=lambda item: item.modified, reverse=True)[:keep]
        }
        for entry in entries:
            if entry.modified >= cutoff:
                continue
            reasons = entry.reasons.copy()
            if entry.path in newest:
                reasons.append(f"newest {keep} kept")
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
                    fingerprint=entry.fingerprint,
                    min_keep=keep,
                    reference_roots=sources,
                    job_store=store,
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


def _validate_deletion(candidate: RetentionCandidate) -> None:
    path = candidate.path
    refs = _references(candidate.reference_roots, candidate.job_store)
    if _protected_by_paths(path, refs):
        raise ValueError("a protected reference appeared after preview")
    if candidate.min_keep:
        siblings = [
            item
            for item in sorted(path.parent.iterdir())
            if not item.is_symlink() and (item.is_dir() or item.suffix.lower() in ARTIFACT_SUFFIXES)
        ]
        siblings.sort(key=lambda item: -item.lstat().st_mtime)
        if path in siblings[: candidate.min_keep]:
            raise ValueError("now protected by newest-N rule")
    current = _snapshot(path)
    if current.reasons or current.fingerprint != candidate.fingerprint or current.kind != candidate.kind:
        raise ValueError("item changed after preview; refresh before deleting")


def delete_candidates(
    candidates: Iterable[RetentionCandidate],
    *,
    confirmed: bool,
    roots: Iterable[Path] = (),
) -> RetentionResult:
    """Delete only confirmed, unprotected candidates inside the allowed roots."""
    if not confirmed:
        return RetentionResult()

    allowed = tuple(
        Path(root).resolve()
        for root in roots
        if not Path(root).is_symlink() and not any(p.is_symlink() for p in Path(root).parents)
    )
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
            if path.parent.resolve() not in allowed or not _within_roots(path, allowed):
                raise OSError("path is outside the allowed roots")
            _validate_deletion(candidate)
            size = candidate.size
            if path.is_dir():
                shutil.rmtree(path)
            elif path.is_file():
                path.unlink()
            else:
                raise OSError("path disappeared before deletion")
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            failed.append((path, str(exc)))
            continue
        removed.append(path)
        freed += size

    return RetentionResult(removed=tuple(removed), failed=tuple(failed), freed_bytes=freed)
