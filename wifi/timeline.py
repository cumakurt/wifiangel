"""Chronological session timeline built from logs and stored metadata.

The timeline is read-only. Unreadable files are skipped instead of aborting the
view, and every text field is redacted before it reaches the report or TUI.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Mapping

from app.privacy import log_line

DEFAULT_LIMIT = 200


@dataclass(frozen=True)
class TimelineEvent:
    at: datetime
    source: str
    kind: str
    text: str


def _normalize_time(value: datetime) -> datetime:
    return value.astimezone().replace(tzinfo=None) if value.tzinfo is not None else value


def _parse_timestamp(value: object) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = text.replace(",", ".")
    try:
        return _normalize_time(datetime.fromisoformat(text))
    except ValueError:
        return None


def _as_mapping(value: object) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            result = to_dict()
        except Exception:
            return {}
        return dict(result) if isinstance(result, Mapping) else {}
    return {}


# Bound the read like the HTML report's ``_tail``: a long session log must not
# be loaded whole into memory just to show the last few hundred events.
MAX_LOG_BYTES = 256 * 1024
MAX_LOG_LINES = 2000


def _iter_log_lines(path: Path) -> Iterable[str]:
    """Yield the tail of a log file, newest last."""
    try:
        size = path.stat().st_size
        with path.open("rb") as raw:
            if size > MAX_LOG_BYTES:
                raw.seek(size - MAX_LOG_BYTES)
                raw.readline()  # drop the partial first line
            data = raw.read(MAX_LOG_BYTES)
    except (OSError, UnicodeError):
        return
    lines = data.decode("utf-8", errors="replace").splitlines()
    # Keep the newest lines when a single window holds more than the cap.
    for line in lines[-MAX_LOG_LINES:]:
        yield line.rstrip("\r")


def _fields(line: str) -> tuple[str, str, str]:
    parts = line.split("\t", 2) if "\t" in line else line.split(" - ", 2)
    return tuple(parts) if len(parts) == 3 else ("", "", line)  # type: ignore[return-value]


def _log_events(log_dir: Path) -> list[TimelineEvent]:
    events: list[TimelineEvent] = []
    try:
        paths = sorted(Path(log_dir).glob("*.log"))
    except OSError:
        return events
    for path in paths:
        for line in _iter_log_lines(path):
            if not line.strip():
                continue
            stamp, kind, text = _fields(line)
            at = _parse_timestamp(stamp)
            if at is None:
                continue
            events.append(
                TimelineEvent(
                    at=at,
                    source=log_line(path.stem),
                    kind=log_line(kind or "log"),
                    text=log_line(text),
                )
            )
    return events


def _manifest_events(manifest: object) -> list[TimelineEvent]:
    data = _as_mapping(manifest)
    if not data:
        return []
    events: list[TimelineEvent] = []
    created = _parse_timestamp(data.get("created"))
    if created is not None:
        entries = data.get("entries")
        count = len(entries) if isinstance(entries, list) else 0
        events.append(
            TimelineEvent(
                at=created,
                source="evidence",
                kind="manifest",
                text=log_line(f"Evidence manifest recorded · {count} file(s)"),
            )
        )
    for key, kind, label in (
        ("started", "start", "Session started"),
        ("finished", "end", "Session finished"),
        ("ended", "end", "Session finished"),
    ):
        at = _parse_timestamp(data.get(key))
        if at is not None:
            events.append(TimelineEvent(at=at, source="scope", kind=kind, text=log_line(label)))
    verdict = str(data.get("verdict") or "").strip()
    verdict_at = _parse_timestamp(data.get("verdict_at")) or created
    if verdict and verdict_at is not None:
        events.append(
            TimelineEvent(at=verdict_at, source="evidence", kind="verdict", text=log_line(verdict))
        )
    job = str(data.get("hashcat_job") or data.get("hashcat_job_id") or "").strip()
    job_at = _parse_timestamp(data.get("hashcat_started")) or created
    if job and job_at is not None:
        events.append(
            TimelineEvent(at=job_at, source="hashcat", kind="job", text=log_line(f"Hashcat job {job}"))
        )
    return events


def _session_events(sessions: Iterable[object]) -> list[TimelineEvent]:
    events: list[TimelineEvent] = []
    for session in sessions:
        data = _as_mapping(session)
        if not data:
            continue
        try:
            modified = float(data.get("modified") or 0)
        except (TypeError, ValueError):
            continue
        if modified <= 0:
            continue
        try:
            at = datetime.fromtimestamp(modified)
        except (OSError, OverflowError, ValueError):
            continue
        label = str(data.get("label") or data.get("kind") or "session")
        status = str(data.get("status") or "")
        detail = str(data.get("detail") or "")
        text = " · ".join(part for part in (label, status, detail) if part)
        events.append(
            TimelineEvent(
                at=_normalize_time(at),
                source="session",
                kind=log_line(data.get("kind") or "session"),
                text=log_line(text),
            )
        )
    return events


def build_timeline(
    *,
    log_dir: Path,
    sessions: Iterable[object] = (),
    manifest: object = None,
    limit: int = DEFAULT_LIMIT,
) -> tuple[TimelineEvent, ...]:
    """Merge log, manifest and session rows into one bounded timeline."""
    try:
        effective_limit = int(limit)
    except (TypeError, ValueError):
        effective_limit = DEFAULT_LIMIT
    if effective_limit <= 0:
        return ()
    events = _log_events(Path(log_dir))
    events.extend(_manifest_events(manifest))
    events.extend(_session_events(sessions))
    events.sort(key=lambda event: (event.at, event.source, event.kind, event.text))
    return tuple(events[-effective_limit:])
