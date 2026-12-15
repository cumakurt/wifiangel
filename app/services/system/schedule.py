"""Scheduled assessment definitions, persistence and dry-run planning.

This module is deliberately pure: it owns no threads, no timers and no TUI.
Operators open the scheduled-checks screen and the screen asks :func:`is_due`
with the current clock. A daemon scheduler would add background radio activity
and process-lifecycle risk, so it is intentionally a separate future feature.

Schedules and their bounded run history contain local identifiers (SSIDs are
not stored, but schedule names and targets are). Every write is atomic and
owner-only.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

STEP_IDS: tuple[str, ...] = ("scan", "rogue_ap", "compare", "export")
MIN_INTERVAL_MINUTES = 5
MAX_INTERVAL_MINUTES = 10080
MAX_NAME_LENGTH = 40
MAX_TARGET_LENGTH = 253
MAX_TARGETS = 32
MAX_HISTORY = 50
SCHEDULE_FILENAME = "schedules.json"
HISTORY_SUFFIX = "_history.json"

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

_STEP_DESCRIPTIONS = {
    "scan": "Scan for nearby networks with the active adapter",
    "rogue_ap": "Analyse scan data for rogue access points",
    "compare": "Compare the run with the previous export",
    "export": "Export the HTML session report",
}
_DRY_RUN_SAFE = {"scan": False, "rogue_ap": False, "compare": True, "export": True}


def _clean_name(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("schedule name must be a string")
    if _CONTROL.search(value):
        raise ValueError("schedule name must not contain control characters")
    text = value.strip()
    if not 1 <= len(text) <= MAX_NAME_LENGTH:
        raise ValueError(f"schedule name must be 1-{MAX_NAME_LENGTH} characters")
    return text


def _clean_interval(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("interval must be a whole number of minutes")
    if not MIN_INTERVAL_MINUTES <= value <= MAX_INTERVAL_MINUTES:
        raise ValueError(
            f"interval must be between {MIN_INTERVAL_MINUTES} and {MAX_INTERVAL_MINUTES} minutes"
        )
    return value


def _clean_steps(value: object) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)):
        raise ValueError("steps must be a sequence of step ids, not a single string")
    try:
        raw_steps = tuple(value)
    except TypeError:
        raise ValueError("steps must be a sequence of step ids") from None
    if not raw_steps:
        raise ValueError("a schedule needs at least one step")
    cleaned: list[str] = []
    for item in raw_steps:
        if not isinstance(item, str):
            raise ValueError("each step must be a string")
        step = item.strip().lower()
        if step not in STEP_IDS:
            raise ValueError(f"unknown step {item!r}; choose from {', '.join(STEP_IDS)}")
        if step in cleaned:
            raise ValueError(f"duplicate step: {step}")
        cleaned.append(step)
    return tuple(cleaned)


def _clean_targets(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)):
        raise ValueError("targets must be a sequence of strings")
    try:
        raw_targets = tuple(value)
    except TypeError:
        raise ValueError("targets must be a sequence of strings") from None
    if len(raw_targets) > MAX_TARGETS:
        raise ValueError(f"at most {MAX_TARGETS} targets are allowed")
    cleaned: list[str] = []
    for item in raw_targets:
        if not isinstance(item, str):
            raise ValueError("each target must be a string")
        if _CONTROL.search(item):
            raise ValueError("targets must not contain control characters")
        text = item.strip()
        if not text:
            raise ValueError("targets must not be empty")
        if len(text) > MAX_TARGET_LENGTH:
            raise ValueError(f"targets must be at most {MAX_TARGET_LENGTH} characters")
        cleaned.append(text)
    return tuple(cleaned)


@dataclass(frozen=True)
class ScheduleSpec:
    """One recurring assessment definition."""

    name: str
    interval_minutes: int
    steps: tuple[str, ...]
    targets: tuple[str, ...] = ()
    enabled: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _clean_name(self.name))
        object.__setattr__(self, "interval_minutes", _clean_interval(self.interval_minutes))
        object.__setattr__(self, "steps", _clean_steps(self.steps))
        object.__setattr__(self, "targets", _clean_targets(self.targets))
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be a boolean")


@dataclass(frozen=True)
class StepPlan:
    """A resolved step with its dry-run safety classification."""

    step: str
    description: str
    safe_in_dry_run: bool
    blocked: bool = False

    def summary(self) -> str:
        if self.blocked:
            return f"{self.description} (refused in dry-run)"
        return self.description


class ScheduleStore:
    """Read and write schedules as owner-only JSON beside the session logs."""

    @staticmethod
    def path(log_dir: Path) -> Path:
        return Path(log_dir) / SCHEDULE_FILENAME

    @staticmethod
    def load(path: Path) -> tuple[ScheduleSpec, ...]:
        payload = _read_json(path)
        if not isinstance(payload, dict):
            return ()
        raw_schedules = payload.get("schedules")
        if not isinstance(raw_schedules, list):
            return ()
        schedules: list[ScheduleSpec] = []
        for item in raw_schedules:
            if not isinstance(item, dict):
                return ()
            try:
                schedules.append(
                    ScheduleSpec(
                        name=item.get("name"),
                        interval_minutes=item.get("interval_minutes"),
                        steps=item.get("steps", ()),
                        targets=item.get("targets", ()),
                        enabled=item.get("enabled", True),
                    )
                )
            except (TypeError, ValueError):
                # A partially corrupt store is treated as empty rather than
                # silently dropping some of the operator's schedules.
                return ()
        return tuple(schedules)

    @staticmethod
    def save(path: Path, schedules) -> None:
        try:
            values = tuple(schedules)
        except TypeError:
            raise ValueError("schedules must be a sequence of ScheduleSpec") from None
        for spec in values:
            if not isinstance(spec, ScheduleSpec):
                raise ValueError("schedules must contain ScheduleSpec values")
        payload = {
            "version": 1,
            "schedules": [
                {
                    "name": spec.name,
                    "interval_minutes": spec.interval_minutes,
                    "steps": list(spec.steps),
                    "targets": list(spec.targets),
                    "enabled": spec.enabled,
                }
                for spec in values
            ],
        }
        _write_json(path, payload)


# ``Schedules`` is the shorter name used by callers in the menu layer.
Schedules = ScheduleStore


def next_run(spec: ScheduleSpec, *, last_run: datetime | None, now: datetime) -> datetime:
    """Return when the schedule next becomes due."""
    if last_run is None:
        return now
    return last_run + timedelta(minutes=spec.interval_minutes)


def is_due(spec: ScheduleSpec, last_run: datetime | None, now: datetime) -> bool:
    """True when the schedule has never run or its interval has elapsed."""
    return next_run(spec, last_run=last_run, now=now) <= now


def describe(spec: ScheduleSpec, last_run: datetime | None = None) -> str:
    """Human interval wording, for example ``every 30 min`` or ``every 7 days``."""
    minutes = spec.interval_minutes
    if minutes % 1440 == 0:
        days = minutes // 1440
        return f"every {days} day" if days == 1 else f"every {days} days"
    if minutes % 60 == 0:
        hours = minutes // 60
        return f"every {hours} hour" if hours == 1 else f"every {hours} hours"
    return f"every {minutes} min"


def plan_steps(steps, *, dry_run: bool = False) -> tuple[StepPlan, ...]:
    """Describe each step and mark live-radio steps refused in a dry run."""
    plans = []
    for step in _clean_steps(steps):
        safe = _DRY_RUN_SAFE[step]
        plans.append(
            StepPlan(
                step=step,
                description=_STEP_DESCRIPTIONS[step],
                safe_in_dry_run=safe,
                blocked=bool(dry_run) and not safe,
            )
        )
    return tuple(plans)


def history_path(path: Path) -> Path:
    """History lives next to its schedule store, with a distinct name."""
    path = Path(path)
    return path.with_name(path.stem + HISTORY_SUFFIX)


def load_history(path: Path) -> tuple[dict[str, object], ...]:
    """Return the bounded run history; a corrupt file counts as empty."""
    payload = _read_json(history_path(path))
    if not isinstance(payload, dict):
        return ()
    raw_runs = payload.get("runs")
    if not isinstance(raw_runs, list):
        return ()
    runs = tuple(item for item in raw_runs if isinstance(item, dict))
    return runs[-MAX_HISTORY:]


def record_run(
    path: Path,
    spec: ScheduleSpec,
    *,
    started: datetime | str,
    finished: datetime | str,
    result: object,
) -> None:
    """Append one bounded history entry; never store command or log output."""
    if not isinstance(spec, ScheduleSpec):
        raise ValueError("spec must be a ScheduleSpec")
    history = list(load_history(path))
    history.append(
        {
            "schedule": spec.name,
            "steps": list(spec.steps),
            "started": _timestamp(started),
            "finished": _timestamp(finished),
            "status": _status(result),
        }
    )
    _write_json(history_path(path), {"version": 1, "runs": history[-MAX_HISTORY:]})


def _timestamp(value: datetime | str) -> str:
    if isinstance(value, datetime):
        return value.isoformat(timespec="seconds")
    text = str(value or "").strip()
    if not text or _CONTROL.search(text):
        raise ValueError("timestamps must be non-empty single-line values")
    return text


def _status(value: object) -> str:
    text = _CONTROL.sub(" ", str(value or "")).strip()
    if not text:
        raise ValueError("a history entry needs a status")
    return text[:80]


def _read_json(path: Path):
    try:
        with Path(path).open("r", encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def _write_json(path: Path, payload) -> None:
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    content = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    tmp_path = None
    try:
        fd, name = tempfile.mkstemp(dir=path.parent, prefix=".schedule-", suffix=".json")
        tmp_path = Path(name)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


__all__ = [
    "HISTORY_SUFFIX",
    "MAX_HISTORY",
    "MAX_INTERVAL_MINUTES",
    "MIN_INTERVAL_MINUTES",
    "SCHEDULE_FILENAME",
    "STEP_IDS",
    "ScheduleSpec",
    "ScheduleStore",
    "Schedules",
    "StepPlan",
    "describe",
    "history_path",
    "is_due",
    "load_history",
    "next_run",
    "plan_steps",
    "record_run",
]
