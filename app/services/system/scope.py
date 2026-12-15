"""Authorized-test session scope record.

The scope states who authorized a lab session, what the operator intends to
touch and for how long. It is stored next to the session logs so a report can
show the authorization context without embedding credentials.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from app.privacy import redact_sensitive_text, write_private

SCOPE_FILENAME = "scope.json"

_OPERATOR_LIMIT = 80
_REFERENCE_LIMIT = 240
_TARGET_LIMIT = 128
_TARGET_COUNT = 32
_INTERFACE_LIMIT = 64
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]")


def _clean(value: object, *, limit: int, field_name: str) -> str:
    text = "" if value is None else str(value).strip()
    if _CONTROL.search(text):
        raise ValueError(f"{field_name} contains control characters")
    if len(text) > limit:
        raise ValueError(f"{field_name} is longer than {limit} characters")
    return redact_sensitive_text(text)


def _clean_targets(targets: Iterable[object]) -> tuple[str, ...]:
    cleaned: list[str] = []
    for target in targets:
        text = _clean(target, limit=_TARGET_LIMIT, field_name="Target")
        if text and text not in cleaned:
            cleaned.append(text)
    if len(cleaned) > _TARGET_COUNT:
        raise ValueError(f"At most {_TARGET_COUNT} targets can be recorded")
    return tuple(cleaned)


@dataclass(frozen=True)
class SessionScope:
    operator: str
    authorization_note: str
    targets: tuple[str, ...] = field(default_factory=tuple)
    interface: str = ""
    started: str = ""
    time_limit_minutes: int = 0
    dry_run: bool = False

    def __post_init__(self) -> None:
        """Validate on construction so no invalid scope can be stored."""
        object.__setattr__(
            self, "operator", _clean(self.operator, limit=_OPERATOR_LIMIT, field_name="Operator")
        )
        object.__setattr__(
            self,
            "authorization_note",
            _clean(self.authorization_note, limit=_REFERENCE_LIMIT, field_name="Authorization reference"),
        )
        object.__setattr__(self, "targets", _clean_targets(self.targets))
        object.__setattr__(
            self, "interface", _clean(self.interface, limit=_INTERFACE_LIMIT, field_name="Interface")
        )
        object.__setattr__(self, "started", _clean(self.started, limit=64, field_name="Started"))
        try:
            limit = int(self.time_limit_minutes)
        except (TypeError, ValueError) as exc:
            raise ValueError("Session scope time limit must be a number") from exc
        if limit < 0:
            raise ValueError("Session scope time limit must not be negative")
        object.__setattr__(self, "time_limit_minutes", limit)
        object.__setattr__(self, "dry_run", bool(self.dry_run))

    def to_dict(self) -> dict[str, Any]:
        return {
            "operator": self.operator,
            "authorization_note": self.authorization_note,
            "targets": list(self.targets),
            "interface": self.interface,
            "started": self.started,
            "time_limit_minutes": self.time_limit_minutes,
            "dry_run": self.dry_run,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "SessionScope":
        if not isinstance(data, dict):
            raise ValueError("Session scope must be an object")
        raw_targets = data.get("targets", [])
        if not isinstance(raw_targets, list):
            raise ValueError("Session scope targets must be a list")
        try:
            limit = int(data.get("time_limit_minutes", 0) or 0)
        except (TypeError, ValueError) as exc:
            raise ValueError("Session scope time limit must be a number") from exc
        return cls(
            operator=_clean(data.get("operator"), limit=_OPERATOR_LIMIT, field_name="Operator"),
            authorization_note=_clean(
                data.get("authorization_note"), limit=_REFERENCE_LIMIT, field_name="Authorization reference"
            ),
            targets=_clean_targets(raw_targets),
            interface=_clean(data.get("interface"), limit=_INTERFACE_LIMIT, field_name="Interface"),
            started=_clean(data.get("started"), limit=64, field_name="Started"),
            time_limit_minutes=max(0, limit),
            dry_run=bool(data.get("dry_run", False)),
        )

    def summary_line(self) -> str:
        targets = ", ".join(self.targets) or "no explicit targets"
        limit = f"{self.time_limit_minutes} min limit" if self.time_limit_minutes else "no time limit"
        mode = "dry run" if self.dry_run else "live"
        reference = f" · ref {self.authorization_note}" if self.authorization_note else ""
        return f"{self.operator or 'Unnamed operator'} · {targets} · {self.interface or 'no interface'} · {limit} · {mode}{reference}"

    def remaining_seconds(self, now: datetime) -> int | None:
        """Return seconds left, or None when there is no usable time limit."""
        if self.time_limit_minutes <= 0 or not self.started:
            return None
        try:
            started = datetime.fromisoformat(self.started)
        except ValueError:
            return None
        if (started.tzinfo is None) != (now.tzinfo is None):
            started = started.replace(tzinfo=None)
            now = now.replace(tzinfo=None)
        elapsed = (now - started).total_seconds()
        return max(0, int(self.time_limit_minutes * 60 - elapsed))


def scope_deadline(scope: SessionScope | None) -> datetime | None:
    """Return the recorded end of the authorized window, or None without a limit."""
    if scope is None or scope.time_limit_minutes <= 0 or not scope.started:
        return None
    try:
        started = datetime.fromisoformat(scope.started)
    except ValueError:
        return None
    return started + timedelta(minutes=scope.time_limit_minutes)


def scope_expired(scope: SessionScope, now: datetime) -> bool:
    remaining = scope.remaining_seconds(now)
    return remaining is not None and remaining <= 0


def describe_remaining(scope: SessionScope | None, now: datetime | None = None) -> str:
    """Short, human-readable state of the recorded time limit."""
    if scope is None:
        return "no limit"
    current = now if now is not None else datetime.now().astimezone()
    remaining = scope.remaining_seconds(current)
    if remaining is None:
        return "no limit"
    if remaining <= 0:
        return "expired"
    minutes = (remaining + 59) // 60
    return f"{minutes} min left"


def prompt_scope(app, *, targets: Iterable[str], interface: str) -> SessionScope | None:
    """Collect an authorization record in the TUI. Writes nothing."""
    from rich.prompt import Confirm, Prompt

    if not Confirm.ask(
        "Record an authorized-test scope for this session?",
        default=True,
        console=app.console,
    ):
        return None
    operator = Prompt.ask("Operator name", console=app.console).strip()
    reference = Prompt.ask("Authorization reference", default="", console=app.console).strip()
    while True:
        raw_limit = Prompt.ask("Time limit in minutes (0 = no limit)", default="0", console=app.console).strip()
        try:
            limit = int(raw_limit or "0")
            if limit >= 0:
                # The recorded deadline must also fit the datetime representation.
                datetime.now().astimezone() + timedelta(minutes=limit)
                break
        except (ValueError, OverflowError):
            pass
        app.console.print("[warning]Enter a valid non-negative number of minutes.[/]")
    try:
        return SessionScope(
            operator=_clean(operator, limit=_OPERATOR_LIMIT, field_name="Operator"),
            authorization_note=_clean(
                reference, limit=_REFERENCE_LIMIT, field_name="Authorization reference"
            ),
            targets=_clean_targets(targets),
            interface=_clean(interface, limit=_INTERFACE_LIMIT, field_name="Interface"),
            started=datetime.now().astimezone().isoformat(timespec="seconds"),
            time_limit_minutes=limit,
            # A rehearsal must not be recorded as a live assessment.
            dry_run=bool(getattr(app, "dry_run", False)),
        )
    except ValueError as exc:
        app.console.print(f"[warning]{exc}. Scope was not recorded.[/]")
        return None


def scope_path(log_dir: Path) -> Path:
    return Path(log_dir) / SCOPE_FILENAME


def write_scope(path: Path, scope: SessionScope) -> None:
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_private(path, json.dumps(scope.to_dict(), indent=2, sort_keys=True) + "\n")


def read_scope(path: Path) -> SessionScope | None:
    try:
        path = Path(path)
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            return None
        return SessionScope.from_dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError, KeyError):
        return None
