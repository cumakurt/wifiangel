"""Adapter guard for capture flows.

A capture session assumes the radio stays in monitor mode on the target
channel. The guard wraps a flow with the adapter watchdog and gives callers a
single, cheap question — "did the radio disappear or leave monitor mode?" — so
a long capture stops with an actionable message instead of waiting out its own
timeout.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
from typing import Iterator, Optional

from app.services.system.adapter_watchdog import AdapterState, AdapterTransition, AdapterWatchdog
from app.services.system.scope import SessionScope, describe_remaining, scope_expired


class CaptureGuard:
    """Track adapter transitions while a capture flow owns the radio."""

    def __init__(
        self,
        app,
        scope: Optional[SessionScope] = None,
        *,
        interval_seconds: Optional[float] = None,
    ) -> None:
        self.app = app
        self.scope = scope
        self._scope_reported = False
        self.interface = str(getattr(app, "interface_name", "") or "")
        adapter = getattr(app, "wifi_adapter", None)
        self._watchdog: Optional[AdapterWatchdog] = None
        self._last: Optional[AdapterTransition] = None
        self._interval = interval_seconds
        if adapter is not None and self.interface and not getattr(app, "dry_run", False):
            self._watchdog = AdapterWatchdog(
                adapter,
                self.interface,
                interval_seconds=interval_seconds or 5.0,
                on_change=self._on_change,
            )

    def _on_change(self, transition: AdapterTransition) -> None:
        self._last = transition
        logger = getattr(self.app, "logger", None)
        if logger is not None:
            logger.warning(
                "Adapter %s changed during capture: %s (mode %s)",
                transition.state.interface,
                transition.kind,
                transition.state.mode,
            )

    def start(self) -> None:
        if self._watchdog is not None:
            self._watchdog.start()

    def stop(self) -> None:
        if self._watchdog is not None:
            self._watchdog.stop()

    @property
    def last(self) -> Optional[AdapterTransition]:
        return self._last

    def lost(self) -> bool:
        """True once the interface disappeared or left monitor mode."""
        return self._last is not None and self._last.kind in {"lost", "mode_changed"}

    def expired(self, now: Optional[datetime] = None) -> bool:
        """True once the recorded authorized-test window has elapsed."""
        if self.scope is None:
            return False
        current = now if now is not None else datetime.now().astimezone()
        return scope_expired(self.scope, current)

    def deadline_note(self) -> str:
        """Human-readable remaining time, empty when no scope was recorded."""
        if self.scope is None:
            return ""
        return describe_remaining(self.scope)

    def failure_reason(self) -> str:
        """Human-readable reason for the stopped capture (empty when healthy)."""
        transition = self._last
        if transition is None or transition.kind not in {"lost", "mode_changed"}:
            return ""
        if transition.kind == "lost":
            return f"{transition.state.interface} disappeared (adapter unplugged or renamed)"
        return (
            f"{transition.state.interface} left monitor mode (now {transition.state.mode or 'unknown'})"
        )

    def record(self, module: str, target: str, status: str, detail: str = "") -> None:
        """Append an assessment outcome to the session report data."""
        logger = getattr(self.app, "logger", None)
        recorder = getattr(logger, "record_result", None)
        if callable(recorder):
            recorder(module, target, status, detail)


@contextmanager
def capture_guard(app, *, interval_seconds: Optional[float] = None) -> Iterator[CaptureGuard]:
    """Run a capture flow under the adapter guard and always stop the watcher."""
    guard = CaptureGuard(app, interval_seconds=interval_seconds)
    guard.start()
    try:
        yield guard
    finally:
        guard.stop()


def note_state(state: AdapterState) -> str:
    """Format a one-line adapter state summary for status tables."""
    mode = state.mode or "unknown"
    presence = "present" if state.present else "absent"
    return f"{state.interface}: {mode}, {presence}"


def report_scope_expired(app, guard: CaptureGuard) -> bool:
    """Print one actionable message when the scope deadline has passed."""
    if not guard.expired() or guard._scope_reported:
        return False
    guard._scope_reported = True
    deadline = guard.deadline_note()
    app.console.print(
        "[bold red]Authorized capture window expired"
        + (f" ({deadline})" if deadline else "")
        + ". Stop the capture and re-authorize the session before continuing.[/]"
    )
    return True


def report_interruption(app, guard: CaptureGuard) -> bool:
    """Print the interruption message once; True when the capture must stop."""
    reason = guard.failure_reason()
    if not reason:
        return False
    app.console.print(f"[bold red]Capture stopped: {reason}. Re-enable monitor mode and retry.[/]")
    return True


__all__ = [
    "CaptureGuard",
    "capture_guard",
    "note_state",
    "report_interruption",
    "report_scope_expired",
]
