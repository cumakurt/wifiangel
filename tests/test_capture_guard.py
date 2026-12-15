"""Offline tests for the capture guard and the session scope wiring."""

from __future__ import annotations

from datetime import datetime
from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.services.attacks.capture_guard import (
    CaptureGuard,
    capture_guard,
    note_state,
    report_interruption,
)
from app.services.system.adapter_watchdog import AdapterState, AdapterTransition
from app.services.system.scope import (
    SessionScope,
    prompt_scope,
    read_scope,
    scope_expired,
    scope_path,
    write_scope,
)


def _app(*, dry_run=False, adapter=None):
    console = Mock()
    console.file = StringIO()
    console.print = lambda *args, **kwargs: console.file.write(
        " ".join(str(arg) for arg in args) + "\n"
    )
    return SimpleNamespace(
        interface_name="wlan0mon",
        dry_run=dry_run,
        wifi_adapter=adapter if adapter is not None else SimpleNamespace(),
        logger=Mock(),
        console=console,
    )


def _transition(kind, mode="managed", present=True):
    return AdapterTransition(
        timestamp=1.0,
        kind=kind,
        state=AdapterState(interface="wlan0mon", mode=mode, present=present),
    )


def test_guard_is_inert_without_an_adapter_or_in_dry_run():
    for app in (_app(dry_run=True), SimpleNamespace(interface_name="", dry_run=False, logger=Mock())):
        guard = CaptureGuard(app)
        assert guard._watchdog is None
        assert guard.lost() is False
        guard.start()
        guard.stop()
        assert guard.failure_reason() == ""


def test_guard_reports_lost_interface_and_mode_change():
    guard = CaptureGuard(_app())
    guard._on_change(_transition("lost", mode=None, present=False))
    assert guard.lost() is True
    assert "disappeared" in guard.failure_reason()

    guard = CaptureGuard(_app())
    guard._on_change(_transition("mode_changed", mode="managed"))
    assert guard.lost() is True
    assert "left monitor mode" in guard.failure_reason()


def test_guard_recovery_is_not_a_failure():
    guard = CaptureGuard(_app())
    guard._on_change(_transition("recovered", mode="monitor"))
    assert guard.lost() is False
    assert guard.failure_reason() == ""


def test_guard_logs_the_transition_once():
    app = _app()
    guard = CaptureGuard(app)
    guard._on_change(_transition("lost", mode=None, present=False))
    app.logger.warning.assert_called_once()


def test_guard_records_results_through_the_logger():
    app = _app()
    guard = CaptureGuard(app)
    guard.record("wep_ptw", "aa:bb:cc:dd:ee:ff", "recovered", "1234 IVs")
    app.logger.record_result.assert_called_once_with(
        "wep_ptw", "aa:bb:cc:dd:ee:ff", "recovered", "1234 IVs"
    )


def test_guard_record_tolerates_a_logger_without_results():
    app = _app()
    app.logger = Mock(spec=["warning"])
    CaptureGuard(app).record("wep_ptw", "aa", "failed")
    app.logger.warning.assert_not_called()


def test_context_manager_always_stops_the_guard():
    app = _app()
    with capture_guard(app) as guard:
        assert isinstance(guard, CaptureGuard)
        raise_inside = True
    assert raise_inside is True


def test_report_interruption_prints_once():
    app = _app()
    guard = CaptureGuard(app)
    assert report_interruption(app, guard) is False
    guard._on_change(_transition("mode_changed", mode="managed"))
    assert report_interruption(app, guard) is True
    assert "Re-enable monitor mode" in app.console.file.getvalue()


def test_note_state_formats_missing_mode():
    assert note_state(AdapterState("wlan0", "monitor", True)) == "wlan0: monitor, present"
    assert note_state(AdapterState("wlan0", None, False)) == "wlan0: unknown, absent"


def _scope(**overrides):
    payload = dict(
        operator="Cuma",
        authorization_note="LAB-42",
        targets=("aa:bb:cc:dd:ee:ff",),
        interface="wlan0mon",
        started=datetime.now().astimezone().isoformat(timespec="seconds"),
        time_limit_minutes=30,
        dry_run=False,
    )
    payload.update(overrides)
    return SessionScope(**payload)


def test_scope_round_trip_is_owner_only(tmp_path):
    path = scope_path(tmp_path)
    scope = _scope()
    write_scope(path, scope)
    assert path.stat().st_mode & 0o777 == 0o600
    assert read_scope(path) == scope
    assert "Cuma" in scope.summary_line()
    assert "30" in scope.summary_line()


def test_scope_rejects_control_characters_and_absurd_lengths():
    with pytest.raises(ValueError):
        _scope(operator="bad\nname")
    with pytest.raises(ValueError):
        _scope(authorization_note="x" * 500)
    with pytest.raises(ValueError):
        _scope(time_limit_minutes=-5)


def test_scope_expiry_uses_the_recorded_limit():
    scope = _scope(started="2026-01-01T10:00:00+00:00", time_limit_minutes=10)
    within = datetime.fromisoformat("2026-01-01T10:05:00+00:00")
    after = datetime.fromisoformat("2026-01-01T10:11:00+00:00")
    assert scope_expired(scope, within) is False
    assert scope_expired(scope, after) is True
    assert _scope(time_limit_minutes=0).remaining_seconds(within) is None


def test_missing_or_corrupt_scope_file_returns_none(tmp_path):
    assert read_scope(tmp_path / "absent.json") is None
    path = tmp_path / "scope.json"
    path.write_text("{not json", encoding="utf-8")
    assert read_scope(path) is None


def test_prompt_scope_declining_writes_nothing(tmp_path, monkeypatch):
    import rich.prompt

    monkeypatch.setattr(rich.prompt.Confirm, "ask", lambda *a, **k: False)
    app = _app()
    app.console.print = Mock()
    assert prompt_scope(app, targets=["aa"], interface="wlan0mon") is None


def test_prompt_scope_records_a_valid_scope(monkeypatch):
    import rich.prompt

    answers = iter(["Cuma", "LAB-42", "15"])
    monkeypatch.setattr(rich.prompt.Confirm, "ask", lambda *a, **k: True)
    monkeypatch.setattr(rich.prompt.Prompt, "ask", lambda *a, **k: next(answers))
    app = _app()
    app.console.print = Mock()
    scope = prompt_scope(app, targets=["aa:bb:cc:dd:ee:ff"], interface="wlan0mon")
    assert scope is not None
    assert scope.operator == "Cuma"
    assert scope.authorization_note == "LAB-42"
    assert scope.time_limit_minutes == 15
    assert scope.targets == ("aa:bb:cc:dd:ee:ff",)


def test_prompt_scope_rejects_a_bad_time_limit(monkeypatch):
    import rich.prompt

    answers = iter(["Cuma", "LAB-42", "soon", "-1", "5"])
    monkeypatch.setattr(rich.prompt.Confirm, "ask", lambda *a, **k: True)
    monkeypatch.setattr(rich.prompt.Prompt, "ask", lambda *a, **k: next(answers))
    app = _app()
    app.console.print = Mock()
    assert prompt_scope(app, targets=[], interface="wlan0mon").time_limit_minutes == 5
    assert app.console.print.call_count == 2
