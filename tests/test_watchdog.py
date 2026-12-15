"""Adapter watchdog transitions and scan shutdown, without hardware."""

from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock

from rich.console import Console

from app.services.network.scan_service import (
    _start_adapter_watchdog,
    adapter_change_handler,
)
from app.services.system.adapter_watchdog import (
    AdapterState,
    AdapterTransition,
    AdapterWatchdog,
    read_adapter_state,
)
from app.ui import TUI_THEME


class FakeAdapter:
    def __init__(self, modes):
        self.modes = list(modes)

    def get_interface_type(self, interface):
        return self.modes.pop(0)


class FailingAdapter:
    def get_interface_type(self, interface):
        raise RuntimeError("iw probe failed")


def test_read_adapter_state_reports_absent_and_never_raises():
    absent = read_adapter_state(FakeAdapter([None]), "wlan0mon")
    assert absent == AdapterState(interface="wlan0mon", mode=None, present=False)

    failed = read_adapter_state(FailingAdapter(), "wlan0mon")
    assert failed.present is False


def test_lost_and_recovered_transitions():
    changes = []
    watchdog = AdapterWatchdog(
        FakeAdapter(["monitor", "monitor", None, "monitor"]),
        "wlan0mon",
        on_change=changes.append,
    )
    watchdog.poll_once()
    watchdog.poll_once()
    assert changes == []
    watchdog.poll_once()
    watchdog.poll_once()

    assert [change.kind for change in changes] == ["lost", "recovered"]
    assert all(change.state.interface == "wlan0mon" for change in changes)


def test_mode_changed_when_monitor_mode_is_dropped():
    changes = []
    watchdog = AdapterWatchdog(
        FakeAdapter(["monitor", "managed"]),
        "wlan0mon",
        on_change=changes.append,
    )
    watchdog.poll_once()
    watchdog.poll_once()

    assert [change.kind for change in changes] == ["mode_changed"]


def test_stable_state_emits_no_transition():
    changes = []
    watchdog = AdapterWatchdog(
        FakeAdapter(["monitor", "monitor", "monitor"]),
        "wlan0mon",
        on_change=changes.append,
    )
    for _ in range(3):
        watchdog.poll_once()

    assert changes == []
    assert watchdog.history() == ()


def test_history_is_bounded():
    changes = []
    modes = ["monitor", "managed"] * 30
    watchdog = AdapterWatchdog(FakeAdapter(modes), "wlan0mon", on_change=changes.append)
    for _ in range(30):
        watchdog.poll_once()

    assert len(changes) == 29
    assert len(watchdog.history()) == 20
    assert watchdog.history()[-1].kind == "mode_changed"


def test_stop_is_idempotent_and_joins_the_thread():
    watchdog = AdapterWatchdog(
        SimpleNamespace(get_interface_type=lambda _: "monitor"),
        "wlan0mon",
        interval_seconds=0.05,
    )
    watchdog.start()
    watchdog.stop()
    watchdog.stop()

    assert watchdog._thread is None


def test_poll_once_tolerates_a_failing_probe():
    watchdog = AdapterWatchdog(FailingAdapter(), "wlan0mon")
    state = watchdog.poll_once()
    assert state.present is False


def _scan_app():
    console = Console(file=StringIO(), width=80, height=24, theme=TUI_THEME, highlight=False)
    return SimpleNamespace(
        scanning=True,
        console=console,
        logger=Mock(),
        interface_name="wlan0mon",
        wifi_adapter=SimpleNamespace(get_interface_type=lambda _: "monitor"),
        dry_run=False,
    )


def _transition(kind, mode=None, present=True):
    return AdapterTransition(
        timestamp=0.0,
        kind=kind,
        state=AdapterState(interface="wlan0mon", mode=mode, present=present),
    )


def test_lost_handler_stops_scan_and_warns_once():
    app = _scan_app()
    handler = adapter_change_handler(app)

    handler(_transition("lost", present=False))
    handler(_transition("mode_changed", mode="managed"))

    assert app.scanning is False
    assert app.logger.warning.call_count == 1
    output = app.console.file.getvalue()
    assert "Monitor mode dropped on wlan0mon" in output
    assert "scan stopped" in output


def test_recovered_handler_does_not_stop_the_scan():
    app = _scan_app()
    adapter_change_handler(app)(_transition("recovered", mode="monitor"))

    assert app.scanning is True
    assert app.logger.warning.call_count == 0


def test_watchdog_is_not_started_during_dry_run():
    app = _scan_app()
    app.dry_run = True
    assert _start_adapter_watchdog(app) is None
