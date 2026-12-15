"""WPS PIN runner tests: refusals, caps, lockout handling and secret safety."""

from __future__ import annotations

import io
from types import SimpleNamespace
from unittest.mock import patch

from rich.console import Console

from app.services.attacks import wps_flow
from app.services.attacks.wps_flow import (
    attempt_plan,
    is_lockout,
    reaver_pin_command,
    run_wps_pin_runner,
    should_stop,
)

BSSID = "aa:bb:cc:dd:ee:ff"


class _Logger:
    def __init__(self):
        self.messages: list[str] = []
        self.results: list[dict[str, str]] = []

    def _record(self, msg, *args, **kwargs):
        self.messages.append(str(msg))

    info = _record
    warning = _record
    error = _record
    debug = _record

    def record_result(self, module, target, status, detail=""):
        self.results.append(
            {"module": module, "target": target, "status": status, "detail": detail}
        )


class _FakeProcess:
    def __init__(self, lines):
        self.stdout = io.StringIO("".join(line + "\n" for line in lines))
        self.terminated = False

    def poll(self):
        return 0

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0


class _Runner:
    def __init__(self, *, which="/usr/bin/reaver", lock_ok=True, lines=None):
        self.which_result = which
        self.lock_ok = lock_ok
        self.lines = lines or []
        self.which_calls: list[str] = []
        self.popen_calls: list[tuple] = []
        self.channel_calls: list[tuple] = []
        self.processes: list[_FakeProcess] = []

    def which(self, name):
        self.which_calls.append(name)
        return self.which_result

    def set_wireless_channel(self, interface, channel):
        self.channel_calls.append((interface, channel))
        return SimpleNamespace(ok=self.lock_ok, dry_run=False)

    def popen(self, command, **kwargs):
        self.popen_calls.append(tuple(command))
        process = _FakeProcess(self.lines)
        self.processes.append(process)
        return process


class _Adapter:
    def __init__(self, monitor=True):
        self.monitor = monitor

    def is_monitor_mode(self, interface):
        return self.monitor


def _app(*, runner=None, adapter=None, wps=True, network_extra=None):
    network = {
        "ssid": "Lab",
        "wps": wps,
        "channel": 6,
        "cipher": "WPA2",
        "clients": {"00:11:22:33:44:55"},
    }
    if network_extra:
        network.update(network_extra)
    return SimpleNamespace(
        console=Console(file=io.StringIO(), width=160),
        logger=_Logger(),
        interface_name="wlan0mon",
        selected_network=BSSID,
        networks={BSSID: network},
        current_menu="attack",
        command_runner=runner or _Runner(),
        wifi_adapter=adapter or _Adapter(),
    )


class TestPureHelpers:
    def test_attempt_plan_respects_cap(self):
        assert attempt_plan(["1", "2", "3"], 2) == ("1", "2")
        assert attempt_plan(["1"], 0) == ()
        assert attempt_plan([], 20) == ()

    def test_should_stop_uses_caps(self):
        assert should_stop(0, 0, None) is False
        assert should_stop(0, wps_flow.WPS_MAX_ATTEMPTS, None) is True
        assert should_stop(wps_flow.WPS_MAX_SECONDS, 0, None) is True
        assert should_stop(0, 0, {"locked": True}) is True

    def test_is_lockout(self):
        assert is_lockout("Detected AP rate limiting, waiting 60 seconds") is True
        assert is_lockout("WPS PIN: '12345678'") is False

    def test_reaver_pin_command_is_exact(self):
        assert reaver_pin_command("wlan0mon", BSSID, "12345678", timeout_seconds=30) == [
            "reaver",
            "-i",
            "wlan0mon",
            "-b",
            BSSID,
            "-p",
            "12345678",
            "-T",
            "30",
            "-vv",
        ]


class TestRefusals:
    def test_refuses_without_monitor_mode(self):
        runner = _Runner()
        app = _app(runner=runner, adapter=_Adapter(monitor=False))
        run_wps_pin_runner(app)
        assert runner.popen_calls == []
        assert "not in monitor mode" in app.console.file.getvalue()

    def test_refuses_without_reaver(self):
        runner = _Runner(which=None)
        app = _app(runner=runner)
        run_wps_pin_runner(app)
        assert runner.popen_calls == []
        assert "reaver is not installed" in app.console.file.getvalue()

    def test_refuses_without_wps(self):
        runner = _Runner()
        app = _app(runner=runner, wps=False)
        run_wps_pin_runner(app)
        assert runner.popen_calls == []
        assert "does not have WPS enabled" in app.console.file.getvalue()

    def test_channel_lock_failure_aborts_before_reaver(self):
        runner = _Runner(lock_ok=False)
        app = _app(runner=runner)
        with patch.object(wps_flow.Confirm, "ask", return_value=True) as confirm:
            run_wps_pin_runner(app)
        assert runner.channel_calls == [("wlan0mon", 6)]
        assert runner.popen_calls == []
        confirm.assert_not_called()
        assert "WPS PIN run aborted" in app.console.file.getvalue()

    def test_declining_confirmation_skips_reaver(self):
        runner = _Runner()
        app = _app(runner=runner)
        with patch.object(wps_flow.Confirm, "ask", return_value=False):
            run_wps_pin_runner(app)
        assert runner.popen_calls == []


class TestRun:
    def test_lockout_stops_after_first_detection(self):
        runner = _Runner(lines=["Detected AP rate limiting, waiting 60 seconds", "WPS PSK: 'secret'"])
        app = _app(runner=runner)
        with (
            patch.object(wps_flow.Confirm, "ask", return_value=True),
            patch.object(wps_flow, "terminate_process") as terminate,
        ):
            run_wps_pin_runner(app)
        assert len(runner.popen_calls) == 1
        terminate.assert_called_once()
        assert app.logger.results[0]["status"] == "locked"
        output = app.console.file.getvalue()
        assert "rate limiting detected" in output
        assert "60 seconds" in output

    def test_psk_is_reported_but_never_logged(self):
        runner = _Runner(lines=["WPS PIN: '12345678'", "WPS PSK: 'secretpass'"])
        app = _app(runner=runner)
        with (
            patch.object(wps_flow.Confirm, "ask", return_value=True),
            patch.object(wps_flow, "terminate_process") as terminate,
        ):
            run_wps_pin_runner(app)

        output = app.console.file.getvalue()
        assert "secretpass" in output
        assert "secretpass" not in " ".join(app.logger.messages)
        result = app.logger.results[0]
        assert result == {
            "module": "wps_pin",
            "target": BSSID,
            "status": "recovered",
            "detail": "WPS PIN accepted; PSK recovered (value not logged)",
        }
        assert "secretpass" not in result["detail"]
        terminate.assert_called_once()

    def test_child_is_reaped_and_result_recorded_on_failure(self):
        runner = _Runner(lines=["nothing useful here"])
        app = _app(runner=runner)
        with (
            patch.object(wps_flow.Confirm, "ask", return_value=True),
            patch.object(wps_flow, "terminate_process") as terminate,
        ):
            run_wps_pin_runner(app)
        assert len(runner.popen_calls) >= 1
        assert terminate.call_count == len(runner.popen_calls)
        assert app.logger.results[0]["status"] == "failed"
        assert app.current_menu == "attack"
