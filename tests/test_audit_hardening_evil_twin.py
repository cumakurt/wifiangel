"""Hardware-free regression tests for the Evil Twin / MITM audit hardening."""

from __future__ import annotations

import http.client
import tempfile
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from rich.console import Console

from app.services.attacks import evil_twin_service, mitm_service
from app.services.attacks.evil_twin_lab import (
    build_hostapd_conf,
    coerce_hostapd_channel,
    hostapd_hw_mode,
    valid_hostapd_channel,
)
from app.services.attacks.lab_portal import (
    MAX_BODY_BYTES,
    MAX_STORED_HITS,
    LabCaptivePortal,
    PortalState,
)
from app.services.system.evil_twin_helpers import parse_dnsmasq_query_lines


class _FakeProcess:
    def __init__(self) -> None:
        self.terminated = False

    def poll(self):
        return 0 if self.terminated else None

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.terminated = True

    def wait(self, timeout=None):
        return 0


class _FakeAdapter:
    def __init__(
        self,
        *,
        managed: bool,
        monitor_name: str = "wlan0mon",
        managed_name: str = "wlan0",
    ) -> None:
        self.monitor_name = monitor_name
        self.managed_name = managed_name
        self.pending_restore: dict[str, str] = {}
        self.interface_type = "monitor" if managed else "managed"
        self.restored_from: list[str] = []
        self.started_from: list[str] = []

    def is_monitor_mode(self, interface):
        return self.interface_type == "monitor"

    def find_monitor_interface(self):
        return self.monitor_name if self.interface_type == "monitor" else None

    def set_managed_mode(self, interface, *, restart_network_manager=True):
        self.pending_restore.pop(interface, None)
        self.interface_type = "managed"
        self.restored_from.append(interface)
        return self.managed_name

    def start_monitor_mode(self, interface):
        self.started_from.append(interface)
        self.interface_type = "monitor"
        return self.monitor_name

    def get_interface_type(self, interface):
        return self.interface_type


def _make_app(tmp_path: Path, adapter: _FakeAdapter, *, uplink: str | None = None) -> SimpleNamespace:
    console = Console(file=StringIO(), width=120, highlight=False)
    return SimpleNamespace(
        console=console,
        logger=SimpleNamespace(
            log_dir=tmp_path,
            log_evil_twin=lambda *_a, **_k: None,
            error=lambda *_a, **_k: None,
            warning=lambda *_a, **_k: None,
        ),
        interface_name="wlan0mon" if adapter.interface_type == "monitor" else "wlan0",
        ap_interface=None,
        wifi_adapter=adapter,
        command_runner=SimpleNamespace(
            run=lambda *_a, **_k: SimpleNamespace(
                ok=True, returncode=0, stdout="0\n", stderr=""
            ),
            popen=lambda *_a, **_k: _FakeProcess(),
        ),
        _ensure_wireless_iface_exists=lambda name: name,
        _default_ipv4_uplink_interface=lambda **_k: uplink,
        _evil_twin_nonwifi_internet_uplink_ok=lambda _uplink: (bool(uplink), "ok" if uplink else "no_uplink"),
        _evil_twin_parse_dnsmasq_query_lines=parse_dnsmasq_query_lines,
        _lab_nat_pending=False,
        _recovery_failed=False,
        current_menu="attack",
        cleanup_evil_twin=lambda settings, log_dir=None: evil_twin_service.cleanup_evil_twin(
            _make_cleanup_app(tmp_path, adapter), settings, log_dir
        ),
    )


def _make_cleanup_app(tmp_path: Path, adapter: _FakeAdapter) -> SimpleNamespace:
    console = Console(file=StringIO(), width=120, highlight=False)
    return SimpleNamespace(
        console=console,
        logger=SimpleNamespace(
            log_evil_twin=lambda *_a, **_k: None,
            error=lambda *_a, **_k: None,
        ),
        wifi_adapter=adapter,
        command_runner=SimpleNamespace(
            run=lambda *_a, **_k: SimpleNamespace(
                ok=True, returncode=0, stdout="0\n", stderr=""
            )
        ),
        _lab_nat_pending=False,
        _recovery_failed=False,
    )


def _prompt_sequence(values):
    iterator = iter(values)

    def ask(*_args, **_kwargs):
        return next(iterator)

    return ask


class TestEvilTwinRadioRestore:
    """P1-1: the radio must return to its original mode on every early exit."""

    @pytest.mark.parametrize("abort", [KeyboardInterrupt, ValueError])
    def test_early_exit_restores_monitor_mode(self, tmp_path, abort):
        adapter = _FakeAdapter(managed=True)
        app = _make_app(tmp_path, adapter)

        def ask(*_args, **_kwargs):
            raise abort("cancelled")

        with patch.object(evil_twin_service.Prompt, "ask", side_effect=ask):
            evil_twin_service.run_evil_twin_attack_impl(app)

        assert adapter.started_from == ["wlan0"]
        assert adapter.interface_type == "monitor"

    def test_invalid_ssid_return_restores_monitor_mode(self, tmp_path):
        adapter = _FakeAdapter(managed=True)
        app = _make_app(tmp_path, adapter)
        # Empty SSID with no detected default fails validation and returns early.
        with patch.object(evil_twin_service.Prompt, "ask", side_effect=_prompt_sequence([""])):
            evil_twin_service.run_evil_twin_attack_impl(app)

        assert adapter.interface_type == "monitor"
        assert adapter.started_from == ["wlan0"]

    def test_managed_interface_needs_no_restore(self, tmp_path):
        adapter = _FakeAdapter(managed=False)
        app = _make_app(tmp_path, adapter)
        with patch.object(evil_twin_service.Prompt, "ask", side_effect=_prompt_sequence([""])):
            evil_twin_service.run_evil_twin_attack_impl(app)

        assert adapter.started_from == []


class TestEvilTwinChannel:
    """P1-2: hostapd band and channel follow the target instead of a 1-11 clamp."""

    def test_24ghz_channel_uses_g_mode(self):
        conf = build_hostapd_conf(ap_iface="wlan0", ssid="Lab", channel=6)
        assert "hw_mode=g" in conf
        assert "channel=6" in conf

    def test_channel_13_is_kept_in_g_mode_without_ht40(self):
        conf = build_hostapd_conf(ap_iface="wlan0", ssid="Lab", channel=13)
        assert "hw_mode=g" in conf
        assert "channel=13" in conf
        assert "ht_capab" not in conf

    def test_5ghz_channel_uses_a_mode(self):
        conf = build_hostapd_conf(ap_iface="wlan0", ssid="Lab", channel=36)
        assert hostapd_hw_mode(36) == "a"
        assert "hw_mode=a" in conf
        assert "channel=36" in conf

    def test_channel_validation_and_fallback(self):
        assert valid_hostapd_channel(13)
        assert valid_hostapd_channel(149)
        assert not valid_hostapd_channel(15)
        assert not valid_hostapd_channel(0)
        assert coerce_hostapd_channel("13") == 13
        assert coerce_hostapd_channel("bogus", fallback=1) == 1
        assert coerce_hostapd_channel(200, fallback=1) == 1


class _RunnerResult:
    def __init__(self, ok: bool = True, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.ok = ok
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _RecordingRunner(_RunnerResult):
    def __init__(self, *, fail_sysctl: bool) -> None:
        super().__init__()
        self.fail_sysctl = fail_sysctl
        self.commands: list[list[str]] = []

    def run(self, command, **_kwargs):
        self.commands.append(list(command))
        if self.fail_sysctl and list(command)[:2] == ["sysctl", "-w"] and "ip_forward=1" in command[-1]:
            return _RunnerResult(ok=False, returncode=1, stderr="permission denied")
        return _RunnerResult()

    def popen(self, *_args, **_kwargs):
        return _FakeProcess()


def _run_attack_to_nat(tmp_path, adapter, runner, uplink):
    app = _make_app(tmp_path, adapter, uplink=uplink)
    app.command_runner = runner
    prompts = _prompt_sequence(["LabNet", "6", "n", "n", "n"])
    applied: list[dict] = []
    sleep_calls = {"count": 0}

    def fake_sleep(_seconds):
        sleep_calls["count"] += 1
        # Break out of the endless status loop once setup has completed.
        if sleep_calls["count"] >= 4:
            raise KeyboardInterrupt

    with (
        patch.object(evil_twin_service.Prompt, "ask", side_effect=prompts),
        patch.object(evil_twin_service.time, "sleep", side_effect=fake_sleep),
        patch.object(
            evil_twin_service.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=0, stdout=b"", stderr=b""),
        ),
        patch.object(
            evil_twin_service,
            "apply_evil_twin_nat",
            side_effect=lambda **kwargs: applied.append(kwargs),
        ),
    ):
        evil_twin_service.run_evil_twin_attack_impl(app)
    return app, applied


class TestNatSuccess:
    """P2-6: NAT success is reported only after every prerequisite succeeds."""

    def test_sysctl_failure_aborts_before_nat_and_reports_error(self, tmp_path):
        adapter = _FakeAdapter(managed=False)
        runner = _RecordingRunner(fail_sysctl=True)
        app, applied = _run_attack_to_nat(tmp_path, adapter, runner, uplink="lo")

        output = app.console.file.getvalue()
        assert applied == []
        assert "Internet sharing on" not in output
        assert "IPv4 forwarding" in output

    def test_success_is_reported_after_nat_when_sysctl_ok(self, tmp_path):
        adapter = _FakeAdapter(managed=False)
        runner = _RecordingRunner(fail_sysctl=False)
        app, applied = _run_attack_to_nat(tmp_path, adapter, runner, uplink="lo")

        output = app.console.file.getvalue()
        assert applied and applied[0]["wan_iface"] == "lo"
        assert "Internet sharing on" in output


class TestMitmHostRange:
    """P2-7: host lists follow the interface netmask, not first-three-octets."""

    def test_slash_25_range(self):
        hosts = mitm_service.hosts_in_subnet("192.168.1.10", "255.255.255.128")
        assert len(hosts) == 125
        assert "192.168.1.10" not in hosts
        assert hosts[0] == "192.168.1.1"
        assert hosts[-1] == "192.168.1.126"

    def test_slash_23_range(self):
        hosts = mitm_service.hosts_in_subnet("10.0.1.10", "255.255.254.0")
        assert len(hosts) == 509
        assert "10.0.1.10" not in hosts
        assert "10.0.0.1" in hosts
        assert "10.0.1.254" in hosts
        assert "10.0.2.1" not in hosts

    def test_oversized_range_is_rejected(self):
        with pytest.raises(ValueError, match="scan limit"):
            mitm_service.hosts_in_subnet("10.0.0.10", "255.255.0.0")

    def test_invalid_netmask_is_rejected(self):
        with pytest.raises(ValueError):
            mitm_service.hosts_in_subnet("10.0.0.10", "not-a-mask")


class TestLabPortalBounds:
    """P2-5: body size, stored hits and concurrency are bounded."""

    def test_oversized_body_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            portal = LabCaptivePortal("127.0.0.1", Path(tmp) / "portal.jsonl", port=0)
            portal.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", portal.bound_port, timeout=3)
                conn.request(
                    "POST",
                    "/upload",
                    body=b"x" * (MAX_BODY_BYTES + 64),
                    headers={"Content-Length": str(MAX_BODY_BYTES + 64)},
                )
                response = conn.getresponse()
                assert response.status == 413
                response.read()
                conn.close()
            finally:
                portal.stop()

    def test_hits_are_capped_but_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = PortalState(Path(tmp) / "portal.jsonl")
            for index in range(MAX_STORED_HITS + 25):
                state.record("192.168.1.2", "GET", f"/{index}", "agent")
            assert len(state.hits) == MAX_STORED_HITS
            assert state.hit_count == MAX_STORED_HITS + 25


class TestEvilTwinLogCursor:
    """P1-3: dnsmasq log reads are incremental."""

    def test_only_new_lines_are_parsed(self, tmp_path):
        log_path = tmp_path / "dnsmasq.log"
        log_path.write_text("", encoding="utf-8")
        app = SimpleNamespace(_evil_twin_parse_dnsmasq_query_lines=parse_dnsmasq_query_lines)
        state = {"offset": 0, "rows": []}

        log_path.write_text(
            'Jan 1 dnsmasq[1]: query[A] a.example from 192.168.1.2\n',
            encoding="utf-8",
        )
        evil_twin_service._read_new_dns_rows(app, log_path, state)
        assert [row[2] for row in state["rows"]] == ["a.example"]

        with log_path.open("a", encoding="utf-8") as handle:
            handle.write('Jan 1 dnsmasq[1]: query[A] b.example from 192.168.1.3\n')
        evil_twin_service._read_new_dns_rows(app, log_path, state)

        assert [row[2] for row in state["rows"]] == ["a.example", "b.example"]
        assert state["offset"] == log_path.stat().st_size
