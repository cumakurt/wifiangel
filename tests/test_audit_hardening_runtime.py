"""Regression cases for the fourth audit (no hardware, no live processes)."""

from __future__ import annotations

import subprocess
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.services.attacks import capture_verification
from app.services.attacks.deauth_service import run_deauth_all_clients
from app.services.network import scan_service
from app.services.network.targeting_service import run_select_target_network
from app.services.system.recovery_service import reconcile_previous_session
from wifi.playbook import MODULE_ENTERPRISE, recommend_assessment
from tests.test_regressions import demo

BSSID = "AA:BB:CC:DD:EE:FF"
CLIENT = "11:22:33:44:55:66"

_HEADER_AP = (
    "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, "
    "Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key"
)
_HEADER_STA = "Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs"


def _csv(ap_rows: list[str], sta_rows: list[str]) -> str:
    return "\n".join([_HEADER_AP, *ap_rows, "", _HEADER_STA, *sta_rows, ""])


class _FakeProc:
    def __init__(self, app):
        self._app = app

    def poll(self):
        return None if self._app.scanning else 0

    def terminate(self):
        pass

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


def _scan_app(tmp_path, versions):
    app = SimpleNamespace(
        networks={},
        probe_ssids={},
        scanning=True,
        logger=Mock(),
        command_runner=Mock(),
        interface_name="wlan0mon",
    )
    calls = {"sleep": 0, "csv": None}

    def start_process(_app, argv):
        calls["csv"] = Path(argv[argv.index("-w") + 1]).with_name(
            Path(argv[argv.index("-w") + 1]).name + "-01.csv"
        )
        return _FakeProc(app)

    def fake_sleep(_seconds):
        index = calls["sleep"]
        calls["sleep"] += 1
        if index < len(versions):
            calls["csv"].write_text(versions[index], encoding="utf-8")
        else:
            app.scanning = False

    return app, start_process, fake_sleep


def test_departed_clients_leave_the_scan_snapshot(tmp_path):
    associated = _csv(
        [f"{BSSID}, 2025-01-01 10:00:00, 2025-01-01 10:00:01, 6, 54, WPA2, CCMP, PSK, -50, 10, 5, 0.0.0.0, 4, Test,"],
        [f"{CLIENT}, 2025-01-01 10:00:00, 2025-01-01 10:00:01, -40, 5, {BSSID}, Test"],
    )
    empty_stations = _csv(
        [f"{BSSID}, 2025-01-01 10:00:00, 2025-01-01 10:00:02, 6, 54, WPA2, CCMP, PSK, -50, 20, 9, 0.0.0.0, 4, Test,"],
        [],
    )
    app, start_process, fake_sleep = _scan_app(tmp_path, [associated, empty_stations])

    with (
        patch.object(scan_service, "TMP_DIR", tmp_path),
        patch.object(scan_service, "_start_scan_process", side_effect=start_process),
        patch.object(scan_service.time, "sleep", side_effect=fake_sleep),
    ):
        scan_service.run_airodump_scan_loop(app)

    record = app.networks[BSSID.lower()]
    assert record["clients"] == set()
    assert record["data_packets"] == 9


def _interrupt_round_pause(seconds):
    """Let per-client pacing run, then stop the attack at the round pause."""
    if seconds > 0.5:
        raise KeyboardInterrupt


def _deauth_app():
    app = demo()
    app.interface_name = "wlan0mon"
    app.command_runner = Mock()
    app.command_runner.set_wireless_channel.return_value = SimpleNamespace(ok=True)
    app.command_runner.run.return_value = SimpleNamespace(ok=True)
    return app


def test_deauth_locks_target_channel_and_reports_failures():
    app = _deauth_app()
    app.command_runner.run.return_value = SimpleNamespace(ok=False)
    with patch(
        "app.services.attacks.deauth_service.time.sleep",
        side_effect=_interrupt_round_pause,
    ):
        run_deauth_all_clients(app)

    app.command_runner.set_wireless_channel.assert_called_once_with("wlan0mon", 1)
    output = app.console.file.getvalue()
    assert "transmissions failed" in output
    assert "clients deauthenticated" not in output
    assert "clients targeted" not in output


def test_deauth_reports_success_only_when_tool_succeeded():
    app = _deauth_app()
    with patch(
        "app.services.attacks.deauth_service.time.sleep",
        side_effect=_interrupt_round_pause,
    ):
        run_deauth_all_clients(app)
    output = app.console.file.getvalue()
    assert "clients targeted" in output
    assert "transmissions failed" not in output


def test_deauth_without_channel_does_not_run_aireplay():
    app = _deauth_app()
    app.networks["example"]["channel"] = 0
    run_deauth_all_clients(app)
    app.command_runner.run.assert_not_called()
    assert "Target channel is unknown" in app.console.file.getvalue()


def test_pmkid_verification_requires_the_target_access_point(tmp_path):
    logger = Mock()
    other = tmp_path / "other.22000"
    other.write_text(
        "WPA*01*aabbccddeeff00112233445566778899*001122334455*66778899aabb*54657374***\n",
        encoding="utf-8",
    )
    assert capture_verification.verify_pmkid(other, BSSID, logger) is False

    target = tmp_path / "target.22000"
    target.write_text(
        "WPA*01*aabbccddeeff00112233445566778899*aabbccddeeff*66778899aabb*54657374***\n",
        encoding="utf-8",
    )
    assert capture_verification.verify_pmkid(target, BSSID.lower(), logger) is True

    empty = tmp_path / "empty.22000"
    empty.write_text("", encoding="utf-8")
    assert capture_verification.verify_pmkid(empty, BSSID, logger) is False


def test_pmkid_record_with_colon_separator_is_normalized(tmp_path):
    logger = Mock()
    path = tmp_path / "capture.22000"
    # hcxdumptool does not emit another AP in this record; only field position matters.
    path.write_text(
        f"WPA*01*aabbccddeeff00112233445566778899*{BSSID.replace(':', '')}*66778899aabb*54657374***\n",
        encoding="utf-8",
    )
    assert capture_verification.verify_pmkid(path, BSSID, logger) is True


def test_zero_pyrit_handshake_is_not_a_verification(tmp_path):
    logger = Mock()
    cap = tmp_path / "capture.cap"
    cap.write_bytes(b"cap")
    results = [
        subprocess.CompletedProcess(args=["aircrack-ng"], returncode=0, stdout="", stderr=""),
        subprocess.CompletedProcess(args=["pyrit"], returncode=0, stdout="0 handshake(s) found", stderr=""),
        FileNotFoundError("cowpatty"),
    ]

    def fake_run(*_args, **_kwargs):
        outcome = results.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    with patch.object(capture_verification.subprocess, "run", side_effect=fake_run):
        assert capture_verification.verify_handshake(cap, BSSID, logger) is False


def test_target_table_shows_the_next_module_id():
    app = demo(width=200)
    app.networks["example"]["cipher"] = "WPA2/CCMP/PSK"
    with patch("rich.prompt.Prompt.ask", return_value="0"):
        run_select_target_network(app)
    output = app.console.file.getvalue()
    assert "handshake_capture" in output
    assert "Next" in output


def test_enterprise_playbook_points_at_the_eap_lab_menu():
    playbook = recommend_assessment({"cipher": "WPA2/CCMP/MGT", "clients": set()})
    assert playbook.module_id == MODULE_ENTERPRISE
    assert "Attack 10" in playbook.menu_label


def test_startup_recovery_clears_only_us_scoped_chains_and_reports_problems():
    console = SimpleNamespace(file=StringIO())
    console.print = lambda *args, **kwargs: console.file.write(" ".join(str(a) for a in args) + "\n")
    app = SimpleNamespace(
        logger=Mock(),
        console=console,
        interface_name="wlan0",
        wifi_adapter=SimpleNamespace(find_monitor_interface=lambda: "wlan0mon"),
    )
    removed = []

    def evil_twin():
        removed.append("evil_twin")

    def mitm():
        raise RuntimeError("iptables busy")

    problems = reconcile_previous_session(app, remove_evil_twin=evil_twin, remove_mitm=mitm)
    assert removed == ["evil_twin"]
    assert problems == ["MITM firewall"]
    output = console.file.getvalue()
    assert "wlan0mon" in output
    assert "MITM firewall" in output


def test_startup_recovery_ignores_adapter_probe_failures():
    app = SimpleNamespace(
        logger=Mock(),
        console=SimpleNamespace(print=Mock(), file=StringIO()),
        interface_name="wlan0",
        wifi_adapter=SimpleNamespace(find_monitor_interface=Mock(side_effect=OSError("no iw"))),
    )
    assert reconcile_previous_session(app, remove_evil_twin=Mock(), remove_mitm=Mock()) == []
    app.logger.warning.assert_called_once()


def test_attack_modules_require_monitor_mode():
    from app.controllers.attack_menu import _ensure_monitor_mode

    app = demo()
    app.interface_name = "wlan0"
    app.wifi_adapter = SimpleNamespace(is_monitor_mode=lambda _name: False)
    started = []
    app.start_monitor_mode = lambda: started.append(True) or True

    assert _ensure_monitor_mode(app, "4") is True  # dictionary reads files
    assert started == []
    assert _ensure_monitor_mode(app, "5") is True
    assert started == [True]
    assert "Monitor mode is required" in app.console.file.getvalue()

    app.start_monitor_mode = lambda: False
    assert _ensure_monitor_mode(app, "2") is False


def test_hopper_dwells_on_the_adaptive_channel_plan():
    from app.services.network.targeting_service import _target_channels

    app = demo()
    app.networks["example"].update({"channel": 6, "clients": {"a", "b", "c"}, "signal": -40})
    channels = dict(_target_channels(app))
    assert channels[6] >= 250
    assert all(dwell > 0 for dwell in channels.values())
    ordered = [channel for channel, _ in _target_channels(app)]
    assert ordered[0] == 6


class _JobRunner:
    """Minimal CommandRunner stand-in for the hashcat job runner."""

    def __init__(self, *, returncode=0, show_output="", has_hashcat=True):
        self.returncode = returncode
        self.show_output = show_output
        self.has_hashcat = has_hashcat
        self.started = []
        self.process = SimpleNamespace(poll=Mock(return_value=returncode), wait=Mock(return_value=returncode))

    def which(self, name):
        return "/usr/bin/hashcat" if self.has_hashcat and name == "hashcat" else None

    def popen(self, command, **_kwargs):
        self.started.append(list(command))
        return self.process

    def run(self, command, **_kwargs):
        if list(command)[:2] == ["hashcat", "--show"]:
            return SimpleNamespace(ok=True, returncode=0, stdout=self.show_output, stderr="")
        return SimpleNamespace(ok=True, returncode=0, stdout="", stderr="")


def test_hashcat_job_runner_executes_and_records_result(tmp_path):
    from attacks.hashcat_jobs import HashcatJobStore
    from app.services.tools.technical_service import run_hashcat_job

    app = demo()
    app.logger = Mock()
    app.command_runner = _JobRunner(show_output="aabbccddeeff:112233445566:labpass1\n")
    hash_file = tmp_path / "hash.22000"
    hash_file.write_text("WPA*01*00*aabbccddeeff*112233445566*4c6162***\n", encoding="utf-8")
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("labpass1\n", encoding="utf-8")
    store = HashcatJobStore(tmp_path / "jobs.json")
    job = store.create_job(hash_file=hash_file, wordlist=wordlist, mode=22000)

    run_hashcat_job(app, store, job)

    assert app.command_runner.started and app.command_runner.started[0][0] == "hashcat"
    assert store.list_jobs()[0].status == "complete"
    assert "labpass1" in app.console.file.getvalue()


def test_hashcat_restore_job_uses_the_restore_argv(tmp_path):
    from attacks.hashcat_jobs import HashcatJobStore
    from app.services.tools.technical_service import run_hashcat_job

    app = demo()
    app.logger = Mock()
    app.command_runner = _JobRunner(returncode=1)
    hash_file = tmp_path / "hash.22000"
    hash_file.write_text("hash", encoding="utf-8")
    store = HashcatJobStore(tmp_path / "jobs.json")
    job = store.create_job(hash_file=hash_file, wordlist=tmp_path / "words.txt", mode=22000)

    run_hashcat_job(app, store, job, restore=True)

    assert app.command_runner.started[0][-1] == "--restore"
    assert store.list_jobs()[0].status == "failed"


def test_hashcat_job_runner_requires_hashcat(tmp_path):
    from attacks.hashcat_jobs import HashcatJobStore
    from app.services.tools.technical_service import run_hashcat_job

    app = demo()
    app.logger = Mock()
    app.command_runner = _JobRunner(has_hashcat=False)
    store = HashcatJobStore(tmp_path / "jobs.json")
    job = SimpleNamespace(job_id="x", hash_file="hash", mode=22000, command=lambda: ["hashcat"])

    run_hashcat_job(app, store, job)
    assert "not installed" in app.console.file.getvalue()
    assert app.command_runner.started == []


def test_adapter_info_includes_radio_state():
    from app.services.tools.adapter_service import run_show_adapter_info

    app = demo()
    app.interface_name = "wlan0"

    def run(command, **_kwargs):
        if command[0] == "rfkill":
            return SimpleNamespace(ok=True, returncode=0, stdout="0: phy0: Wireless LAN\n\tSoft blocked: no", stderr="")
        return SimpleNamespace(ok=True, returncode=0, stdout="global\ncountry 00: DFS-UNSET", stderr="")

    app.command_runner = SimpleNamespace(
        check_output=lambda *a, **k: "wlan0  IEEE 802.11  Mode:Monitor",
        run=run,
    )
    run_show_adapter_info(app)
    output = app.console.file.getvalue()
    assert "Radio state" in output
    assert "Soft blocked" in output
    assert "country 00" in output


def test_hashcat_show_output_parser_keeps_passwords_with_colons():
    from attacks.parsers import parse_hashcat_show_passwords

    rows = parse_hashcat_show_passwords(
        "WPA*01*aa*aabbccddeeff*112233445566*4c6162***:lab:pass1\n"
        "WPA*02*bb*aabbccddeeff*112233445566*4c6162***:short\n"
    )
    assert rows == [("WPA*01*aa*aabbccddeeff*112233445566*4c6162***", "lab:pass1")]


def test_hashcat_runner_ignores_potfile_entries_for_other_hashes(tmp_path):
    from attacks.hashcat_jobs import HashcatJobStore
    from app.services.tools.technical_service import run_hashcat_job

    app = demo()
    app.logger = Mock()
    hash_file = tmp_path / "hash.22000"
    hash_file.write_text("WPA*01*aa*aabbccddeeff*112233445566*4c6162***\n", encoding="utf-8")
    app.command_runner = _JobRunner(
        show_output=(
            "WPA*01*bb*001122334455*66778899aabb*4f74686572***:otherpass\n"
            "WPA*01*aa*aabbccddeeff*112233445566*4c6162***:targetpass\n"
        )
    )
    store = HashcatJobStore(tmp_path / "jobs.json")
    job = store.create_job(hash_file=hash_file, wordlist=tmp_path / "words.txt", mode=22000)

    run_hashcat_job(app, store, job)
    output = app.console.file.getvalue()
    assert "targetpass" in output and "otherpass" not in output
