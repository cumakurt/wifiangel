"""Offline tests for the WEP PTW and WPA3/SAE modules."""

from __future__ import annotations

from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from rich.console import Console

from app.ui import TUI_THEME
from app.services.attacks import sae_flow, wep_flow
from app.services.attacks.sae_flow import (
    build_sae_downgrade_hostapd_conf,
    sae_hash_matches_target,
)
from app.services.attacks.wep_flow import (
    is_valid_wep_key,
    parse_iv_progress,
    run_wep_attack,
)
from attacks.commands import (
    aircrack_wep_ptw,
    aireplay_arp_replay,
    aireplay_fake_auth,
)
from wifi.playbook import (
    MODULE_HANDSHAKE,
    MODULE_SAE,
    MODULE_WEP,
    recommend_assessment,
)


TARGET_BSSID = "AA:BB:CC:DD:EE:FF"
OTHER_BSSID = "11:22:33:44:55:66"


class _Logger:
    def _record(self, *args, **kwargs):
        pass

    info = _record
    warning = _record
    error = _record
    debug = _record


class _Adapter:
    def __init__(self, monitor: bool = True):
        self.monitor = monitor

    def is_monitor_mode(self, interface):
        return self.monitor


class _Runner:
    def __init__(self):
        self.channels: list[tuple[str, int]] = []
        self.calls: list[tuple[list[str], dict]] = []
        self.aircrack_stdout = ""

    def set_wireless_channel(self, interface, channel):
        self.channels.append((interface, int(channel)))
        return SimpleNamespace(ok=True, dry_run=False)

    def run(self, command, **kwargs):
        self.calls.append((list(command), kwargs))
        if command[0] == "aircrack-ng":
            return SimpleNamespace(ok=True, returncode=0, stdout=self.aircrack_stdout, stderr="")
        return SimpleNamespace(ok=True, returncode=0, stdout="", stderr="")


def _app(*, monitor=True, network=None):
    network = network or {
        "ssid": "LegacyLab",
        "cipher": "WEP",
        "channel": 6,
        "clients": set(),
        "wps": False,
    }
    return SimpleNamespace(
        interface_name="wlan0mon",
        selected_network=TARGET_BSSID,
        networks={TARGET_BSSID: network},
        console=Console(file=StringIO(), width=140, theme=TUI_THEME),
        logger=_Logger(),
        wifi_adapter=_Adapter(monitor),
        command_runner=_Runner(),
        current_menu="attack",
    )


def _output(app) -> str:
    return app.console.file.getvalue()


class WepCommandTests(unittest.TestCase):
    def test_fake_auth_argv(self):
        self.assertEqual(
            aireplay_fake_auth("wlan0mon", bssid="aa:bb:cc:dd:ee:ff"),
            ["aireplay-ng", "-1", "1", "-a", "aa:bb:cc:dd:ee:ff", "wlan0mon"],
        )

    def test_arp_replay_argv_with_and_without_rate(self):
        self.assertEqual(
            aireplay_arp_replay("wlan0mon", bssid="aa"),
            ["aireplay-ng", "-3", "-b", "aa", "wlan0mon"],
        )
        self.assertEqual(
            aireplay_arp_replay("wlan0mon", bssid="aa", count=200),
            ["aireplay-ng", "-3", "-b", "aa", "-x", "200", "wlan0mon"],
        )

    def test_aircrack_wep_ptw_argv(self):
        self.assertEqual(
            aircrack_wep_ptw(Path("cap.cap"), bssid="aa", essid="Net", key_length=13),
            ["aircrack-ng", "-z", "-b", "aa", "-e", "Net", "-n", "13", "cap.cap"],
        )
        self.assertEqual(aircrack_wep_ptw("cap.cap"), ["aircrack-ng", "-z", "cap.cap"])


class PlaybookTests(unittest.TestCase):
    def test_wep_recommends_ptw_module(self):
        playbook = recommend_assessment({"ssid": "Old", "cipher": "WEP", "clients": set(), "wps": False})
        self.assertEqual(playbook.module_id, MODULE_WEP)
        self.assertEqual(playbook.capture_mode, "active")
        self.assertTrue(playbook.skip_psk_capture)
        self.assertFalse(playbook.skip_deauth)
        self.assertIn("PTW", playbook.reason)
        self.assertIn("Attack 11", playbook.menu_label)

    def test_sae_only_recommends_sae_module(self):
        playbook = recommend_assessment(
            {"ssid": "Lab", "cipher": "WPA3/CCMP/SAE", "clients": {"11:22:33:44:55:66"}, "wps": False}
        )
        self.assertEqual(playbook.module_id, MODULE_SAE)
        self.assertEqual(playbook.capture_mode, "passive")
        self.assertTrue(playbook.skip_deauth)
        self.assertFalse(playbook.skip_psk_capture)
        self.assertIn("Attack 13", playbook.menu_label)

    def test_transition_mode_keeps_targeted_handshake(self):
        playbook = recommend_assessment(
            {
                "ssid": "Mixed",
                "cipher": "WPA2/WPA3/CCMP/PSK/SAE",
                "clients": {"11:22:33:44:55:66"},
                "wps": False,
            }
        )
        self.assertEqual(playbook.module_id, MODULE_HANDSHAKE)
        self.assertEqual(playbook.capture_mode, "active")
        self.assertFalse(playbook.skip_deauth)


class WepKeyTests(unittest.TestCase):
    def test_valid_keys(self):
        for key in ("abcde", "abcdefghijklm", "0123456789", "0123456789abcdef0123456789"):
            with self.subTest(key=key):
                self.assertTrue(is_valid_wep_key(key))

    def test_invalid_keys(self):
        for key in ("", "abcd", "abcdef", "abcdefghij", "abcdefghijkl", "zzzzzzzzzz"):
            with self.subTest(key=key):
                self.assertFalse(is_valid_wep_key(key))

    def test_parse_iv_progress_uses_highest_count(self):
        output = "Got 12 IVs\nNow 1,234 IVs; trying PTW"
        self.assertEqual(parse_iv_progress(output), 1234)
        self.assertEqual(parse_iv_progress("no counters yet"), 0)


class WepFlowTests(unittest.TestCase):
    def _run(self, aircrack_stdout: str):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "cap"
            (Path(tmp) / "cap-01.cap").write_bytes(b"data")
            app = _app()
            spawned = []
            terminated = []

            def fake_spawn(_app, command, **kwargs):
                spawned.append(command)
                return SimpleNamespace(poll=lambda: None)

            app.command_runner.aircrack_stdout = aircrack_stdout

            with patch.object(wep_flow, "wep_capture_path", return_value=prefix), patch.object(
                wep_flow, "spawn_process", side_effect=fake_spawn
            ), patch.object(wep_flow, "terminate_process", side_effect=lambda proc: terminated.append(proc)), patch.object(
                wep_flow.time, "sleep", return_value=None
            ), patch.object(wep_flow, "WEP_COLLECT_SECONDS", 0):
                run_wep_attack(app)

            return app, spawned, terminated, app.command_runner.calls

    def test_valid_key_reports_success_and_reaps_airodump(self):
        app, spawned, terminated, calls = self._run("KEY FOUND! [ abcde ]")
        self.assertEqual([command[0] for command in spawned], ["airodump-ng", "aireplay-ng"])
        self.assertEqual(spawned[1][1], "-3")
        self.assertEqual(len(terminated), 2)
        self.assertTrue(any(command[0] == "aireplay-ng" and command[1] == "-1" for command, _ in calls))
        self.assertTrue(any(command[0] == "aircrack-ng" for command, _ in calls))
        for _command, kwargs in calls:
            self.assertIn("timeout", kwargs)
        self.assertIn("WEP key recovered", _output(app))
        self.assertEqual(app.current_menu, "attack")

    def test_invalid_key_never_reports_success(self):
        app, _spawned, terminated, _calls = self._run("KEY FOUND! [ abcdefghij ]")
        self.assertEqual(len(terminated), 2)
        self.assertNotIn("WEP key recovered", _output(app))
        self.assertIn("No valid WEP key", _output(app))

    def test_refuses_without_monitor_mode(self):
        app = _app(monitor=False)
        with patch.object(wep_flow, "spawn_process") as spawn:
            run_wep_attack(app)
        spawn.assert_not_called()
        self.assertIn("not in monitor mode", _output(app))


class SaeHashTests(unittest.TestCase):
    def test_rejects_hash_for_another_ap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.22000"
            path.write_text(
                f"WPA*01*{'0' * 32}*{OTHER_BSSID.replace(':', '')}*112233445566*4c6162***\n",
                encoding="utf-8",
            )
            self.assertFalse(sae_hash_matches_target(path, TARGET_BSSID))
            path.write_text(
                f"WPA*01*{'0' * 32}*{TARGET_BSSID.replace(':', '')}*112233445566*4c6162***\n",
                encoding="utf-8",
            )
            self.assertTrue(sae_hash_matches_target(path, TARGET_BSSID))


class SaeDowngradeConfigTests(unittest.TestCase):
    def test_config_is_psk_only_without_pmf(self):
        conf = build_sae_downgrade_hostapd_conf(
            ap_iface="wlan1",
            ssid="MixedLab",
            channel=6,
            passphrase="labpass123",
        )
        self.assertIn("ssid=MixedLab", conf)
        self.assertIn("channel=6", conf)
        self.assertIn("wpa=2", conf)
        self.assertIn("wpa_key_mgmt=WPA-PSK", conf)
        self.assertIn("rsn_pairwise=CCMP", conf)
        self.assertIn("ieee80211w=0", conf)
        self.assertIn("wpa_passphrase=labpass123", conf)
        self.assertNotIn("SAE", conf)
        self.assertNotIn("WPA-EAP", conf)

    def test_rejects_invalid_inputs(self):
        cases = [
            {"ap_iface": "wlan1", "ssid": "", "channel": 6, "passphrase": "labpass123"},
            {"ap_iface": "wlan1", "ssid": "x" * 33, "channel": 6, "passphrase": "labpass123"},
            {"ap_iface": "wlan1", "ssid": "Lab", "channel": 6, "passphrase": "short"},
            {"ap_iface": "wlan1", "ssid": "Lab", "channel": 6, "passphrase": "x" * 64},
            {"ap_iface": "wlan1", "ssid": "Lab", "channel": 0, "passphrase": "labpass123"},
            {"ap_iface": "wlan1", "ssid": "Lab", "channel": 15, "passphrase": "labpass123"},
            {"ap_iface": "wlan1", "ssid": "Lab", "channel": 300, "passphrase": "labpass123"},
        ]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    build_sae_downgrade_hostapd_conf(**case)

    def test_accepts_5ghz_channel(self):
        conf = build_sae_downgrade_hostapd_conf(
            ap_iface="wlan1", ssid="Lab", channel=36, passphrase="labpass123"
        )
        self.assertIn("channel=36", conf)
        self.assertIn("hw_mode=a", conf)


if __name__ == "__main__":
    unittest.main()
