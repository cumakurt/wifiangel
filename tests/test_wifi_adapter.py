import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from adapters.system_tools import (
    WiFiAdapterManager,
    managed_name_from_monitor,
    parse_iwconfig_monitor_interface,
    parse_iwconfig_wireless_interfaces,
)
from adapters.system_tools.wifi import (
    parse_iw_dev_info_interface_type,
    parse_iw_dev_monitor_interface,
)


class FakeRunner:
    def __init__(self, outputs=None, missing=None):
        self.outputs = list(outputs or [])
        self.missing = set(missing or [])
        self.calls = []

    def check_output(self, command, **kwargs):
        self.calls.append(("check_output", tuple(command)))
        if self.outputs:
            return self.outputs.pop(0)
        return ""

    def run(self, command, **kwargs):
        self.calls.append(("run", tuple(command)))

        class Result:
            returncode = 0
            stdout = ""
            stderr = ""

            @property
            def ok(self):
                return True

        return Result()

    def which(self, command):
        return None if command in self.missing else f"/usr/bin/{command}"


class WiFiAdapterParsingTests(unittest.TestCase):
    def test_parse_wireless_interfaces(self):
        output = (
            "wlan0     IEEE 802.11  ESSID:off/any\n"
            "lo        no wireless extensions.\n"
            "wlan1mon  IEEE 802.11  Mode:Monitor\n"
        )

        self.assertEqual(parse_iwconfig_wireless_interfaces(output), ["wlan0", "wlan1mon"])

    def test_parse_monitor_interface(self):
        output = "wlan0     IEEE 802.11  Mode:Managed\nwlan0mon  IEEE 802.11  Mode:Monitor\n"

        self.assertEqual(parse_iwconfig_monitor_interface(output), "wlan0mon")

    def test_managed_name_only_strips_monitor_suffix(self):
        self.assertEqual(managed_name_from_monitor("wlan0mon"), "wlan0")
        self.assertEqual(managed_name_from_monitor("monarch0"), "monarch0")

    def test_parse_iw_dev_monitor_interface_finds_monitor_blocks(self):
        output = "phy\n\tInterface foo\n\t\ttype monitor\n"
        self.assertEqual(parse_iw_dev_monitor_interface(output), "foo")

    def test_parse_iw_dev_monitor_interface_prefers_first_monitor(self):
        output = "phy#0\n\tInterface wlan0\n\t\ttype managed\n\tInterface wlan0mon\n\t\ttype monitor\n"
        self.assertEqual(parse_iw_dev_monitor_interface(output), "wlan0mon")

    def test_parse_iw_dev_info_interface_type_managed_and_ap(self):
        self.assertEqual(
            parse_iw_dev_info_interface_type("\taddr 00:11:22\n\ttype managed\n"),
            "managed",
        )
        self.assertEqual(parse_iw_dev_info_interface_type("\ttype AP\n"), "ap")

    def test_get_interface_type_from_iw_dev_info(self):
        runner = FakeRunner()
        manager = WiFiAdapterManager(runner)

        class Result:
            returncode = 0
            stdout = "\tInterface wlan0\n\ttype monitor\n"
            stderr = ""

        runner.run = lambda *a, **k: Result()

        self.assertEqual(manager.get_interface_type("wlan0"), "monitor")

    def test_is_monitor_mode_uses_nl80211_type(self):
        runner = FakeRunner()
        manager = WiFiAdapterManager(runner)

        class Result:
            returncode = 0
            stdout = "\ttype monitor\n"
            stderr = ""

        runner.run = lambda *a, **k: Result()
        self.assertTrue(manager.is_monitor_mode("wlan0"))
        self.assertFalse(manager.is_monitor_mode(""))

    def test_is_monitor_mode_falls_back_to_name_suffix(self):
        runner = FakeRunner()
        manager = WiFiAdapterManager(runner)

        class Result:
            returncode = 1
            stdout = ""
            stderr = ""

        runner.run = lambda *a, **k: Result()
        self.assertTrue(manager.is_monitor_mode("wlan0mon"))
        self.assertFalse(manager.is_monitor_mode("wlan0"))


class WiFiAdapterManagerTests(unittest.TestCase):
    def test_refuses_to_change_unverified_or_preexisting_adapter(self):
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as tmp:
            net = Path(tmp)
            manager = WiFiAdapterManager(runner, sys_class_net=net)
            with self.assertRaises(RuntimeError):
                manager.start_monitor_mode("demo")
            (net / "demomon").mkdir()
            with (
                patch.object(manager, "get_interface_type", return_value="managed"),
                self.assertRaises(RuntimeError),
            ):
                manager.start_monitor_mode("demo")
            self.assertFalse(manager.pending_restore)
            self.assertFalse(any("airmon-ng" in args for _, args in runner.calls))

    def test_no_host_service_restart_on_restore_failure(self):
        runner = FakeRunner()
        manager = WiFiAdapterManager(runner)
        manager.pending_restore["demo"] = "demo"
        with self.assertRaises(RuntimeError):
            manager.restore_session()
        self.assertIn("demo", manager.pending_restore)
        self.assertFalse(any("systemctl" in args for _, args in runner.calls))

    def test_restore_verified_and_idempotent(self):
        runner = FakeRunner()
        manager = WiFiAdapterManager(runner)
        manager.pending_restore["demo"] = "original"
        with patch.object(manager, "get_interface_type", side_effect=["monitor", "managed", None]):
            manager.restore_session()
        manager.restore_session()
        self.assertFalse(manager.pending_restore)
        self.assertEqual(len(runner.calls), 1)

    def test_missing_tools(self):
        runner = FakeRunner(missing={"hashcat"})
        manager = WiFiAdapterManager(runner)

        self.assertEqual(manager.missing_tools(["airmon-ng", "hashcat"]), ["hashcat"])

    @patch("adapters.system_tools.wifi.list_wireless_interfaces_sysfs", return_value=["wlan99"])
    def test_list_wireless_interfaces_prefers_sysfs(self, _mock_sysfs):
        runner = FakeRunner()
        manager = WiFiAdapterManager(runner)
        self.assertEqual(manager.list_wireless_interfaces(), ["wlan99"])
        self.assertEqual(runner.calls, [])

    @patch("adapters.system_tools.wifi.list_wireless_interfaces_sysfs", return_value=[])
    def test_list_wireless_interfaces_falls_back_to_iw_dev(self, _mock_sysfs):
        runner = FakeRunner(
            outputs=[
                "lo        no wireless extensions.\n",
                "phy#0\n\tInterface wlan0\n",
            ]
        )
        manager = WiFiAdapterManager(runner)
        self.assertEqual(manager.list_wireless_interfaces(), ["wlan0"])
        check_calls = [c for c in runner.calls if c[0] == "check_output"]
        self.assertEqual(
            check_calls,
            [
                ("check_output", ("iwconfig",)),
                ("check_output", ("iw", "dev")),
            ],
        )


if __name__ == "__main__":
    unittest.main()
