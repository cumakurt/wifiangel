"""Wireless adapter system operations."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Callable, Iterable, List, Optional

from .runner import CommandRunner


def list_wireless_interfaces_sysfs(sys_class_net: Optional[Path] = None) -> List[str]:
    """Find Wi-Fi interfaces via /sys (no wireless-tools required)."""
    net = sys_class_net or Path("/sys/class/net")
    if not net.is_dir():
        return []
    names: List[str] = []
    for entry in net.iterdir():
        try:
            if entry.is_dir() and (entry / "wireless").is_dir():
                names.append(entry.name)
        except OSError:
            continue
    return sorted(names)


def parse_iw_dev_interfaces(output: str) -> List[str]:
    """Parse `iw dev` output for interface names."""
    names: List[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Interface "):
            parts = stripped.split()
            if len(parts) >= 2:
                names.append(parts[1])
    return names


def parse_iw_dev_monitor_interface(output: str) -> Optional[str]:
    """Return the first `iw dev` interface block that has ``type monitor``."""
    current: Optional[str] = None
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Interface "):
            parts = stripped.split()
            current = parts[1] if len(parts) >= 2 else None
        elif stripped.startswith("type monitor") and current:
            return current
    return None


def parse_iw_dev_info_interface_type(output: str) -> Optional[str]:
    """Parse ``iw dev <iface> info`` stdout; return lowercase type (managed, monitor, ap, ...)."""
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("type "):
            return stripped[5:].strip().lower()
    return None


def parse_iwconfig_wireless_interfaces(output: str) -> List[str]:
    interfaces = []
    for line in output.splitlines():
        if "IEEE 802.11" in line:
            parts = line.split()
            if parts:
                interfaces.append(parts[0])
    return interfaces


def parse_iwconfig_monitor_interface(output: str) -> Optional[str]:
    for line in output.splitlines():
        if "Mode:Monitor" in line:
            parts = line.split()
            if parts:
                return parts[0]
    return None


def managed_name_from_monitor(interface: str) -> str:
    if interface.endswith("mon"):
        return interface[:-3]
    return interface


class WiFiAdapterManager:
    def __init__(
        self,
        runner: CommandRunner,
        sleep: Callable[[float], None] = time.sleep,
        sys_class_net: Optional[Path] = None,
    ):
        self.runner = runner
        self.sleep = sleep
        self.pending_restore: dict[str, str] = {}
        self._sys_class_net = sys_class_net or Path("/sys/class/net")
        self._probe_timeout = 5.0

    def list_wireless_interfaces(self) -> List[str]:
        names = list_wireless_interfaces_sysfs(self._sys_class_net)
        if names:
            return names

        try:
            output = self.runner.check_output(["iwconfig"], stderr=subprocess.STDOUT, timeout=self._probe_timeout)
            names = parse_iwconfig_wireless_interfaces(output)
            if names:
                return names
        except (FileNotFoundError, subprocess.CalledProcessError, OSError, subprocess.TimeoutExpired):
            pass

        try:
            output = self.runner.check_output(["iw", "dev"], stderr=subprocess.DEVNULL, timeout=self._probe_timeout)
            names = parse_iw_dev_interfaces(output)
            if names:
                return sorted(set(names))
        except (FileNotFoundError, subprocess.CalledProcessError, OSError, subprocess.TimeoutExpired):
            pass

        return []

    def find_monitor_interface(self) -> Optional[str]:
        try:
            output = self.runner.check_output(["iw", "dev"], stderr=subprocess.DEVNULL, timeout=self._probe_timeout)
            name = parse_iw_dev_monitor_interface(output)
            if name:
                return name
        except (FileNotFoundError, subprocess.CalledProcessError, OSError, subprocess.TimeoutExpired):
            pass
        try:
            output = self.runner.check_output(["iwconfig"], stderr=subprocess.STDOUT, timeout=self._probe_timeout)
            return parse_iwconfig_monitor_interface(output)
        except (FileNotFoundError, subprocess.CalledProcessError, OSError, subprocess.TimeoutExpired):
            return None

    def get_interface_type(self, interface: str) -> Optional[str]:
        """Return nl80211 interface type from ``iw dev <iface> info``, or None if unavailable."""
        if not interface:
            return None
        result = self.runner.run(
            ["iw", "dev", interface, "info"],
            timeout=5,
            capture_output=True,
        )
        if result.returncode != 0:
            return None
        return parse_iw_dev_info_interface_type(result.stdout)

    def is_monitor_mode(self, interface: Optional[str]) -> bool:
        """True when the interface is in monitor mode (nl80211 type, then name suffix)."""
        if not interface:
            return False
        iface_type = self.get_interface_type(interface)
        if iface_type:
            return iface_type == "monitor"
        return str(interface).endswith("mon")

    def start_monitor_mode(self, interface: str) -> str:
        # Do not stop host-wide services or touch an existing monitor.
        current = self.get_interface_type(interface)
        if current == "monitor":
            return interface
        if current != "managed" or (self._sys_class_net / f"{interface}mon").exists():
            raise RuntimeError("Cannot safely identify the original adapter state")
        self.pending_restore[interface] = interface
        try:
            changed = self._change_mode(interface)
        except (OSError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt):
            if (self._sys_class_net / f"{interface}mon").is_dir():
                self.pending_restore[f"{interface}mon"] = self.pending_restore.pop(interface)
            elif self.get_interface_type(interface) == "managed":
                self.pending_restore.pop(interface, None)
            raise
        self.pending_restore.pop(interface, None)
        self.pending_restore[changed] = interface
        return changed

    def _change_mode(self, interface: str) -> str:
        self.runner.run(["airmon-ng", "start", interface], stdout=subprocess.PIPE, timeout=15, check=True)

        net_base = self._sys_class_net
        mon_suffixed = f"{interface}mon"

        # airmon-ng often renames to wlan0mon while iwconfig/iw may still report wlan0 briefly;
        # prefer the *mon netdev if it appears, and poll — avoids Scapy ENODEV on stale names.
        for _ in range(12):
            self.sleep(0.2)
            if (net_base / mon_suffixed).is_dir():
                return mon_suffixed
        if self.is_monitor_mode(interface) and (net_base / interface).is_dir():
            return interface

        raise RuntimeError(f"Could not enable monitor mode on {interface}")

    def set_managed_mode(self, interface: str, *, restart_network_manager: bool = True) -> str:
        original = self.pending_restore.get(interface, managed_name_from_monitor(interface))
        state = self.get_interface_type(interface)
        if state is None and self.get_interface_type(original) != "managed":
            raise RuntimeError("Unable to establish adapter state")
        if state not in (None, "managed", "monitor"):
            raise RuntimeError("Unexpected adapter state. No change made.")
        if state == "monitor":
            result = self.runner.run(["airmon-ng", "stop", interface], capture_output=True, timeout=15)
            if not result.ok and self.get_interface_type(original) != "managed":
                raise RuntimeError(f"Could not restore {original}")
        if self.get_interface_type(original) != "managed" or (
            interface != original and self.get_interface_type(interface) == "monitor"
        ):
            raise RuntimeError(f"Managed mode not verified on {original}")
        self.pending_restore.pop(interface, None)
        return original

    def restore_session(self) -> None:
        errors = []
        for name in list(self.pending_restore):
            try:
                self.set_managed_mode(name)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))
        if errors:
            raise RuntimeError(", ".join(errors))

    def set_link_down(self, interface: str) -> None:
        self.runner.run(
            ["ip", "link", "set", interface, "down"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=self._probe_timeout,
        )

    def set_link_up(self, interface: str) -> None:
        self.runner.run(
            ["ip", "link", "set", interface, "up"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=self._probe_timeout,
        )

    def missing_tools(self, tools: Iterable[str]) -> List[str]:
        return [tool for tool in tools if self.runner.which(tool) is None]
