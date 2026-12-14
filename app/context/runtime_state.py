"""Per-session state. Tests can provide a console and stub dependencies."""

from __future__ import annotations

from dataclasses import dataclass, field
from threading import Lock, Thread
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rich.console import Console

    from adapters.system_tools import CommandRunner, WiFiAdapterManager
    from app.logger import Logger


@dataclass(eq=False, repr=False)
class RuntimeState:
    console: Console
    logger: Logger
    command_runner: CommandRunner
    wifi_adapter: WiFiAdapterManager
    networks: dict = field(default_factory=dict)
    clients: dict = field(default_factory=dict)
    probe_ssids: tuple = ()
    _networks_lock: Lock = field(default_factory=Lock)
    interface_name: str | None = None
    ap_interface: str | None = None
    selected_network: str | None = None
    report_attachments: list[dict[str, str]] = field(default_factory=list)
    scan_thread: Thread | None = None
    scanning: bool = False
    current_menu: str = "main"
    _suppress_live_updates: bool = False
    _current_scan_channel: int = 0
    _lab_nat_pending: bool = False
    _mitm_out_iface: str | None = None
    _recovery_failed: bool = False
    _cleanup_exit_code: int | None = None
