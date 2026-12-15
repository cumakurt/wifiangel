"""Per-session state. Tests can provide a console and stub dependencies."""

from __future__ import annotations

import os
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
    last_scan_snapshot: str | None = None
    target_notes: object | None = None
    _networks_lock: Lock = field(default_factory=Lock)
    interface_name: str | None = None
    ap_interface: str | None = None
    selected_network: str | None = None
    report_attachments: list[dict[str, str]] = field(default_factory=list)
    rogue_findings: tuple = ()
    scan_thread: Thread | None = None
    scanning: bool = False
    dry_run: bool = False
    scan_band: str = "abg"
    scan_interval_seconds: float = 1.05
    watchdog_interval_seconds: float = 5.0
    current_menu: str = "main"
    _suppress_live_updates: bool = False
    _current_scan_channel: int = 0
    _lab_nat_pending: bool = False
    _mitm_out_iface: str | None = None
    _recovery_failed: bool = False
    _cleanup_exit_code: int | None = None

    def __post_init__(self) -> None:
        # The launcher reaches the TUI through app.offline, which cannot import
        # the interactive app yet; the environment variable carries the mode.
        if os.environ.get("WIFIANGEL_DRY_RUN") == "1" and not self.dry_run:
            self.dry_run = True
            setter = getattr(self.command_runner, "set_dry_run", None)
            if callable(setter):
                setter(True)
