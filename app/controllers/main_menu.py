"""Menu controllers extracted from WiFiAngel main class."""

from __future__ import annotations

import subprocess
import threading

from rich.markup import escape
from rich.prompt import Prompt

from app.privacy import log_line
from app.services.system.lifecycle_service import stop_scan
from app.ui import render_menu_panel


def _adapter_mode_display(app) -> str:
    """Human-readable nl80211 type for the current adapter (iw dev <iface> info)."""
    raw = app.wifi_adapter.get_interface_type(app.interface_name)
    if raw:
        return raw.replace("_", " ").title()
    return "Unknown"


def render_main(console, interface, mode, scanning=False):
    intro = [
        f"[meta]Adapter[/]  [info]{escape(log_line(interface or 'Unknown'))}[/]",
        f"[meta]Interface mode[/]  [info]{escape(log_line(mode))}[/]",
    ]
    if scanning:
        intro.append(
            "[success]LIVE[/] [meta]Network scan running (press Ctrl+C here to stop the scan)[/]"
        )

    render_menu_panel(
        console,
        heading="Main menu",
        intro_lines=intro,
        items=[
            ("1", "Start monitor mode"),
            ("2", "Start network scan (Ctrl+C stops)"),
            ("3", "Select target network"),
            ("4", "Attack techniques"),
            ("5", "Tools"),
            ("6", "Automated assessment workflow"),
            ("7", "Switch to managed mode"),
            ("0", "Exit"),
        ],
    )


def run_main_menu(app) -> None:
    while True:
        app.current_menu = "main"
        try:
            render_main(app.console, app.interface_name, _adapter_mode_display(app), app.scanning)
            choice = Prompt.ask("[heading]Option[/]", console=app.console).strip()
            if choice not in set("01234567"):
                app.console.print("[warning]Choose an option from 0 to 7.[/]")
                continue
            if choice in {"1", "4", "6", "7"} and not stop_scan(app):
                continue
            app.logger.info(f"Main menu selection: {choice}")

            if choice == "1":
                if not app.start_monitor_mode():
                    continue
            elif choice == "2":
                was_running = app.scanning
                if not stop_scan(app) or was_running:
                    continue
                if not app.wifi_adapter.is_monitor_mode(app.interface_name):
                    app.console.print("[warning]Monitor mode is required for scanning.[/]")
                    app.console.print("[info]Enabling monitor mode automatically...[/]")
                    if not app.start_monitor_mode():
                        app.console.print("[error]Could not enable monitor mode.[/]")
                        continue

                app.scanning = True
                app.scan_thread = threading.Thread(target=app.scan_networks, daemon=True)
                app.scan_thread.start()
                # The scan owns the console while its live table refreshes. Wait here
                # instead of prompting with Prompt.ask, so drawing and input never
                # interleave on the same terminal.
                app.console.print("[info]Scan running. Press Ctrl+C to stop and return to the menu.[/]")
                try:
                    while app.scan_thread.is_alive():
                        app.scan_thread.join(timeout=0.5)
                except KeyboardInterrupt:
                    app.console.print("\n[bold yellow]Stopping network scan...[/]")
                    stop_scan(app)
                continue
            elif choice == "3":
                app.select_target_network()
            elif choice == "4":
                app.current_menu = "attack"
                app.show_attack_menu()
            elif choice == "5":
                app.current_menu = "tools"
                app.show_tools_menu()
            elif choice == "6":
                app.auto_hack()
            elif choice == "7":
                if app.wifi_adapter.get_interface_type(app.interface_name) == "managed":
                    app.console.print("[info]Interface is already in managed mode.[/]")
                    continue
                try:
                    app.console.print("[info]Restoring managed mode...[/]")
                    app.interface_name = app.wifi_adapter.set_managed_mode(app.interface_name)
                    app.console.print(f"[success]Managed mode[/]  [cyan]{app.interface_name}[/]")
                    app.logger.info("Main menu: interface set to managed mode on %s", app.interface_name)
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    app.console.print("[error]Could not confirm managed mode. See the session log.[/]")
                    app.logger.error("Main menu: set_managed_mode failed: %s", exc)
            elif choice == "0":
                app.logger.info("Program shutting down...")
                app.cleanup_and_exit()

        except EOFError:
            app.cleanup_and_exit()
        except KeyboardInterrupt:
            if app.scanning:
                stop_scan(app)
                continue
            if app.current_menu == "main":
                app.logger.info("Program shutting down...")
                app.cleanup_and_exit()
            else:
                app.logger.info("Returning to main menu")
                app.console.print("\n[bold yellow]Returning to main menu...[/]")
                app.current_menu = "main"
                continue
