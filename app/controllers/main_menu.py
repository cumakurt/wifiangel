"""Menu controllers extracted from WiFiAngel main class."""

from __future__ import annotations

import subprocess
import threading

from rich.markup import escape
from rich.prompt import Prompt

from app.i18n import current_language, language_label, t
from app.privacy import log_line
from app.services.system.lifecycle_service import stop_scan
from app.ui import render_menu_panel


def _adapter_mode_display(app) -> str:
    """Human-readable nl80211 type for the current adapter (iw dev <iface> info)."""
    raw = app.wifi_adapter.get_interface_type(app.interface_name)
    if raw:
        return raw.replace("_", " ").title()
    return "Unknown"


def render_main(console, interface, mode, scanning=False, *, dry_run=False, scan_band="abg", language=None):
    intro = [
        f"[meta]{t('Adapter', language=language)}[/]  [info]{escape(log_line(interface or 'Unknown'))}[/]",
        f"[meta]{t('Interface mode', language=language)}[/]  [info]{escape(log_line(mode))}[/]",
    ]
    if dry_run:
        intro.append(
            f"[warning]{t('DRY RUN', language=language)}[/] "
            f"[meta]{t('nothing executes; commands are recorded', language=language)}[/]"
        )
    if scanning:
        intro.append(
            f"[success]{t('LIVE', language=language)}[/] "
            f"[meta]{t('Network scan running (press Ctrl+C here to stop the scan)', language=language)}[/]"
        )

    render_menu_panel(
        console,
        heading=t("Main menu", language=language),
        intro_lines=intro,
        items=[
            ("1", t("Start monitor mode", language=language)),
            ("2", t("Start network scan (Ctrl+C stops)", language=language)),
            ("3", t("Select target network", language=language)),
            ("4", t("Attack techniques", language=language)),
            ("5", t("Tools", language=language)),
            ("6", t("Automated assessment workflow", language=language)),
            ("7", t("Switch to managed mode", language=language)),
            ("8", t("Toggle dry-run rehearsal", language=language)),
            ("9", t("Scan band: {band} (abg / abg6)", language=language, band=scan_band)),
            ("l", t("Language: {name}", language=language, name=language_label(language))),
            ("0", t("Exit", language=language)),
        ],
        foot_hint=t("Enter the option number", language=language),
    )


def _journal_size(runner) -> int:
    recorded = getattr(runner, "recorded", None)
    if not callable(recorded):
        return 0
    try:
        return len(recorded())
    except TypeError:
        return 0


def _set_dry_run(app, enabled: bool) -> None:
    app.dry_run = enabled
    setter = getattr(app.command_runner, "set_dry_run", None)
    if callable(setter):
        setter(enabled)


def run_main_menu(app) -> None:
    while True:
        app.current_menu = "main"
        try:
            language = current_language(app)
            render_main(
                app.console,
                app.interface_name,
                _adapter_mode_display(app),
                app.scanning,
                dry_run=getattr(app, "dry_run", False),
                scan_band=getattr(app, "scan_band", "abg"),
                language=language,
            )
            choice = Prompt.ask(
                f"[heading]{t('Option', language=language)}[/]", console=app.console
            ).strip()
            if choice not in set("0123456789l"):
                app.console.print("[warning]Choose an option from 0 to 9.[/]")
                continue
            if choice == "l":
                language = "en" if language == "tr" else "tr"
                app.language = language
                app.console.print(
                    f"[info]{t('Language', language=language)}:[/] [cyan]{language_label(language)}[/]"
                )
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
            elif choice == "8":
                enabled = not getattr(app, "dry_run", False)
                _set_dry_run(app, enabled)
                if enabled:
                    app.console.print(
                        "[warning]DRY RUN enabled.[/] Nothing will execute; "
                        "every command is recorded for review."
                    )
                else:
                    count = _journal_size(app.command_runner)
                    app.console.print(
                        f"[success]Dry-run disabled.[/] Real execution restored; "
                        f"{count} command(s) were recorded."
                    )
            elif choice == "9":
                current = getattr(app, "scan_band", "abg")
                app.scan_band = "abg" if current == "abg6" else "abg6"
                app.console.print(f"[info]Scan band:[/] [cyan]{app.scan_band}[/]")
                if app.scan_band == "abg6":
                    app.console.print(
                        "[meta]abg6 requires an airodump-ng build with 6 GHz support; "
                        "otherwise the scan reports nothing extra.[/]"
                    )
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
