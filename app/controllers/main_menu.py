"""Menu controllers extracted from WiFiAngel main class."""

from __future__ import annotations

import subprocess
import threading
from datetime import datetime
from pathlib import Path

from rich.markup import escape
from rich.prompt import Prompt

from app.i18n import current_language, language_label, t
from app.privacy import log_line
from app.preview import preview_action
from app.session_paths import logs_root as _logs_root, session_dir as _session_log_dir
from app.services.runtime_helpers import ensure_networks_lock, selected_network_record
from app.services.system.lifecycle_service import has_pending_restore, stop_scan
from app.ui import render_menu_panel


def _adapter_mode_display(app) -> str:
    """Human-readable nl80211 type for the current adapter (iw dev <iface> info)."""
    if getattr(app, "dry_run", False):
        return "Preview"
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
            ("r", t("Resume last scan", language=language)),
            ("n", t("Add target note", language=language)),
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
    # Suspend file handlers during a rehearsal within an existing live session.
    from app.logger import Logger

    if isinstance(app.logger, Logger):
        for stream in app.logger._streams:
            stream.disabled = enabled
    app.dry_run = enabled
    setter = getattr(app.command_runner, "set_dry_run", None)
    if callable(setter):
        setter(enabled)


def _persist_scan_snapshot(app) -> Path | None:
    """Write the current scan to this session's log directory; never fatal."""
    from app.services.network.scan_store import (
        default_snapshot_path,
        snapshot_payload,
        write_snapshot,
    )

    log_dir = _session_log_dir(app)
    if log_dir is None:
        return None
    with ensure_networks_lock(app):
        networks = getattr(app, "networks", None)
        payload = snapshot_payload(
            networks if isinstance(networks, dict) else {},
            captured_at=datetime.now(),
            interface=getattr(app, "interface_name", None),
            band=getattr(app, "scan_band", None),
        )
    path = default_snapshot_path(log_dir)
    try:
        write_snapshot(path, payload)
    except OSError as exc:
        app.console.print("[warning]Could not save the scan snapshot. See the session log.[/]")
        app.logger.warning("Scan snapshot write failed: %s", exc)
        return None
    app.last_scan_snapshot = str(path)
    app.console.print(f"[success]Scan snapshot saved[/] [meta]{escape(str(path))}[/]")
    app.logger.info("Scan snapshot saved to %s", path)
    return path


def _newest_snapshot(root: Path) -> Path | None:
    try:
        candidates = [
            path for path in Path(root).glob("*/scan.json") if path.is_file() and not path.is_symlink()
        ]
    except OSError:
        return None
    newest: tuple[int, Path] | None = None
    for path in candidates:
        try:
            modified = path.stat().st_mtime_ns
        except OSError:
            continue
        if newest is None or modified > newest[0]:
            newest = (modified, path)
    return None if newest is None else newest[1]


def _resume_last_scan(app) -> None:
    """Merge the newest saved snapshot into the live network store."""
    from app.services.network.scan_store import (
        merge_networks,
        networks_from_payload,
        read_snapshot,
    )

    path = _newest_snapshot(_logs_root(app))
    if path is None:
        app.console.print("[warning]No saved scan snapshot was found. Run a scan first.[/]")
        return
    payload = read_snapshot(path)
    if payload is None:
        app.console.print("[warning]The saved scan snapshot is missing or unreadable.[/]")
        return
    loaded = networks_from_payload(payload)
    if not loaded:
        app.console.print("[warning]The saved scan snapshot contains no networks.[/]")
        return
    with ensure_networks_lock(app):
        current = getattr(app, "networks", None)
        if not isinstance(current, dict):
            current = {}
            app.networks = current
        merged = merge_networks(current, loaded)
        current.clear()
        current.update(merged)
    app.last_scan_snapshot = str(path)
    app.console.print(
        f"[success]Restored {len(loaded)} networks[/] [meta]from[/] [cyan]{escape(str(path))}[/]"
    )
    app.logger.info("Resumed scan snapshot %s (%d networks)", path, len(loaded))


def _add_target_note(app) -> None:
    """Prompt for a note on the selected target (or an explicit BSSID) and save it."""
    from app.services.system.notes import NoteBook, notes_path, save

    record = selected_network_record(app)
    if record is not None:
        bssid, row = record
        ssid = str(row.get("ssid") or "")
    else:
        bssid = Prompt.ask("[heading]BSSID[/]", default="", console=app.console).strip()
        ssid = ""
        if not bssid:
            app.console.print("[warning]A target BSSID is required for a note.[/]")
            return

    text = Prompt.ask("[heading]Note[/]", console=app.console)
    notebook = getattr(app, "target_notes", None)
    if not isinstance(notebook, NoteBook):
        notebook = NoteBook()
        app.target_notes = notebook
    try:
        note = notebook.add(bssid, ssid, text)
    except ValueError as exc:
        app.console.print(f"[warning]{escape(str(exc))}[/]")
        return

    log_dir = _session_log_dir(app)
    if log_dir is not None:
        try:
            save(notes_path(log_dir), notebook)
            app.logger.info("Target note saved for %s", note.bssid)
        except OSError as exc:
            app.console.print("[warning]The note was kept in memory but could not be saved.[/]")
            app.logger.warning("Target note save failed: %s", exc)
    app.console.print(f"[success]Note recorded[/] [cyan]{escape(note.bssid)}[/] · {escape(note.text)}")


def _restore_managed(app):
    if app.wifi_adapter.get_interface_type(app.interface_name) == "managed":
        app.console.print("[info]Interface is already in managed mode.[/]")
        return
    try:
        app.console.print("[info]Restoring managed mode...[/]")
        app.interface_name = app.wifi_adapter.set_managed_mode(app.interface_name)
        app.console.print(f"[success]Managed mode[/]  [cyan]{app.interface_name}[/]")
        app.logger.info("Main menu: interface set to managed mode on %s", app.interface_name)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        app.console.print("[error]Could not confirm managed mode. See the session log.[/]")
        app.logger.error("Main menu: set_managed_mode failed: %s", exc)


def _toggle_preview(app):
    enabled = not getattr(app, "dry_run", False)
    if getattr(app, "preview_only", False):
        app.console.print("[warning]Restart without dry-run to start a live session.[/]")
        return
    worker = getattr(app, "scan_thread", None)
    if enabled and (app.scanning or (worker and worker.is_alive()) or has_pending_restore(app)):
        app.console.print("[warning]Finish live work and restore session changes before rehearsal.[/]")
        return
    _set_dry_run(app, enabled)
    if enabled:
        app.console.print(
            "[warning]DRY RUN enabled.[/] Nothing will execute; every command is recorded for review."
        )
    else:
        count = _journal_size(app.command_runner)
        app.console.print(
            f"[success]Dry-run disabled.[/] Real execution restored; {count} command(s) were recorded."
        )


def _scan_from_menu(app):
    was_running = app.scanning
    if not stop_scan(app) or was_running:
        return
    if not app.wifi_adapter.is_monitor_mode(app.interface_name):
        app.console.print("[warning]Monitor mode is required for scanning.[/]")
        app.console.print("[info]Enabling monitor mode automatically...[/]")
        if not app.start_monitor_mode():
            app.console.print("[error]Could not enable monitor mode.[/]")
            return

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
    _persist_scan_snapshot(app)
    return


_PREVIEW_LABELS = {
    "1": "Change adapter mode",
    "2": "Network scan",
    "3": "Select target network",
    "4": "Attack techniques",
    "6": "Automated assessment",
    "7": "Restore managed mode",
    "r": "Resume last scan",
    "n": "Add target note",
}


def _dispatch(app, choice, language):
    if choice == "l":
        language = "en" if language == "tr" else "tr"
        app.language = language
        app.console.print(
            f"[info]{t('Language', language=language)}:[/] [cyan]{language_label(language)}[/]"
        )
        return
    if choice not in {"0", "5", "8", "9"} and preview_action(app, _PREVIEW_LABELS.get(choice, choice)):
        return
    if choice == "r":
        _resume_last_scan(app)
        return
    if choice == "n":
        _add_target_note(app)
        return
    _menu_action(app, choice)


def _menu_action(app, choice):
    if choice in {"1", "4", "6", "7"} and not stop_scan(app):
        return
    if choice != "8":
        app.logger.info(f"Main menu selection: {choice}")

    if choice == "0":
        app.logger.info("Program shutting down...")
        app.cleanup_and_exit()
        return
    if choice in {"4", "5"}:
        app.current_menu = "attack" if choice == "4" else "tools"
    actions = {
        "1": lambda: app.start_monitor_mode(),
        "2": lambda: _scan_from_menu(app),
        "3": lambda: app.select_target_network(),
        "4": lambda: app.show_attack_menu(),
        "5": lambda: app.show_tools_menu(),
        "6": lambda: app.auto_hack(),
        "7": lambda: _restore_managed(app),
        "8": lambda: _toggle_preview(app),
        "9": lambda: _toggle_band(app),
    }
    actions[choice]()


def _toggle_band(app):
    current = getattr(app, "scan_band", "abg")
    app.scan_band = "abg" if current == "abg6" else "abg6"
    app.console.print(f"[info]Scan band:[/] [cyan]{app.scan_band}[/]")
    if app.scan_band == "abg6":
        app.console.print(
            "[meta]abg6 requires an airodump-ng build with 6 GHz support; "
            "otherwise the scan reports nothing extra.[/]"
        )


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
            if choice not in set("0123456789lnr"):
                app.console.print("[warning]Choose an option from 0 to 9, l, n, or r.[/]")
                continue
            _dispatch(app, choice, language)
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
