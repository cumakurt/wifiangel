"""Tools-related menu controllers."""

from __future__ import annotations

import subprocess

from rich.panel import Panel
from rich.prompt import Prompt

from app.preview import preview_action
from rich.table import Table
from rich.text import Text

from app.i18n import current_language, t
from app.services.system.adapter_roles import resolve_ap_interface
from app.services.system.lifecycle_service import stop_scan
from app.ui import BORDER_STYLE, render_menu_panel

# Keep established numeric shortcuts. Specialized entries live under 17.
GROUPS = (
    (
        "Connection",
        (
            ("1", "Wi-Fi adapter", "wifi_adapter_settings"),
            ("4", "MAC address", "mac_changer"),
            ("9", "Bluetooth & IoT", "bluetooth_iot_scanner"),
            ("10", "Internet speed", "speed_test"),
        ),
    ),
    (
        "Analysis",
        (
            ("2", "Network statistics", "show_network_stats"),
            ("3", "Client history", "client_analysis"),
            ("5", "Signal history", "signal_analyzer"),
            ("6", "Channel usage", "channel_optimizer"),
            ("7", "Security audit", "security_audit"),
        ),
    ),
    (
        "Advanced",
        (
            ("8", "Hidden SSIDs", "hidden_ssid_discovery"),
            ("17", "Technical intelligence", "technical_intelligence"),
            ("18", "Network hopper", "network_hopper"),
            ("20", "Probe SSIDs", "probe_ssid_table"),
            ("22", "Rogue AP detector", "rogue_ap_detector"),
            ("23", "Import external scan", "import_external_evidence"),
            ("24", "Lab toolkit", "lab_toolkit"),
        ),
    ),
    (
        "Reports",
        (
            ("19", "Export HTML", "generate_session_report"),
            ("21", "Session browser", "session_browser"),
        ),
    ),
)
ACTIONS = {key: method for _, group in GROUPS for key, _, method in group}


def render_tools(console, *, language=None):
    grid = Table.grid(expand=True, padding=(0, 1))
    wide = console.width >= 56
    grid.add_column(ratio=1)
    if wide:
        grid.add_column(ratio=1)

    def block(title, items):
        text = Text(t(title, language=language), style="heading")
        for key, label, _ in items:
            text.append(f"\n{key:>2}  ", style="menu.key")
            text.append(t(label, language=language), style="default")
        return text

    blocks = [block(*group) for group in GROUPS]
    if wide:
        grid.add_row(*blocks[:2])
        grid.add_row("", "")
        grid.add_row(*blocks[2:])
    else:
        # Narrow terminals keep the grouping headings, but the first one is
        # implied by the panel opening so the list still fits a 24-row screen.
        for index, (title, items) in enumerate(GROUPS):
            if index:
                grid.add_row(Text(t(title, language=language), style="heading"))
            for number, label, _ in items:
                grid.add_row(
                    Text.assemble(
                        (f"{number:>2}  ", "menu.key"), t(label, language=language)
                    )
                )
    console.print(
        Panel(
            grid,
            title=f"[title]WiFiAngel[/] · {t('Tools', language=language)}",
            title_align="left",
            subtitle=f"0  {t('Main menu', language=language)}",
            subtitle_align="right",
            padding=(0, 1),
            border_style=BORDER_STYLE,
            width=min(88, console.width),
        )
    )


def run_tools_menu(app) -> None:
    while True:
        language = current_language(app)
        render_tools(app.console, language=language)
        choice = Prompt.ask(
            f"[heading]{t('Option', language=language)}[/]", console=app.console
        ).strip()
        if choice == "0":
            app.current_menu = "main"
            return
        if choice not in ACTIONS:
            message = (
                "Tools 11–16 moved to 17."
                if choice in {"11", "12", "13", "14", "15", "16"}
                else "Choose a listed number."
            )
            app.console.print(f"[warning]{message}[/]")
            continue
        if choice != "24" and preview_action(app, ACTIONS[choice]):
            continue
        if choice in {"1", "4", "8", "9", "17", "18"} and not stop_scan(app):
            continue
        try:
            getattr(app, ACTIONS[choice])()
        except (
            OSError,
            ValueError,
            RuntimeError,
            AttributeError,
            subprocess.SubprocessError,
        ) as exc:
            app.logger.error("Tool %s failed: %s", choice, exc)
            app.console.print("[error]Tool unavailable. See the session log for details.[/]")


def run_wifi_adapter_settings(app) -> None:
    while True:
        ap_role = resolve_ap_interface(app)
        ap_note = "same as capture" if ap_role == app.interface_name else ap_role
        render_menu_panel(
            app.console,
            heading="Wi-Fi adapter",
            intro_lines=[
                f"[meta]Capture[/]  [cyan]{app.interface_name}[/]",
                f"[meta]Evil Twin AP[/]  [cyan]{ap_note}[/]",
            ],
            items=[
                ("1", "Switch monitor / managed mode"),
                ("2", "Set channel"),
                ("3", "Adapter information"),
                ("4", "Select capture interface"),
                ("5", "Select AP interface"),
                ("0", "Back"),
            ],
        )

        choice = Prompt.ask("[heading]Option[/]", console=app.console)
        actions = {
            "1": app.change_adapter_mode,
            "2": app.change_channel,
            "3": app.show_adapter_info,
            "4": app.select_capture_interface,
            "5": app.select_ap_interface,
        }
        if choice == "0":
            break
        action = actions.get(choice)
        if action:
            action()
        else:
            app.console.print("[warning]Choose a listed number.[/]")
