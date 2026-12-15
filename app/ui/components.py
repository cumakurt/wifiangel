"""Reusable panels, menus, and tables for the WiFiAngel TUI."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Optional

from rich import box
from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from app.privacy import log_line
from app.defense import defense_for_module
from .theme import BORDER_STYLE

if TYPE_CHECKING:
    from wifi.playbook import AssessmentPlaybook


def render_welcome_banner(console: Console, *, author_line: str, url_line: str) -> None:
    """Startup brand block: minimal, high contrast, no icons."""
    year = datetime.now().year
    title = Text()
    title.append("WiFiAngel", style="brand")
    title.append("   ", style="default")
    title.append("Wireless security workspace", style="brand_sub")

    footer = Text()
    footer.append(f"(c) {year}  ", style="meta")
    footer.append(author_line.strip(), style="menu.dim")
    footer.append("\n", style="default")
    footer.append(url_line.strip(), style="meta")

    body = Group(title, Text(""), footer)
    console.print(
        Panel.fit(
            body,
            border_style=BORDER_STYLE,
            box=box.MINIMAL,
            padding=(1, 2),
        )
    )
    console.print()


def render_menu_panel(
    console: Console,
    *,
    heading: str,
    items: list[tuple[str, str]],
    intro_lines: list[str] | None = None,
    foot_hint: str = "Enter the option number",
) -> None:
    """Menu panel with aligned numeric keys."""
    blocks = [f"[heading]{heading}[/]"]
    if intro_lines:
        blocks.extend(intro_lines)
    blocks.extend(f"  [menu.key]{key:>2}[/]  {label}" for key, label in items)
    compact = len(blocks) + 8 >= console.height
    console.print(
        Panel(
            "\n".join(blocks),
            border_style=BORDER_STYLE,
            box=box.ROUNDED,
            padding=(0 if compact else 1, 1),
            title="[title]WiFiAngel[/]",
            title_align="left",
            subtitle=f"[meta]{foot_hint}[/]" if console.width >= 36 else None,
            subtitle_align="right",
            width=min(console.width, 88),
        )
    )


def literal(value: object) -> Text:
    """Never parse terminal markup or controls in labels from external data."""
    return Text(log_line(value))


def safe(value: object) -> str:
    """Escape an external string for use inside Rich markup.

    SSIDs, ciphers and vendor strings come from the air, so a name like ``[/]``
    or ``[bold]`` must never be interpreted as markup: Rich raises
    ``MarkupError`` for an unbalanced tag, which would abort the module (and,
    from a controller, the whole TUI). Use this for any *value* interpolated
    into a markup string; use :func:`literal` when a ``Text``/cell is accepted.
    """
    return escape(log_line(value))


def create_scan_results_table() -> Table:
    """Live scan table styling."""
    table = Table(
        title="[heading]Networks in range[/]",
        box=box.MINIMAL,
        border_style=BORDER_STYLE,
        header_style="bold bright_white on #1e293b",
        show_lines=False,
        padding=(0, 1),
        expand=False,
    )
    table.add_column("#", style="meta", justify="right", width=3)
    table.add_column("BSSID", style="cyan", overflow="ellipsis", max_width=19)
    table.add_column("SSID", style="highlight", overflow="ellipsis", max_width=28)
    table.add_column("Ch", justify="center", style="default", width=4)
    table.add_column("Security", style="accent", overflow="ellipsis", max_width=18)
    table.add_column("dBm", justify="right", style="warning", width=5)
    table.add_column("Clients", justify="right", style="green", width=7)
    return table


def target_banner(
    console: Console,
    ssid: str,
    bssid: str,
    playbook: Optional[AssessmentPlaybook] = None,
) -> None:
    body = f"[meta]Target[/]  [highlight]{escape(log_line(ssid))}[/]  [meta]({escape(log_line(bssid))})[/]"
    if playbook is not None:
        body += (
            f"\n[meta]AKM[/]  [accent]{playbook.akm_label}[/]"
            f"  [meta]Capture[/]  {playbook.capture_mode}"
            f"\n[meta]Next[/]  {playbook.menu_label}"
        )
    console.print(
        Panel(
            body,
            border_style=BORDER_STYLE,
            box=box.MINIMAL,
            padding=(0, 1),
        )
    )


def render_playbook_panel(console: Console, playbook: AssessmentPlaybook) -> None:
    table = Table(show_header=False, box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Field", style="meta", no_wrap=True)
    table.add_column("Value", style="white")
    table.add_row("AKM", playbook.akm_label)
    table.add_row("Capture", playbook.capture_mode)
    table.add_row("Next module", playbook.menu_label)
    table.add_row("Reason", playbook.reason)
    guide = defense_for_module(playbook.module_id)
    table.add_row("Defender view", f"{guide.log_signature} Detect: {guide.detection} Harden: {guide.hardening}")
    if playbook.skip_deauth:
        table.add_row("Deauth", "skipped (PMF/SAE/enterprise/open, or no associated stations)")
    if playbook.findings:
        table.add_row("Notes", " | ".join(playbook.findings))
    console.print(
        Panel(table, title="[bold]Assessment playbook[/]", border_style=BORDER_STYLE, box=box.MINIMAL)
    )
