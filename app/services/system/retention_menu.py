"""Retention preview and cleanup.

Deleting evidence is the most destructive action this project can take, so the
flow is deliberately two-step: a read-only preview that marks protected items,
then an explicit confirmation that names the exact byte total. The service
refuses to delete anything without ``confirmed=True``.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from rich import box
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

from app.services.system.retention import (
    delete_candidates,
    plan_retention,
    summarize,
)
from app.ui import BORDER_STYLE, render_menu_panel
from config import AUTO_HACK_SESSIONS_DIR, HANDSHAKE_DIR, LOGS_ROOT

ROOT_CHOICES = {
    "1": ("Handshake captures", {"handshake": HANDSHAKE_DIR}),
    "2": ("Automated assessment sessions", {"auto_hack": AUTO_HACK_SESSIONS_DIR}),
    "3": ("Session logs", {"logs": LOGS_ROOT}),
    "4": ("All of the above", {
        "handshake": HANDSHAKE_DIR,
        "auto_hack": AUTO_HACK_SESSIONS_DIR,
        "logs": LOGS_ROOT,
    }),
}


def _human_bytes(size: int) -> str:
    value = float(max(0, size))
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GiB"


def _age_days(modified: float) -> str:
    days = (datetime.now().timestamp() - modified) / 86400
    return f"{days:.0f}d" if days >= 1 else "<1d"


def _render_plan(app, candidates, counts) -> None:
    table = Table(
        show_header=True,
        header_style="bold magenta",
        box=box.MINIMAL,
        border_style=BORDER_STYLE,
        title="[bold blue]Retention preview[/]",
    )
    table.add_column("Path", style="white")
    table.add_column("Kind", style="cyan")
    table.add_column("Size", style="yellow", justify="right")
    table.add_column("Age", style="blue", justify="right")
    table.add_column("Decision", style="green")
    for candidate in candidates[:60]:
        table.add_row(
            str(candidate.path),
            candidate.kind,
            _human_bytes(candidate.size),
            _age_days(candidate.modified),
            f"[warning]{candidate.reason}[/]" if candidate.protected else "delete",
        )
    if len(candidates) > 60:
        table.add_row("…", "", "", "", f"{len(candidates) - 60} more")
    app.console.print(table)
    app.console.print(
        f"[meta]Candidates[/] {counts['total']} · "
        f"[success]deletable[/] {counts['deletable']} ({_human_bytes(counts['deletable_bytes'])}) · "
        f"[warning]protected[/] {counts['protected']} ({_human_bytes(counts['protected_bytes'])})"
    )


def run_retention(app) -> None:
    """Preview old sessions and delete them only after explicit confirmation."""
    while True:
        render_menu_panel(
            app.console,
            heading="Retention",
            items=[
                ("1", "Handshake captures"),
                ("2", "Automated assessment sessions"),
                ("3", "Session logs"),
                ("4", "All of the above"),
                ("0", "Back"),
            ],
        )
        choice = Prompt.ask("[heading]Option[/]")
        if choice == "0":
            return
        selection = ROOT_CHOICES.get(choice)
        if selection is None:
            app.console.print("[warning]Choose a listed number.[/]")
            continue
        label, roots = selection
        days = IntPrompt.ask("Delete sessions older than how many days?", default=30)
        if days < 1:
            app.console.print("[warning]Use at least one day.[/]")
            continue
        keep = IntPrompt.ask("Always keep the newest sessions per folder", default=2)
        candidates = plan_retention(roots, older_than_days=days, min_keep=max(0, keep))
        if not candidates:
            app.console.print("[success]Nothing is old enough to remove.[/]")
            continue
        counts = summarize(candidates)
        app.console.print(f"[heading]{label}[/]")
        _render_plan(app, candidates, counts)
        if counts["deletable"] == 0:
            app.console.print(
                "[warning]Every candidate is protected (manifest, hashcat job or newest-N rule).[/]"
            )
            continue
        app.console.print(
            "[warning]Protected items are shown but never deleted. This cannot be undone.[/]"
        )
        if not Confirm.ask(
            f"Delete {counts['deletable']} item(s), {_human_bytes(counts['deletable_bytes'])}?",
            default=False,
        ):
            app.console.print("[meta]Nothing was deleted.[/]")
            continue
        if not Confirm.ask("Confirm again: permanently delete the listed items?", default=False):
            app.console.print("[meta]Nothing was deleted.[/]")
            continue
        result = delete_candidates(
            candidates,
            confirmed=True,
            roots=tuple(Path(root) for root in roots.values()),
        )
        app.console.print(
            f"[success]Removed[/] {len(result.removed)} item(s), "
            f"{_human_bytes(result.freed_bytes)} freed."
        )
        for path, reason in result.failed:
            app.console.print(f"[error]{path}: {reason}[/]")
        app.logger.info(
            "Retention removed %s item(s), freed %s bytes, %s failure(s)",
            len(result.removed),
            result.freed_bytes,
            len(result.failed),
        )
