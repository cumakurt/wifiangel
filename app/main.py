"""CLI entry: environment checks then interactive app."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from rich.console import Console

from app.safety import confirm_legal_use
from app.ui import TUI_THEME
from config import (
    check_os,
    check_required_packages,
    check_root,
    ensure_runtime_dirs,
    warn_optional_missing_tools,
)

if TYPE_CHECKING:
    from config import Settings


def _record_scope(app) -> None:
    """Ask once for the authorized-test scope and store it with the session."""
    from dataclasses import replace

    from app.services.system.scope import prompt_scope

    try:
        scope = prompt_scope(
            app,
            targets=[app.interface_name or ""],
            interface=app.interface_name or "",
        )
    except (KeyboardInterrupt, EOFError):
        app.console.print("[warning]Scope entry cancelled; continuing without a scope record.[/]")
        return
    if scope is None:
        app.console.print("[meta]No scope record for this session.[/]")
        return
    if getattr(app, "dry_run", False):
        scope = replace(scope, dry_run=True)
    try:
        app.logger.set_scope(scope)
    except (OSError, ValueError) as exc:
        app.console.print(f"[warning]Could not store the scope record: {exc}[/]")
        app.logger.warning("Scope record could not be written: %s", exc)
        return
    app.console.print(f"[success]Scope recorded[/] [meta]{scope.summary_line()}[/]")


def _apply_settings(console) -> "Settings | None":
    """Load settings and validate them before any hardware work starts."""
    from config import ConfigError, load_settings

    try:
        settings = load_settings()
    except ConfigError as exc:
        console.print(f"[bold red]Configuration error:[/] {exc}")
        return None
    if settings.dry_run:
        os.environ.setdefault("WIFIANGEL_DRY_RUN", "1")
    console.print(f"[meta]Settings source:[/] {settings.source}")
    return settings


def main() -> int:
    console = Console(theme=TUI_THEME, highlight=False)
    settings = _apply_settings(console)
    if settings is None:
        # A broken configuration must be distinguishable from success in CI.
        return 2
    check_root(console)
    check_os(console)
    check_required_packages(console)
    warn_optional_missing_tools(console)
    if not confirm_legal_use(console):
        return 1

    os.umask(0o077)
    ensure_runtime_dirs()
    from .wifi_angel import WiFiAngel

    wifi_angel = WiFiAngel(
        logs_root=settings.logs_root,
        command_timeout=settings.command_timeout_seconds,
    )
    wifi_angel.scan_band = settings.scan_band
    wifi_angel.scan_interval_seconds = settings.scan_interval_seconds
    wifi_angel.watchdog_interval_seconds = settings.watchdog_interval_seconds
    if settings.dry_run:
        wifi_angel.dry_run = True
        wifi_angel.command_runner.set_dry_run(True)
    _record_scope(wifi_angel)
    wifi_angel.run()
