"""CLI entry: environment checks then interactive app."""

from __future__ import annotations

import os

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


def main() -> None:
    console = Console(theme=TUI_THEME, highlight=False)
    check_root(console)
    check_os(console)
    check_required_packages(console)
    warn_optional_missing_tools(console)
    if not confirm_legal_use(console):
        return

    os.umask(0o077)
    ensure_runtime_dirs()
    from .wifi_angel import WiFiAngel

    wifi_angel = WiFiAngel()
    wifi_angel.run()
