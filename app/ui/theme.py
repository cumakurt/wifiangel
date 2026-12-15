"""Rich theme and style tokens for the terminal UI."""

from __future__ import annotations

from os import getenv
from types import SimpleNamespace

from rich.theme import Theme

def _resolve_theme() -> str:
    """Resolve the palette from the layered settings (env > file > dark)."""
    try:
        from config.settings import load_settings

        theme = load_settings().theme
    except Exception:  # A broken config file must not break the palette.
        theme = getenv("WIFIANGEL_THEME", "dark").strip().lower()
    return "light" if theme.strip().lower() == "light" else "dark"


# Rich Table/Panel border_style uses Style.parse(), which does not resolve Theme
# aliases like markup [border] does. Keep this equal to the "border" theme entry.
LIGHT = _resolve_theme() == "light"
BORDER_STYLE = "blue" if LIGHT else "cyan"
_KEY = "bold blue" if LIGHT else "bold bright_cyan"

TUI_THEME = Theme(
    {
        "brand": _KEY,
        "brand_sub": BORDER_STYLE,
        "title": "bold default",
        "heading": _KEY,
        "menu.key": _KEY,
        "menu.text": "default",
        "menu.dim": "default",
        "accent": "bright_magenta",
        "success": "bold green",
        "warning": "bold dark_orange3" if LIGHT else "bold yellow",
        "error": "bold red",
        "info": BORDER_STYLE,
        "border": BORDER_STYLE,
        "meta": "default",
        "highlight": "bold default",
    }
)

M = SimpleNamespace(
    ok="[success]OK[/]",
    warn="[warning]WARN[/]",
    err="[error]FAIL[/]",
    info="[info]NOTE[/]",
)
