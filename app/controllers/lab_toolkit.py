"""Lab toolkit: diagnostics, evidence, comparison and maintenance utilities.

Kept as one submenu so the main Tools panel stays short and every utility has a
single, predictable home. Each entry imports its service lazily: a broken or
not-yet-installed optional component degrades to one clear message instead of
breaking the whole menu.
"""

from __future__ import annotations

from typing import Callable

from rich.prompt import Prompt

from app.preview import preview_action

from app.ui import render_menu_panel

# (key, label, loader) where the loader returns the callable to invoke.
_ENTRIES: tuple[tuple[str, str, Callable[[], Callable]], ...] = (
    ("1", "Environment doctor", lambda: _load("app.services.system.doctor_service", "run_doctor")),
    ("2", "Compare two exports", lambda: _load("app.services.tools.compare_service", "compare_sessions")),
    ("3", "Export evidence bundle", lambda: _load("app.services.system.bundle_service", "run_export_bundle")),
    ("4", "Merge capture hashes", lambda: _load("app.services.tools.compare_service", "run_hash_merge")),
    ("5", "WPS PIN runner", lambda: _load("app.services.attacks.wps_flow", "run_wps_pin_runner")),
    ("6", "Retention preview", lambda: _load("app.services.system.retention_menu", "run_retention")),
    ("7", "Radio role planner", lambda: _load("app.services.system.radio_roles_service", "run_radio_roles")),
    ("8", "User commands", lambda: _load("app.services.system.user_commands_menu", "run_user_commands")),
    ("9", "Scheduled checks", lambda: _load("app.services.system.schedule_service", "run_schedule")),
)


def _load(module_name: str, attribute: str) -> Callable:
    """Import one service lazily; a missing dependency is an operator message."""
    from importlib import import_module

    module = import_module(module_name)
    return getattr(module, attribute)


def toolkit_entries() -> tuple[tuple[str, str], ...]:
    """Public view used by tests and the menu."""
    return tuple((key, label) for key, label, _ in _ENTRIES)


def render_toolkit(console) -> None:
    render_menu_panel(
        console,
        heading="Lab toolkit",
        intro_lines=[
            "[meta]Read-only diagnostics, evidence handoff and maintenance.[/]",
            "[meta]Nothing here changes a target unless the entry says so.[/]",
        ],
        items=[(key, label) for key, label in toolkit_entries()] + [("0", "Back")],
    )


def run_lab_toolkit(app) -> None:
    """Show the toolkit and dispatch the selected utility."""
    actions = {key: loader for key, _label, loader in _ENTRIES}
    while True:
        render_toolkit(app.console)
        choice = Prompt.ask("[heading]Option[/]", console=app.console).strip()
        if choice == "0":
            return
        loader = actions.get(choice)
        if loader is None:
            app.console.print("[warning]Choose a listed number.[/]")
            continue
        if choice not in {"1", "2", "6", "8"} and preview_action(app, dict(toolkit_entries())[choice]):
            continue
        try:
            action = loader()
        except (ImportError, AttributeError) as exc:
            app.console.print(f"[error]This utility is unavailable: {exc}[/]")
            app.logger.error("Lab toolkit entry %s unavailable: %s", choice, exc)
            continue
        try:
            action(app)
        except (OSError, RuntimeError, ValueError) as exc:
            app.console.print(f"[error]Utility failed: {exc}[/]")
            app.logger.error("Lab toolkit entry %s failed: %s", choice, exc)
