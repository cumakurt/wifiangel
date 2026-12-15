"""Read-only rehearsal entry point. No live adapter or filesystem logger."""

import logging

from adapters.system_tools import CommandRunner
from app.context.runtime_state import RuntimeState


class Preview(RuntimeState):
    preview_only = True

    def show_tools_menu(self):
        from app.controllers.tools_menu import run_tools_menu

        run_tools_menu(self)

    def lab_toolkit(self):
        from app.controllers.lab_toolkit import run_lab_toolkit

        run_lab_toolkit(self)

    def cleanup_and_exit(self, exit_code=0):
        raise SystemExit(exit_code)


def run_preview(console, settings):
    from app.controllers.main_menu import run_main_menu

    logger = logging.Logger("WiFiAngel.preview")
    logger.addHandler(logging.NullHandler())
    runner = CommandRunner(dry_run=True, logger=logger)
    app = Preview(console, logger, runner, None, dry_run=True, scan_band=settings.scan_band)
    app.logs_root = settings.logs_root
    try:
        run_main_menu(app)
    except SystemExit as exc:
        return exc.code
    return 0


def preview_action(app, description: str) -> bool:
    """Show the intended action and stop before entering a mutating service."""
    if not getattr(app, "dry_run", False):
        return False
    app.console.print(f"[warning]DRY RUN[/] · {description} · preview only")
    return True
