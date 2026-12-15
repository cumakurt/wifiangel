"""Operator-defined command runner from the configuration file."""

from __future__ import annotations

from rich import box
from rich.prompt import Confirm, Prompt
from rich.table import Table

from app.services.system.user_commands import (
    CommandConfigError,
    load_user_commands,
    run_user_command,
)
from app.ui import BORDER_STYLE


def _commands(app):
    try:
        return load_user_commands()
    except CommandConfigError as exc:
        app.console.print(f"[error]Configuration problem: {exc}[/]")
        app.logger.error("User command configuration rejected: %s", exc)
        return ()
    except (OSError, ValueError) as exc:
        app.console.print(f"[error]Could not read the configuration: {exc}[/]")
        app.logger.warning("User command configuration unreadable: %s", exc)
        return ()


def run_user_commands(app) -> None:
    """List the commands declared in the config file and run one on request."""
    while True:
        commands = _commands(app)
        if not commands:
            app.console.print(
                "[meta]No commands declared. Add a [[commands]] entry to wifiangel.toml "
                "(see wifiangel.toml.example).[/]"
            )
            return
        table = Table(
            show_header=True,
            header_style="bold magenta",
            box=box.MINIMAL,
            border_style=BORDER_STYLE,
            title="[bold blue]User commands[/]",
        )
        table.add_column("ID", style="cyan", justify="center")
        table.add_column("Name", style="green")
        table.add_column("Command", style="white")
        table.add_column("Timeout", style="yellow", justify="right")
        for index, command in enumerate(commands, 1):
            table.add_row(
                str(index),
                command.name,
                command.summary(),
                f"{command.timeout:g}s",
            )
        app.console.print(table)
        if getattr(app, "dry_run", False):
            app.console.print("[warning]Dry run: commands are recorded, not executed.[/]")

        choice = Prompt.ask(
            "Command ID (0 to go back)",
            choices=["0"] + [str(index) for index in range(1, len(commands) + 1)],
            default="0",
        )
        if choice == "0":
            return
        command = commands[int(choice) - 1]
        if command.description:
            app.console.print(f"[meta]{command.description}[/]")
        if command.confirm and not getattr(app, "dry_run", False):
            if not Confirm.ask(f"Run {command.name}?", default=False):
                continue
        run_user_command(app, command)


def render_user_command_hint(console) -> None:
    """One-line pointer used by the lab toolkit menu."""
    console.print(
        "[meta]Commands come from [[commands]] in wifiangel.toml; argv only, no shell.[/]"
    )


__all__ = ["render_user_command_hint", "run_user_commands"]
