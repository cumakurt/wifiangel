"""Operator-defined commands from the configuration file.

A lab operator often needs one extra one-liner (``iw phy``, a vendor tool, a
capture helper). Rather than a shell escape hatch, the configuration file may
declare named commands as argv lists; they run through ``CommandRunner`` so the
dry-run journal, timeouts and session cleanup apply exactly as they do for the
built-in tools.

Nothing is ever executed from an untrusted source: only the local
configuration file is read, a command must be declared explicitly, and the
operator confirms before it runs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

MAX_COMMANDS = 20
MAX_ARGV = 32
MAX_ARG_LENGTH = 512
MAX_TIMEOUT_SECONDS = 600
MIN_TIMEOUT_SECONDS = 1
MAX_OUTPUT_CHARS = 64 * 1024

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _-]{0,39}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class CommandConfigError(ValueError):
    """Raised when a declared command is malformed."""


@dataclass(frozen=True)
class UserCommand:
    """One declared command: a display name, an argv list and a timeout."""

    name: str
    argv: tuple[str, ...]
    timeout: float = 30.0
    confirm: bool = True
    description: str = ""

    def summary(self) -> str:
        return " ".join(self.argv)


def _clean_name(value: object) -> str:
    text = str(value or "").strip()
    if not _NAME.match(text):
        raise CommandConfigError(
            f"Command name {value!r} must be 1-40 characters of letters, digits, spaces, '_' or '-'"
        )
    return text


def _clean_argv(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        raise CommandConfigError("argv must be a list of arguments, not a single string")
    if not isinstance(value, (list, tuple)):
        raise CommandConfigError("argv must be a list of arguments")
    argv: list[str] = []
    for item in value:
        if not isinstance(item, (str, int, float)):
            raise CommandConfigError("each argv entry must be a string")
        text = str(item)
        if _CONTROL.search(text):
            raise CommandConfigError("argv entries must not contain control characters")
        if len(text) > MAX_ARG_LENGTH:
            raise CommandConfigError(f"argv entries must be at most {MAX_ARG_LENGTH} characters")
        argv.append(text)
    if not argv:
        raise CommandConfigError("argv must not be empty")
    if len(argv) > MAX_ARGV:
        raise CommandConfigError(f"at most {MAX_ARGV} arguments are allowed")
    return tuple(argv)


def _clean_timeout(value: object) -> float:
    try:
        timeout = float(value)
    except (TypeError, ValueError):
        raise CommandConfigError("timeout must be a number of seconds") from None
    if not MIN_TIMEOUT_SECONDS <= timeout <= MAX_TIMEOUT_SECONDS:
        raise CommandConfigError(
            f"timeout must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds"
        )
    return timeout


def build_command(raw: Mapping[str, Any]) -> UserCommand:
    """Validate one ``[[commands]]`` entry."""
    if not isinstance(raw, Mapping):
        raise CommandConfigError("each command must be a table")
    unknown = sorted(set(raw) - {"name", "argv", "timeout", "confirm", "description"})
    if unknown:
        raise CommandConfigError(f"unknown command field(s): {', '.join(unknown)}")
    description = str(raw.get("description") or "").strip()
    if _CONTROL.search(description) or len(description) > 200:
        raise CommandConfigError("description must be a single line of at most 200 characters")
    return UserCommand(
        name=_clean_name(raw.get("name")),
        argv=_clean_argv(raw.get("argv")),
        timeout=_clean_timeout(raw.get("timeout", 30)),
        confirm=bool(raw.get("confirm", True)),
        description=description,
    )


def commands_from_config(payload: Mapping[str, Any]) -> tuple[UserCommand, ...]:
    """Collect and validate the ``commands`` array from a parsed TOML document."""
    raw_commands = payload.get("commands", ())
    if raw_commands in (None, ()):  # missing section is not an error
        return ()
    if not isinstance(raw_commands, (list, tuple)):
        raise CommandConfigError("[[commands]] must be a list of tables")
    if len(raw_commands) > MAX_COMMANDS:
        raise CommandConfigError(f"at most {MAX_COMMANDS} commands can be declared")
    commands: list[UserCommand] = []
    seen: set[str] = set()
    for entry in raw_commands:
        command = build_command(entry)
        key = command.name.casefold()
        if key in seen:
            raise CommandConfigError(f"duplicate command name: {command.name}")
        seen.add(key)
        commands.append(command)
    return tuple(commands)


def load_user_commands(path: Optional[Path], *, env: Optional[Mapping[str, str]] = None) -> tuple[UserCommand, ...]:
    """Read declared commands from the configured TOML file, if any."""
    from config.settings import config_path, read_document

    resolved = config_path(path, env=env)
    if resolved is None or not Path(resolved).is_file():
        # An explicit path that does not exist is reported by the settings
        # loader; here it simply means "no operator commands declared".
        return ()
    # The commands live in their own ``[[commands]]`` array, next to the
    # ``[wifiangel]`` settings table, so read the whole document.
    return commands_from_config(read_document(resolved))


def bounded_output(text: object, *, limit: int = MAX_OUTPUT_CHARS) -> str:
    """Keep only the tail of a command's output for display."""
    value = str(text or "")
    if len(value) <= limit:
        return value
    return "…\n" + value[-limit:]


def run_user_command(app, command: UserCommand) -> bool:
    """Execute one declared command through the shared runner.

    Returns True when the command finished with exit status 0. Output is shown
    to the operator but never written to the session log; only the command name
    and the exit status are logged.
    """
    runner = getattr(app, "command_runner", None)
    if runner is None:
        app.console.print("[bold red]No command runner is available.[/]")
        return False
    try:
        result = runner.run(
            command.argv,
            capture_output=True,
            text=True,
            timeout=command.timeout,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        app.console.print(f"[bold red]{command.name} could not run: {exc}[/]")
        app.logger.error("User command %s failed to start: %s", command.name, exc)
        return False
    except Exception as exc:  # subprocess.TimeoutExpired et al.
        app.console.print(f"[bold red]{command.name} timed out or failed: {exc}[/]")
        app.logger.error("User command %s failed: %s", command.name, exc)
        return False

    stdout = bounded_output(getattr(result, "stdout", ""))
    stderr = bounded_output(getattr(result, "stderr", ""))
    dry_run = bool(getattr(result, "dry_run", False))
    if getattr(result, "ok", False):
        status = "[success]OK[/]"
    else:
        status = f"[error]Exit {getattr(result, 'returncode', '?')}[/]"
    app.console.print(f"[heading]{command.name}[/] · [meta]{command.summary()}[/] → {status}")
    if stdout.strip():
        app.console.print(stdout.rstrip())
    if stderr.strip():
        app.console.print(f"[warning]{stderr.rstrip()}[/]")
    if dry_run:
        app.console.print("[warning]Dry run: the command was recorded, not executed.[/]")
    app.logger.info(
        "User command %s finished with exit %s%s",
        command.name,
        getattr(result, "returncode", "?"),
        " (dry run)" if dry_run else "",
    )
    return bool(getattr(result, "ok", False))


def find_command(commands: Iterable[UserCommand], name: str) -> Optional[UserCommand]:
    key = str(name or "").strip().casefold()
    for command in commands:
        if command.name.casefold() == key:
            return command
    return None
