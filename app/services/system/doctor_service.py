"""Live environment diagnosis used by the TUI and the offline CLI."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from config.defaults import HANDSHAKE_DIR, OPTIONAL_SYSTEM_TOOLS, REQUIRED_SYSTEM_TOOLS
from wifi.doctor import (
    FAIL,
    OK,
    WARN,
    DoctorCheck,
    has_failures,
    run_checks,
    summarize,
)

_PROBE_TIMEOUT_SECONDS = 5
_STATUS_STYLE = {OK: "green", WARN: "yellow", FAIL: "bold red"}


def _flatten_tools(mapping) -> tuple[str, ...]:
    tools: list[str] = []
    for group in mapping.values():
        for tool in group:
            if tool not in tools:
                tools.append(tool)
    return tuple(tools)


def _runner(app):
    return getattr(app, "command_runner", None)


def _is_dry_run(app) -> bool:
    if bool(getattr(app, "dry_run", False)):
        return True
    runner = _runner(app)
    return bool(getattr(runner, "dry_run", False)) if runner is not None else False


def _which(app, tool: str) -> bool:
    runner = _runner(app)
    finder = getattr(runner, "which", None)
    if not callable(finder):
        return False
    try:
        return finder(tool) is not None
    except (OSError, RuntimeError, ValueError):
        return False


def _probe(app, command: list[str]) -> str:
    """Run one bounded probe, returning an empty string on any failure."""
    runner = _runner(app)
    check_output = getattr(runner, "check_output", None)
    if not callable(check_output):
        return ""
    try:
        output = check_output(command, stderr=subprocess.DEVNULL, timeout=_PROBE_TIMEOUT_SECONDS)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return ""
    return output if isinstance(output, str) else ""


def collect_facts(app) -> dict[str, Any]:
    """Gather real probe values; a failing probe never raises."""
    facts: dict[str, Any] = {"python_version": sys.version_info}
    if _is_dry_run(app):
        facts["dry_run"] = True
        return facts

    facts["required"] = {tool: _which(app, tool) for tool in _flatten_tools(REQUIRED_SYSTEM_TOOLS)}
    facts["optional"] = {tool: _which(app, tool) for tool in _flatten_tools(OPTIONAL_SYSTEM_TOOLS)}
    try:
        facts["is_root"] = os.geteuid() == 0
    except AttributeError:
        facts["is_root"] = False

    facts["rfkill"] = _probe(app, ["rfkill", "list"])
    facts["regulatory"] = _probe(app, ["iw", "reg", "get"])
    facts["iw_phy"] = _probe(app, ["iw", "phy"])
    facts["hashcat"] = _probe(app, ["hashcat", "-I"])

    disk_target = HANDSHAKE_DIR if Path(HANDSHAKE_DIR).is_dir() else Path(".")
    try:
        facts["disk_free"] = shutil.disk_usage(disk_target).free
    except OSError:
        facts["disk_free"] = 0

    facts["venv"] = sys.prefix
    try:
        facts["has_pip"] = importlib.util.find_spec("pip") is not None
    except (ImportError, ValueError):
        facts["has_pip"] = False
    return facts


def run_doctor(app) -> tuple[DoctorCheck, ...]:
    """Render the diagnosis as a table and return the checks. Changes nothing."""
    from rich.table import Table

    checks = run_checks(facts=collect_facts(app))
    table = Table(title="[bold blue]Environment doctor[/]", box=None, show_lines=False)
    table.add_column("Check", style="cyan")
    table.add_column("Status")
    table.add_column("Detail")
    table.add_column("Advice", style="dim")
    for check in checks:
        style = _STATUS_STYLE.get(check.status, "white")
        table.add_row(check.name, f"[{style}]{check.status}[/]", check.detail, check.advice)
    app.console.print(table)
    counts = summarize(checks)
    app.console.print(
        f"[green]{counts[OK]} ok[/] · [yellow]{counts[WARN]} warn[/] · [bold red]{counts[FAIL]} fail[/]"
    )
    return checks


def doctor_report(facts: dict[str, Any]) -> str:
    """Plain-text diagnosis for the read-only ``--doctor`` CLI."""
    checks = run_checks(facts=facts)
    lines = [f"[{check.status.upper()}] {check.name}: {check.detail}" for check in checks]
    counts = summarize(checks)
    lines.append(f"ok: {counts[OK]}, warn: {counts[WARN]}, fail: {counts[FAIL]}")
    return "\n".join(lines)


def doctor_exit_code(facts: dict[str, Any]) -> int:
    """Return 1 when any check fails, matching the CLI contract."""
    return 1 if has_failures(run_checks(facts=facts)) else 0


__all__ = ["collect_facts", "run_doctor", "doctor_report", "doctor_exit_code"]
