"""Operator screen for recurring assessment schedules.

The screen is intentionally passive: it lists schedules and checks due times
only when opened. There is no daemon and no timer, so closing the TUI stops all
scheduled activity immediately.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from pathlib import Path

from rich import box
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

from app.services.system.schedule import (
    ScheduleSpec,
    ScheduleStore,
    describe,
    is_due,
    load_history,
    next_run,
    plan_steps,
    record_run,
)
from app.ui import BORDER_STYLE, render_menu_panel

_STEP_METHODS = {
    "scan": ("scan_networks",),
    "rogue_ap": ("rogue_ap_detector",),
    "compare": ("compare_sessions", "compare_exports"),
    "export": ("export_report", "generate_session_report"),
}


def _log_dir(app) -> Path | None:
    candidate = getattr(getattr(app, "logger", None), "log_dir", None)
    return Path(candidate) if isinstance(candidate, (str, Path)) else None


def _now() -> datetime:
    return datetime.now().astimezone()


def _last_run(history, name: str) -> datetime | None:
    latest = None
    for entry in history:
        if entry.get("schedule") != name or entry.get("status") in ("cancelled", "skipped", "refused"):
            continue
        try:
            started = datetime.fromisoformat(str(entry.get("started")))
        except (TypeError, ValueError):
            continue
        if latest is None or started > latest:
            latest = started
    return latest


def _render(app, schedules, path: Path) -> None:
    history = load_history(path)
    now = _now()
    table = Table(
        show_header=True,
        header_style="bold magenta",
        box=box.MINIMAL,
        border_style=BORDER_STYLE,
        title="[bold blue]Scheduled checks[/]",
    )
    table.add_column("#", style="cyan", justify="right")
    table.add_column("Name", style="green")
    table.add_column("Interval", style="white")
    table.add_column("Steps", style="cyan")
    table.add_column("Targets", style="white")
    table.add_column("Last run", style="yellow")
    table.add_column("Next due", style="yellow")
    table.add_column("State", style="white")
    for index, spec in enumerate(schedules, 1):
        last = _last_run(history, spec.name)
        last_text = last.isoformat(timespec="minutes") if last else "never"
        if spec.enabled:
            due_text = next_run(spec, last_run=last, now=now).isoformat(timespec="minutes")
        else:
            due_text = "-"
        table.add_row(
            str(index),
            spec.name,
            describe(spec, last),
            ", ".join(spec.steps),
            ", ".join(spec.targets) if spec.targets else "-",
            last_text,
            due_text,
            "enabled" if spec.enabled else "disabled",
        )
    if not schedules:
        table.add_row("-", "No schedules configured", "-", "-", "-", "-", "-", "-")
    app.console.print(table)
    if getattr(app, "dry_run", False):
        app.console.print(
            "[warning]Dry run: archive steps are previewed and live radio steps are refused.[/]"
        )
    app.console.print(
        "[meta]No background scheduler runs while this screen or the app is closed.[/]"
    )


def _save(app, path: Path, schedules) -> bool:
    try:
        ScheduleStore.save(path, schedules)
    except (OSError, ValueError) as exc:
        app.console.print(f"[error]Could not save schedules: {exc}[/]")
        app.logger.error("Could not save schedules: %s", exc)
        return False
    return True


def _ask_index(app, action: str, schedules) -> int | None:
    choices = ["0"] + [str(index) for index in range(1, len(schedules) + 1)]
    choice = Prompt.ask(
        f"{action} schedule number (0 to cancel)",
        choices=choices,
        default="0",
        console=app.console,
    )
    if choice == "0":
        return None
    return int(choice) - 1


def _add(app, path: Path, schedules) -> None:
    name = Prompt.ask("Schedule name", console=app.console).strip()
    if any(spec.name.casefold() == name.casefold() for spec in schedules):
        app.console.print("[warning]A schedule with that name already exists.[/]")
        return
    interval = IntPrompt.ask(
        "Interval in minutes (5-10080)", default=60, console=app.console
    )
    steps_text = Prompt.ask(
        "Steps (comma-separated: scan, rogue_ap, compare, export)", console=app.console
    )
    targets_text = Prompt.ask(
        "Targets (comma-separated, optional)", default="", console=app.console
    )
    steps = tuple(part.strip() for part in steps_text.split(",") if part.strip())
    targets = tuple(part.strip() for part in targets_text.split(",") if part.strip())
    try:
        spec = ScheduleSpec(
            name=name,
            interval_minutes=interval,
            steps=steps,
            targets=targets,
        )
    except ValueError as exc:
        app.console.print(f"[error]{exc}[/]")
        return
    if _save(app, path, schedules + (spec,)):
        app.console.print(f"[success]Added[/] {spec.name} · {describe(spec)}")
        app.logger.info("Schedule %s added with steps %s", spec.name, ", ".join(spec.steps))


def _toggle(app, path: Path, schedules) -> None:
    index = _ask_index(app, "Toggle", schedules)
    if index is None:
        return
    updated = replace(schedules[index], enabled=not schedules[index].enabled)
    values = schedules[:index] + (updated,) + schedules[index + 1 :]
    if _save(app, path, values):
        app.console.print(
            f"[success]{'Enabled' if updated.enabled else 'Disabled'}[/] {updated.name}"
        )
        app.logger.info("Schedule %s enabled=%s", updated.name, updated.enabled)


def _delete(app, path: Path, schedules) -> None:
    index = _ask_index(app, "Delete", schedules)
    if index is None:
        return
    spec = schedules[index]
    if not Confirm.ask(f"Delete schedule {spec.name}?", default=False, console=app.console):
        app.console.print("[meta]Nothing was deleted.[/]")
        return
    values = schedules[:index] + schedules[index + 1 :]
    if _save(app, path, values):
        app.console.print(f"[success]Deleted[/] {spec.name}")
        app.logger.info("Schedule %s deleted", spec.name)


def _method_for(app, step: str):
    for name in _STEP_METHODS[step]:
        method = getattr(app, name, None)
        if callable(method):
            return method
    return None


def _run_step(app, plan) -> str:
    method = _method_for(app, plan.step)
    if method is None:
        if plan.step in ("compare", "export"):
            app.console.print(
                f"[meta]{plan.description}: not available from this screen; "
                "use the Lab toolkit.[/]"
            )
        else:
            app.console.print(f"[meta]{plan.description}: not available in this session.[/]")
        return "not available"
    try:
        result = method()
        if result is False or result in ("failed", "cancelled", "refused", "not available", "skipped"):
            status = "failed" if result is False else result
            app.console.print(f"[warning]{plan.description} · {status}[/]")
            return status
    except (KeyboardInterrupt, EOFError):
        return "cancelled"
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        app.console.print(f"[error]{plan.description} failed: {exc}[/]")
        app.logger.error("Scheduled step %s failed: %s", plan.step, exc)
        return "failed"
    app.console.print(f"[success]{plan.description}[/]")
    return "ok"


def _execute(app, path: Path, spec: ScheduleSpec) -> str:
    plans = plan_steps(spec.steps, dry_run=bool(getattr(app, "dry_run", False)))
    started = _now()
    if getattr(app, "dry_run", False):
        for plan in plans:
            app.console.print(f"[warning]{plan.summary()}[/]")
        app.console.print("[meta]Dry run. No steps or history changes.[/]")
        return "refused"
    outcomes = []
    for plan in plans:
        outcomes.append(_run_step(app, plan))
        if outcomes[-1] == "cancelled":
            break
    if "cancelled" in outcomes:
        status = "cancelled"
    elif "failed" in outcomes:
        status = "failed"
    elif len(set(outcomes)) == 1:
        status = outcomes[0]
    else:
        status = "partial"
    record_run(path, spec, started=started, finished=_now(), result=status)
    app.logger.info("Scheduled check %s finished with status %s", spec.name, status)
    app.console.print(f"[meta]{spec.name}: {status}[/]")
    return status


def _run_due(app, path: Path, schedules) -> None:
    now = _now()
    history = load_history(path)
    due = [
        spec
        for spec in schedules
        if spec.enabled and is_due(spec, _last_run(history, spec.name), now)
    ]
    if not due:
        app.console.print("[success]No enabled schedule is due.[/]")
        return
    for spec in due:
        app.console.print(f"[heading]{spec.name}[/] · {describe(spec)} · targets: {len(spec.targets)}")
        if not Confirm.ask(f"Run {spec.name} now?", default=False, console=app.console):
            app.console.print("[meta]Skipped.[/]")
            continue
        _execute(app, path, spec)


def run_schedule(app) -> None:
    """List, edit and run scheduled assessments for the current session."""
    log_dir = _log_dir(app)
    if log_dir is None:
        app.console.print("[error]The current session log directory is unavailable.[/]")
        return
    path = ScheduleStore.path(log_dir)
    while True:
        schedules = ScheduleStore.load(path)
        _render(app, schedules, path)
        intro_lines = [
            "[meta]Due schedules run only after an explicit confirmation.[/]",
            "[meta]Nothing runs in the background.[/]",
        ]
        if getattr(app, "dry_run", False):
            intro_lines.append("[warning]Dry run is active; live radio steps will be refused.[/]")
        render_menu_panel(
            app.console,
            heading="Scheduled checks",
            intro_lines=intro_lines,
            items=[
                ("1", "Add schedule"),
                ("2", "Toggle enabled"),
                ("3", "Delete schedule"),
                ("4", "Run due schedules now"),
                ("0", "Back"),
            ],
        )
        choice = Prompt.ask("[heading]Option[/]", default="0", console=app.console)
        if choice == "0":
            return
        if getattr(app, "dry_run", False) and choice in {"1", "2", "3"}:
            app.console.print("[warning]Dry run. Schedule changes are disabled.[/]")
            continue
        if choice == "1":
            _add(app, path, schedules)
        elif choice == "2":
            _toggle(app, path, schedules)
        elif choice == "3":
            _delete(app, path, schedules)
        elif choice == "4":
            _run_due(app, path, schedules)
        else:
            app.console.print("[warning]Choose a listed number.[/]")


__all__ = ["run_schedule"]
