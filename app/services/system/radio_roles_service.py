"""Radio role planner screen.

Shows how the available adapters map to the capture, lab AP, MITM and scan
roles, and warns before a module is started on a setup that cannot satisfy it.
"""

from __future__ import annotations

from rich import box
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from app.services.system.adapter_roles import dedicated_ap_radio, resolve_ap_interface
from app.services.system.radio_roles import (
    ROLE_AP,
    ROLE_CAPTURE,
    ROLE_MITM,
    ROLE_SCAN,
    dual_radio_possible,
    plan_radios,
    summarize_assignment,
)
from app.ui import BORDER_STYLE, render_menu_panel

def _interfaces(app) -> list[str]:
    adapter = getattr(app, "wifi_adapter", None)
    names: list[str] = []
    lister = getattr(adapter, "list_wireless_interfaces", None)
    if callable(lister):
        try:
            names = [str(name) for name in lister() or ()]
        except (OSError, RuntimeError, ValueError):
            names = []
    current = str(getattr(app, "interface_name", "") or "")
    if current and current not in names:
        names.append(current)
    return names


def current_plan(app, needs=(ROLE_CAPTURE, ROLE_AP)):
    """Build the plan for the roles the lab modules currently want."""
    names = _interfaces(app)
    ap_interface = resolve_ap_interface(app) if dedicated_ap_radio(app) else None
    return plan_radios(
        names,
        capture=getattr(app, "interface_name", None),
        ap=ap_interface,
        needs=needs,
    )


def _render_plan(app, plan, needs) -> None:
    table = Table(box=box.MINIMAL, border_style=BORDER_STYLE, show_header=True)
    table.add_column("Role", style="cyan")
    table.add_column("Interface", style="green")
    for label, interface in summarize_assignment(plan):
        table.add_row(label, interface)
    if not summarize_assignment(plan):
        table.add_row("-", "unassigned")
    app.console.print(table)

    parallel = "yes" if dual_radio_possible(plan) else "no (serialized)"
    app.console.print(
        Panel(
            f"[meta]Requested roles[/]  {', '.join(needs)}\n"
            f"[meta]Parallel capture + lab[/]  {parallel}\n"
            f"[meta]Shared radios[/]  {', '.join(plan.shared) or 'none'}",
            title="[bold blue]Radio roles[/]",
            border_style=BORDER_STYLE,
            box=box.MINIMAL,
        )
    )
    for error in plan.errors:
        app.console.print(f"[error]{error}[/]")
    for warning in plan.warnings:
        app.console.print(f"[warning]{warning}[/]")
    if not plan.conflicts():
        app.console.print("[success]No role conflicts for the selected combination.[/]")


def run_radio_roles(app) -> None:
    """Interactive planner: show the current mapping, then try other combinations."""
    needs_by_choice = {
        "1": (ROLE_CAPTURE,),
        "2": (ROLE_CAPTURE, ROLE_AP),
        "3": (ROLE_CAPTURE, ROLE_MITM),
        "4": (ROLE_AP, ROLE_MITM),
        "5": (ROLE_CAPTURE, ROLE_SCAN),
    }
    while True:
        render_menu_panel(
            app.console,
            heading="Radio role planner",
            items=[
                ("1", "Capture only"),
                ("2", "Capture + lab AP"),
                ("3", "Capture + MITM"),
                ("4", "Lab AP + MITM"),
                ("5", "Capture + scan (two monitor radios)"),
                ("0", "Back"),
            ],
        )
        choice = Prompt.ask("[heading]Option[/]")
        if choice == "0":
            return
        needs = needs_by_choice.get(choice)
        if needs is None:
            app.console.print("[warning]Choose a listed number.[/]")
            continue
        plan = current_plan(app, needs)
        app.logger.info("Radio role plan for %s: %s", ", ".join(needs), plan.roles)
        _render_plan(app, plan, needs)
