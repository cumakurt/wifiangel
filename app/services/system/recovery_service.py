"""Reconcile this application's own leftovers from an unclean previous run.

Only WIFIANGEL_* chains are touched. Host filter/nat tables, other tools'
rules and the adapter's current mode are never modified here: an automatic
mode change at startup could break whatever the operator is using the radio
for right now.
"""

from __future__ import annotations

from cleanup import remove_evil_twin_nat, remove_mitm_nat


def reconcile_previous_session(app, *, remove_evil_twin=remove_evil_twin_nat, remove_mitm=remove_mitm_nat) -> list[str]:
    """Remove this application's scoped firewall chains left by a killed session."""
    if getattr(app, "dry_run", False):
        return []
    problems: list[str] = []
    steps = (
        ("evil twin firewall", remove_evil_twin),
        ("MITM firewall", remove_mitm),
    )
    for name, action in steps:
        try:
            action()
        except (OSError, RuntimeError, ValueError) as exc:
            problems.append(name)
            app.logger.error("Startup recovery could not clear %s: %s", name, exc)

    leftover = _leftover_monitor_interface(app)
    if leftover:
        app.console.print(
            f"[warning]Previous session may have left [cyan]{leftover}[/] in monitor mode. "
            "Use \"Switch to managed mode\" when the radio is free.[/]"
        )
        app.logger.warning("Possible leftover monitor interface from a previous session: %s", leftover)

    if problems:
        app.console.print(
            "[warning]Could not verify previous-session firewall cleanup: " + ", ".join(problems) + "[/]"
        )
    return problems


def _leftover_monitor_interface(app) -> str | None:
    finder = getattr(getattr(app, "wifi_adapter", None), "find_monitor_interface", None)
    if finder is None:
        return None
    try:
        found = finder()
    except (OSError, RuntimeError) as exc:
        app.logger.warning("Could not check for a leftover monitor interface: %s", exc)
        return None
    if not found or found == getattr(app, "interface_name", None):
        return None
    return found
