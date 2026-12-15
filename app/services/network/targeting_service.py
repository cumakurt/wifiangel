"""Network targeting and hopper service functions."""

from __future__ import annotations

import time

from rich import box
from rich.live import Live
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from app.ui import BORDER_STYLE, render_playbook_panel
from app.ui.components import literal, safe
from app.services.runtime_helpers import snapshot_networks
from wifi.channel_hopper import build_adaptive_channel_plan
from wifi.playbook import recommend_assessment


def _target_channels(app) -> list[tuple[int, int]]:
    """Return (channel, dwell_ms) pairs; fall back to observed networks."""
    plan = build_adaptive_channel_plan(dict(snapshot_networks(app)))
    channels: list[tuple[int, int]] = []
    seen: set[int] = set()
    for entry in plan:
        if entry.channel in seen or entry.dwell_ms <= 0:
            continue
        seen.add(entry.channel)
        channels.append((entry.channel, entry.dwell_ms))
    if channels:
        return channels
    for network in snapshot_networks(app):
        channel = int(network[1].get("channel") or 0)
        if channel > 0 and channel not in seen:
            seen.add(channel)
            channels.append((channel, 1000))
    return channels


def run_network_hopper(app) -> None:
    """Dwell on channels from the adaptive plan instead of a fixed 2 s hop."""
    if not app.networks:
        app.console.print("[bold red]No networks found. Please scan first![/]")
        return

    hopping = True
    current_index = 0
    channels = _target_channels(app)
    if not channels:
        app.console.print("[bold red]No channel plan available. Scan the network again first![/]")
        return

    def create_hopper_table():
        table = Table(show_header=True, header_style="bold magenta", box=box.MINIMAL, border_style=BORDER_STYLE)
        table.add_column("Channel", style="cyan", justify="center")
        table.add_column("Band", style="green", justify="center")
        table.add_column("Dwell ms", style="yellow", justify="right")
        table.add_column("Position", style="blue", justify="center")

        channel, dwell_ms = channels[current_index]
        table.add_row(
            str(channel),
            "2.4GHz" if channel <= 14 else "5GHz",
            str(dwell_ms),
            f"{current_index + 1}/{len(channels)}",
        )
        return Panel(table, title="[bold blue]Network Hopper[/]", border_style=BORDER_STYLE, box=box.MINIMAL)

    try:
        with Live(create_hopper_table(), refresh_per_second=2) as live:
            while hopping:
                channel, dwell_ms = channels[current_index]
                app.command_runner.set_wireless_channel(app.interface_name, channel)
                live.update(create_hopper_table())
                time.sleep(max(0.25, dwell_ms / 1000))
                current_index = (current_index + 1) % len(channels)
    except KeyboardInterrupt:
        app.console.print("\n[bold yellow]Network hopping stopped.[/]")


def run_select_target_network(app) -> None:
    """Allow user to select a target network."""
    networks = snapshot_networks(app)
    if not networks:
        app.console.print("[error]No networks found. Scan first.[/]")
        return

    table = Table(show_header=True, header_style="bold magenta", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("No", style="cyan", justify="center")
    table.add_column("BSSID", style="green")
    table.add_column("SSID", style="yellow")
    table.add_column("Channel", style="blue", justify="center")
    table.add_column("Signal", style="magenta", justify="center")
    table.add_column("Security", style="red")
    table.add_column("Clients", style="cyan", justify="center")
    table.add_column("Next", style="white")

    for idx, (bssid, network) in enumerate(networks, 1):
        playbook = recommend_assessment(network)
        table.add_row(
            str(idx),
            literal(bssid),
            literal(network["ssid"]),
            str(network["channel"]),
            str(network["signal"]),
            literal(network["cipher"]),
            str(len(network["clients"])),
            literal(playbook.module_id),
        )

    app.console.print(table)
    app.console.print("\n[bold yellow]Select target network (0 to cancel):[/]")

    try:
        choice = int(Prompt.ask("Enter network number"))
        if choice == 0:
            return
        if 1 <= choice <= len(networks):
            app.selected_network = networks[choice - 1][0]
            network = networks[choice - 1][1]
            playbook = recommend_assessment(network)
            app.console.print(
                f"\n[success]Selected network: {safe(network['ssid'])} "
                f"({safe(app.selected_network)})[/]"
            )
            render_playbook_panel(app.console, playbook)
            app.logger.info(
                f"Selected target network: {network['ssid']} ({app.selected_network}) "
                f"akm={playbook.akm_label} next={playbook.module_id}"
            )
        else:
            app.console.print("[error]Invalid network number.[/]")
    except ValueError:
        app.console.print("[error]Invalid input.[/]")
