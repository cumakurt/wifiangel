"""Network analysis tool service functions."""

from __future__ import annotations

import re
import time
from collections import Counter, deque
from itertools import islice
from pathlib import Path

from app.preview import preview_action

from rich import box
from rich.live import Live
from rich.markup import escape
from rich.prompt import Prompt
from rich.table import Table

from app.observations import client_count, display_count
from app.services.runtime_helpers import (
    require_selected_network,
    selected_network_record,
    snapshot_networks,
)
from app.ui import BORDER_STYLE
from app.ui.components import literal
from config import HANDSHAKE_DIR
from wifi.probes import probe_stats_from_app

# Report evidence is capped so a large capture tree cannot stall the menu.
EVIDENCE_FILE_LIMIT = 500


def _page(console, title, columns, records, *, render_row=None):
    if not records:
        console.print("[warning]No observations are available.[/]")
        return
    size = max(1, console.height - 9)
    offset = 0
    while True:
        end = min(len(records), offset + size)
        table = Table(
            title=f"{title} · {offset + 1}–{end} / {len(records)}",
            title_style="heading",
            box=box.SIMPLE,
            header_style="heading",
            padding=(0, 0 if console.width < 96 else 1),
            expand=True,
        )
        for name in columns:
            minimum = {
                "Ch": 3,
                "dBm": 4,
                "Seen": 4,
                "Packets": 7,
                "First": 8,
                "Updated": 8,
                "Security": 14,
                "Risk": 7,
            }
            table.add_column(
                name,
                width=minimum.get(name),
                ratio=1 if name not in minimum else None,
                no_wrap=True,
                overflow="ellipsis",
                justify="left" if name == columns[0] else "right",
            )
        for record in records[offset:end]:
            values = render_row(record) if render_row else record
            table.add_row(*(literal(str(v)) for v in values))
        console.print(table)
        if size >= len(records) or not console.is_terminal:
            if end < len(records) and not console.is_terminal:
                console.print("[meta]Preview limited to the first page.[/]")
            return
        key = Prompt.ask("n next · p previous · 0 back", default="0", console=console).lower()
        if key == "0":
            return
        if key == "n" and end < len(records):
            offset = end
        elif key == "p" and offset:
            offset -= size
        else:
            console.print("[warning]No such page.[/]")


def run_signal_analyzer(app) -> None:
    record = require_selected_network(app)
    if not record:
        return
    bssid, row = record
    history = deque(maxlen=10)

    def render():
        table = Table(
            "Record time", "Signal (dBm)", title="Saved observations", box=box.SIMPLE, header_style="heading"
        )
        for stamp, signal in history:
            table.add_row(_time_label(stamp) if stamp else "Unknown", str(signal))
        return table

    history.append((row.get("last_seen"), row.get("signal", "—")))
    if not app.scanning:
        app.console.print("[warning]Historical value · updates are stopped.[/]")
        app.console.print(render())
        return
    try:
        with Live(render(), console=app.console, auto_refresh=False) as view:
            while app.scanning:
                time.sleep(0.5)
                sample = selected_network_record(app)
                if not sample or sample[0] != bssid:
                    break
                stamp = sample[1].get("last_seen")
                if stamp and stamp != history[-1][0]:
                    history.append((stamp, sample[1].get("signal", "—")))
                    view.update(render(), refresh=True)
    except KeyboardInterrupt:
        app.console.print("[meta]Signal history closed.[/]")


def run_channel_optimizer(app) -> None:
    counts = Counter()
    for _, row in snapshot_networks(app):
        channel = row.get("channel")
        if isinstance(channel, str) and channel.isdecimal() and len(channel) <= 3:
            channel = int(channel)
        if isinstance(channel, int) and not isinstance(channel, bool) and channel > 0:
            counts[channel] += 1
    _page(app.console, "Observed channels", ("Channel", "Networks"), sorted(counts.items()))
    if counts:
        app.console.print("[meta]Observation counts do not measure airtime or channel quality.[/]")


def posture(network):
    cipher = str(network.get("cipher") or "").upper()
    tokens = set(re.findall(r"[A-Z0-9]+", cipher))
    if "WEP" in tokens:
        risk, note = "High", "WEP · replace outdated encryption"
    elif tokens & {"OPEN", "OPN"} and not any(t.startswith("WPA") for t in tokens):
        risk, note = "High", "No encryption · secure the network"
    elif tokens & {"WPA2", "WPA3", "SAE"}:
        risk, note = "Low", "Modern encryption reported"
    elif tokens & {"WPA", "WPA1"}:
        risk, note = "Medium", "Legacy WPA · upgrade encryption"
    else:
        risk, note = "Unknown", "Insufficient information"
    if network.get("wps"):
        note += " · review WPS"
        if risk == "Low":
            risk = "Medium"
    return risk, note


def run_security_audit(app) -> None:
    records = [(n.get("ssid") or "Unnamed", *posture(n)) for _, n in snapshot_networks(app)]
    _page(app.console, "Security overview", ("Network", "Risk", "Finding"), records)
    if records:
        app.console.print(
            "[meta]Based on reported encryption only. This is not a complete security assessment.[/]"
        )


def _time_label(value):
    if not callable(getattr(value, "strftime", None)):
        return "—"
    try:
        return value.strftime("%H:%M:%S")
    except (ValueError, OverflowError, OSError):
        return "—"


def run_show_network_stats(app) -> None:
    width = app.console.width
    # Keep headers and data in the same order when the terminal is narrow.
    fields = [("Network", "ssid"), ("Ch", "channel"), ("dBm", "signal")]
    if width >= 56:
        fields.extend([("Seen", "clients"), ("Packets", "data_packets")])
    if width >= 80:
        fields.append(("Security", "cipher"))
    if width >= 100:
        fields.append(("First", "first_seen"))
    if width >= 44:
        fields.append(("Updated", "last_seen"))

    def cell(row, key):
        value = row.get(key)
        if key == "clients":
            return client_count(row)
        if key == "data_packets":
            return display_count(value)
        if key in {"first_seen", "last_seen"}:
            return _time_label(value)
        return "—" if value is None or value == "" else value

    records = snapshot_networks(app)
    if records:
        app.console.print(
            "[meta]Session history · Seen = distinct clients[/]"
            if width >= 56
            else "[meta]Session history[/]"
        )
    _page(
        app.console,
        "Network statistics",
        [label for label, _ in fields],
        records,
        render_row=lambda item: (cell(item[1], key) for _, key in fields),
    )


def run_client_analysis(app) -> None:
    records = [
        (n.get("ssid") or "Unnamed", client)
        for _, n in snapshot_networks(app)
        for client in sorted(n.get("clients") or ())
    ]
    _page(app.console, "Client history", ("Network", "Observed client"), records)


def run_probe_ssid_table(app) -> None:
    """Show SSIDs observed in airodump-ng Probed ESSIDs (including unassociated stations)."""
    stats = probe_stats_from_app(app)
    if not stats:
        app.console.print(
            "[warning]No probe SSIDs yet. Run a network scan first; unassociated stations "
            "also contribute Preferred Network List names.[/]"
        )
        return
    table = Table(
        show_header=True,
        header_style="bold magenta",
        box=box.MINIMAL,
        border_style=BORDER_STYLE,
        title="[bold blue]Probe SSIDs (client PNL)[/]",
    )
    table.add_column("#", style="cyan", justify="right")
    table.add_column("SSID", style="yellow")
    table.add_column("Stations", style="green", justify="right")
    table.add_column("Seen with AP", style="white")
    table.add_column("Lab SSID", style="magenta")
    for idx, stat in enumerate(stats[:40], 1):
        aps = ", ".join(stat.associated_bssids[:3]) if stat.associated_bssids else "-"
        if len(stat.associated_bssids) > 3:
            aps += "…"
        table.add_row(
            str(idx),
            literal(stat.ssid),
            str(stat.station_count),
            aps,
            "yes" if stat.usable else "no",
        )
    app.console.print(table)
    top = next((item for item in stats if item.usable), None)
    if top:
        app.console.print(
            f"[info]Most observed usable SSID:[/] [cyan]{escape(top.ssid)}[/] "
            f"([dim]{top.station_count} station(s)[/]) — used as Evil Twin default when no target SSID is selected."
        )


def _refresh_evidence_manifest(app) -> None:
    """Hash the session's capture material so the report can cite it.

    Hashing is bounded (``EVIDENCE_FILE_LIMIT`` files) so a large handshake
    directory cannot stall the menu; when the limit is hit the operator is told
    instead of silently getting a partial manifest.
    """
    from wifi.artifacts import evidence_path_for
    from wifi.evidence import build_manifest, evidence_files, read_manifest, write_manifest

    root = HANDSHAKE_DIR
    if not root.is_dir() or getattr(app, "dry_run", False):
        return
    target = evidence_path_for(app.logger.log_dir)
    if target.exists() or target.is_symlink():
        if read_manifest(target) is None:
            app.console.print("[warning]Unreadable evidence manifest preserved.[/]")
        else:
            app.console.print("[meta]Existing evidence baseline preserved.[/]")
        return
    sources = [Path(row["path"]) for row in getattr(app, "report_attachments", ())
               if isinstance(row, dict) and row.get("path") and Path(row["path"]).resolve() != root.resolve()]
    try:
        selected = list(islice(evidence_files(root, sources), EVIDENCE_FILE_LIMIT + 1))
        if not selected:
            return
        if len(selected) > EVIDENCE_FILE_LIMIT:
            app.console.print(
                f"[warning]Evidence manifest covers the first {EVIDENCE_FILE_LIMIT} files only.[/]"
            )
        manifest = build_manifest(root, session_id=app.logger.timestamp, paths=selected[:EVIDENCE_FILE_LIMIT])
        write_manifest(target, manifest)
    except (OSError, ValueError) as exc:
        app.console.print("[warning]Could not publish evidence manifest. Check the session log.[/]")
        app.logger.warning("Evidence manifest could not be written: %s", exc)


def run_generate_session_report(app) -> str:
    """Write the current session HTML report from collected logs."""
    if preview_action(app, "HTML export"):
        return "refused"
    networks = dict(snapshot_networks(app))
    attachments = list(getattr(app, "report_attachments", []) or [])
    app.console.print(
        f"[heading]Report preview[/] · {len(networks)} networks · {len(attachments)} attachments"
    )
    app.console.print(
        "Masked omits identifiers and logs. Private includes local identifiers and recent events."
    )
    choice = Prompt.ask(
        "Export", choices=["masked", "private", "cancel"], default="masked", console=app.console
    )
    if choice == "cancel":
        return "cancelled"
    # Keep the session's rogue AP findings, notes and capture evidence visible.
    app.logger.rogue_findings = tuple(getattr(app, "rogue_findings", ()) or ())
    notebook = getattr(app, "target_notes", None)
    app.logger.target_notes = tuple(notebook.all()) if notebook is not None else ()
    if choice == "private":
        _refresh_evidence_manifest(app)
    path = app.logger.generate_report(
        networks=networks,
        lab_sessions=attachments or None,
        masked=choice == "masked",
        # The report follows the menu language unless WIFIANGEL_LANG overrides.
        language=getattr(app, "language", None),
    )
    app.console.print("[success]HTML report saved[/]", literal(path))
    app.logger.info("Session HTML report generated: %s", path)
    return "ok"
