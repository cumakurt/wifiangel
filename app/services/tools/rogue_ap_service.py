"""Rogue AP / evil-twin detector tool (defensive analysis only)."""

from __future__ import annotations

import time
from collections import Counter
from typing import Any

from rich import box
from rich.markup import escape as escape_markup
from rich.table import Table

from app.services.runtime_helpers import snapshot_networks
from app.ui import BORDER_STYLE
from wifi.rogue_ap import RogueApFinding, analyze_rogue_aps, severity_counts, sort_findings

ROGUE_SNIFF_SECONDS = 15
DEAUTH_FLOOD_THRESHOLD = 20
_SEVERITY_STYLE = {"high": "red", "medium": "yellow", "low": "cyan"}


def run_rogue_ap_detector(app) -> tuple[RogueApFinding, ...]:
    """Analyze the scan snapshot (and optionally live frames) for rogue APs."""
    snapshot = snapshot_networks(app)
    if not snapshot:
        app.console.print("[bold red]No scan data. Run a network scan first.[/]")
        return ()

    probes = getattr(app, "probe_ssids", ()) or ()
    findings = list(analyze_rogue_aps(snapshot, probes))

    if _adapter_in_monitor_mode(app):
        findings.extend(_live_sniff_findings(app, snapshot))
    else:
        app.console.print("[meta]Interface is not in monitor mode; using scan snapshot only.[/]")

    ordered = sort_findings(findings)
    # Kept on the session so the HTML/JSON export can include them later.
    app.rogue_findings = ordered
    _render_findings(app, ordered)
    return ordered


def _adapter_in_monitor_mode(app) -> bool:
    adapter = getattr(app, "wifi_adapter", None)
    interface = getattr(app, "interface_name", None)
    if adapter is None or not interface:
        return False
    try:
        state = adapter.is_monitor_mode(interface)
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return False
    return state if isinstance(state, bool) else False


def _live_sniff_findings(app, snapshot: list[tuple[str, dict[str, Any]]]) -> list[RogueApFinding]:
    try:
        from scapy.all import Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas, Dot11Elt, RadioTap, sniff
    except Exception as exc:  # Scapy optional at runtime
        app.console.print(f"[warning]Live frame sniff unavailable ({exc}); snapshot only.[/]")
        return ()

    deauth_by_channel: Counter = Counter()
    beacon_pairs: set[tuple[str, str]] = set()

    def _observe(packet) -> None:
        try:
            if packet.haslayer(Dot11Deauth) or packet.haslayer(Dot11Disas):
                deauth_by_channel[_packet_channel(packet, RadioTap)] += 1
            if packet.haslayer(Dot11Beacon):
                dot11 = packet.getlayer(Dot11)
                ssid = _beacon_ssid(packet, Dot11Elt)
                if dot11 is not None and ssid:
                    beacon_pairs.add((ssid, str(dot11.addr2).lower()))
        except Exception:
            # A single malformed frame must not abort the capture window.
            return

    app.console.print(
        f"[info]Sniffing live frames on {app.interface_name} for {ROGUE_SNIFF_SECONDS}s "
        "(deauth/disassociation and beacon analysis)...[/]"
    )
    started = time.monotonic()
    try:
        sniff(
            iface=app.interface_name,
            prn=_observe,
            store=False,
            timeout=ROGUE_SNIFF_SECONDS,
        )
    except KeyboardInterrupt:
        app.console.print("[warning]Live sniff interrupted; continuing with collected findings.[/]")
    except (PermissionError, OSError) as exc:
        app.console.print(f"[warning]Live sniff failed ({exc}); using scan snapshot only.[/]")
        return ()
    except Exception as exc:
        app.console.print(f"[warning]Live sniff failed ({exc}); using scan snapshot only.[/]")
        return ()
    elapsed = max(0.0, time.monotonic() - started)

    return _sniff_results_to_findings(snapshot, deauth_by_channel, beacon_pairs, elapsed)


def _sniff_results_to_findings(
    snapshot: list[tuple[str, dict[str, Any]]],
    deauth_by_channel: Counter,
    beacon_pairs: set[tuple[str, str]],
    elapsed: float,
) -> list[RogueApFinding]:
    findings: list[RogueApFinding] = []
    for channel, count in sorted(deauth_by_channel.items(), key=lambda item: (item[0] is None, item[0] or 0)):
        if count < DEAUTH_FLOOD_THRESHOLD:
            continue
        findings.append(
            RogueApFinding(
                kind="deauth_flood",
                severity="high",
                ssid="-",
                bssid="-",
                channel=channel,
                detail=f"{count} deauth/disassociation frames in {elapsed:.0f}s",
            )
        )

    known_bssids: dict[str, set[str]] = {}
    for bssid, data in snapshot:
        if not isinstance(data, dict):
            continue
        ssid = str(data.get("ssid") or "").strip()
        if not ssid or ssid.lower() == "<hidden network>":
            continue
        known_bssids.setdefault(ssid, set()).add(_canonical_mac(bssid))

    for ssid, bssid in sorted(beacon_pairs):
        if ssid not in known_bssids or bssid in known_bssids[ssid]:
            continue
        findings.append(
            RogueApFinding(
                kind="new_bssid_beacon",
                severity="medium",
                ssid=ssid,
                bssid=bssid,
                channel=None,
                detail="Beacon with a known SSID from a BSSID absent from the scan snapshot",
            )
        )
    return findings


def _canonical_mac(value: Any) -> str:
    compact = str(value or "").replace(":", "").replace("-", "").replace(".", "").lower()
    if len(compact) == 12:
        return ":".join(compact[index : index + 2] for index in range(0, 12, 2))
    return compact


def _packet_channel(packet, radiotap_layer) -> int | None:
    if not packet.haslayer(radiotap_layer):
        return None
    header = packet.getlayer(radiotap_layer)
    channel = getattr(header, "Channel", None)
    frequency = getattr(channel, "freq", channel)
    if not isinstance(frequency, int) or frequency <= 0:
        return None
    if 2400 <= frequency <= 2500:
        return (frequency - 2407) // 5
    if 4900 <= frequency <= 5900:
        return (frequency - 5000) // 5
    return None


def _beacon_ssid(packet, ie_layer) -> str | None:
    element = packet.getlayer(ie_layer)
    for _ in range(16):
        if element is None:
            return None
        if getattr(element, "ID", None) == 0:
            info = getattr(element, "info", b"")
            raw = bytes(info) if not isinstance(info, str) else info.encode("utf-8", errors="replace")
            ssid = raw.decode("utf-8", errors="replace").strip()
            return ssid or None
        payload = getattr(element, "payload", None)
        element = payload.getlayer(ie_layer) if payload is not None else None
    return None


def _render_findings(app, findings: tuple[RogueApFinding, ...]) -> None:
    table = Table(title="[bold blue]Rogue AP Detector[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Severity", style="bold")
    table.add_column("Kind", style="cyan")
    table.add_column("SSID", style="green")
    table.add_column("BSSID", style="magenta")
    table.add_column("Channel", style="yellow", justify="right")
    table.add_column("Detail", style="white")
    for finding in findings:
        color = _SEVERITY_STYLE.get(finding.severity, "white")
        table.add_row(
            f"[{color}]{escape_markup(finding.severity)}[/]",
            escape_markup(finding.kind),
            escape_markup(finding.ssid or "-"),
            escape_markup(finding.bssid or "-"),
            "-" if finding.channel is None else str(finding.channel),
            escape_markup(finding.detail),
        )
    if not findings:
        table.add_row("-", "-", "-", "-", "-", "No rogue AP indicators observed")
    app.console.print(table)

    counts = severity_counts(findings)
    summary = ", ".join(f"{severity}={count}" for severity, count in counts.items()) or "none"
    app.console.print(f"[meta]Finding counts: {summary}[/]")
    for finding in findings:
        app.logger.info(
            "Rogue AP finding: severity=%s kind=%s ssid=%s bssid=%s channel=%s detail=%s",
            finding.severity,
            finding.kind,
            finding.ssid,
            finding.bssid,
            finding.channel,
            finding.detail,
        )
    app.console.print(
        "[meta]Absence of findings is not proof of a clean RF environment; "
        "scan coverage and monitor-mode visibility are limited.[/]"
    )
