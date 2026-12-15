"""Network scan and packet aggregation services."""

from __future__ import annotations

import os
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Optional

from adapters.system_tools import terminate_process
from attacks.commands import airodump_network_discovery
from app.services.runtime_helpers import ensure_networks_lock, snapshot_networks
from app.services.system.adapter_watchdog import (
    AdapterTransition,
    AdapterWatchdog,
)
from app.ui import create_scan_results_table
from app.ui.components import literal
from config import TMP_DIR
from wifi.airodump_csv import (
    ap_row_to_network_fields,
    parse_airodump_csv,
    probed_essids_by_bssid,
    station_client_signals,
)
from wifi.bands import BAND_6GHZ, band_for_channel
from wifi.probes import summarize_probe_ssids
from wifi.packets import get_security_info as packet_get_security_info
from wifi.packets import parse_client_observation, parse_network_observation


def _start_scan_process(app, argv: list[str]) -> Optional[subprocess.Popen]:
    """Start airodump-ng through the owned-children runner so exit can reap it."""
    runner = getattr(app, "command_runner", None)
    if runner is not None:
        return runner.popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def scan_band_hint(scan_band: str, channel: int) -> Optional[str]:
    """Return a band label only when the channel number is unambiguous.

    6 GHz reuses low channel numbers and overlaps 5 GHz, so in an ``abg6`` scan
    a low channel cannot be attributed to any one band. Only channels above
    177 (6 GHz only) are labelled here; CSV exports carry no band column.
    """
    if scan_band != "abg6" or channel <= 0:
        return None
    hint = band_for_channel(channel)
    return hint if hint == BAND_6GHZ else None


def adapter_change_handler(app):
    """Build a one-shot handler that stops the scan when monitor mode is lost."""
    notified = threading.Event()

    def handle(transition: AdapterTransition) -> None:
        if transition.kind not in {"lost", "mode_changed"} or notified.is_set():
            return
        notified.set()
        app.scanning = False
        interface = transition.state.interface
        app.logger.warning(
            "Adapter watchdog: %s on %s; scan stopped", transition.kind, interface
        )
        app.console.print(
            f"[warning]Monitor mode dropped on {interface}; scan stopped.[/]"
        )

    return handle


def _start_adapter_watchdog(app) -> Optional[AdapterWatchdog]:
    if getattr(app, "dry_run", False):
        return None
    adapter = getattr(app, "wifi_adapter", None)
    interface = getattr(app, "interface_name", None)
    if adapter is None or not interface or not hasattr(adapter, "get_interface_type"):
        return None
    return AdapterWatchdog(
        adapter,
        interface,
        interval_seconds=float(getattr(app, "watchdog_interval_seconds", 5.0) or 5.0),
        on_change=adapter_change_handler(app),
    )


def run_airodump_scan_loop(app) -> None:
    """Passive discovery via airodump-ng CSV; merge rows into app.networks."""
    tmp = Path(TMP_DIR)
    tmp.mkdir(parents=True, exist_ok=True)
    prefix = tmp / f"wa_scan_{os.getpid()}_{threading.get_ident()}_{int(time.time() * 1000)}"
    csv_path = Path(f"{prefix}-01.csv")
    band = getattr(app, "scan_band", "abg") or "abg"
    argv = airodump_network_discovery(app.interface_name, prefix, write_interval=1, band=band)
    proc: Optional[subprocess.Popen] = None
    watchdog: Optional[AdapterWatchdog] = None
    last_stat: Optional[tuple[int, int]] = None
    try:
        proc = _start_scan_process(app, argv)
        watchdog = _start_adapter_watchdog(app)
        if watchdog is not None:
            watchdog.start()
        while app.scanning:
            time.sleep(1.05)
            if proc is None or proc.poll() is not None:
                app.scanning = False
                app.logger.error(f"Background process stopped (code {getattr(proc, 'returncode', 'unknown')})")
                break
            if not csv_path.is_file():
                continue
            try:
                stat = csv_path.stat()
                current = (int(stat.st_mtime_ns), int(stat.st_size))
                if last_stat == current:
                    continue
                last_stat = current
                aps, stas = parse_airodump_csv(csv_path)
                station_signals = station_client_signals(stas)
                by_bssid = {bssid: set(macs) for bssid, macs in station_signals.items()}
                probed_map = probed_essids_by_bssid(stas)
                probe_stats = summarize_probe_ssids(stas)
                now = datetime.now()
                with ensure_networks_lock(app):
                    app.probe_ssids = probe_stats
                    for ap in aps:
                        fields = ap_row_to_network_fields(ap)
                        if not fields:
                            continue
                        bssid = fields["bssid"]
                        ch = int(fields["channel"] or 0)
                        ssid_val = fields["ssid"]
                        sig = int(fields["signal"])
                        cipher_str = str(fields["cipher"])
                        beacons = int(fields["beacons"])
                        wps = bool(fields["wps"])
                        data_packets = int(fields.get("data_packets") or 0)
                        st_clients = by_bssid.get(bssid, set())
                        client_signals = dict(station_signals.get(bssid, {}))
                        probes = set(probed_map.get(bssid, set()))
                        band_hint = scan_band_hint(band, ch)
                        if bssid not in app.networks:
                            app.networks[bssid] = {
                                "ssid": ssid_val,
                                "signal": sig,
                                "cipher": cipher_str,
                                "clients": set(st_clients),
                                "client_signals": client_signals,
                                "probes": probes,
                                "channel": ch if ch > 0 else 0,
                                "first_seen": now,
                                "last_seen": now,
                                "packets": beacons,
                                "data_packets": data_packets,
                                "wps": wps,
                            }
                            if band_hint is not None:
                                app.networks[bssid]["band"] = band_hint
                        else:
                            prev = app.networks[bssid]
                            upd = {
                                "last_seen": now,
                                "signal": sig,
                                "packets": max(prev["packets"], beacons),
                                "data_packets": max(prev.get("data_packets", 0), data_packets),
                                "cipher": cipher_str,
                                "wps": wps or prev.get("wps", False),
                                # The CSV export is the authority for the associated
                                # station list; merging would keep departed clients
                                # in deauth and targeting decisions forever.
                                "clients": set(st_clients),
                                "client_signals": client_signals,
                                "probes": probes,
                            }
                            if ch > 0:
                                upd["channel"] = ch
                            if band_hint is not None:
                                upd["band"] = band_hint
                            if (
                                ssid_val
                                and ssid_val != "<Hidden Network>"
                                and prev.get("ssid") == "<Hidden Network>"
                            ):
                                upd["ssid"] = ssid_val
                            app.networks[bssid].update(upd)
            except Exception as exc:
                if app.scanning:
                    app.logger.error(f"airodump CSV merge error: {exc}")
    finally:
        if watchdog is not None:
            watchdog.stop()
        terminate_process(proc, timeout=3)
        try:
            for p in prefix.parent.glob(prefix.name + "*"):
                p.unlink(missing_ok=True)
        except OSError:
            pass


def run_results_updater(app) -> None:
    while app.scanning:
        try:
            render_results_table(app)
            time.sleep(0.3)
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            app.logger.error(f"Results display stopped: {exc}")
            app.scanning = False


def run_scan_networks(app, *, live_table: bool = True) -> None:
    if not live_table:
        app.logger.info("A visible live display is required")
    app._suppress_live_updates = False
    try:
        app.live.start()
    except (OSError, RuntimeError, ValueError) as exc:
        app.logger.error("Could not open live display: %s", exc)
        app.scanning = False
        return

    ensure_networks_lock(app)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(run_airodump_scan_loop, app), executor.submit(run_results_updater, app)]
        try:
            while app.scanning:
                time.sleep(0.1)
                for future in futures:
                    if future.done() and future.exception():
                        app.logger.error(f"Scan thread error: {future.exception()}")
                        app.scanning = False
                        break
        except KeyboardInterrupt:
            app.scanning = False
            app.console.print("\n[bold yellow]Stopping network scan...[/]")
        finally:
            app.scanning = False
            try:
                app.live.stop()
            except (OSError, RuntimeError, ValueError) as exc:
                app.logger.warning("Background cleanup: %s", exc)
            for future in futures:
                try:
                    future.result(timeout=2.0)
                except Exception as exc:
                    app.logger.warning("Background cleanup: %s", exc)
            app.logger.info("Network scan stopped")


def handle_packet(app, pkt) -> None:
    try:
        network_observation = parse_network_observation(pkt)
        if network_observation:
            with ensure_networks_lock(app):
                bssid = network_observation.bssid
                ch = network_observation.channel
                if ch <= 0:
                    ch = int(getattr(app, "_current_scan_channel", 0) or 0)
                ssid_val = network_observation.ssid
                if bssid not in app.networks:
                    app.networks[bssid] = {
                        "ssid": ssid_val,
                        "signal": network_observation.signal,
                        "cipher": "/".join(network_observation.security),
                        "clients": set(),
                        "channel": ch,
                        "first_seen": datetime.now(),
                        "last_seen": datetime.now(),
                        "packets": 1,
                        "data_packets": 0,
                        "wps": network_observation.wps,
                    }
                    app.logger.debug(f"New network found: {network_observation.ssid} ({bssid})")
                else:
                    prev = app.networks[bssid]
                    upd = {
                        "last_seen": datetime.now(),
                        "signal": network_observation.signal,
                        "packets": prev["packets"] + 1,
                    }
                    if ch > 0:
                        upd["channel"] = ch
                    if (
                        ssid_val
                        and ssid_val != "<Hidden Network>"
                        and prev.get("ssid") == "<Hidden Network>"
                    ):
                        upd["ssid"] = ssid_val
                    app.networks[bssid].update(upd)
            return

        client_observation = parse_client_observation(pkt)
        if not client_observation:
            return

        with ensure_networks_lock(app):
            bssid = client_observation.bssid
            if bssid in app.networks:
                app.networks[bssid]["data_packets"] += 1

                src = client_observation.src
                dst = client_observation.dst

                if src and src != bssid and src not in app.networks[bssid]["clients"]:
                    app.networks[bssid]["clients"].add(src)
                    app.logger.debug(f"New client found: {src} -> {app.networks[bssid]['ssid']}")

                if dst and dst != bssid and dst not in app.networks[bssid]["clients"]:
                    app.networks[bssid]["clients"].add(dst)
                    app.logger.debug(f"New client found: {dst} -> {app.networks[bssid]['ssid']}")
    except Exception as exc:
        app.logger.error(f"Packet processing error: {exc}")


def get_security(pkt):
    return "/".join(packet_get_security_info(pkt))


def render_results_table(app) -> None:
    if getattr(app, "_suppress_live_updates", False):
        return
    table = create_scan_results_table()

    for idx, (bssid, data) in enumerate(snapshot_networks(app), 1):
        table.add_row(
            str(idx),
            bssid,
            literal(data["ssid"]),
            str(data["channel"]),
            literal(data["cipher"]),
            str(data["signal"]),
            str(len(data["clients"])),
        )

    try:
        app.live.update(table, refresh=True)
    except (RuntimeError, OSError, ValueError) as exc:
        app.logger.warning("Display unavailable: %s", exc)
        app.scanning = False
