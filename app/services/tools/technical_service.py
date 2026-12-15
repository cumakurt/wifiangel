"""Technical intelligence tools for WiFiAngel."""

from __future__ import annotations

import os
import shlex
import subprocess
import time
from pathlib import Path

from rich import box
from rich.live import Live
from rich.markup import escape as escape_markup
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

from adapters.system_tools import terminate_process
from adapters.system_tools.capabilities import collect_interface_capabilities
from app.i18n import current_language, t
from app.ui import BORDER_STYLE, render_menu_panel
from attacks.hashcat_jobs import CorruptJobStoreError, HashcatJobStore
from attacks.parsers import parse_hashcat_show_passwords
from config import HANDSHAKE_DIR, TMP_DIR
from wifi.artifacts import best_artifacts_by_identity, index_capture_artifacts
from wifi.advanced_tools import (
    analyze_rf_environment,
    analyze_wps_risk,
    build_wordlist_intelligence,
    check_capture_health,
    optimize_channel_hopper,
    validate_handshake_pmkid,
)
from wifi.capture_quality import analyze_capture_quality
from wifi.channel_hopper import build_adaptive_channel_plan
from wifi.client_profiler import build_client_profiles
from wifi.frame_intelligence import analyze_pcap_frames, summarize_network_security
from wifi.telemetry import PacketRateCounter
from wifi.wps_pin import parse_reaver_lockout, parse_reaver_progress, wps_pins_from_bssid


def run_technical_intelligence_menu(app) -> None:
    """Run the technical intelligence submenu."""
    while True:
        language = current_language(app)
        render_menu_panel(
            app.console,
            heading=t("Technical intelligence", language=language),
            items=[
                ("1", t("Capture quality and replay verifier", language=language)),
                ("2", t("802.11 frame intelligence", language=language)),
                ("3", t("Handshake artifact index", language=language)),
                ("4", t("Hashcat job manager", language=language)),
                ("5", t("PMF / WPA3 compatibility detector", language=language)),
                ("6", t("Target client profiler", language=language)),
                ("7", t("Interface capability profiler", language=language)),
                ("8", t("Live packet-rate telemetry", language=language)),
                ("9", t("Adaptive channel plan", language=language)),
                ("10", t("RF environment profiler", language=language)),
                ("11", t("Handshake Validator Pro", language=language)),
                ("12", t("Wordlist intelligence", language=language)),
                ("13", t("Capture health checker", language=language)),
                ("14", t("WPS risk analyzer", language=language)),
                ("15", t("Channel Hopper Optimizer", language=language)),
                ("16", t("WPS PIN and lockout checker", language=language)),
                ("0", t("Back", language=language)),
            ],
        )
        choice = Prompt.ask(f"[heading]{t('Option', language=language)}[/]")
        actions = {
            "1": run_capture_quality_tool,
            "2": run_frame_intelligence_tool,
            "3": run_artifact_index_tool,
            "4": run_hashcat_job_manager,
            "5": run_pmf_wpa3_detector,
            "6": run_target_client_profiler,
            "7": run_interface_capability_profiler,
            "8": run_live_packet_rate_telemetry,
            "9": run_adaptive_channel_plan,
            "10": run_rf_environment_profiler,
            "11": run_handshake_validator_pro,
            "12": run_wordlist_intelligence,
            "13": run_capture_health_checker,
            "14": run_wps_risk_analyzer,
            "15": run_channel_hopper_optimizer,
            "16": run_wps_pin_tool,
        }
        if choice == "0":
            return
        action = actions.get(choice)
        if action:
            action(app)


def run_capture_quality_tool(app) -> None:
    path = _prompt_existing_file("Capture or hash file", default=str(HANDSHAKE_DIR))
    if not path:
        return
    bssid = Prompt.ask("Expected BSSID (optional)", default="").strip() or None
    essid = Prompt.ask("Expected ESSID (optional)", default="").strip() or None
    report = analyze_capture_quality(path, bssid=bssid, essid=essid)

    table = Table(title="[bold blue]Capture Quality[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Value", style="white")
    table.add_row("File", report.path)
    table.add_row("Format", report.format)
    table.add_row("Score", str(report.score))
    table.add_row("Verdict", report.verdict)
    table.add_row("Replay pairs", str(report.replay_pairs))
    table.add_row("EAPOL messages", ", ".join(f"{k}:{v}" for k, v in report.eapol_messages.items()) or "-")
    table.add_row("Hash records", f"PMKID={report.pmkid_records}, EAPOL={report.eapol_hash_records}")
    table.add_row("Reasons", "\n".join(report.reasons))
    app.console.print(table)


def run_frame_intelligence_tool(app) -> None:
    source = Prompt.ask("Analyze [current] scan data or [file] pcap?", choices=["current", "file"], default="current")
    if source == "file":
        path = _prompt_existing_file("PCAP/CAP/PCAPNG file", default=str(HANDSHAKE_DIR))
        if not path:
            return
        report = analyze_pcap_frames(path)
        table = Table(title="[bold blue]802.11 Frame Intelligence[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")
        table.add_row("Total frames", str(report.total_frames))
        table.add_row("Frame counts", ", ".join(f"{k}:{v}" for k, v in report.frame_counts.items()) or "-")
        table.add_row("Top BSSIDs", ", ".join(f"{k}:{v}" for k, v in list(report.bssids.items())[:5]) or "-")
        table.add_row("Top SSIDs", ", ".join(f"{k}:{v}" for k, v in list(report.ssids.items())[:5]) or "-")
        table.add_row("RSN profiles", str(len(report.rsn_profiles)))
        table.add_row("PMF required", str(report.pmf_required_networks))
        table.add_row("WPA3 capable", str(report.wpa3_networks))
        app.console.print(table)
        return

    if not app.networks:
        app.console.print("[bold red]No networks found. Please scan first.[/]")
        return
    _print_security_profile_table(app)


def run_artifact_index_tool(app) -> None:
    root_input = Prompt.ask("Artifact root", default=str(HANDSHAKE_DIR))
    root = Path(root_input).expanduser()
    if not root.exists():
        app.console.print(f"[bold red]Path not found: {root}[/]")
        return
    index_path = TMP_DIR / "capture_artifact_index.json"
    artifacts = index_capture_artifacts(root, index_path=index_path)
    best = best_artifacts_by_identity(artifacts)

    table = Table(title="[bold blue]Capture Artifact Index[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Best", style="green", justify="center")
    table.add_column("Identity", style="cyan")
    table.add_column("Score", style="yellow", justify="right")
    table.add_column("Verdict", style="magenta")
    table.add_column("File", style="white")
    for artifact in sorted(artifacts, key=lambda item: (-item.quality_score, item.path))[:40]:
        identity = artifact.inferred_bssid or artifact.inferred_ssid or artifact.sha256[:12]
        table.add_row("yes" if best.get(identity) == artifact else "", identity, str(artifact.quality_score), artifact.verdict, artifact.path)
    app.console.print(table)
    app.console.print(f"[success]Index written to {index_path}[/]")


def run_hashcat_job_manager(app) -> None:
    store = HashcatJobStore(TMP_DIR / "hashcat_jobs.json")
    while True:
        render_menu_panel(
            app.console,
            heading="Hashcat job manager",
            items=[
                ("1", "Create dictionary / rules job"),
                ("2", "Create mask job (-a 3)"),
                ("3", "List jobs"),
                ("4", "Show command and restore argv"),
                ("5", "Update job status"),
                ("6", "Run queued job"),
                ("7", "Resume job from session (--restore)"),
                ("0", "Back"),
            ],
        )
        choice = Prompt.ask("[heading]Option[/]")
        if choice == "0":
            return
        if choice == "1":
            _create_hashcat_job(app, store, attack_mode=0)
        elif choice == "2":
            _create_hashcat_job(app, store, attack_mode=3)
        elif choice == "3":
            _print_hashcat_jobs(app, store)
        elif choice == "4":
            jobs = store.list_jobs()
            job = _select_job(app, jobs)
            if job:
                app.console.print(Panel(_format_command(job.command()), title=f"Job {job.job_id}", border_style=BORDER_STYLE, box=box.MINIMAL))
                app.console.print(Panel(_format_command(job.restore_command()), title="Restore", border_style=BORDER_STYLE, box=box.MINIMAL))
        elif choice == "5":
            jobs = store.list_jobs()
            job = _select_job(app, jobs)
            if job:
                status = Prompt.ask("New status", choices=["queued", "running", "paused", "complete", "failed"], default=job.status)
                store.update_status(job.job_id, status)
                app.console.print("[success]Status updated.[/]")
        elif choice == "6":
            job = _select_job(
                app,
                [item for item in store.list_jobs() if item.status in {"queued", "paused"}],
            )
            if job:
                run_hashcat_job(app, store, job)
        elif choice == "7":
            job = _select_job(app, [item for item in store.list_jobs() if item.status == "paused"])
            if job:
                run_hashcat_job(app, store, job, restore=True)


def run_pmf_wpa3_detector(app) -> None:
    if not app.networks:
        app.console.print("[bold red]No networks found. Please scan first.[/]")
        return
    _print_security_profile_table(app)


def run_target_client_profiler(app) -> None:
    if not app.networks:
        app.console.print("[bold red]No networks found. Please scan first.[/]")
        return
    profiles = build_client_profiles(app.networks)
    table = Table(title="[bold blue]Target Client Profiles[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("MAC", style="cyan")
    table.add_column("Vendor", style="green")
    table.add_column("Networks", style="yellow")
    table.add_column("Best dBm", style="magenta", justify="right")
    table.add_column("Score", style="white", justify="right")
    for profile in profiles[:40]:
        table.add_row(
            profile.mac,
            profile.vendor,
            ", ".join(profile.associated_networks),
            str(profile.best_signal),
            f"{profile.target_score:.2f}",
        )
    app.console.print(table)


def run_interface_capability_profiler(app) -> None:
    caps = collect_interface_capabilities(app.command_runner, app.interface_name)
    table = Table(title="[bold blue]Interface Capability Profile[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Capability", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Interface", caps.interface)
    table.add_row("Type", caps.interface_type)
    table.add_row("Modes", ", ".join(caps.supported_modes) or "-")
    table.add_row("Channels", ", ".join(str(ch) for ch in caps.channels[:40]) or "-")
    table.add_row("Monitor", "yes" if caps.supports_monitor else "no")
    table.add_row("AP mode", "yes" if caps.supports_ap else "no")
    table.add_row("5 GHz", "yes" if caps.supports_5ghz else "no")
    table.add_row("HT/VHT/HE", f"{caps.supports_ht}/{caps.supports_vht}/{caps.supports_he}")
    table.add_row("Recommended modules", "\n".join(caps.recommended_modules))
    app.console.print(table)


def run_live_packet_rate_telemetry(app) -> None:
    duration = IntPrompt.ask("Telemetry duration seconds", default=15)
    counter = PacketRateCounter()
    start = time.time()

    try:
        from scapy.all import sniff
    except Exception as exc:
        app.console.print(f"[bold red]Scapy is required for telemetry: {exc}[/]")
        return

    def _render_table():
        snapshot = counter.snapshot(time.time() - start)
        table = Table(title="[bold blue]Live Packet Rate Telemetry[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
        table.add_column("Frame", style="cyan")
        table.add_column("Count", style="yellow", justify="right")
        table.add_column("Rate/s", style="green", justify="right")
        for frame_type, count in snapshot.counts.items():
            table.add_row(frame_type, str(count), str(snapshot.rates_per_second.get(frame_type, 0.0)))
        if not snapshot.counts:
            table.add_row("waiting", "0", "0.0")
        return table

    app.console.print(f"[info]Sniffing on {app.interface_name} for {duration} seconds...[/]")
    try:
        with Live(_render_table(), refresh_per_second=4, console=app.console) as live:
            def _observe(pkt):
                counter.observe_packet(pkt)
                live.update(_render_table())

            sniff(iface=app.interface_name, prn=_observe, timeout=duration, store=False)
    except PermissionError:
        app.console.print("[bold red]Packet telemetry requires root privileges and monitor-mode access.[/]")
    except Exception as exc:
        app.console.print(f"[bold red]Telemetry failed: {exc}[/]")


def run_adaptive_channel_plan(app) -> None:
    if not app.networks:
        app.console.print("[bold red]No networks found. Please scan first.[/]")
        return
    plan = build_adaptive_channel_plan(app.networks)
    table = Table(title="[bold blue]Adaptive Channel Plan[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Rank", style="cyan", justify="right")
    table.add_column("Channel", style="green", justify="right")
    table.add_column("Band", style="yellow")
    table.add_column("Dwell ms", style="magenta", justify="right")
    table.add_column("Score", style="white", justify="right")
    table.add_column("Reason", style="cyan")
    for idx, entry in enumerate(plan[:20], 1):
        table.add_row(str(idx), str(entry.channel), entry.band, str(entry.dwell_ms), f"{entry.score:.2f}", entry.reason)
    app.console.print(table)


def run_rf_environment_profiler(app) -> None:
    if not app.networks:
        app.console.print("[bold red]No networks found. Please scan first.[/]")
        return
    report = analyze_rf_environment(app.networks)
    table = Table(title="[bold blue]RF Environment Profile[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Channel", style="cyan", justify="right")
    table.add_column("APs", style="yellow", justify="right")
    table.add_column("Avg dBm", style="green", justify="right")
    table.add_column("Overlap", style="magenta", justify="right")
    table.add_column("Count pressure", style="white", justify="right")
    table.add_column("Interference", style="red")
    for item in sorted(report.channels, key=lambda row: row.channel):
        table.add_row(
            str(item.channel),
            str(item.ap_count),
            str(item.avg_signal),
            str(item.overlap_ap_count),
            f"{item.noise_score:.2f}",
            item.interference,
        )
    app.console.print(table)
    app.console.print(
        "[meta]Pressure is derived from observed AP/station counts, not a measured noise floor.[/]"
    )
    if report.best_attack_channels:
        app.console.print(f"[success]Best channels for targeting:[/] {', '.join(str(ch) for ch in report.best_attack_channels)}")


def run_handshake_validator_pro(app) -> None:
    path = _prompt_existing_file("Capture/hash file", default=str(HANDSHAKE_DIR))
    if not path:
        app.console.print("[bold red]No valid capture file selected.[/]")
        return
    bssid = Prompt.ask("Expected BSSID (optional)", default="").strip() or None
    report = validate_handshake_pmkid(path, expected_bssid=bssid, command_runner=app.command_runner)
    table = Table(title="[bold blue]Handshake Validator Pro[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Value", style="white")
    table.add_row("File", report.path)
    table.add_row("Quality score", str(report.quality_score))
    table.add_row("Quality verdict", report.quality_verdict)
    table.add_row("BSSID matched", "yes" if report.bssid_matched else "no")
    table.add_row("aircrack-ng", report.aircrack_result)
    table.add_row("hcxhashtool", report.hcx_result)
    table.add_row("Final verdict", report.verdict)
    table.add_row("Notes", "\n".join(report.notes))
    app.console.print(table)


def run_wordlist_intelligence(app) -> None:
    if app.selected_network and app.selected_network in app.networks:
        network = app.networks[app.selected_network]
        default_ssid = str(network.get("ssid", ""))
        default_bssid = str(app.selected_network)
    else:
        default_ssid = ""
        default_bssid = ""
    ssid = Prompt.ask("Target SSID", default=default_ssid).strip()
    if not ssid:
        app.console.print("[bold red]SSID is required for wordlist generation.[/]")
        return
    bssid = Prompt.ask("Target BSSID (optional)", default=default_bssid).strip()
    extra = Prompt.ask("Extra keywords (comma separated)", default="").strip()
    max_words = IntPrompt.ask("Max generated words", default=120)
    suggestions = build_wordlist_intelligence(
        ssid=ssid,
        bssid=bssid,
        extra_keywords=[item.strip() for item in extra.split(",") if item.strip()],
        max_words=max_words,
    )
    table = Table(title="[bold blue]Wordlist Intelligence[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Rank", style="cyan", justify="right")
    table.add_column("Candidate", style="white")
    table.add_column("Source", style="yellow")
    table.add_column("Score", style="green", justify="right")
    for idx, item in enumerate(suggestions[:50], 1):
        table.add_row(str(idx), item.value, item.source, str(item.score))
    app.console.print(table)
    save = Confirm.ask("Save generated words to file?", default=False)
    if save:
        output = Prompt.ask("Output path", default=str(TMP_DIR / "wordlist_intelligence.txt")).strip()
        path = Path(output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(item.value for item in suggestions), encoding="utf-8")
        app.console.print(f"[success]Wordlist written to {path}[/]")


def run_capture_health_checker(app) -> None:
    path = _prompt_existing_file("Capture/hash file", default=str(HANDSHAKE_DIR))
    if not path:
        app.console.print("[bold red]No valid capture file selected.[/]")
        return
    report = check_capture_health(path)
    table = Table(title="[bold blue]Capture Health Checker[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("File", report.path)
    table.add_row("Format", report.format)
    table.add_row("Total records", str(report.total_records))
    table.add_row("Valid records", str(report.valid_records))
    table.add_row("Duplicate records", str(report.duplicate_records))
    table.add_row("Corrupted records", str(report.corrupted_records))
    table.add_row("Verdict", report.verdict)
    table.add_row("Notes", "\n".join(report.notes))
    app.console.print(table)


def run_wps_risk_analyzer(app) -> None:
    if not app.networks:
        app.console.print("[bold red]No networks found. Please scan first.[/]")
        return
    bssids = list(app.networks.keys())
    default_idx = 1 if bssids else 0
    for idx, bssid in enumerate(bssids, 1):
        ssid = app.networks[bssid].get("ssid", "<Hidden>")
        app.console.print(f"{idx}. {ssid} [{bssid}]")
    selection = IntPrompt.ask("Select target network", default=default_idx)
    if not 1 <= selection <= len(bssids):
        app.console.print("[warning]Invalid selection.[/]")
        return
    bssid = bssids[selection - 1]
    network = dict(app.networks[bssid])
    network["bssid"] = bssid
    lock_state = Prompt.ask("WPS lock state", choices=["unknown", "unlocked", "locked"], default="unknown")
    rate_hint = Prompt.ask("Rate-limit hint", default="unknown").strip() or "unknown"
    report = analyze_wps_risk(network, lock_state=lock_state, rate_limit_hint=rate_hint)
    table = Table(title="[bold blue]WPS Risk Analyzer[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("SSID", report.ssid)
    table.add_row("BSSID", report.bssid)
    table.add_row("Lock state", report.lock_state)
    table.add_row("Rate limit", report.rate_limit_hint)
    table.add_row("Success window", report.success_window)
    table.add_row("Risk score", str(report.risk_score))
    table.add_row("Recommendation", report.recommendation)
    app.console.print(table)


def run_wps_pin_tool(app) -> None:
    """Derive default WPS PIN candidates and summarize a reaver log."""
    bssid = str(getattr(app, "selected_network", "") or "").strip()
    if not bssid:
        bssid = Prompt.ask("Target BSSID", default="").strip()
    if not bssid:
        app.console.print("[bold red]A target BSSID is required.[/]")
        return
    try:
        candidates = wps_pins_from_bssid(bssid)
    except ValueError as exc:
        app.console.print(f"[bold red]Invalid BSSID: {escape_markup(str(exc))}[/]")
        return

    table = Table(title="[bold blue]WPS PIN Candidates[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Rank", style="cyan", justify="right")
    table.add_column("BSSID", style="magenta")
    table.add_column("Candidate PIN", style="green")
    table.add_column("Valid checksum", style="yellow", justify="center")
    for idx, pin in enumerate(candidates, 1):
        table.add_row(str(idx), escape_markup(bssid), pin, "yes")
    app.console.print(table)
    app.console.print(
        "[meta]Well-known default-PIN algorithms for authorized lab use only. "
        "Hardware may use a device-specific or random PIN.[/]"
    )

    log_input = Prompt.ask("Reaver log/output path (optional)", default="").strip()
    if not log_input:
        return
    log_path = Path(log_input).expanduser()
    if not log_path.is_file():
        app.console.print(f"[warning]Reaver log not found: {escape_markup(str(log_path))}[/]")
        return
    try:
        text = _read_text_tail(log_path)
    except OSError as exc:
        app.console.print(f"[bold red]Could not read reaver log: {escape_markup(str(exc))}[/]")
        return

    lockout = parse_reaver_lockout(text)
    progress = parse_reaver_progress(text)
    state = Table(title="[bold blue]Reaver Lockout / Progress[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    state.add_column("Field", style="cyan", no_wrap=True)
    state.add_column("Value", style="white")
    state.add_row("Locked / rate limited", "yes" if lockout["locked"] else "no")
    wait_seconds = lockout["wait_seconds"]
    state.add_row("Wait seconds", "-" if wait_seconds is None else str(wait_seconds))
    state.add_row("Message", escape_markup(lockout["message"]) or "-")
    state.add_row("Current PIN", progress["pin"] or "-")
    state.add_row("PSK", "recovered (value not printed)" if progress["psk"] else "-")
    percent = progress["percent"]
    state.add_row("Progress", "-" if percent is None else f"{percent:.2f}%")
    app.console.print(state)


def run_channel_hopper_optimizer(app) -> None:
    if not app.networks:
        app.console.print("[bold red]No networks found. Please scan first.[/]")
        return
    optimized = optimize_channel_hopper(app.networks)
    table = Table(title="[bold blue]Channel Hopper Optimizer[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("Rank", style="cyan", justify="right")
    table.add_column("Channel", style="green", justify="right")
    table.add_column("Dwell ms", style="yellow", justify="right")
    table.add_column("Hop interval ms", style="magenta", justify="right")
    table.add_column("Score", style="white", justify="right")
    table.add_column("Reason", style="cyan")
    for idx, entry in enumerate(optimized[:25], 1):
        table.add_row(
            str(idx),
            str(entry.channel),
            str(entry.dwell_ms),
            str(entry.hop_interval_ms),
            f"{entry.score:.2f}",
            entry.reason,
        )
    app.console.print(table)


def _print_security_profile_table(app) -> None:
    table = Table(title="[bold blue]PMF / WPA3 Compatibility[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("SSID", style="cyan")
    table.add_column("Cipher", style="yellow")
    table.add_column("WPA3", style="green", justify="center")
    table.add_column("PMF", style="magenta", justify="center")
    table.add_column("Hint", style="white")
    for network in app.networks.values():
        profile = summarize_network_security(network)
        pmf = "required" if profile["pmf_required"] else "capable" if profile["pmf_capable"] else "-"
        table.add_row(
            profile["ssid"],
            profile["cipher"],
            "yes" if profile["wpa3"] else "no",
            pmf,
            profile["hint"],
        )
    app.console.print(table)


def _create_hashcat_job(app, store: HashcatJobStore, *, attack_mode: int) -> None:
    hash_file = _prompt_existing_file("Hash file", default=str(HANDSHAKE_DIR))
    if not hash_file:
        app.console.print("[warning]Hash file not found.[/]")
        return
    wordlist = Path("-")
    rules = ""
    mask = ""
    if attack_mode == 3:
        mask = Prompt.ask("Mask", default="?d?d?d?d?d?d?d?d").strip()
        if not _valid_hashcat_mask(mask):
            app.console.print("[warning]Invalid mask. Use hashcat charset tokens only (for example ?d?l?u).[/]")
            return
    else:
        wordlist_path = _prompt_existing_file("Wordlist file", default="wordlists")
        if not wordlist_path:
            app.console.print("[warning]Wordlist not found.[/]")
            return
        wordlist = wordlist_path
        rules_value = Prompt.ask("Rules file (optional, empty to skip)", default="").strip()
        if rules_value:
            rules_path = Path(rules_value).expanduser()
            if not rules_path.is_file():
                app.console.print("[warning]Rules file not found.[/]")
                return
            rules = str(rules_path)
    mode = IntPrompt.ask("Hashcat mode", default=22000)
    workload = IntPrompt.ask("Workload profile", default=3)
    potfile_disable = Confirm.ask("Disable potfile for this job?", default=False)
    try:
        job = store.create_job(
            hash_file=hash_file,
            wordlist=wordlist,
            mode=mode,
            workload=workload,
            potfile_disable=potfile_disable,
            attack_mode=attack_mode,
            rules=rules,
            mask=mask,
        )
    except CorruptJobStoreError as exc:
        app.console.print(f"[bold red]{exc}[/]")
        app.console.print("[warning]Repair or move the job store before queueing new work.[/]")
        app.logger.error("Hashcat job store is corrupt: %s", exc)
        return
    app.console.print(f"[success]Job ready:[/] {job.job_id}")
    app.console.print(_format_command(job.command()))


def _valid_hashcat_mask(mask: str) -> bool:
    if not mask or len(mask) > 256:
        return False
    return bool(__import__("re").fullmatch(r"[A-Za-z0-9?._\-\[\]]+", mask))


def _read_text_tail(path: Path, *, limit: int = 262_144) -> str:
    """Read at most ``limit`` trailing bytes so huge logs stay bounded."""
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        handle.seek(max(0, size - limit))
        data = handle.read()
    return data.decode("utf-8", errors="replace")


def _prompt_existing_file(label: str, *, default: str) -> Path | None:
    value = Prompt.ask(label, default=default).strip()
    path = Path(value).expanduser()
    if path.is_dir():
        files = [item for item in sorted(path.iterdir()) if item.is_file()]
        if not files:
            return None
        return files[0]
    if not path.exists():
        return None
    return path


def _print_hashcat_jobs(app, store: HashcatJobStore) -> None:
    jobs = store.list_jobs()
    table = Table(title="[bold blue]Hashcat Jobs[/]", box=box.MINIMAL, border_style=BORDER_STYLE)
    table.add_column("ID", style="cyan")
    table.add_column("Status", style="green")
    table.add_column("Mode", style="yellow", justify="right")
    table.add_column("-a", style="blue", justify="right")
    table.add_column("Session", style="magenta")
    table.add_column("Hash file", style="white")
    for job in jobs:
        table.add_row(job.job_id, job.status, str(job.mode), str(job.attack_mode), job.session, job.hash_file)
    if not jobs:
        table.add_row("-", "none", "-", "-", "-", "-")
    app.console.print(table)


def _select_job(app, jobs):
    if not jobs:
        app.console.print("[warning]No jobs found.[/]")
        return None
    for idx, job in enumerate(jobs, 1):
        app.console.print(f"{idx}. {job.job_id} [{job.status}] {job.hash_file}")
    choice = IntPrompt.ask("Job number", default=1)
    if not 1 <= choice <= len(jobs):
        app.console.print("[warning]Invalid job selection.[/]")
        return None
    return jobs[choice - 1]


def _format_command(command: list[str]) -> str:
    return " ".join(shlex.quote(part) for part in command)


def _job_elapsed_text(started: float) -> str:
    elapsed = int(time.time() - started)
    hours, remainder = divmod(elapsed, 3600)
    minutes, seconds = divmod(remainder, 60)
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def _job_target_macs(hash_file: str) -> set[str]:
    """Access point MACs present in a 22000/16800 hash file (lowercase hex)."""
    try:
        with open(hash_file, "r", encoding="utf-8", errors="ignore") as handle:
            fields = [line.strip().split("*") for line in handle]
    except OSError:
        return set()
    macs: set[str] = set()
    for parts in fields:
        if len(parts) >= 4 and parts[0] == "WPA":
            macs.add(parts[3].lower())
    return macs


def _show_cracked_passphrase(app, job) -> str:
    """Read the potfile for this job's own hashes; bounded and read-only."""
    if not job.hash_file or not Path(job.hash_file).is_file():
        return ""
    try:
        result = app.command_runner.run(
            ["hashcat", "--show", "-m", str(job.mode), job.hash_file],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        app.logger.warning("Could not read hashcat potfile: %s", exc)
        return ""
    if not getattr(result, "ok", False):
        return ""
    target_macs = _job_target_macs(job.hash_file)
    rows = parse_hashcat_show_passwords(result.stdout or "")
    for hash_part, password in rows:
        if not target_macs or any(mac in hash_part.lower() for mac in target_macs):
            return password
    return ""


def run_hashcat_job(app, store: HashcatJobStore, job, *, restore: bool = False) -> None:
    """Execute a queued job (or its --restore argv) without blocking the UI thread."""
    if app.command_runner.which("hashcat") is None:
        app.console.print("[bold red]hashcat is not installed.[/]")
        return
    command = job.restore_command() if restore else job.command()
    if not Path(job.hash_file).is_file() and not restore:
        app.console.print(f"[bold red]Hash file is missing: {job.hash_file}[/]")
        return
    app.console.print(f"[bold blue]Starting hashcat:[/] {_format_command(command)}")
    try:
        process = app.command_runner.popen(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        app.console.print(f"[bold red]Could not start hashcat: {exc}[/]")
        app.logger.error("Hashcat job start failed: %s", exc)
        return
    if process is None:
        app.console.print("[warning]hashcat was not started (dry run).[/]")
        return

    store.update_status(job.job_id, "running")
    started = time.time()
    interrupted = False
    try:
        with Live(console=app.console, refresh_per_second=2) as live:
            while process.poll() is None:
                live.update(
                    Panel(
                        f"Job {job.job_id} · elapsed {_job_elapsed_text(started)}\n"
                        "[dim]Press Ctrl+C to pause. Resume later with --restore.[/]",
                        title="[bold blue]Hashcat[/]",
                        border_style=BORDER_STYLE,
                        box=box.MINIMAL,
                    )
                )
                time.sleep(0.5)
    except KeyboardInterrupt:
        interrupted = True
        app.console.print("\n[bold yellow]Hashcat interrupted; job marked paused.[/]")

    if process.poll() is None:
        terminate_process(process)
    try:
        returncode = process.wait(timeout=5)
    except (subprocess.TimeoutExpired, OSError):
        returncode = None

    if interrupted:
        store.update_status(job.job_id, "paused")
        app.console.print(f"[warning]Job {job.job_id} paused after {_job_elapsed_text(started)}.[/]")
        return

    status = "complete" if returncode == 0 else "failed"
    store.update_status(job.job_id, status)
    passphrase = _show_cracked_passphrase(app, job)
    if passphrase:
        app.console.print(f"[success]Passphrase recovered:[/] [warning]{escape_markup(passphrase)}[/]")
    elif returncode == 0:
        app.console.print(f"[success]Job {job.job_id} finished with no match in the wordlist.[/]")
    else:
        app.console.print(f"[bold red]Job {job.job_id} failed (exit {returncode}).[/]")
    app.logger.info("Hashcat job %s finished with status %s", job.job_id, status)

