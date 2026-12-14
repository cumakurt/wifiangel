"""Measure application throughput over the system's default route."""

from __future__ import annotations

import subprocess

from rich import box
from rich.prompt import Confirm
from rich.table import Table

from adapters.system_tools.speed import (
    DOWNLOAD_TEST_BYTES,
    UPLOAD_TEST_BYTES,
    build_speed_recommendations,
    curl_download_command,
    curl_upload_command,
    download_speed_rating,
    measured_mbps,
    parse_ping_stats,
    ping_command,
    upload_speed_rating,
)


def run_speed_test(app) -> None:
    console = app.console
    console.print(app.create_header())
    console.print(
        "[heading]Internet throughput[/] · default route\n"
        "Cloudflare · 100 MB download, 0.5 MB synthetic upload. Ping to 8.8.8.8.\n"
        "Includes connection setup. Each transfer may take up to 40 seconds."
    )
    if not Confirm.ask("Start measurement?", default=False, console=console):
        return

    def measure(label, cmd, size, **kwargs):
        try:
            with console.status(f"Measuring {label}…"):
                result = app.command_runner.run(cmd, capture_output=True, timeout=43, **kwargs)
            value = measured_mbps(result, size)
        except (OSError, subprocess.SubprocessError) as exc:
            app.logger.warning("%s unavailable: %s", label, exc)
            return None
        if value is None:
            app.logger.warning("%s failed or incomplete (code %s)", label, result.returncode)
        return value

    try:
        down = measure("download", curl_download_command(), DOWNLOAD_TEST_BYTES)
        up = measure("upload", curl_upload_command(), UPLOAD_TEST_BYTES, input="0" * UPLOAD_TEST_BYTES)
    except KeyboardInterrupt:
        console.print("[warning]Measurement cancelled.[/]")
        return
    ping = None
    try:
        with console.status("Measuring latency…"):
            result = app.command_runner.run(
                ping_command(count=3, timeout_seconds=2, quiet=True), capture_output=True, timeout=9
            )
            if result.ok:
                ping = parse_ping_stats(result.stdout)
    except KeyboardInterrupt:
        console.print("[warning]Latency measurement cancelled.[/]")
    except (OSError, subprocess.SubprocessError) as exc:
        app.logger.warning("Ping unavailable: %s", exc)

    table = Table("Measurement", "Result", "Rating", box=box.SIMPLE, header_style="heading")
    for label, value, rate in (
        ("Download", down, download_speed_rating),
        ("Upload", up, upload_speed_rating),
    ):
        if value is None:
            table.add_row(label, "[warning]Unavailable[/]", "Incomplete transfer")
        else:
            table.add_row(label, f"{value:.2f} Mbps", rate(value))
    latency = ping.average_ms if ping else None
    table.add_row("Ping", f"{latency:.2f} ms" if ping else "Unavailable", "Average" if ping else "No result")
    console.print(table)
    if None in (down, up, latency):
        console.print("[warning]Incomplete test. Missing results are excluded from ratings.[/]")
    for note in build_speed_recommendations(down, up, latency):
        console.print(note)
