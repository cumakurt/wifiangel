"""Helpers for network speed test commands and calculations."""

from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
from typing import List, Optional

DOWNLOAD_TEST_BYTES = 100_000_000
UPLOAD_TEST_BYTES = 500_000
DEFAULT_PING_HOST = "8.8.8.8"
DOWNLOAD_URL_TEMPLATE = "https://speed.cloudflare.com/__down?bytes={bytes}"
UPLOAD_URL = "https://speed.cloudflare.com/__up"


@dataclass(frozen=True)
class PingStats:
    raw: str
    minimum_ms: float
    average_ms: float
    maximum_ms: float
    deviation_ms: Optional[float] = None


def ping_command(
    *,
    count: int,
    host: str = DEFAULT_PING_HOST,
    timeout_seconds: Optional[int] = None,
    quiet: bool = False,
) -> List[str]:
    command = ["ping", "-c", str(count)]
    if timeout_seconds is not None:
        command.extend(["-W", str(timeout_seconds)])
    if quiet:
        command.append("-q")
    command.append(host)
    return command


def _curl(direction: str) -> List[str]:
    return [
        "curl",
        "-q",
        "--fail",
        "--silent",
        "--show-error",
        "--connect-timeout",
        "5",
        "--max-time",
        "40",
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_code} %{size_" + direction + "} %{time_total}",
    ]


def curl_download_command(byte_count: int = DOWNLOAD_TEST_BYTES) -> List[str]:
    return [*_curl("download"), DOWNLOAD_URL_TEMPLATE.format(bytes=byte_count)]


def curl_upload_command(url: str = UPLOAD_URL) -> List[str]:
    return [*_curl("upload"), "--data-binary", "@-", url]


def measured_mbps(result, expected: int) -> float | None:
    """Accept complete transfers only. Include setup and server response time."""
    if not result.ok or expected <= 0 or not isinstance(result.stdout, str):
        return None
    try:
        status, count, elapsed = result.stdout.split()
        seconds = float(elapsed)
        if not 200 <= int(status) < 300 or int(count) != expected or not isfinite(seconds) or seconds <= 0:
            return None
        rate = expected * 8 / seconds / 1_000_000
        return rate if isfinite(rate) else None
    except (ValueError, TypeError):
        return None


def parse_ping_stats(output: str) -> Optional[PingStats]:
    if not isinstance(output, str):
        return None
    for line in output.splitlines():
        if "min/avg/max" not in line or "=" not in line:
            continue

        stats = line.split("=", 1)[1].replace("ms", "").strip()
        parts = [part.strip() for part in stats.split("/")]
        if len(parts) not in (3, 4):
            return None

        try:
            values = [float(part) for part in parts[:4]]
        except ValueError:
            return None

        if not all(isfinite(value) and value >= 0 for value in values):
            return None
        if not values[0] <= values[1] <= values[2]:
            return None
        deviation = values[3] if len(values) > 3 else None
        return PingStats(
            raw="/".join(parts),
            minimum_ms=values[0],
            average_ms=values[1],
            maximum_ms=values[2],
            deviation_ms=deviation,
        )

    return None


def speed_gauge_blocks(mbps: float, scale_mbps: float, *, width: int = 10) -> int:
    if mbps <= 0 or scale_mbps <= 0 or width <= 0:
        return 0
    return min(int((mbps / scale_mbps) * width), width)


def download_speed_rating(mbps: float) -> str:
    if mbps < 5:
        return "[red]Very Slow[/]"
    if mbps < 20:
        return "[yellow]Slow[/]"
    if mbps < 50:
        return "[yellow]Average[/]"
    if mbps < 100:
        return "[green]Good[/]"
    return "[bold green]Excellent[/]"


def upload_speed_rating(mbps: float) -> str:
    if mbps < 1:
        return "[red]Very Slow[/]"
    if mbps < 5:
        return "[yellow]Slow[/]"
    if mbps < 20:
        return "[yellow]Average[/]"
    if mbps < 50:
        return "[green]Good[/]"
    return "[bold green]Excellent[/]"


def build_speed_recommendations(
    download_mbps: float | None,
    upload_mbps: float | None,
    ping_average_ms: Optional[float],
) -> List[str]:
    recommendations = []

    if download_mbps is not None and download_mbps < 10:
        recommendations.append("Your download speed is slow. This may impact streaming and browsing.")

    if upload_mbps is not None and upload_mbps < 3:
        recommendations.append(
            "Your upload speed is slow. This may impact video conferencing and file uploads."
        )

    if ping_average_ms is not None and ping_average_ms > 100:
        recommendations.append("Your ping is high. This may cause lag in online gaming and video calls.")

    return recommendations
