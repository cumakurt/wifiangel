"""Adaptive channel hopping plan helpers."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable

from config.defaults import CHANNELS_2GHZ_SCAN_ORDER, CHANNELS_5GHZ, CHANNELS_6GHZ
from wifi.bands import BAND_2GHZ, BAND_6GHZ, band_for_channel


@dataclass(frozen=True)
class ChannelPlanEntry:
    channel: int
    band: str
    score: float
    dwell_ms: int
    networks: int
    clients: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_adaptive_channel_plan(
    networks: dict[str, dict[str, Any]],
    *,
    include_5ghz: bool = True,
    include_6ghz: bool = False,
    min_dwell_ms: int = 250,
    max_dwell_ms: int = 3000,
) -> list[ChannelPlanEntry]:
    """Rank channels by observed value and assign dynamic dwell times.

    6 GHz numbers overlap the other bands, so those entries only appear when the
    scan record carries a ``band`` hint of 6 GHz (or when the plan explicitly
    asks for 6 GHz and the record's channel is above the 5 GHz range).
    """
    channels: Iterable[int] = CHANNELS_2GHZ_SCAN_ORDER + (CHANNELS_5GHZ if include_5ghz else ())
    # Keyed by (band, channel): channel 1 exists in both 2.4 GHz and 6 GHz, and
    # merging them would produce a plan entry that no single hop can satisfy.
    stats: dict[tuple[str, int], dict[str, Any]] = {
        (band_for_channel(channel), int(channel)): {
            "score": 0.05,
            "networks": 0,
            "clients": 0,
            "wps": 0,
            "strong": 0,
        }
        for channel in channels
    }

    for network in networks.values():
        try:
            channel = int(network.get("channel", 0))
        except (TypeError, ValueError):
            continue
        if channel <= 0:
            continue
        network_band = band_for_channel(channel, network.get("band"))
        if network_band == BAND_6GHZ and not include_6ghz:
            continue
        key = (network_band, channel)
        stats.setdefault(
            key, {"score": 0.05, "networks": 0, "clients": 0, "wps": 0, "strong": 0}
        )
        clients = len(network.get("clients", []) or [])
        signal = _safe_int(network.get("signal", -100), -100)
        strength = max(0.0, min(1.0, (100 + signal) / 70.0))
        score = 1.0 + (clients * 2.5) + (strength * 2.0)
        if network.get("wps"):
            score += 0.75
            stats[key]["wps"] += 1
        if signal >= -60:
            stats[key]["strong"] += 1
        stats[key]["score"] += score
        stats[key]["networks"] += 1
        stats[key]["clients"] += clients

        if network_band == BAND_2GHZ:
            for adjacent in range(max(1, channel - 2), min(13, channel + 2) + 1):
                if adjacent == channel:
                    continue
                neighbour = (BAND_2GHZ, adjacent)
                stats.setdefault(
                    neighbour,
                    {"score": 0.05, "networks": 0, "clients": 0, "wps": 0, "strong": 0},
                )
                stats[neighbour]["score"] += score * 0.25

    entries = []
    for (band, channel), data in stats.items():
        score = float(data["score"])
        dwell_ms = int(min(max_dwell_ms, max(min_dwell_ms, 250 + (score * 220))))
        reason_parts = []
        if data["clients"]:
            reason_parts.append(f"{data['clients']} client(s)")
        if data["strong"]:
            reason_parts.append(f"{data['strong']} strong AP(s)")
        if data["wps"]:
            reason_parts.append("WPS observed")
        if not reason_parts:
            reason_parts.append("baseline sweep")
        entries.append(
            ChannelPlanEntry(
                channel=channel,
                band=band,
                score=round(score, 2),
                dwell_ms=dwell_ms,
                networks=int(data["networks"]),
                clients=int(data["clients"]),
                reason=", ".join(reason_parts),
            )
        )

    return sorted(entries, key=lambda item: (-item.score, item.channel))


def sweep_channels(*, include_5ghz: bool = True, include_6ghz: bool = False) -> tuple[int, ...]:
    """Channels for a plain sweep, ordered 2.4 GHz first then 5 and 6 GHz."""
    values: list[int] = list(CHANNELS_2GHZ_SCAN_ORDER)
    if include_5ghz:
        values.extend(CHANNELS_5GHZ)
    if include_6ghz:
        values.extend(CHANNELS_6GHZ)
    return tuple(values)


def _safe_int(value: object, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default

