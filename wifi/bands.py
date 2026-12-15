"""Wi-Fi band model for 2.4, 5 and 6 GHz channels.

Channel numbers are ambiguous: 6 GHz reuses the low numbers of 2.4 GHz and
overlaps the 5 GHz range. A bare channel therefore never implies a band; the
caller passes a band hint when it knows one, and ``band_for_channel`` only
auto-detects the unambiguous cases (2.4 GHz up to 14, 5 GHz up to 177, above
that 6 GHz).
"""

from __future__ import annotations

import re
from typing import Iterable, Optional, Sequence

from config.defaults import CHANNELS_2GHZ, CHANNELS_5GHZ, CHANNELS_6GHZ

BAND_2GHZ = "2.4GHz"
BAND_5GHZ = "5GHz"
BAND_6GHZ = "6GHz"

HOSTAPD_BANDS = {
    BAND_2GHZ: "2g",
    BAND_5GHZ: "5g",
    BAND_6GHZ: "6g",
}

_BAND_ALIASES = {
    "2": BAND_2GHZ,
    "2.4": BAND_2GHZ,
    "2.4ghz": BAND_2GHZ,
    "2g": BAND_2GHZ,
    "g": BAND_2GHZ,
    "bg": BAND_2GHZ,
    "5": BAND_5GHZ,
    "5ghz": BAND_5GHZ,
    "5g": BAND_5GHZ,
    "a": BAND_5GHZ,
    "6": BAND_6GHZ,
    "6ghz": BAND_6GHZ,
    "6g": BAND_6GHZ,
    "6e": BAND_6GHZ,
    "6ghz-6e": BAND_6GHZ,
}

# 6 GHz starts at 5955 MHz; anything at or above it is a 6 GHz channel.
_SIX_GHZ_MIN_FREQ_MHZ = 5955


def normalize_band(value: object) -> Optional[str]:
    """Map a band name, alias or prefix to a canonical band constant."""
    text = str(value or "").strip().lower().replace(" ", "")
    if not text:
        return None
    if text in _BAND_ALIASES:
        return _BAND_ALIASES[text]
    if text.startswith("6ghz"):
        return BAND_6GHZ
    if text.startswith("5ghz"):
        return BAND_5GHZ
    if text.startswith("2.4") or text.startswith("2ghz"):
        return BAND_2GHZ
    return None


def band_for_channel(channel: int, hint: object = None) -> str:
    """Return the band for a channel, preferring an explicit hint.

    Channels above 177 are always 6 GHz. Channels 1-14 are only treated as
    2.4 GHz when no hint says otherwise, and 15-177 as 5 GHz.
    """
    resolved = normalize_band(hint)
    if resolved is not None:
        return resolved
    value = int(channel)
    if value > 177:
        return BAND_6GHZ
    if 1 <= value <= 14:
        return BAND_2GHZ
    return BAND_5GHZ


def channels_for_band(band: object) -> tuple[int, ...]:
    resolved = normalize_band(band)
    if resolved == BAND_2GHZ:
        return tuple(CHANNELS_2GHZ)
    if resolved == BAND_5GHZ:
        return tuple(CHANNELS_5GHZ)
    if resolved == BAND_6GHZ:
        return tuple(CHANNELS_6GHZ)
    return ()


def is_valid_channel(channel: int, band: object = None) -> bool:
    """True when the channel belongs to the band (any known band without hint)."""
    value = int(channel)
    resolved = normalize_band(band)
    if resolved is None:
        return value in CHANNELS_2GHZ or value in CHANNELS_5GHZ or value in CHANNELS_6GHZ
    return value in channels_for_band(resolved)


def band_label(channel: int, hint: object = None) -> str:
    return band_for_channel(channel, hint)


def hostapd_band_token(channel: int, hint: object = None) -> str:
    """Return the hostapd ``band=`` token for a channel."""
    return HOSTAPD_BANDS[band_for_channel(channel, hint)]


def hostapd_hw_mode_for_band(band: object) -> str:
    """hostapd ``hw_mode``: ``g`` for 2.4 GHz, ``a`` for 5 and 6 GHz."""
    return "g" if normalize_band(band) == BAND_2GHZ else "a"


# ``iw phy`` lists channel entries as ``* 2412 MHz [1]``; the unit is the only
# reliable marker. Scanning bare integers instead picks up buffer sizes such as
# ``Max AMSDU length: 7935 bytes`` and invents 6 GHz support on 2.4 GHz radios.
_FREQUENCY_RE = re.compile(r"(?<!\d)(\d{4,5})\s*MHz\b")


def parse_iw_phy_bands(output: str) -> tuple[str, ...]:
    """Bands reported by ``iw phy``/``iw list`` based on listed frequencies."""
    found: set[str] = set()
    for match in _FREQUENCY_RE.finditer(str(output or "")):
        frequency = int(match.group(1))
        if 2400 <= frequency < 2500:
            found.add(BAND_2GHZ)
        elif 5150 <= frequency < 5935:
            found.add(BAND_5GHZ)
        elif frequency >= _SIX_GHZ_MIN_FREQ_MHZ:
            found.add(BAND_6GHZ)
    return tuple(band for band in (BAND_2GHZ, BAND_5GHZ, BAND_6GHZ) if band in found)


def parse_iw_phy_6ghz_support(output: str) -> bool:
    """True when ``iw phy``/``iw list`` reports a channel at or above 5955 MHz."""
    return BAND_6GHZ in parse_iw_phy_bands(output)


def format_channel_list(channels: Iterable[int], *, limit: int = 12) -> str:
    """Compact, deterministic rendering for prompts and tables."""
    values: Sequence[int] = sorted({int(channel) for channel in channels})
    if not values:
        return "none"
    if len(values) <= limit:
        return ", ".join(str(value) for value in values)
    head = ", ".join(str(value) for value in values[:limit])
    return f"{head}, … ({len(values)} channels)"
