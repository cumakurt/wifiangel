"""Property-based tests for the parsers that consume hostile tool output.

Every one of these inputs ultimately comes from a file or a tool we do not
control (airodump CSV, reaver/hashcat output, WPS PIN math), so the properties
are stated as "never crashes and stays within its own contract" rather than
"matches this exact string".
"""

from __future__ import annotations

import string

from hypothesis import given, settings
from hypothesis import strategies as st

from attacks.parsers import (
    extract_wifi_password,
    has_aircrack_handshake,
    is_valid_wifi_password,
    parse_hashcat_show_passwords,
)
from config.settings import ConfigError, load_settings
from wifi.airodump_csv import (
    ap_row_to_network_fields,
    parse_airodump_csv,
    parse_probed_essid_field,
    station_client_signals,
)
from wifi.bands import band_for_channel, is_valid_channel, normalize_band, parse_iw_phy_bands
from wifi.rogue_ap import analyze_rogue_aps, severity_counts
from wifi.wps_pin import complete_wps_pin, is_valid_wps_pin, wps_checksum, wps_pins_from_bssid

_TUNING = settings(max_examples=60, deadline=None)

_text = st.text(max_size=400)
_noisy_text = st.text(
    alphabet=string.printable + "\x00\t\r\n*:,;$[]%",
    max_size=400,
)


@_TUNING
@given(_noisy_text)
def test_airodump_csv_parser_never_raises(output):
    path_stub = _FakePath(output)
    aps, stas = parse_airodump_csv(path_stub)
    assert isinstance(aps, list) and isinstance(stas, list)
    assert all(isinstance(row, dict) for row in aps + stas)


@_TUNING
@given(st.dictionaries(st.text(max_size=12), _text, max_size=8))
def test_ap_row_mapping_is_total(row):
    fields = ap_row_to_network_fields(row)
    if fields is None:
        return
    assert fields["bssid"].count(":") == 5
    assert len(fields["bssid"]) == 17
    assert isinstance(fields["channel"], int)
    assert isinstance(fields["signal"], int)
    assert fields["beacons"] >= 1
    assert isinstance(fields["wps"], bool)
    assert isinstance(fields["ssid"], str) and fields["ssid"]


@_TUNING
@given(st.lists(st.dictionaries(st.text(max_size=12), _text, max_size=6), max_size=10))
def test_station_signal_map_only_has_normalized_keys(rows):
    signals = station_client_signals(rows)
    for bssid, stations in signals.items():
        assert bssid == bssid.lower()
        assert bssid.count(":") == 5
        assert all(mac.count(":") == 5 for mac in stations)


@_TUNING
@given(_text)
def test_probed_essid_split_is_stable_and_deduplicated(value):
    names = parse_probed_essid_field(value)
    assert len(names) == len(set(names))
    assert all(name.strip() == name and name for name in names)
    assert parse_probed_essid_field(value) == names


@_TUNING
@given(_noisy_text)
def test_password_extraction_only_returns_valid_values(output):
    password = extract_wifi_password(output)
    if password is not None:
        assert is_valid_wifi_password(password)


@_TUNING
@given(_noisy_text, st.text(max_size=17))
def test_handshake_detection_requires_a_positive_count(output, bssid):
    assert has_aircrack_handshake(output, bssid) in (True, False)
    if has_aircrack_handshake(output, bssid):
        assert has_aircrack_handshake(output)


@_TUNING
@given(st.lists(_text, max_size=12))
def test_hashcat_show_parser_keeps_only_valid_secrets(lines):
    rows = parse_hashcat_show_passwords("\n".join(lines))
    for _hash, password in rows:
        assert is_valid_wifi_password(password)
        assert ":" not in _hash


@_TUNING
@given(st.integers(min_value=1, max_value=999), st.text(max_size=10))
def test_band_lookup_is_total(channel, hint):
    band = band_for_channel(channel, hint)
    assert band in {"2.4GHz", "5GHz", "6GHz"}
    assert isinstance(is_valid_channel(channel, band), bool)
    if band == "6GHz" and channel > 177:
        assert is_valid_channel(channel) is (channel in __import__("config").CHANNELS_6GHZ)
    assert normalize_band(hint) in {None, "2.4GHz", "5GHz", "6GHz"}


@_TUNING
@given(_noisy_text)
def test_iw_phy_parsing_is_total_and_order_stable(output):
    bands = parse_iw_phy_bands(output)
    assert set(bands) <= {"2.4GHz", "5GHz", "6GHz"}
    assert len(bands) == len(set(bands))
    # Bands are reported in a fixed order regardless of the input order.
    assert bands == tuple(band for band in ("2.4GHz", "5GHz", "6GHz") if band in set(bands))
    # A 6 GHz frequency always adds 6 GHz to whatever was already detected.
    assert "6GHz" in parse_iw_phy_bands(f"{output}\n5955 MHz [1]\n")


@_TUNING
@given(st.dictionaries(st.text(max_size=10), _text, max_size=6))
def test_rogue_ap_analysis_never_raises(networks):
    findings = analyze_rogue_aps(networks)
    counts = severity_counts(findings)
    assert sum(counts.values()) == len(findings)
    assert set(counts) <= {"high", "medium", "low"}


@_TUNING
@given(st.text(alphabet="0123456789", min_size=7, max_size=7))
def test_wps_checksum_produces_a_single_digit(first_seven):
    digit = wps_checksum(first_seven)
    assert 0 <= digit <= 9
    pin = complete_wps_pin(first_seven)
    assert is_valid_wps_pin(pin)
    assert verify_checksum(pin[:7]) == int(pin[7])


def verify_checksum(first_seven: str) -> int:
    digits = [int(char) for char in first_seven]
    total = (digits[0] + digits[2] + digits[4] + digits[6]) * 3 + digits[1] + digits[3] + digits[5]
    return (10 - (total % 10)) % 10


@_TUNING
@given(st.from_regex(r"\A[0-9A-Fa-f]{12}\Z", fullmatch=True))
def test_mac_derived_pins_are_always_valid(mac):
    pins = wps_pins_from_bssid(mac)
    assert pins
    assert all(is_valid_wps_pin(pin) for pin in pins)
    assert pins == wps_pins_from_bssid(":".join(mac[i : i + 2] for i in range(0, 12, 2)))


@_TUNING
@given(st.text(max_size=60), st.text(max_size=200))
def test_settings_reject_garbage_without_crashing(name, value):
    if not name or not name.isidentifier():
        return
    try:
        load_settings(env={}, overrides={name: value})
    except ConfigError:
        return


class _FakePath:
    """Minimal Path stand-in that feeds arbitrary text to the CSV parser."""

    def __init__(self, text: str) -> None:
        self._text = text

    def is_file(self) -> bool:
        return True

    def read_text(self, **_kwargs) -> str:
        return self._text
