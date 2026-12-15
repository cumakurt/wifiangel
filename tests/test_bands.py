"""Offline tests for the band model and 6 GHz lab support."""

from __future__ import annotations

import pytest

from app.services.attacks.evil_twin_lab import (
    build_hostapd_conf,
    coerce_hostapd_channel,
    hostapd_hw_mode,
    hostapd_radio_lines,
    valid_hostapd_channel,
)
from config.defaults import CHANNELS_2GHZ, CHANNELS_5GHZ, CHANNELS_6GHZ
from wifi.bands import (
    BAND_2GHZ,
    BAND_5GHZ,
    BAND_6GHZ,
    band_for_channel,
    channels_for_band,
    format_channel_list,
    hostapd_band_token,
    hostapd_hw_mode_for_band,
    is_valid_channel,
    normalize_band,
    parse_iw_phy_6ghz_support,
    parse_iw_phy_bands,
)
from wifi.channel_hopper import build_adaptive_channel_plan, sweep_channels


@pytest.mark.parametrize(
    "value,expected",
    [
        ("2.4GHz", BAND_2GHZ),
        ("2g", BAND_2GHZ),
        ("g", BAND_2GHZ),
        ("5", BAND_5GHZ),
        ("5GHz", BAND_5GHZ),
        ("a", BAND_5GHZ),
        ("6", BAND_6GHZ),
        ("6E", BAND_6GHZ),
        ("6ghz", BAND_6GHZ),
        ("", None),
        ("unknown", None),
        (None, None),
    ],
)
def test_normalize_band(value, expected):
    assert normalize_band(value) == expected


def test_band_for_channel_prefers_hint_and_handles_ambiguity():
    assert band_for_channel(6) == BAND_2GHZ
    assert band_for_channel(36) == BAND_5GHZ
    assert band_for_channel(201) == BAND_6GHZ
    # 6 GHz reuses low numbers; only the hint disambiguates.
    assert band_for_channel(6, "6GHz") == BAND_6GHZ
    assert band_for_channel(6, "2.4GHz") == BAND_2GHZ


def test_channel_tables_and_validation():
    assert len(CHANNELS_6GHZ) == 59 and CHANNELS_6GHZ[0] == 1 and CHANNELS_6GHZ[-1] == 233
    assert channels_for_band(BAND_6GHZ) == CHANNELS_6GHZ
    assert channels_for_band(BAND_2GHZ) == CHANNELS_2GHZ
    assert channels_for_band(BAND_5GHZ) == CHANNELS_5GHZ
    assert channels_for_band("nope") == ()
    # 6 GHz 20 MHz channels are 1, 5, 9, ... 233.
    assert is_valid_channel(5, BAND_6GHZ)
    assert is_valid_channel(6, BAND_2GHZ)
    assert is_valid_channel(6, BAND_6GHZ) is False
    assert is_valid_channel(37) is True  # 6 GHz only
    assert is_valid_channel(37, BAND_5GHZ) is False
    assert is_valid_channel(15) is False
    assert is_valid_channel(999) is False


def test_hostapd_tokens():
    assert hostapd_band_token(6, BAND_6GHZ) == "6g"
    assert hostapd_band_token(6) == "2g"
    assert hostapd_band_token(36) == "5g"
    assert hostapd_hw_mode_for_band(BAND_6GHZ) == "a"
    assert hostapd_hw_mode_for_band(BAND_2GHZ) == "g"


def test_iw_phy_band_parsing():
    output = """
	* 2412 MHz [1]
	* 5180 MHz [36]
	* 5955 MHz [1]
	* 6115 MHz [33]
"""
    assert parse_iw_phy_bands(output) == (BAND_2GHZ, BAND_5GHZ, BAND_6GHZ)
    assert parse_iw_phy_6ghz_support(output) is True
    legacy = "* 2412 MHz [1]\n* 5180 MHz [36]"
    assert parse_iw_phy_bands(legacy) == (BAND_2GHZ, BAND_5GHZ)
    assert parse_iw_phy_6ghz_support(legacy) is False
    assert parse_iw_phy_bands("") == ()


def test_format_channel_list_is_bounded():
    assert format_channel_list([]) == "none"
    assert format_channel_list([6, 1, 6]) == "1, 6"
    text = format_channel_list(CHANNELS_6GHZ)
    assert "59 channels" in text and text.count("…") == 1


def test_hostapd_channel_helpers_accept_6ghz_with_hint():
    assert hostapd_hw_mode(6) == "g"
    assert hostapd_hw_mode(6, "6GHz") == "a"
    assert valid_hostapd_channel(201, "6GHz") is True
    # Above 177 the band is unambiguous, so no band hint is required.
    assert valid_hostapd_channel(201) is True and band_for_channel(201) == BAND_6GHZ
    assert coerce_hostapd_channel("201", fallback=1) == 201
    assert coerce_hostapd_channel("201", fallback=1, band="6GHz") == 201
    assert coerce_hostapd_channel("999", fallback=1) == 1


def test_hostapd_config_enables_he_for_6ghz():
    lines = hostapd_radio_lines(
        ap_iface="wlan1",
        ssid="Lab6E",
        channel=37,
        band="6GHz",
    )
    assert "band=6g" in lines
    assert "ieee80211ax=1" in lines
    assert "he_oper_chwidth=0" in lines
    assert "hw_mode=a" in lines
    assert "channel=37" in lines
    assert not any(line.startswith("ht_capab") for line in lines)
    assert "ieee80211n=1" not in lines


def test_hostapd_config_keeps_24ghz_ht40_pairing():
    lines = hostapd_radio_lines(ap_iface="wlan1", ssid="Lab", channel=6)
    assert "hw_mode=g" in lines and "ieee80211n=1" in lines
    assert any(line.startswith("ht_capab") for line in lines)
    no_pair = hostapd_radio_lines(ap_iface="wlan1", ssid="Lab", channel=13)
    assert not any(line.startswith("ht_capab") for line in no_pair)
    conf = build_hostapd_conf(ap_iface="wlan1", ssid="Lab", channel=36, wpa_passphrase="labpass123")
    assert "hw_mode=a" in conf and "wpa_passphrase=labpass123" in conf


def test_channel_plan_keeps_6ghz_entries_behind_the_flag():
    networks = {
        "aa:bb:cc:dd:ee:01": {"ssid": "Six", "channel": 37, "band": "6GHz", "clients": {"x"}, "signal": -50},
        "aa:bb:cc:dd:ee:02": {"ssid": "Five", "channel": 36, "clients": {"y"}, "signal": -60},
    }
    without = {entry.channel: entry for entry in build_adaptive_channel_plan(networks)}
    assert 37 not in without
    with_six = {entry.channel: entry for entry in build_adaptive_channel_plan(networks, include_6ghz=True)}
    assert with_six[37].band == BAND_6GHZ
    assert with_six[36].band == BAND_5GHZ


def test_sweep_channels_is_ordered_and_opt_in():
    base = sweep_channels()
    assert base[:3] == (1, 6, 11)
    assert 36 in base and 37 not in base
    extended = sweep_channels(include_6ghz=True)
    assert extended[-1] == CHANNELS_6GHZ[-1]
    assert set(extended[: len(base)]) <= set(extended)


def test_iw_phy_ignores_sizes_that_look_like_frequencies():
    """`Max AMSDU length: 7935 bytes` must not be read as a 6 GHz channel."""
    output = """
	Wiphy phy0
		Max AMSDU length: 7935 bytes
		Maximum RX AMPDU length 65535 bytes (exponent: 0x003)
		Max MPDU length: 11454
		max scan plan interval: 65535
"""
    assert parse_iw_phy_bands(output) == ()
    assert parse_iw_phy_6ghz_support(output) is False


def test_iw_phy_requires_the_mhz_unit():
    output = """
			* 2412 MHz [1]
				STBC Tx <= 80MHz
			* 5180 MHz [36]
			* 5955 MHz [1]
"""
    assert parse_iw_phy_bands(output) == (BAND_2GHZ, BAND_5GHZ, BAND_6GHZ)
