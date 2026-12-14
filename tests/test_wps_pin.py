"""Tests for WPS PIN derivation and reaver output parsing."""

import pytest

from wifi.wps_pin import (
    complete_wps_pin,
    is_valid_wps_pin,
    parse_reaver_lockout,
    parse_reaver_progress,
    wps_checksum,
    wps_pins_from_bssid,
)


def test_known_checksum_vector():
    assert wps_checksum("1234567") == 0
    assert complete_wps_pin("1234567") == "12345670"
    assert wps_checksum("0000000") == 0


def test_checksum_returns_single_digit_for_various_prefixes():
    for prefix in ("7654321", "1111111", "9000000", "2468135"):
        checksum = wps_checksum(prefix)
        assert 0 <= checksum <= 9


@pytest.mark.parametrize("value", ["123456", "12345678", "abcdefg", "", 1234567, None])
def test_checksum_rejects_invalid_input(value):
    with pytest.raises(ValueError):
        wps_checksum(value)


def test_complete_pin_length_and_validity():
    pin = complete_wps_pin("1234567")

    assert len(pin) == 8
    assert pin.isdigit()
    assert is_valid_wps_pin(pin)


def test_is_valid_wps_pin_rejects_bad_checksum_and_shape():
    assert is_valid_wps_pin("12345670")
    assert not is_valid_wps_pin("12345671")
    assert not is_valid_wps_pin("1234567")
    assert not is_valid_wps_pin("abcdefgh")


def test_mac_derived_candidates_are_valid_and_stable():
    expected_compute_pin = "45446399"

    candidates = wps_pins_from_bssid("AA:BB:CC:DD:EE:FF")

    assert candidates[0] == expected_compute_pin
    assert all(len(pin) == 8 and pin.isdigit() for pin in candidates)
    assert all(is_valid_wps_pin(pin) for pin in candidates)
    assert candidates == wps_pins_from_bssid("aabbccddeeff")
    assert candidates == wps_pins_from_bssid("aa:bb:cc:dd:ee:ff")


@pytest.mark.parametrize("bssid", ["not-a-mac", "aa:bb:cc:dd:ee", "", "zz:zz:zz:zz:zz:zz"])
def test_invalid_mac_is_rejected(bssid):
    with pytest.raises(ValueError):
        wps_pins_from_bssid(bssid)


def test_parse_lockout_rate_limiting_with_wait():
    text = "WARNING: Detected AP rate limiting, waiting 60 seconds before re-attempting"

    state = parse_reaver_lockout(text)

    assert state["locked"] is True
    assert state["wait_seconds"] == 60
    assert state["message"]


def test_parse_lockout_waiting_line_only():
    state = parse_reaver_lockout("[+] Waiting for 30 seconds before trying again")

    assert state["locked"] is True
    assert state["wait_seconds"] == 30


def test_parse_lockout_clean_output_is_not_locked():
    state = parse_reaver_lockout("WPS PIN: '12345670'\n[+] 12.00% complete")

    assert state["locked"] is False
    assert state["wait_seconds"] is None
    assert state["message"] == ""


def test_parse_lockout_transaction_failure_reports_code_without_lock():
    state = parse_reaver_lockout("WPS transaction failed (code 0x00000008), re-trying")

    assert state["locked"] is False
    assert "0x00000008" in state["message"]


def test_parse_progress_reports_pin_psk_and_percent():
    text = "WPS PIN: '12345670'\nWPS PSK: 'labsecret'\n[+] 42.50% complete"

    progress = parse_reaver_progress(text)

    assert progress == {"pin": "12345670", "psk": "labsecret", "percent": 42.5}


def test_parse_progress_empty_output():
    assert parse_reaver_progress("") == {"pin": None, "psk": None, "percent": None}
