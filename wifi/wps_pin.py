"""WPS PIN derivation and reaver output parsing helpers.

The MAC-derived candidates implement well-known default-PIN algorithms that
some vendors ship in firmware. They are provided for authorized lab work such
as auditing your own access points and training exercises.
"""

from __future__ import annotations

import re

_CHECKSUM_WEIGHTS = (3, 1, 3, 1, 3, 1, 3)
_MAC_PATTERN = re.compile(r"^[0-9a-f]{12}$")


def _require_digits(value: str, length: int) -> str:
    if not isinstance(value, str) or len(value) != length or not value.isdigit():
        raise ValueError(f"expected exactly {length} digits")
    return value


def wps_checksum(pin_first_seven: str) -> int:
    """Return the WPS checksum digit for a seven-digit PIN prefix."""
    digits = _require_digits(pin_first_seven, 7)
    total = sum(int(digit) * weight for digit, weight in zip(digits, _CHECKSUM_WEIGHTS, strict=False))
    return (10 - (total % 10)) % 10


def complete_wps_pin(pin_first_seven: str) -> str:
    """Return the full eight-digit WPS PIN including the checksum."""
    return f"{pin_first_seven}{wps_checksum(pin_first_seven)}"


def _normalize_mac(bssid: str) -> str:
    if not isinstance(bssid, str):
        raise ValueError("BSSID must be a string")
    compact = bssid.replace(":", "").replace("-", "").replace(".", "").strip().lower()
    if not _MAC_PATTERN.match(compact):
        raise ValueError(f"invalid MAC address: {bssid!r}")
    return compact


def _finalize(raw_pin: int) -> str:
    return complete_wps_pin(f"{raw_pin % 10_000_000:07d}")


def _compute_pin(last_three_octets: int) -> str:
    """Broadcom/Atheros/Ralink reference ComputePIN (24-bit NIC) algorithm."""
    return _finalize(last_three_octets)


def _dlink_pin(last_three_octets: int) -> str:
    """D-Link default-PIN algorithm (Craig Heffner, 2014)."""
    pin = last_three_octets ^ 0x55AA55
    pin ^= (
        ((pin & 0x0F) << 4)
        + ((pin & 0x0F) << 8)
        + ((pin & 0x0F) << 12)
        + ((pin & 0x0F) << 16)
        + ((pin & 0x0F) << 20)
    )
    pin %= 10_000_000
    if pin < 1_000_000:
        pin += (pin % 9) * 1_000_000 + 1_000_000
    return _finalize(pin)


def wps_pins_from_bssid(bssid: str) -> tuple[str, ...]:
    """Return default-PIN candidates derived from an AP BSSID.

    Accepts colon-, dash-, or plain-hex MAC addresses in upper or lower case.
    Candidates follow the widely documented ComputePIN and D-Link algorithms;
    real hardware may use a device-specific or random PIN instead.
    """
    compact = _normalize_mac(bssid)
    nic = int(compact[6:], 16)
    candidates: list[str] = []
    for candidate in (_compute_pin(nic), _dlink_pin(nic)):
        if candidate not in candidates:
            candidates.append(candidate)
    return tuple(candidates)


def is_valid_wps_pin(pin: str) -> bool:
    """True when ``pin`` is eight digits with a correct WPS checksum."""
    if not isinstance(pin, str) or len(pin) != 8 or not pin.isdigit():
        return False
    return complete_wps_pin(pin[:7]) == pin


def parse_reaver_lockout(text: str) -> dict:
    """Parse reaver output for lockout / rate-limit state."""
    result: dict = {"locked": False, "wait_seconds": None, "message": ""}
    if not isinstance(text, str) or not text.strip():
        return result

    rate_limit = re.search(r"detected ap rate limiting|rate limit(?:ing)?", text, re.IGNORECASE)
    wait_match = re.search(r"waiting (?:for )?(\d+) seconds", text, re.IGNORECASE)
    failed = re.search(r"wps transaction failed[^\n]*?code\s*(0x[0-9a-f]+)", text, re.IGNORECASE)

    if wait_match:
        result["wait_seconds"] = int(wait_match.group(1))
    if rate_limit or wait_match:
        result["locked"] = True
        message = "AP rate limiting detected"
        if result["wait_seconds"] is not None:
            message += f"; retry after {result['wait_seconds']} seconds"
        result["message"] = message
    elif failed:
        result["message"] = f"WPS transaction failed with code {failed.group(1)}"
    return result


def parse_reaver_progress(text: str) -> dict:
    """Parse reaver output for the current PIN, PSK, and completion percentage."""
    result: dict = {"pin": None, "psk": None, "percent": None}
    if not isinstance(text, str) or not text.strip():
        return result

    pin_match = re.search(r"(?:WPS PIN|trying pin)[:\s]*['\"]?(\d{8})", text, re.IGNORECASE)
    psk_match = re.search(r"(?:WPS PSK|PSK)[:\s]*['\"]([^'\"]+)['\"]", text, re.IGNORECASE)
    percent_match = re.search(r"(\d+(?:\.\d+)?)\s*%", text)

    if pin_match:
        result["pin"] = pin_match.group(1)
    if psk_match:
        result["psk"] = psk_match.group(1)
    if percent_match:
        result["percent"] = float(percent_match.group(1))
    return result
