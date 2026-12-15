"""Parsers for attack tool output."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Optional, Sequence


@dataclass(frozen=True)
class AircrackNetworkInfo:
    bssid: str
    essid: str
    is_wpa3: bool = False


PASSWORD_PATTERNS = (
    re.compile(r"KEY FOUND!\s*\[\s*([^\]]+?)\s*\]"),
    re.compile(r"KEY FOUND:\s*\[\s*([^\]]+?)\s*\]"),
    re.compile(r'The password is "([^"]+?)"'),
    re.compile(r"Password:\s*([^\s]+)"),
    re.compile(r"FOUND KEY:\s*([^\s]+)"),
)


_HANDSHAKE_COUNT = re.compile(r"(?<!\d)([1-9]\d*)\s+handshake", re.IGNORECASE)
_MAC_IN_TEXT = re.compile(r"(?i)\b([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})\b")


def _normalized_mac(value: str) -> str:
    # Uppercase A-F must survive the strip, hence the explicit class.
    return re.sub(r"[^0-9A-Fa-f]", "", value or "").lower()


def has_aircrack_handshake(output: str, bssid: Optional[str] = None) -> bool:
    """True when the output reports at least one handshake for the target.

    ``aircrack-ng`` prints one line per BSSID in its network table, so a count
    anywhere in the output is not evidence for a *specific* target: a file with
    a handshake for another AP would pass. With a target BSSID we therefore
    require the count on the same line as that BSSID (or, when the tool prints
    no table, at least the target anywhere plus a count).
    """
    text = output or ""
    target = _normalized_mac(bssid) if bssid else ""
    table_lines: list[str] = []
    fallback_count = False
    for line in text.splitlines():
        if not _HANDSHAKE_COUNT.search(line):
            continue
        fallback_count = True
        macs = {_normalized_mac(mac) for mac in _MAC_IN_TEXT.findall(line)}
        if macs:
            table_lines.append(line)
            if not target or target in macs:
                return True
        elif not target:
            return True
    if not fallback_count:
        return False
    if not target:
        return True
    if table_lines:
        # A per-BSSID table exists and the target is not one of its rows.
        return False
    # No BSSID column at all (older summaries); accept only if the target is
    # named somewhere in the output.
    return target in _normalized_mac_block(text)


def _normalized_mac_block(text: str) -> str:
    """All MAC-like tokens in the text, concatenated for a cheap containment test."""
    return "".join(_normalized_mac(mac) for mac in _MAC_IN_TEXT.findall(text or ""))


def parse_aircrack_network_info(output: str) -> Optional[AircrackNetworkInfo]:
    lines = output.splitlines()
    header_line_idx = -1

    for i, line in enumerate(lines):
        if "BSSID" in line and "ESSID" in line:
            header_line_idx = i
            break

    if header_line_idx < 0:
        return None

    for line in lines[header_line_idx + 1 : header_line_idx + 5]:
        data_line = line.strip()
        if not data_line or data_line.startswith("Choosing"):
            continue

        parts = data_line.split(None, 1)
        if len(parts) >= 2 and _looks_like_mac(parts[0]):
            essid = parts[1].strip()
            if essid and essid != "ESSID" and "Encryption" not in essid:
                return AircrackNetworkInfo(
                    bssid=parts[0].strip(),
                    essid=essid,
                    is_wpa3="WPA3" in output,
                )

    return None


def extract_wifi_password(output: str, *, include_hashcat: bool = True) -> Optional[str]:
    for pattern in PASSWORD_PATTERNS:
        match = pattern.search(output)
        if match:
            password = match.group(1).strip()
            if is_valid_wifi_password(password):
                return password

    if include_hashcat:
        password = _extract_hashcat_password(output)
        if password:
            return password

    return _extract_context_password(output.splitlines())


def extract_hashcat_password_for_bssid(output: str, bssid: str) -> Optional[str]:
    bssid_plain = bssid.replace(":", "").lower()
    for line in output.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if not stripped or (bssid.lower() not in lower and bssid_plain not in lower):
            continue
        password = _extract_hashcat_line_password(stripped)
        if is_valid_wifi_password(password):
            return password
    return None


def _extract_hashcat_line_password(line: str) -> str:
    """Extract password from hashcat line while keeping ':' inside password."""
    if ":" not in line:
        return ""

    # Hashcat often emits:
    # - 3-field: <bssid_plain>:<handshake_or_client>:<password>
    # - 4-field: <bssid_plain>:<client_or_hash>:<essid>:<password>
    # Password may itself contain ':', so limit splitting.
    parts = line.split(":", 3)
    if len(parts) >= 4:
        return parts[3].strip()
    if len(parts) == 3:
        return parts[2].strip()
    return ""


def parse_hashcat_show_passwords(output: str) -> list[tuple[str, str]]:
    """Return (hash, password) pairs from ``hashcat --show`` output.

    ``--show`` prints ``<hash>:<password>``. PMKID/EAPOL hashes (22000/16800)
    use ``*`` as their field separator, so the first colon separates the hash
    from the secret and any colons inside the password are preserved.
    """
    rows: list[tuple[str, str]] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or ":" not in stripped:
            continue
        hash_part, _, password = stripped.partition(":")
        password = password.strip()
        if is_valid_wifi_password(password):
            rows.append((hash_part.strip(), password))
    return rows


def is_valid_wifi_password(password: str) -> bool:
    if not password or len(password) < 8 or len(password) > 63:
        return False

    if re.search(
        r"\b(?:second|minute|hour|progress|remaining|tested|decrypting)\b",
        password,
        re.IGNORECASE,
    ):
        return False

    if re.search(r"\d+\s*(?:second|minute|hour)", password, re.IGNORECASE):
        return False
    if re.search(r"\d+[:.]\d+[:.]\d+", password):
        return False
    if re.search(r"\d+\.\d+%", password):
        return False
    if re.search(r"\[.*\d+[\.:]\d+.*\]", password):
        return False

    return True


def _extract_hashcat_password(output: str) -> Optional[str]:
    hash_target_match = re.search(r"Hash\.Target\.+:\s*(.+?):(.+)$", output, re.MULTILINE)
    if hash_target_match:
        password = hash_target_match.group(2).strip()
        if is_valid_wifi_password(password):
            return password

    if "Status" in output and "Cracked" in output:
        for line in output.splitlines():
            if ":" not in line:
                continue
            password = line.split(":")[-1].strip()
            if is_valid_wifi_password(password):
                return password

    return None


def _extract_context_password(lines: Sequence[str]) -> Optional[str]:
    for i, line in enumerate(lines):
        if not any(marker in line for marker in ("KEY FOUND", "FOUND KEY", "Cracked")):
            continue

        for next_line in lines[i : i + 5]:
            colon_parts = next_line.split(":")
            if len(colon_parts) >= 2 and not any(x in next_line for x in ("BSSID", "Index", "second", "%")):
                password = colon_parts[-1].strip()
                if is_valid_wifi_password(password):
                    return password

    full_output = "\n".join(lines)
    bracket_matches = re.findall(r"\[\s*([a-zA-Z0-9!@#$%^&*()_+\-=\[\]{}|;:,.<>/?]{8,63})\s*\]", full_output)
    for password in bracket_matches:
        if is_valid_wifi_password(password):
            return password

    return None


def _looks_like_mac(value: str) -> bool:
    return bool(re.match(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$", value))
