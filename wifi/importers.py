"""Parse scan artifacts produced by other Wi-Fi tools.

The helpers in this module are pure: they never touch the network, start a
process, or write to disk. Every parser tolerates hostile input (empty files,
binary garbage, truncated XML) and returns only records with a valid BSSID.
"""

from __future__ import annotations

import csv
import io
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional

from wifi.airodump_csv import ap_row_to_network_fields

FORMAT_KISMET = "kismet_netxml"
FORMAT_WIGLE = "wigle_csv"
FORMAT_AIRODUMP = "airodump_csv"
FORMAT_UNKNOWN = "unknown"

MAX_IMPORT_BYTES = 8 * 1024 * 1024
SNIFF_BYTES = 64 * 1024
HIDDEN_SSID = "<Hidden Network>"

# Feed the XML pull parser in bounded slices so a large document cannot grow an
# unbounded event queue while still letting completed networks survive a
# truncation error at the end of the file.
_XML_FEED_CHUNK = 64 * 1024
_MAX_WIGLE_HEADER_SCAN = 20

_HEX_BSSID = re.compile(r"^[0-9a-f]{12}$")


@dataclass(frozen=True)
class ImportedNetwork:
    """One network record normalized from an external artifact."""

    bssid: str
    ssid: str
    channel: int
    security: str
    signal: int
    clients: int
    first_seen: Optional[datetime]
    source: str
    last_seen: Optional[datetime] = None

    def to_network_dict(self) -> dict[str, Any]:
        """Return the scan-record shape used by the live network store."""
        return {
            "ssid": self.ssid,
            "channel": self.channel,
            "cipher": self.security,
            "signal": self.signal,
            "clients": set(),
            "wps": "WPS" in self.security.upper(),
            "data_packets": 0,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen or self.first_seen,
            "source": self.source,
        }


def normalize_bssid(value: object) -> str:
    """Return a canonical lower-case colon BSSID, or "" when invalid."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    plain = re.sub(r"[:\-.\s]", "", text)
    if not _HEX_BSSID.match(plain):
        return ""
    return ":".join(plain[index : index + 2] for index in range(0, 12, 2))


def detect_format(path: Path) -> str:
    """Identify a scan artifact by suffix first, then a bounded content sniff."""
    path = Path(path)
    name = path.name.lower()
    if name.endswith(".netxml"):
        return FORMAT_KISMET
    if name.endswith(".wigle.csv"):
        return FORMAT_WIGLE

    sniff = _read_sniff(path)
    if not sniff:
        return FORMAT_UNKNOWN
    sniff = sniff.lstrip("\ufeff")
    lowered = sniff.lower()
    if "<wireless-network" in lowered or "<detection-run" in lowered:
        return FORMAT_KISMET
    if "wiglewifi" in _first_nonempty_line(sniff).lower():
        return FORMAT_WIGLE
    if _wigle_header_index(sniff.splitlines()) is not None:
        return FORMAT_WIGLE

    first_line = _first_nonempty_line(sniff)
    keys = {_header_key(field) for field in _csv_header_fields(first_line)}
    if "bssid" in keys and ("essid" in keys or "privacy" in keys):
        return FORMAT_AIRODUMP
    if ("bssid" in keys or "mac" in keys) and (
        "authmode" in keys or "rssi" in keys or "encryption" in keys
    ):
        return FORMAT_WIGLE
    return FORMAT_UNKNOWN


def parse_imported_file(path: Path) -> tuple[ImportedNetwork, ...]:
    """Detect, read, and parse one artifact; never reads more than the limit."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"Refusing symbolic link: {path}")
    if not path.is_file():
        raise ValueError(f"Not a regular file: {path}")
    fmt = detect_format(path)
    if fmt == FORMAT_UNKNOWN:
        raise ValueError(f"Unrecognized scan artifact format: {path.name}")
    text = _read_text_bounded(path)
    if fmt == FORMAT_KISMET:
        return parse_kismet_netxml(text)
    if fmt == FORMAT_WIGLE:
        return parse_wigle_csv(text)
    return parse_airodump_csv(text)


def parse_kismet_netxml(text: str) -> tuple[ImportedNetwork, ...]:
    """Parse a Kismet .netxml document, keeping networks parsed before an error."""
    parser = ET.XMLPullParser(events=("end",))
    found: list[ImportedNetwork] = []
    try:
        for start in range(0, len(text), _XML_FEED_CHUNK):
            parser.feed(text[start : start + _XML_FEED_CHUNK])
            _drain_networks(parser, found)
        parser.close()
    except ET.ParseError:
        # A truncated or malformed document still yields every closed element.
        pass
    _drain_networks(parser, found)
    return tuple(found)


def parse_wigle_csv(text: str) -> tuple[ImportedNetwork, ...]:
    """Parse a Wigle CSV export, skipping non-Wi-Fi and invalid rows."""
    lines = text.splitlines()
    start = _wigle_header_index(lines)
    if start is None:
        return ()
    reader = csv.DictReader(io.StringIO("\n".join(lines[start:])))
    found: list[ImportedNetwork] = []
    for raw_row in reader:
        row = {_header_key(key): (value or "").strip() for key, value in raw_row.items() if key}
        kind = row.get("type", "").strip().lower()
        if kind and "wifi" not in kind:
            continue
        bssid = normalize_bssid(row.get("bssid") or row.get("mac"))
        if not bssid:
            continue
        security = _wigle_security(
            row.get("authmode")
            or row.get("encryption")
            or row.get("security")
            or row.get("authentication")
            or ""
        )
        signal = _optional_int(row.get("rssi") or row.get("signal") or row.get("level"))
        channel = _optional_int(row.get("channel"))
        found.append(
            ImportedNetwork(
                bssid=bssid,
                ssid=(row.get("ssid") or "").strip() or HIDDEN_SSID,
                channel=0 if channel is None else channel,
                security=security,
                signal=-100 if signal is None else signal,
                clients=0,
                first_seen=_parse_timestamp(row.get("firstseen")),
                source=FORMAT_WIGLE,
            )
        )
    return tuple(found)


def parse_airodump_csv(text: str) -> tuple[ImportedNetwork, ...]:
    """Parse the access-point section of an airodump-ng CSV export."""
    lines = text.splitlines()
    start = None
    end = len(lines)
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("BSSID") and "ESSID" in stripped:
            start = index
            continue
        if start is not None and stripped.startswith("Station MAC"):
            end = index
            break
    if start is None:
        return ()

    reader = csv.DictReader(lines[start:end])
    found: list[ImportedNetwork] = []
    for raw_row in reader:
        row = {str(key).strip(): (value or "").strip() for key, value in raw_row.items() if key}
        fields = ap_row_to_network_fields(row)
        if not fields:
            continue
        found.append(
            ImportedNetwork(
                bssid=fields["bssid"],
                ssid=fields["ssid"],
                channel=int(fields["channel"] or 0),
                security=str(fields["cipher"]),
                signal=int(fields["signal"]),
                clients=0,
                first_seen=None,
                source=FORMAT_AIRODUMP,
            )
        )
    return tuple(found)


def deduplicate(networks: Iterable[ImportedNetwork]) -> tuple[ImportedNetwork, ...]:
    """Keep the strongest observation for each (bssid, ssid) pair."""
    best: dict[tuple[str, str], ImportedNetwork] = {}
    for network in networks:
        key = (network.bssid, network.ssid)
        current = best.get(key)
        if current is None or network.signal > current.signal:
            best[key] = network
    return tuple(best.values())


def _read_sniff(path: Path) -> str:
    try:
        if not path.is_file():
            return ""
        with path.open("rb") as handle:
            data = handle.read(SNIFF_BYTES)
    except OSError:
        return ""
    return data.decode("utf-8", errors="replace")


def _read_text_bounded(path: Path) -> str:
    with path.open("rb") as handle:
        data = handle.read(MAX_IMPORT_BYTES + 1)
    if len(data) > MAX_IMPORT_BYTES:
        raise ValueError(f"{path.name} exceeds the {MAX_IMPORT_BYTES} byte import limit")
    return data.decode("utf-8", errors="replace")


def _first_nonempty_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line
    return ""


def _header_key(name: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def _csv_header_fields(line: str) -> list[str]:
    try:
        return next(csv.reader([line]), [])
    except (csv.Error, StopIteration):
        return []


def _wigle_header_index(lines: list[str]) -> Optional[int]:
    for index, line in enumerate(lines[:_MAX_WIGLE_HEADER_SCAN]):
        keys = {_header_key(field) for field in _csv_header_fields(line)}
        if ("bssid" in keys or "mac" in keys) and "ssid" in keys:
            return index
    return None


def _drain_networks(parser: ET.XMLPullParser, found: list[ImportedNetwork]) -> None:
    for _, element in parser.read_events():
        if _local_name(element.tag) != "wireless-network":
            continue
        record = _kismet_network(element)
        if record is not None:
            found.append(record)


def _local_name(tag: object) -> str:
    return str(tag or "").rsplit("}", 1)[-1]


def _child(element: ET.Element, name: str) -> Optional[ET.Element]:
    for child in element:
        if _local_name(child.tag) == name:
            return child
    return None


def _children(element: ET.Element, name: str) -> Iterable[ET.Element]:
    for child in element:
        if _local_name(child.tag) == name:
            yield child


def _child_text(element: ET.Element, name: str) -> str:
    child = _child(element, name)
    return "" if child is None or child.text is None else child.text.strip()


def _kismet_network(element: ET.Element) -> Optional[ImportedNetwork]:
    # Kismet .netxml carries the address as a child element; newer exporters
    # also emit it as a lowercase attribute, so accept either and prefer the
    # attribute when both are present.
    bssid = normalize_bssid(element.get("bssid") or _child_text(element, "BSSID"))
    if not bssid:
        return None

    ssid = HIDDEN_SSID
    ssid_element = _child(element, "SSID")
    if ssid_element is not None:
        essid_element = _child(ssid_element, "essid")
        cloaked = _is_cloaked(ssid_element) or (
            essid_element is not None and _is_cloaked(essid_element)
        )
        value = "" if essid_element is None or essid_element.text is None else essid_element.text.strip()
        if value and not cloaked:
            ssid = value

    signals = [
        _optional_int(_child_text(snr, "last_signal_dbm"))
        for snr in _children(element, "snr-info")
    ]
    signals.extend(
        _optional_int(_child_text(strength, "signal"))
        for strength in _children(element, "signal-strength")
    )
    present_signals = [value for value in signals if value is not None]

    first_seen = _parse_timestamp(element.get("first-time") or _child_text(element, "first-time"))
    last_seen = _parse_timestamp(element.get("last-time") or _child_text(element, "last-time"))

    return ImportedNetwork(
        bssid=bssid,
        ssid=ssid,
        channel=_optional_int(_child_text(element, "channel")) or 0,
        security=_kismet_security(_child_text(element, "encryption")),
        signal=max(present_signals) if present_signals else -100,
        clients=sum(1 for child in element if _local_name(child.tag) == "wireless-client"),
        first_seen=first_seen,
        source=FORMAT_KISMET,
        last_seen=last_seen,
    )


def _is_cloaked(element: ET.Element) -> bool:
    return (element.get("cloaked") or "").strip().lower() == "true"


def _optional_int(value: object) -> Optional[int]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return int(float(text))
    except (TypeError, ValueError, OverflowError):
        return None


def _parse_timestamp(value: object) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromtimestamp(float(text))
    except (OverflowError, OSError, ValueError):
        pass
    for pattern in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%a %b %d %H:%M:%S %Y",
    ):
        try:
            return datetime.strptime(text, pattern)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        pass
    # RFC3339 UTC ("...T10:00:00Z") is common in Kismet/Wigle exports and is not
    # accepted by fromisoformat before Python 3.11.
    if text.endswith(("Z", "z")):
        try:
            return datetime.fromisoformat(text[:-1] + "+00:00")
        except ValueError:
            return None
    return None


def _kismet_security(raw: str) -> str:
    text = " ".join(str(raw or "").split())
    if not text:
        return "OPEN"
    upper = text.upper()
    tokens = {token for token in re.split(r"[+/\s,]+", upper) if token}
    enterprise = any(token in {"EAP", "802.1X", "MGT", "RADIUS"} or "EAP" in token for token in tokens)
    if "WPA3" in upper or "SAE" in upper or "OWE" in upper:
        return "WPA3/CCMP/OWE" if "OWE" in upper else "WPA3/CCMP/SAE"
    if "WPA2" in upper or "RSN" in upper:
        return "WPA2/CCMP/802.1X" if enterprise else "WPA2/CCMP/PSK"
    if "WPA" in upper:
        return "WPA/TKIP/802.1X" if enterprise else "WPA/TKIP/PSK"
    if "WEP" in upper:
        return "WEP"
    if upper in {"OPN", "OPEN", "NONE", "NO ENCRYPTION"}:
        return "OPEN"
    return text


def _wigle_security(raw: str) -> str:
    text = " ".join(str(raw or "").split())
    if not text:
        return "OPEN"
    upper = text.upper()
    enterprise = any(token in upper for token in ("802.1X", "EAP", "MGT", "ENTERPRISE"))
    if "WPA3" in upper or "SAE" in upper or "OWE" in upper:
        return "WPA3/CCMP/OWE" if "OWE" in upper else "WPA3/CCMP/SAE"
    if "WPA2" in upper:
        return "WPA2/CCMP/802.1X" if enterprise else "WPA2/CCMP/PSK"
    if "WPA" in upper:
        return "WPA/TKIP/802.1X" if enterprise else "WPA/TKIP/PSK"
    if "WEP" in upper:
        return "WEP"
    if "OPEN" in upper:
        return "OPEN"
    return text
