"""Persist and restore the live network scan as a private JSON snapshot.

The snapshot keeps only JSON-safe primitives so a crash cannot lose the
discovered access points and their observations. Every reader tolerates a
truncated, corrupt, oversized or foreign file and returns ``None`` instead of
raising, because it runs while the TUI is in use.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

SCAN_FILENAME = "scan.json"
SCAN_SCHEMA_VERSION = 1

MAX_NETWORKS = 5000
MAX_LIST_ITEMS = 200
MAX_STRING_LENGTH = 256
MAX_PAYLOAD_BYTES = 8 * 1024 * 1024

_LIST_FIELDS = ("clients", "probes")
_HIDDEN_SSID = "<Hidden Network>"


def _normalize_bssid(value: object) -> str:
    """Return a canonical BSSID; invalid identifiers are dropped, never stored."""
    try:
        from wifi.importers import normalize_bssid

        return normalize_bssid(value)
    except (ImportError, TypeError, ValueError):
        return ""


def _text(value: object, *, limit: int = MAX_STRING_LENGTH) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text[:limit]


def _as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if type(value) is int:
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped and (stripped.isdecimal() or (stripped[0] == "-" and stripped[1:].isdecimal())):
            return int(stripped)
    return None


def _iso_timestamp(value: object) -> str | None:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str):
        return _text(value, limit=64)
    return None


def _string_list(value: object) -> list[str]:
    if isinstance(value, (set, frozenset, list, tuple)):
        items = value
    else:
        return []
    cleaned: set[str] = set()
    for item in items:
        text = _text(item)
        if text:
            cleaned.add(text)
    return sorted(cleaned)[:MAX_LIST_ITEMS]


def snapshot_payload(
    networks: object,
    *,
    captured_at: datetime | str | None,
    interface: object,
    band: object,
) -> dict[str, Any]:
    """Normalize the runtime network store into a JSON-safe snapshot payload."""
    records = networks if isinstance(networks, Mapping) else {}
    rows: list[dict[str, Any]] = []
    for key, record in records.items():
        if len(rows) >= MAX_NETWORKS:
            break
        if not isinstance(record, Mapping):
            continue
        bssid = _normalize_bssid(key)
        if not bssid:
            continue
        row: dict[str, Any] = {"bssid": bssid}
        ssid = _text(record.get("ssid"))
        if ssid is not None:
            row["ssid"] = ssid
        channel = _as_int(record.get("channel"))
        if channel is not None:
            row["channel"] = channel
        band_hint = _text(record.get("band"))
        if band_hint is not None:
            row["band"] = band_hint
        cipher = _text(record.get("cipher"))
        if cipher is not None:
            row["cipher"] = cipher
        signal = _as_int(record.get("signal"))
        if signal is not None:
            row["signal"] = signal
        if "wps" in record:
            row["wps"] = bool(record.get("wps"))
        data_packets = _as_int(record.get("data_packets"))
        if data_packets is not None:
            row["data_packets"] = data_packets
        clients = _string_list(record.get("clients"))
        if clients:
            row["clients"] = clients
        probes = _string_list(record.get("probes"))
        if probes:
            row["probes"] = probes
        first_seen = _iso_timestamp(record.get("first_seen"))
        if first_seen is not None:
            row["first_seen"] = first_seen
        last_seen = _iso_timestamp(record.get("last_seen"))
        if last_seen is not None:
            row["last_seen"] = last_seen
        source = _text(record.get("source"))
        if source is not None:
            row["source"] = source
        rows.append(row)

    return {
        "schema": SCAN_SCHEMA_VERSION,
        "captured_at": _iso_timestamp(captured_at),
        "interface": _text(interface, limit=64) or "",
        "band": _text(band, limit=16) or "",
        "networks": rows,
    }


def write_snapshot(path: Path, payload: Mapping[str, Any]) -> None:
    """Atomically replace a snapshot with a private (0600) file."""
    path = Path(path)
    parent = path.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise OSError(f"Refusing to replace symbolic link {path}")

    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def read_snapshot(path: Path) -> dict[str, Any] | None:
    """Read a snapshot, returning None for missing, corrupt or oversized files."""
    try:
        path = Path(path)
    except TypeError:
        return None
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > MAX_PAYLOAD_BYTES:
            return None
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("schema") != SCAN_SCHEMA_VERSION:
        return None
    if not isinstance(payload.get("networks"), list):
        return None
    return payload


def _parse_datetime(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def networks_from_payload(payload: object) -> dict[str, dict[str, Any]]:
    """Rebuild the runtime network shape (sets, datetimes) from a payload."""
    rebuilt: dict[str, dict[str, Any]] = {}
    if not isinstance(payload, Mapping):
        return rebuilt
    rows = payload.get("networks")
    if not isinstance(rows, list):
        return rebuilt
    for item in rows[:MAX_NETWORKS]:
        if not isinstance(item, Mapping):
            continue
        bssid = _normalize_bssid(item.get("bssid"))
        if not bssid or bssid in rebuilt:
            continue
        record: dict[str, Any] = {"clients": set(), "probes": set()}
        for field in ("ssid", "cipher", "band", "source"):
            text = _text(item.get(field))
            if text is not None:
                record[field] = text
        for field in ("channel", "signal", "data_packets"):
            number = _as_int(item.get(field))
            if number is not None:
                record[field] = number
        if "wps" in item:
            record["wps"] = bool(item.get("wps"))
        if isinstance(item.get("clients"), (list, tuple, set, frozenset)):
            record["clients"] = set(_string_list(item.get("clients")))
        if isinstance(item.get("probes"), (list, tuple, set, frozenset)):
            record["probes"] = set(_string_list(item.get("probes")))
        for field in ("first_seen", "last_seen"):
            parsed = _parse_datetime(item.get(field))
            if parsed is not None:
                record[field] = parsed
        rebuilt[bssid] = record
    return rebuilt


def _is_missing(record: Mapping[str, Any], field: str) -> bool:
    if field not in record:
        return True
    value = record[field]
    if value is None:
        return True
    if isinstance(value, str):
        stripped = value.strip()
        return not stripped or (field == "ssid" and stripped == _HIDDEN_SSID)
    if isinstance(value, (set, list, tuple, dict)):
        return not value
    return False


def _merge_row(current: dict[str, Any], incoming: Mapping[str, Any]) -> None:
    for field, value in incoming.items():
        if field in {"first_seen", "last_seen", "signal"}:
            continue
        if _is_missing(current, field):
            current[field] = value

    previous = current.get("first_seen")
    candidate = incoming.get("first_seen")
    if isinstance(candidate, datetime) and (not isinstance(previous, datetime) or candidate < previous):
        current["first_seen"] = candidate

    previous_seen = current.get("last_seen")
    candidate_seen = incoming.get("last_seen")
    if isinstance(candidate_seen, datetime) and (
        not isinstance(previous_seen, datetime) or candidate_seen > previous_seen
    ):
        current["last_seen"] = candidate_seen

    previous_signal = current.get("signal")
    candidate_signal = incoming.get("signal")
    if isinstance(candidate_signal, int) and not isinstance(candidate_signal, bool):
        if not isinstance(previous_signal, int) or isinstance(previous_signal, bool):
            current["signal"] = candidate_signal
        elif candidate_signal > previous_signal:
            current["signal"] = candidate_signal


def merge_networks(existing: object, incoming: object) -> dict[str, dict[str, Any]]:
    """Merge snapshots without losing richer live fields or the strongest signal."""
    merged: dict[str, dict[str, Any]] = {}
    if isinstance(existing, Mapping):
        for key, record in existing.items():
            if isinstance(record, Mapping):
                merged[str(key)] = dict(record)
    if not isinstance(incoming, Mapping):
        return merged
    for key, record in incoming.items():
        if not isinstance(record, Mapping):
            continue
        bssid = str(key)
        current = merged.get(bssid)
        if current is None:
            merged[bssid] = dict(record)
        else:
            _merge_row(current, record)
    return merged


def default_snapshot_path(log_dir: Path) -> Path:
    return Path(log_dir) / SCAN_FILENAME
