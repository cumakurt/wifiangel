"""Consistent validation for session statistics and saved reports."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

UNKNOWN = "—"


def _identifiers(value: object) -> set[str] | None:
    """An explicit empty collection is known. A malformed collection is not."""
    if not isinstance(value, (list, tuple, set, frozenset)):
        return None
    result = set()
    for item in value:
        if not isinstance(item, str) or not item.strip():
            return None
        result.add(item)
    return result


def _packet_count(value: object) -> int | None:
    if isinstance(value, str):
        value = value.strip()
        if len(value) > 20 or not value.isdecimal():
            return None
        value = int(value)
    if type(value) is int and 0 <= value < 2**64:
        return value
    return None


def copy_observation(data: object) -> dict[str, Any] | None:
    """Take a detached snapshot without assigning invented counts to missing fields."""
    if not isinstance(data, Mapping):
        return None
    row = dict(data)
    for field in ("clients", "probes"):
        if field in row:
            row[field] = _identifiers(row[field])
    if "data_packets" in row:
        row["data_packets"] = _packet_count(row["data_packets"])
    if isinstance(row.get("client_signals"), Mapping):
        row["client_signals"] = dict(row["client_signals"])
    return row


def observation_rows(networks: object) -> Iterator[tuple[str, dict[str, Any]]]:
    if not isinstance(networks, Mapping):
        return
    for key, data in networks.items():
        row = copy_observation(data)
        if row is not None:
            yield key, row


def display_count(value: int | None) -> str:
    return UNKNOWN if value is None else str(value)


def client_count(row: Mapping[str, Any]) -> str:
    clients = row.get("clients")
    return display_count(len(clients) if clients is not None else None)
