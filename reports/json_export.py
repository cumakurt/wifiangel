"""Stable JSON/CSV report exports and payload diffs.

The payload only contains typed fields. Raw log lines and free-form process
output are deliberately excluded so exports can be compared safely.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Callable

from app.privacy import write_private
from wifi.evidence import EvidenceManifest, manifest_digest

SCHEMA = "wifiangel/report/v1"
CSV_SECTION = "section"


def _mapping(value: object) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            result = to_dict()
        except Exception:
            return {}
        return dict(result) if isinstance(result, Mapping) else {}
    return {}


def _text(value: object) -> str:
    return "" if value is None else str(value)


def _integer(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _client_count(value: object) -> int | None:
    if isinstance(value, (list, tuple, set, frozenset)):
        return len(value)
    return None


def _network_rows(networks: object) -> list[dict[str, Any]]:
    pairs: list[tuple[object, object]] = []
    if isinstance(networks, Mapping):
        pairs = list(networks.items())
    else:
        try:
            pairs = [
                (item.get("bssid"), item)
                for item in (networks or ())
                if isinstance(item, Mapping)
            ]
        except TypeError:
            pairs = []
    rows: list[dict[str, Any]] = []
    for key, data in pairs:
        row = _mapping(data)
        if not row:
            continue
        rows.append(
            {
                "bssid": _text(row.get("bssid") or key),
                "ssid": _text(row.get("ssid")),
                "channel": _integer(row.get("channel")),
                "signal": _integer(row.get("signal")),
                "cipher": _text(row.get("cipher") or row.get("security")),
                "clients": _client_count(row.get("clients")),
                "data_packets": _integer(row.get("data_packets")),
            }
        )
    rows.sort(key=lambda item: (item["bssid"], item["ssid"]))
    return rows


def _session_rows(sessions: object) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    try:
        items = list(sessions or ())
    except TypeError:
        items = []
    for item in items:
        data = _mapping(item)
        if not data:
            continue
        rows.append(
            {
                "kind": _text(data.get("kind")),
                "label": _text(data.get("label")),
                "path": _text(data.get("path")),
                "status": _text(data.get("status")),
                "hash_file": _text(data.get("hash_file")),
                "detail": _text(data.get("detail")),
            }
        )
    rows.sort(key=lambda item: (item["kind"], item["label"], item["path"]))
    return rows


def _evidence_payload(evidence: object) -> dict[str, Any] | None:
    if evidence is None:
        return None
    data = _mapping(evidence)
    if not data and not isinstance(evidence, EvidenceManifest):
        return None
    raw_entries = data.get("entries")
    entries: list[dict[str, Any]] = []
    if isinstance(raw_entries, list):
        for item in raw_entries:
            entry = _mapping(item)
            if not entry:
                continue
            entries.append(
                {
                    "relpath": _text(entry.get("relpath")),
                    "sha256": _text(entry.get("sha256")),
                    "size": _integer(entry.get("size")) or 0,
                    "kind": _text(entry.get("kind")),
                }
            )
    entries.sort(key=lambda item: item["relpath"])
    digest = _text(data.get("digest"))
    if not digest and isinstance(evidence, EvidenceManifest):
        digest = manifest_digest(evidence)
    return {
        "created": _text(data.get("created")),
        "session_id": _text(data.get("session_id")),
        "root": _text(data.get("root")),
        "digest": digest,
        "entries": entries,
    }


def _rogue_rows(rogue_findings: object) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        items = list(rogue_findings or ())
    except TypeError:
        items = []
    for item in items:
        data = _mapping(item)
        if not data:
            continue
        rows.append(
            {
                "severity": _text(data.get("severity")),
                "kind": _text(data.get("kind")),
                "ssid": _text(data.get("ssid")),
                "bssid": _text(data.get("bssid")),
                "channel": _integer(data.get("channel")),
                "detail": _text(data.get("detail")),
            }
        )
    rows.sort(key=lambda item: (item["severity"], item["kind"], item["ssid"], item["bssid"]))
    return rows


def _note_rows(notes: object) -> list[dict[str, str]]:
    """Operator notes, one row per annotated target."""
    rows: list[dict[str, str]] = []
    for item in notes or ():
        data = _mapping(item)
        if not data:
            continue
        rows.append(
            {
                "ssid": _text(data.get("ssid")),
                "bssid": _text(data.get("bssid")).lower(),
                "text": _text(data.get("text")),
                "created": _text(data.get("created")),
            }
        )
    rows.sort(key=lambda row: (row["bssid"], row["created"]))
    return rows


def _result_rows(results: object) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    try:
        items = list(results or ())
    except TypeError:
        items = []
    for item in items:
        if isinstance(item, Mapping):
            data = dict(item)
        elif isinstance(item, (tuple, list)) and len(item) == 4:
            data = dict(zip(("module", "target", "status", "detail"), item, strict=False))
        else:
            data = _mapping(item)
        if not data:
            continue
        rows.append(
            {
                "module": _text(data.get("module")),
                "target": _text(data.get("target")),
                "status": _text(data.get("status")),
                "detail": _text(data.get("detail")),
            }
        )
    rows.sort(key=lambda item: (item["module"], item["target"], item["status"]))
    return rows


def export_payload(
    *,
    timestamp: str,
    scope: object = None,
    networks: object = None,
    sessions: object = None,
    evidence: object = None,
    rogue_findings: object = None,
    results: object = None,
    notes: object = None,
) -> dict[str, Any]:
    """Build the stable report payload shared by JSON and CSV exports."""
    scope_data = _mapping(scope) if scope is not None else None
    payload = {
        "schema": SCHEMA,
        "timestamp": _text(timestamp),
        "scope": scope_data,
        "networks": _network_rows(networks),
        "sessions": _session_rows(sessions),
        "evidence": _evidence_payload(evidence),
        "rogue_findings": _rogue_rows(rogue_findings),
        "results": _result_rows(results),
        "notes": _note_rows(notes),
    }
    return {key: payload[key] for key in sorted(payload)}


def write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_private(path, json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _csv_rows_from_payload(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for network in payload.get("networks", []) or []:
        if not isinstance(network, Mapping):
            continue
        rows.append(
            {
                CSV_SECTION: "network",
                "kind": "network",
                "key": _text(network.get("bssid")),
                "name": _text(network.get("ssid")),
                "status": _text(network.get("cipher")),
                "detail": _text(network.get("channel")),
            }
        )
    for result in payload.get("results", []) or []:
        if not isinstance(result, Mapping):
            continue
        rows.append(
            {
                CSV_SECTION: "result",
                "kind": _text(result.get("module")),
                "key": _text(result.get("target")),
                "name": _text(result.get("module")),
                "status": _text(result.get("status")),
                "detail": _text(result.get("detail")),
            }
        )
    for note in payload.get("notes", []) or []:
        if not isinstance(note, Mapping):
            continue
        rows.append(
            {
                CSV_SECTION: "note",
                "kind": "note",
                "key": _text(note.get("bssid")),
                "name": _text(note.get("ssid")),
                "status": "annotated",
                "detail": _text(note.get("text")),
            }
        )
    rows.sort(key=lambda row: (row[CSV_SECTION], row["kind"], row["key"], row["name"]))
    return rows


def csv_rows(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Flatten networks and results into comparable row sets."""
    return _csv_rows_from_payload(payload)


def write_csv(path: Path, rows: Iterable[Mapping[str, Any]]) -> None:
    """Write rows with the header order taken from the first row."""
    row_list = [dict(row) for row in rows]
    if not row_list or not row_list[0]:
        raise ValueError("CSV header is empty")
    columns = tuple(row_list[0].keys())
    if not columns:
        raise ValueError("CSV header is empty")
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, lineterminator="\n", extrasaction="ignore")
    writer.writeheader()
    for row in row_list:
        writer.writerow({column: row.get(column, "") for column in columns})
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_private(path, buffer.getvalue())


def _indexed(items: object, key_fn: Callable[[dict[str, Any]], str]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    try:
        source = list(items or ())
    except TypeError:
        source = []
    for item in source:
        if isinstance(item, Mapping):
            row = dict(item)
            indexed[key_fn(row)] = row
    return indexed


def _changes(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    fields = sorted(set(old) | set(new))
    return {
        field: {"older": old.get(field), "newer": new.get(field)}
        for field in fields
        if old.get(field) != new.get(field)
    }


def _diff_section(
    older: object,
    newer: object,
    key_fn: Callable[[dict[str, Any]], str],
) -> dict[str, Any]:
    old_index = _indexed(older, key_fn)
    new_index = _indexed(newer, key_fn)
    added = sorted(key for key in new_index if key not in old_index)
    removed = sorted(key for key in old_index if key not in new_index)
    changed = []
    for key in sorted(set(old_index) & set(new_index)):
        delta = _changes(old_index[key], new_index[key])
        if delta:
            changed.append({"key": key, "changes": delta})
    return {"added": added, "removed": removed, "changed": changed}


def diff_payloads(older: Mapping[str, Any], newer: Mapping[str, Any]) -> dict[str, Any]:
    """Report added, removed and changed networks/results between two payloads."""
    return {
        "networks": _diff_section(
            older.get("networks", []),
            newer.get("networks", []),
            lambda row: _text(row.get("bssid")),
        ),
        "results": _diff_section(
            older.get("results", []),
            newer.get("results", []),
            lambda row: f"{_text(row.get('module'))}:{_text(row.get('target'))}",
        ),
    }
