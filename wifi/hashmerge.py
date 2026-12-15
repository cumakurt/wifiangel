"""Parse and merge ``.22000`` / ``.16800`` hash files for one target.

The merge is intentionally pure so it can be tested without hardware. Hash
files produced by hcxdumptool/hcxpcapngtool use the ``WPA*`` line format:

    WPA*01*<pmkid>*<ap-mac>*<client-mac>*<essid-hex>***
    WPA*02*<mic>*<ap-mac>*<client-mac>*<essid-hex>*<anonce>*...*

Only the fields required for de-duplication and reporting are extracted. A
single malformed line is skipped; it never aborts the whole file.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

MAX_HASH_BYTES = 16 * 1024 * 1024

_KIND_BY_CODE = {"01": "pmkid", "02": "eapol"}
_HEX_MAC = re.compile(r"^[0-9a-f]{12}$")


@dataclass(frozen=True)
class HashRecord:
    """One usable hash line with the fields needed for merging."""

    line: str
    kind: str
    bssid: str
    essid: str
    digest: str


@dataclass(frozen=True)
class MergePlan:
    """Outcome of planning a merge across several hash files."""

    inputs: tuple[Path, ...]
    records: tuple[HashRecord, ...]
    per_target: dict[str, int]
    warnings: tuple[str, ...]


def _normalize_mac(value: str) -> str:
    compact = re.sub(r"[^0-9a-fA-F]", "", value or "").lower()
    if not _HEX_MAC.match(compact):
        return ""
    return ":".join(compact[index : index + 2] for index in range(0, 12, 2))


def _decode_essid(value: str) -> str:
    """Decode the hex ESSID field, falling back to the raw text."""
    text = (value or "").strip()
    if text and len(text) % 2 == 0:
        try:
            return bytes.fromhex(text).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            pass
    return text


def _parse_line(line: str) -> HashRecord | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    parts = stripped.split("*")
    if len(parts) < 6 or parts[0] != "WPA":
        return None
    kind = _KIND_BY_CODE.get(parts[1])
    if kind is None:
        return None
    digest = parts[2].strip()
    bssid = _normalize_mac(parts[3])
    if not digest or not bssid:
        return None
    return HashRecord(
        line=stripped,
        kind=kind,
        bssid=bssid,
        essid=_decode_essid(parts[5]),
        digest=digest,
    )


def _record_client(record: HashRecord) -> str:
    parts = record.line.split("*")
    return _normalize_mac(parts[4]) if len(parts) > 4 else ""


def read_hash_file(path: Path) -> tuple[HashRecord, ...]:
    """Read one hash file, ignoring blank, comment and malformed lines."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"Refusing symbolic link hash file: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"Hash file not found: {path}")
    if path.stat().st_size > MAX_HASH_BYTES:
        raise ValueError(f"Hash file exceeds {MAX_HASH_BYTES} bytes: {path}")

    with path.open("r", encoding="utf-8", errors="replace") as stream:
        data = stream.read(MAX_HASH_BYTES + 1)
    if len(data) > MAX_HASH_BYTES:
        raise ValueError(f"Hash file exceeds {MAX_HASH_BYTES} bytes: {path}")

    records: list[HashRecord] = []
    for line in data.splitlines():
        record = _parse_line(line)
        if record is not None:
            records.append(record)
    return tuple(records)


def _capture_key(record: HashRecord) -> tuple[str, str, str, str]:
    """Identify one capture regardless of the exported PMKID/MIC digest."""
    return (record.kind, record.bssid, record.essid, _record_client(record))


def merge_records(records: Iterable[HashRecord]) -> tuple[HashRecord, ...]:
    """De-duplicate records and return a deterministic, grouped ordering."""
    seen_lines: set[str] = set()
    seen_captures: set[tuple[str, str, str, str]] = set()
    kept: list[tuple[int, HashRecord]] = []
    for index, record in enumerate(records):
        if record.line in seen_lines:
            continue
        seen_lines.add(record.line)
        key = _capture_key(record)
        if key in seen_captures:
            continue
        seen_captures.add(key)
        kept.append((index, record))

    kept.sort(key=lambda item: (item[1].bssid, item[1].kind, item[0]))
    return tuple(record for _, record in kept)


def write_merged(path: Path, records: Iterable[HashRecord]) -> None:
    """Write merged records as a private (0600) hash file."""
    items = tuple(records)
    if not items:
        raise ValueError("Refusing to write an empty hash file")
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"Refusing symbolic link hash file: {path}")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    content = "\n".join(record.line for record in items) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
    except Exception:
        # fdopen takes ownership of the descriptor once it succeeds; only close
        # explicitly when the write path fails before that point.
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


def plan_merge(paths: Iterable[Path]) -> MergePlan:
    """Read, merge and summarise several hash files without writing anything."""
    inputs = tuple(Path(path) for path in paths)
    collected: list[HashRecord] = []
    warnings: list[str] = []

    for path in inputs:
        try:
            records = read_hash_file(path)
        except (OSError, ValueError) as exc:
            warnings.append(f"{path}: {exc}")
            continue
        if not records:
            warnings.append(f"{path}: no usable hash records")
            continue
        collected.extend(records)

    merged = merge_records(collected)

    per_target: dict[str, int] = {}
    for record in merged:
        per_target[record.bssid] = per_target.get(record.bssid, 0) + 1

    essids_by_target: dict[str, set[str]] = {}
    for record in merged:
        essids_by_target.setdefault(record.bssid, set()).add(record.essid)
    for bssid in sorted(essids_by_target):
        essids = sorted(essids_by_target[bssid])
        if len(essids) > 1:
            rendered = ", ".join(repr(value) for value in essids)
            warnings.append(f"{bssid}: multiple ESSIDs ({rendered})")

    return MergePlan(inputs=inputs, records=merged, per_target=per_target, warnings=tuple(warnings))
