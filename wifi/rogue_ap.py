"""Defensive rogue AP / evil-twin analysis over a scan snapshot.

The helpers in this module are pure: they only transform already-collected
scan data and never touch adapters, files, or subprocesses.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

SEVERITY_ORDER = ("high", "medium", "low")
_SEVERITY_RANK = {severity: rank for rank, severity in enumerate(SEVERITY_ORDER)}
_HIDDEN_SSIDS = {"", "<hidden network>", "<hidden>", "hidden"}

_OPEN_TOKENS = {"OPEN", "NONE", "OPN"}
_SECURED_TOKENS = ("WPA", "WEP", "RSN", "SAE", "OWE")


@dataclass(frozen=True)
class RogueApFinding:
    """One deterministic rogue-AP observation."""

    kind: str
    severity: str
    ssid: str
    bssid: str
    channel: int | None
    detail: str


@dataclass(frozen=True)
class _Record:
    bssid: str
    ssid: str
    channel: int | None
    cipher: str
    wps: bool


def _normalize_mac(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    compact = value.replace(":", "").replace("-", "").replace(".", "").strip().lower()
    if len(compact) != 12 or any(char not in "0123456789abcdef" for char in compact):
        return None
    return ":".join(compact[index : index + 2] for index in range(0, 12, 2))


def _safe_channel(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _safe_text(value: Any) -> str | None:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip()
    if isinstance(value, str):
        return value.strip()
    return None


def _is_open(cipher: str) -> bool:
    tokens = set(cipher.upper().replace("/", " ").split())
    return bool(tokens & _OPEN_TOKENS)


def _is_secured(cipher: str) -> bool:
    upper = cipher.upper()
    return any(token in upper for token in _SECURED_TOKENS)


def _is_hidden(ssid: str) -> bool:
    return ssid.strip().lower() in _HIDDEN_SSIDS


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in {"", "0", "no", "false", "n", "off"}
    return bool(value)


def _iter_pairs(networks: Any) -> Iterable[tuple[Any, Any]]:
    if networks is None:
        return ()
    if isinstance(networks, Mapping):
        return networks.items()
    pairs: list[tuple[Any, Any]] = []
    try:
        entries = list(networks)
    except TypeError:
        return ()
    for entry in entries:
        if isinstance(entry, Mapping):
            pairs.append((entry.get("bssid"), entry))
        elif isinstance(entry, (tuple, list)) and len(entry) == 2:
            pairs.append((entry[0], entry[1]))
    return pairs


def _records(networks: Any) -> list[_Record]:
    records: list[_Record] = []
    for key, data in _iter_pairs(networks):
        if not isinstance(data, Mapping):
            continue
        bssid = _normalize_mac(data.get("bssid", key))
        if bssid is None:
            continue
        ssid = _safe_text(data.get("ssid"))
        if ssid is None:
            continue
        cipher = _safe_text(data.get("cipher") or data.get("security") or data.get("encryption")) or ""
        records.append(
            _Record(
                bssid=bssid,
                ssid=ssid,
                channel=_safe_channel(data.get("channel")),
                cipher=cipher,
                wps=_truthy(data.get("wps")),
            )
        )
    return records


def _probe_ssids(probes: Any) -> set[str]:
    names: set[str] = set()
    try:
        items = list(probes or ())
    except TypeError:
        return names
    for item in items:
        candidate = getattr(item, "ssid", item)
        text = _safe_text(candidate)
        if text:
            names.add(text)
    return names


def _joined_bssids(records: Iterable[_Record]) -> str:
    return ", ".join(sorted({record.bssid for record in records}))


def _joined_channels(records: Iterable[_Record]) -> int | None:
    channels = sorted({record.channel for record in records if record.channel is not None})
    return channels[0] if channels else None


def _duplicate_ssid_findings(records: list[_Record]) -> list[RogueApFinding]:
    groups: dict[str, list[_Record]] = defaultdict(list)
    for record in records:
        if not _is_hidden(record.ssid):
            groups[record.ssid].append(record)

    findings: list[RogueApFinding] = []
    for ssid, group in groups.items():
        bssids = {record.bssid for record in group}
        if len(bssids) < 2:
            continue
        signatures = {record.cipher.upper() for record in group}
        severity = "high" if len(signatures) > 1 else "medium"
        findings.append(
            RogueApFinding(
                kind="duplicate_ssid",
                severity=severity,
                ssid=ssid,
                bssid=_joined_bssids(group),
                channel=_joined_channels(group),
                detail=(
                    f"{len(bssids)} BSSIDs advertise this SSID; "
                    f"security profiles: {', '.join(sorted(signatures)) or 'unknown'}"
                ),
            )
        )
    return findings


def _open_clone_findings(records: list[_Record]) -> list[RogueApFinding]:
    groups: dict[str, list[_Record]] = defaultdict(list)
    for record in records:
        if not _is_hidden(record.ssid):
            groups[record.ssid].append(record)

    findings: list[RogueApFinding] = []
    for ssid, group in groups.items():
        open_records = [record for record in group if _is_open(record.cipher)]
        secured_records = [record for record in group if _is_secured(record.cipher)]
        if not open_records or not secured_records:
            continue
        findings.append(
            RogueApFinding(
                kind="open_clone",
                severity="high",
                ssid=ssid,
                bssid=_joined_bssids(open_records),
                channel=_joined_channels(open_records),
                detail="Open network reuses an SSID that is also advertised with WPA/WPA2/WPA3",
            )
        )
    return findings


def _randomized_bssid_findings(records: list[_Record]) -> list[RogueApFinding]:
    findings: list[RogueApFinding] = []
    for record in records:
        first_octet = int(record.bssid[:2], 16)
        if first_octet & 0x02:
            findings.append(
                RogueApFinding(
                    kind="randomized_bssid",
                    severity="low",
                    ssid=record.ssid,
                    bssid=record.bssid,
                    channel=record.channel,
                    detail="Locally administered bit set; the AP MAC may be randomized or spoofed",
                )
            )
    return findings


def _probed_ssid_findings(records: list[_Record], probes: set[str]) -> list[RogueApFinding]:
    if not probes:
        return ()
    bssids_by_ssid: dict[str, set[str]] = defaultdict(set)
    records_by_ssid: dict[str, list[_Record]] = defaultdict(list)
    for record in records:
        if _is_hidden(record.ssid):
            continue
        bssids_by_ssid[record.ssid].add(record.bssid)
        records_by_ssid[record.ssid].append(record)

    findings: list[RogueApFinding] = []
    for ssid in probes:
        bssids = bssids_by_ssid.get(ssid, set())
        if len(bssids) <= 3:
            continue
        group = records_by_ssid[ssid]
        findings.append(
            RogueApFinding(
                kind="probed_ssid_many_bssids",
                severity="medium",
                ssid=ssid,
                bssid=_joined_bssids(group),
                channel=_joined_channels(group),
                detail=f"Clients probe this SSID and {len(bssids)} BSSIDs advertise it",
            )
        )
    return findings


def _wps_findings(records: list[_Record]) -> list[RogueApFinding]:
    findings: list[RogueApFinding] = []
    for record in records:
        if not record.wps:
            continue
        if not (_is_open(record.cipher) or not _is_secured(record.cipher)):
            continue
        findings.append(
            RogueApFinding(
                kind="wps_open",
                severity="medium",
                ssid=record.ssid,
                bssid=record.bssid,
                channel=record.channel,
                detail="WPS enabled with open or unknown security",
            )
        )
    return findings


def sort_findings(findings: Iterable[RogueApFinding]) -> tuple[RogueApFinding, ...]:
    """Return findings in stable severity/SSID/BSSID order."""
    return tuple(
        sorted(
            findings,
            key=lambda finding: (
                _SEVERITY_RANK.get(finding.severity, len(SEVERITY_ORDER)),
                finding.ssid.lower(),
                finding.bssid.lower(),
                finding.kind,
            ),
        )
    )


def analyze_rogue_aps(networks: Any, probes: Iterable[Any] = ()) -> tuple[RogueApFinding, ...]:
    """Analyze a scan snapshot for rogue AP / evil-twin indicators.

    ``networks`` may be a BSSID -> network mapping or an iterable of
    ``(bssid, network)`` pairs (the shape returned by ``snapshot_networks``).
    ``probes`` is any iterable of SSID strings or objects exposing ``.ssid``.
    Malformed records are ignored; this function never raises on bad input.
    """
    records = _records(networks)
    if not records:
        return ()
    findings: list[RogueApFinding] = []
    findings.extend(_duplicate_ssid_findings(records))
    findings.extend(_open_clone_findings(records))
    findings.extend(_randomized_bssid_findings(records))
    findings.extend(_probed_ssid_findings(records, _probe_ssids(probes)))
    findings.extend(_wps_findings(records))
    return sort_findings(findings)


def severity_counts(findings: Iterable[RogueApFinding]) -> dict[str, int]:
    """Count findings per severity, ordered high to low."""
    counts = Counter(finding.severity for finding in findings)
    return {severity: counts[severity] for severity in SEVERITY_ORDER if counts.get(severity)}
