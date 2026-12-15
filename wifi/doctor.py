"""Pure environment self-diagnosis checks for WiFiAngel.

The functions here never touch the machine themselves: callers gather probe
results and pass them in. That keeps the whole suite offline-testable and lets
the same checks run from the TUI and from the read-only ``--doctor`` CLI.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from config.defaults import OPTIONAL_SYSTEM_TOOLS, REQUIRED_SYSTEM_TOOLS
from wifi.bands import BAND_2GHZ, BAND_5GHZ, BAND_6GHZ, parse_iw_phy_bands

OK = "ok"
WARN = "warn"
FAIL = "fail"
STATUSES = (OK, WARN, FAIL)

_BAND_LABELS = (
    (BAND_2GHZ, "2.4 GHz"),
    (BAND_5GHZ, "5 GHz"),
    (BAND_6GHZ, "6 GHz"),
)
_WIRELESS_DEVICE_HINTS = ("wireless", "wlan", "wifi", "phy")
_BLOCK_HEADER = re.compile(r"^\d+\s*:\s*(.+)$")
_MINIMUM_DISK_BYTES = 500 * 1024 * 1024


@dataclass(frozen=True)
class DoctorCheck:
    name: str
    status: str
    detail: str
    advice: str = ""

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"Unknown doctor status: {self.status}")


def _flatten_tools(mapping: Mapping[str, tuple[str, ...]]) -> tuple[str, ...]:
    tools: list[str] = []
    for group in mapping.values():
        for tool in group:
            if tool not in tools:
                tools.append(tool)
    return tuple(tools)


def check_python(version_info, *, minimum: tuple[int, int] = (3, 10)) -> DoctorCheck:
    try:
        major = int(version_info[0])
        minor = int(version_info[1])
    except (TypeError, ValueError, IndexError):
        return DoctorCheck("python", WARN, "Python version unavailable", "Run WiFiAngel with Python 3.10+.")
    current = f"{major}.{minor}"
    detail = f"Python {current}"
    if len(version_info) > 2 and isinstance(version_info[2], int):
        detail = f"Python {current}.{version_info[2]}"
    if (major, minor) < tuple(minimum):
        return DoctorCheck(
            "python",
            FAIL,
            detail,
            f"Python {minimum[0]}.{minimum[1]}+ is required.",
        )
    return DoctorCheck("python", OK, detail)


def check_required_tools(present: Mapping[str, bool]) -> tuple[DoctorCheck, ...]:
    checks: list[DoctorCheck] = []
    for tool in _flatten_tools(REQUIRED_SYSTEM_TOOLS):
        found = bool(present.get(tool, False))
        checks.append(
            DoctorCheck(
                f"required: {tool}",
                OK if found else FAIL,
                "found" if found else "missing",
                "" if found else f"Install {tool} before starting the TUI.",
            )
        )
    return tuple(checks)


def check_optional_tools(present: Mapping[str, bool]) -> tuple[DoctorCheck, ...]:
    checks: list[DoctorCheck] = []
    for tool in _flatten_tools(OPTIONAL_SYSTEM_TOOLS):
        found = bool(present.get(tool, False))
        checks.append(
            DoctorCheck(
                f"optional: {tool}",
                OK if found else WARN,
                "found" if found else "missing",
                "" if found else f"Install {tool} to enable the related optional features.",
            )
        )
    return tuple(checks)


def check_root(is_root: bool) -> DoctorCheck:
    if is_root:
        return DoctorCheck("root privileges", OK, "running as root")
    return DoctorCheck(
        "root privileges",
        WARN,
        "not running as root",
        "Monitor mode, packet capture and channel changes need root.",
    )


def _rfkill_blocks(output: str) -> list[tuple[str, bool, bool]]:
    blocks: list[tuple[str, bool, bool]] = []
    header = ""
    soft = False
    hard = False

    def flush() -> None:
        nonlocal header, soft, hard
        if header:
            blocks.append((header, soft, hard))
        soft = False
        hard = False

    for raw_line in str(output or "").splitlines():
        line = raw_line.strip()
        match = _BLOCK_HEADER.match(line)
        if match:
            flush()
            header = line
            continue
        lowered = line.lower()
        if "soft blocked" in lowered:
            soft = lowered.endswith("yes")
        elif "hard blocked" in lowered:
            hard = lowered.endswith("yes")
    flush()
    return blocks


def check_rfkill(output: str) -> DoctorCheck:
    if not str(output or "").strip():
        return DoctorCheck(
            "rfkill",
            WARN,
            "rfkill produced no output",
            "Verify that rfkill is installed and the wireless adapter is present.",
        )
    wireless = [
        block
        for block in _rfkill_blocks(output)
        if any(hint in block[0].lower() for hint in _WIRELESS_DEVICE_HINTS)
    ]
    blocked = [block for block in wireless if block[1] or block[2]]
    if blocked:
        names = ", ".join(block[0] for block in blocked)
        return DoctorCheck(
            "rfkill",
            FAIL,
            f"wireless device blocked: {names}",
            "Unblock it with: rfkill unblock wifi",
        )
    if not wireless:
        return DoctorCheck("rfkill", OK, "no wireless device reported")
    return DoctorCheck("rfkill", OK, f"{len(wireless)} wireless device(s) unblocked")


def check_regulatory(output: str) -> DoctorCheck:
    text = str(output or "").strip()
    if not text:
        return DoctorCheck(
            "regulatory domain",
            WARN,
            "iw reg get produced no output",
            "Set a country code with: iw reg set <CC>",
        )
    lowered = text.lower()
    if "country 00" in lowered or "dfs-unset" in lowered:
        return DoctorCheck(
            "regulatory domain",
            WARN,
            "world regulatory domain (country 00 / DFS-UNSET)",
            "Set the lab country code so 5 GHz and DFS channels behave predictably.",
        )
    first_line = next((line.strip() for line in text.splitlines() if line.strip()), text)
    return DoctorCheck("regulatory domain", OK, first_line)


def check_phy_bands(output: str) -> tuple[DoctorCheck, ...]:
    text = str(output or "")
    if not text.strip():
        return tuple(
            DoctorCheck(
                f"phy band: {label}",
                WARN,
                "not checked (iw phy produced no output)",
                "Verify that iw is installed and the adapter is present.",
            )
            for _band, label in _BAND_LABELS
        )
    supported = parse_iw_phy_bands(text)
    if not supported:
        # ``iw phy`` here carries no usable channel list (many virtualised or
        # monitor-only stacks omit it). Reporting "not supported" for every band
        # would be a false failure, so say what was observed instead.
        return tuple(
            DoctorCheck(
                f"phy band: {label}",
                WARN,
                "not reported by iw phy",
                "The radio did not list channels; check the driver if scanning fails.",
            )
            for _band, label in _BAND_LABELS
        )
    checks: list[DoctorCheck] = []
    for band, label in _BAND_LABELS:
        if band in supported:
            checks.append(DoctorCheck(f"phy band: {label}", OK, "supported"))
            continue
        status = WARN if band == BAND_6GHZ else FAIL
        advice = (
            "6 GHz is optional; ignore this on 2.4/5 GHz-only adapters."
            if band == BAND_6GHZ
            else f"Use an adapter with {label} support."
        )
        checks.append(DoctorCheck(f"phy band: {label}", status, "not supported", advice))
    return tuple(checks)


def check_hashcat_backend(output: str) -> DoctorCheck:
    text = str(output or "").strip()
    if not text:
        return DoctorCheck(
            "hashcat backend",
            WARN,
            "hashcat -I produced no output",
            "Verify that hashcat is installed and can load an OpenCL/CUDA backend.",
        )
    lowered = text.lower()
    if "no devices found" in lowered or "no opencl" in lowered or "no cuda" in lowered:
        return DoctorCheck(
            "hashcat backend",
            WARN,
            "no compute device listed",
            "Install a GPU/CPU OpenCL runtime; hashcat may refuse to start without one.",
        )
    if "opencl" in lowered or "cuda" in lowered:
        return DoctorCheck("hashcat backend", OK, "OpenCL/CUDA device listed")
    return DoctorCheck(
        "hashcat backend",
        WARN,
        "no OpenCL/CUDA device listed",
        "Install a GPU/CPU OpenCL runtime; hashcat will run slowly or refuse to start.",
    )


def check_disk_free(
    free_bytes, required_bytes: int = _MINIMUM_DISK_BYTES
) -> DoctorCheck:
    try:
        free = int(free_bytes)
    except (TypeError, ValueError):
        return DoctorCheck("disk space", WARN, "free space unknown", "Check the handshake directory.")
    free_gb = free / (1024 * 1024 * 1024)
    required_gb = required_bytes / (1024 * 1024 * 1024)
    if free >= int(required_bytes):
        return DoctorCheck("disk space", OK, f"{free_gb:.1f} GiB free")
    return DoctorCheck(
        "disk space",
        FAIL,
        f"{free_gb:.1f} GiB free, {required_gb:.1f} GiB required",
        "Free disk space before capturing; full disks corrupt captures and reports.",
    )


def check_venv(python_path: str, has_pip: bool) -> DoctorCheck:
    path = str(python_path or "")
    in_venv = "/.venv" in path or path.endswith(".venv") or "virtualenv" in path
    if in_venv and has_pip:
        return DoctorCheck("python environment", OK, f"virtual environment: {path}")
    if not in_venv:
        return DoctorCheck(
            "python environment",
            WARN,
            f"not running from the project virtual environment ({path or 'unknown'})",
            "Use the bundled .venv so dependencies stay isolated.",
        )
    return DoctorCheck(
        "python environment",
        WARN,
        "pip is not available",
        "Install pip inside the virtual environment.",
    )


def _missing(name: str) -> DoctorCheck:
    return DoctorCheck(name, WARN, "not checked", "Run this check from the live doctor or the CLI.")


def run_checks(*, facts: Mapping[str, Any]) -> tuple[DoctorCheck, ...]:
    checks: list[DoctorCheck] = []

    if "python_version" in facts:
        checks.append(check_python(facts["python_version"]))
    else:
        checks.append(_missing("python"))

    if "required" in facts:
        checks.extend(check_required_tools(facts["required"]))
    else:
        checks.append(_missing("required tools"))

    if "optional" in facts:
        checks.extend(check_optional_tools(facts["optional"]))
    else:
        checks.append(_missing("optional tools"))

    checks.append(check_root(facts["is_root"]) if "is_root" in facts else _missing("root privileges"))

    checks.append(check_rfkill(facts["rfkill"]) if "rfkill" in facts else _missing("rfkill"))
    checks.append(
        check_regulatory(facts["regulatory"])
        if "regulatory" in facts
        else _missing("regulatory domain")
    )
    if "iw_phy" in facts:
        checks.extend(check_phy_bands(facts["iw_phy"]))
    else:
        checks.append(_missing("phy bands"))
    checks.append(
        check_hashcat_backend(facts["hashcat"]) if "hashcat" in facts else _missing("hashcat backend")
    )
    checks.append(
        check_disk_free(facts["disk_free"]) if "disk_free" in facts else _missing("disk space")
    )
    if "venv" in facts and "has_pip" in facts:
        checks.append(check_venv(facts["venv"], facts["has_pip"]))
    else:
        checks.append(_missing("python environment"))
    return tuple(checks)


def summarize(checks) -> dict[str, int]:
    counts = {OK: 0, WARN: 0, FAIL: 0}
    for check in checks:
        if check.status in counts:
            counts[check.status] += 1
    return counts


def has_failures(checks) -> bool:
    return any(check.status == FAIL for check in checks)
