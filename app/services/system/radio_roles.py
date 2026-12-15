"""Radio role planning for one- and two-adapter labs.

The capture radio, the lab access point, the MITM gateway and the scanner all
want an interface. With one adapter they must share it and some combinations
are impossible at the same time; with two they can overlap. The plan states
what is possible, what will be serialized and what is refused, so the operator
sees the conflict before starting a module instead of discovering it halfway.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Sequence

ROLE_CAPTURE = "capture"
ROLE_AP = "ap"
ROLE_MITM = "mitm"
ROLE_SCAN = "scan"

ROLE_LABELS = {
    ROLE_CAPTURE: "Capture",
    ROLE_AP: "Lab AP",
    ROLE_MITM: "MITM",
    ROLE_SCAN: "Scan",
}

# Roles that need the interface in monitor mode.
_MONITOR_ROLES = {ROLE_CAPTURE, ROLE_SCAN}


@dataclass(frozen=True)
class RadioAssignment:
    """Which interface serves which role, plus the conflicts that remain."""

    roles: dict[str, str]
    shared: tuple[str, ...] = ()
    serialized: tuple[tuple[str, str], ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def interface_for(self, role: str) -> Optional[str]:
        return self.roles.get(role)

    def ok(self) -> bool:
        return not self.errors

    def conflicts(self) -> tuple[str, ...]:
        return tuple(self.errors) + tuple(self.warnings)


def _unique(names: Sequence[str]) -> list[str]:
    out: list[str] = []
    for name in names:
        text = str(name or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def plan_radios(
    interfaces: Sequence[str],
    *,
    capture: Optional[str] = None,
    ap: Optional[str] = None,
    mitm: Optional[str] = None,
    needs: Sequence[str] = (ROLE_CAPTURE,),
) -> RadioAssignment:
    """Assign interfaces to the requested roles.

    ``needs`` is the set of roles that must run *at the same time*. Roles are
    spread over distinct interfaces when more than one is available; a request
    that cannot be satisfied returns ``errors`` instead of a silent fallback.
    """
    available = _unique(interfaces)
    if not available:
        return RadioAssignment(roles={}, errors=("No wireless interface is available.",))

    requested = _unique(needs) or [ROLE_CAPTURE]
    unknown = [role for role in requested if role not in ROLE_LABELS]
    if unknown:
        return RadioAssignment(roles={}, errors=(f"Unknown role(s): {', '.join(unknown)}",))

    hints = {ROLE_CAPTURE: capture, ROLE_AP: ap, ROLE_MITM: mitm, ROLE_SCAN: capture}
    roles: dict[str, str] = {}
    warnings: list[str] = []
    errors: list[str] = []

    # Honour explicit hints first so an operator's choice is never overridden.
    for role in requested:
        hint = str(hints.get(role) or "").strip()
        if not hint:
            continue
        if hint not in available:
            errors.append(f"{ROLE_LABELS[role]} interface {hint!r} is not present.")
            continue
        roles[role] = hint

    used = set(roles.values())
    for role in requested:
        if role in roles:
            continue
        candidate = next((name for name in available if name not in used), None)
        if candidate is None:
            candidate = available[0]
        roles[role] = candidate
        used.add(candidate)

    by_interface: dict[str, list[str]] = {}
    for role, interface in roles.items():
        by_interface.setdefault(interface, []).append(role)
    shared = tuple(sorted(name for name, group in by_interface.items() if len(group) > 1))

    serialized: list[tuple[str, str]] = []
    for interface, group in by_interface.items():
        if len(group) < 2:
            continue
        ordered = sorted(group)
        for index, first in enumerate(ordered):
            for second in ordered[index + 1 :]:
                serialized.append((first, second))
                warnings.append(
                    f"{ROLE_LABELS[first]} and {ROLE_LABELS[second]} share {interface}; "
                    "they cannot run at the same time."
                )

    monitor = [role for role in roles if role in _MONITOR_ROLES]
    if len(monitor) > 1 and len({roles[role] for role in monitor}) == 1:
        errors.append(
            "One interface cannot serve two monitor-mode roles at once. "
            "Connect a second adapter or run the modules one after another."
        )

    if ROLE_AP in roles and ROLE_MITM in roles and roles[ROLE_AP] == roles[ROLE_MITM]:
        errors.append("The lab AP and the MITM gateway need different interfaces.")

    if len(available) == 1:
        warnings.append(
            "Single-radio setup: monitor-mode modules are serialized and the lab AP "
            "temporarily leaves monitor mode."
        )

    return RadioAssignment(
        roles=roles,
        shared=shared,
        serialized=tuple(serialized),
        warnings=tuple(dict.fromkeys(warnings)),
        errors=tuple(dict.fromkeys(errors)),
    )


def summarize_assignment(assignment: RadioAssignment) -> list[tuple[str, str]]:
    """Render helper: (role label, interface or "unassigned")."""
    rows: list[tuple[str, str]] = []
    for role, label in ROLE_LABELS.items():
        interface = assignment.interface_for(role)
        if interface:
            rows.append((label, interface))
    return rows


def dual_radio_possible(assignment: RadioAssignment) -> bool:
    """True when capture and a lab role can run truly in parallel."""
    capture = assignment.interface_for(ROLE_CAPTURE)
    lab = assignment.interface_for(ROLE_AP) or assignment.interface_for(ROLE_MITM)
    return bool(capture and lab and capture != lab)


@dataclass(frozen=True)
class RolePlan:
    """Backwards-friendly wrapper used by the TUI."""

    assignment: RadioAssignment
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def errors(self) -> tuple[str, ...]:
        return self.assignment.errors
