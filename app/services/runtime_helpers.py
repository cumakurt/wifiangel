"""Shared runtime helpers for locks, target selection, and WPA3 detection."""

from __future__ import annotations

import threading
from collections.abc import Mapping
from typing import Any, Optional

from app.observations import copy_observation, observation_rows


def ensure_networks_lock(app) -> threading.Lock:
    """Return the networks lock, creating it once if missing."""
    lock = getattr(app, "_networks_lock", None)
    if lock is None:
        lock = threading.Lock()
        app._networks_lock = lock
    return lock


def snapshot_networks(app) -> list[tuple[str, dict[str, Any]]]:
    """Snapshot mutable values before releasing the shared lock."""
    with ensure_networks_lock(app):
        return list(observation_rows(getattr(app, "networks", None)))


def selected_network_record(app) -> Optional[tuple[str, dict[str, Any]]]:
    """Return (bssid, network) for the current selection, or None if stale/missing."""
    bssid = getattr(app, "selected_network", None)
    if not bssid:
        return None
    lock = ensure_networks_lock(app)
    with lock:
        networks = getattr(app, "networks", None)
        if not isinstance(networks, Mapping):
            return None
        row = copy_observation(networks.get(bssid))
        return None if row is None else (str(bssid),row)


def require_selected_network(app) -> Optional[tuple[str, dict[str, Any]]]:
    """Require a live selected network; clear stale selections and notify the user."""
    record = selected_network_record(app)
    if record is not None:
        return record
    if getattr(app, "selected_network", None):
        app.selected_network = None
        app.console.print(
            "[bold red]Selected network is no longer in scan results. Select a target again.[/]"
        )
    else:
        app.console.print("[bold red]Please select a target network first![/]")
    return None


def skip_psk_for_target(app, network: dict[str, Any], *, action: str) -> bool:
    """Return True when the playbook says not to run PSK capture/crack."""
    from app.ui import render_playbook_panel
    from wifi.playbook import recommend_assessment

    playbook = recommend_assessment(network)
    if not playbook.skip_psk_capture:
        return False
    render_playbook_panel(app.console, playbook)
    app.console.print(
        f"[warning]Playbook skipped {action} for this target. Use {playbook.menu_label} instead.[/]"
    )
    return True


def network_is_wpa3(network: Optional[dict[str, Any]]) -> bool:
    """True when cipher/security fields mention WPA3 (scan stores this on `cipher`)."""
    if not network:
        return False
    blobs: list[str] = []
    for key in ("cipher", "security"):
        value = network.get(key)
        if isinstance(value, str):
            blobs.append(value)
        elif isinstance(value, (list, tuple, set)):
            blobs.extend(str(item) for item in value)
    return any("WPA3" in blob.upper() for blob in blobs)
