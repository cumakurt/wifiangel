"""Defender view for each assessment module.

Every attack or lab module in this project has a matching observation for the
network operator: what the activity looks like in logs, how an IDS or WIDS can
detect it, and which configuration change removes the exposure. The mapping is
static, contains no target data and is rendered next to the playbook.

The keys are the playbook module ids. They are repeated here as literals because
this module is part of the offline profile, which ships ``app/`` only and must
not import the ``wifi`` package; ``tests/test_defense.py`` keeps them in sync.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

MODULE_HANDSHAKE = "handshake_capture"
MODULE_PMKID = "pmkid_capture"
MODULE_WPS = "wps"
MODULE_EVIL_TWIN = "evil_twin"
MODULE_ENTERPRISE = "enterprise_observe"
MODULE_OBSERVE = "observe"
MODULE_WEP = "wep_ptw"
MODULE_SAE = "sae_capture"


@dataclass(frozen=True)
class DefenseGuide:
    module_id: str
    title: str
    log_signature: str
    detection: str
    hardening: str


_GUIDES: dict[str, DefenseGuide] = {
    MODULE_HANDSHAKE: DefenseGuide(
        module_id=MODULE_HANDSHAKE,
        title="4-way handshake capture with deauth",
        log_signature="Repeated deauth/disassoc reason 7 for one BSSID, then a client reconnect and EAPOL retry.",
        detection="WIDS deauth-rate alarm; count deauth frames per BSSID per minute and alert on bursts from a single transmitter.",
        hardening="Enable PMF (802.11w) where the client mix allows it, use long random passphrases, and prefer WPA3-SAE.",
    ),
    MODULE_PMKID: DefenseGuide(
        module_id=MODULE_PMKID,
        title="PMKID request capture",
        log_signature="Association with an RSN IE that requests PMKID, or RSN IE mismatches from a client that never completes the 4-way handshake.",
        detection="WIDS rule for clients requesting PMKID without a subsequent data phase; correlate with unknown station OUIs.",
        hardening="Disable PMKID caching on the controller where supported and use WPA3-SAE; neither exposes a crackable PMKID.",
    ),
    MODULE_WPS: DefenseGuide(
        module_id=MODULE_WPS,
        title="WPS PIN and Pixie Dust",
        log_signature="Many EAP-WSC exchanges (M1-M8) from one station, repeated WPS failures, or an AP lockout event.",
        detection="Count WPS registrar exchanges per station; alert on more than a few attempts or on lockout warnings.",
        hardening="Disable WPS entirely; if it must stay on, disable the PIN method and push-button only, and update firmware.",
    ),
    MODULE_EVIL_TWIN: DefenseGuide(
        module_id=MODULE_EVIL_TWIN,
        title="Evil Twin and captive portal",
        log_signature="The same SSID advertised by a BSSID outside the known inventory, often on a different channel or with weaker security.",
        detection="WIDS SSID/BSSID inventory comparison; alert on a duplicate SSID with an unknown BSSID or a security downgrade.",
        hardening="Use WPA3-SAE with PMF required, publish a known-BSSID list to managed clients, and prefer certificate-based 802.1X.",
    ),
    MODULE_ENTERPRISE: DefenseGuide(
        module_id=MODULE_ENTERPRISE,
        title="EAP/802.1X credential path",
        log_signature="PEAP/MSCHAPv2 exchange against an unknown authenticator, or a client trusting an unexpected server certificate.",
        detection="RADIUS server log mismatch (unknown NAS), and client-side certificate validation failures.",
        hardening="Require server certificate validation on clients, use EAP-TLS, and enable PMF so rogue APs cannot force a downgrade.",
    ),
    MODULE_WEP: DefenseGuide(
        module_id=MODULE_WEP,
        title="WEP PTW and ARP replay",
        log_signature="Sustained ARP traffic with a fixed BSSID and a rapidly growing IV counter.",
        detection="Any WEP-encrypted BSSID is a finding by itself; ARP-rate anomalies confirm active collection.",
        hardening="Replace WEP with WPA2-CCMP or WPA3-SAE; there is no safe WEP configuration.",
    ),
    MODULE_SAE: DefenseGuide(
        module_id=MODULE_SAE,
        title="WPA3-SAE capture and transition downgrade",
        log_signature="SAE authentication frames without a completed data phase, or a client associating to a PSK-only clone of a transition SSID.",
        detection="WIDS alarm for a transition SSID advertised without SAE, and for repeated SAE commit/confirm retries.",
        hardening="Move transition networks to WPA3-SAE only, require PMF, and retire PSK-only SSIDs once clients support SAE.",
    ),
    MODULE_OBSERVE: DefenseGuide(
        module_id=MODULE_OBSERVE,
        title="Passive observation only",
        log_signature="No frames are transmitted by this module; only beacons, probes and data headers are observed.",
        detection="Nothing to detect from the radio side; treat unexpected long-dwell monitor activity as an authorized-test record.",
        hardening="Review the finding itself (weak cipher, open SSID, WPS) and schedule the corresponding configuration change.",
    ),
}

_UNKNOWN = DefenseGuide(
    module_id="",
    title="No module-specific guidance",
    log_signature="No known signature for this selection.",
    detection="Review the assessment playbook and the session log for the module that was suggested.",
    hardening="Apply the recommendations for the module the playbook selects.",
)


def defense_for_module(module_id: Optional[str]) -> DefenseGuide:
    """Return the defender guidance for a module id, never raising."""
    return _GUIDES.get(str(module_id or ""), _UNKNOWN)


def all_guides() -> tuple[DefenseGuide, ...]:
    return tuple(_GUIDES.values())


def attacker_signature_lines(module_id: Optional[str]) -> tuple[tuple[str, str], ...]:
    """Compact (label, text) pairs for the playbook panel."""
    guide = defense_for_module(module_id)
    return (
        ("Observed as", guide.log_signature),
        ("Detect with", guide.detection),
        ("Harden with", guide.hardening),
    )
