"""Defender-view mapping and EAP lab capture helpers (offline safe)."""

from __future__ import annotations

import pytest

from app import defense
from wifi.playbook import (
    MODULE_ENTERPRISE as PB_ENTERPRISE,
    MODULE_EVIL_TWIN as PB_EVIL_TWIN,
    MODULE_HANDSHAKE as PB_HANDSHAKE,
    MODULE_OBSERVE as PB_OBSERVE,
    MODULE_PMKID as PB_PMKID,
    MODULE_SAE as PB_SAE,
    MODULE_WEP as PB_WEP,
    MODULE_WPS as PB_WPS,
)


def test_defense_module_ids_match_the_playbook():
    assert defense.MODULE_HANDSHAKE == PB_HANDSHAKE
    assert defense.MODULE_PMKID == PB_PMKID
    assert defense.MODULE_WPS == PB_WPS
    assert defense.MODULE_EVIL_TWIN == PB_EVIL_TWIN
    assert defense.MODULE_ENTERPRISE == PB_ENTERPRISE
    assert defense.MODULE_OBSERVE == PB_OBSERVE
    assert defense.MODULE_WEP == PB_WEP
    assert defense.MODULE_SAE == PB_SAE


def test_every_playbook_module_has_defender_guidance():
    from wifi.playbook import _MENU_LABELS

    for module_id in _MENU_LABELS:
        guide = defense.defense_for_module(module_id)
        assert guide.module_id == module_id, module_id
        assert guide.log_signature and guide.detection and guide.hardening


def test_unknown_module_returns_generic_guidance():
    guide = defense.defense_for_module("not_a_module")
    assert guide.module_id == ""
    assert guide.title
    assert defense.defense_for_module(None) is guide


@pytest.mark.parametrize(
    "module_id",
    ["handshake_capture", "pmkid_capture", "wps", "evil_twin", "enterprise_observe", "observe", "wep_ptw", "sae_capture"],
)
def test_attacker_signature_lines_are_complete(module_id):
    lines = defense.attacker_signature_lines(module_id)
    assert [label for label, _ in lines] == ["Observed as", "Detect with", "Harden with"]
    assert all(text for _, text in lines)
