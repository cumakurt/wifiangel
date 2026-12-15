"""Offline tests for the radio role planner."""

from __future__ import annotations

from app.services.system.radio_roles import (
    ROLE_AP,
    ROLE_CAPTURE,
    ROLE_MITM,
    ROLE_SCAN,
    dual_radio_possible,
    plan_radios,
    summarize_assignment,
)


def test_single_radio_serializes_monitor_roles():
    plan = plan_radios(["wlan0"], needs=[ROLE_CAPTURE])
    assert plan.ok()
    assert plan.interface_for(ROLE_CAPTURE) == "wlan0"
    assert any("Single-radio" in warning for warning in plan.warnings)


def test_two_radios_allow_parallel_capture_and_ap():
    plan = plan_radios(["wlan0mon", "wlan1"], needs=[ROLE_CAPTURE, ROLE_AP])
    assert plan.ok()
    assert plan.interface_for(ROLE_CAPTURE) != plan.interface_for(ROLE_AP)
    assert dual_radio_possible(plan) is True
    assert plan.shared == ()


def test_explicit_hints_are_honoured():
    plan = plan_radios(["wlan0", "wlan1"], capture="wlan1", ap="wlan0", needs=[ROLE_CAPTURE, ROLE_AP])
    assert plan.interface_for(ROLE_CAPTURE) == "wlan1"
    assert plan.interface_for(ROLE_AP) == "wlan0"


def test_missing_hinted_interface_is_an_error():
    plan = plan_radios(["wlan0"], capture="wlan9", needs=[ROLE_CAPTURE])
    assert not plan.ok()
    assert any("not present" in error for error in plan.errors)


def test_two_monitor_roles_on_one_radio_are_refused():
    plan = plan_radios(["wlan0"], needs=[ROLE_CAPTURE, ROLE_SCAN])
    assert not plan.ok()
    assert any("monitor-mode roles" in error for error in plan.errors)


def test_ap_and_mitm_need_different_interfaces():
    plan = plan_radios(["wlan0"], needs=[ROLE_AP, ROLE_MITM])
    assert not plan.ok()
    assert any("different interfaces" in error for error in plan.errors)


def test_shared_interface_lists_every_conflicting_pair():
    plan = plan_radios(["wlan0"], needs=[ROLE_CAPTURE, ROLE_AP])
    assert plan.shared == ("wlan0",)
    assert (ROLE_AP, ROLE_CAPTURE) in plan.serialized
    assert any("cannot run at the same time" in warning for warning in plan.warnings)


def test_no_interface_and_unknown_role_are_reported():
    assert plan_radios([]).ok() is False
    plan = plan_radios(["wlan0"], needs=["teleport"])
    assert plan.ok() is False


def test_duplicate_interface_names_are_deduplicated():
    plan = plan_radios(["wlan0", "wlan0", " "], needs=[ROLE_CAPTURE])
    assert plan.roles == {ROLE_CAPTURE: "wlan0"}


def test_summary_lists_assigned_roles_only():
    plan = plan_radios(["wlan0mon", "wlan1"], needs=[ROLE_CAPTURE, ROLE_AP])
    rows = dict(summarize_assignment(plan))
    assert rows["Capture"] != rows["Lab AP"]
    assert "MITM" not in rows


def test_plan_is_deterministic():
    first = plan_radios(["wlan1", "wlan0"], needs=[ROLE_CAPTURE, ROLE_AP])
    second = plan_radios(["wlan1", "wlan0"], needs=[ROLE_CAPTURE, ROLE_AP])
    assert first == second
