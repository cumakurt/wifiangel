"""Offline tests for the pure environment doctor checks."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

from app.services.system.doctor_service import collect_facts, doctor_report
from wifi.doctor import (
    check_disk_free,
    check_hashcat_backend,
    check_optional_tools,
    check_phy_bands,
    check_python,
    check_regulatory,
    check_required_tools,
    check_rfkill,
    check_root,
    check_venv,
    has_failures,
    run_checks,
    summarize,
)
from config.defaults import OPTIONAL_SYSTEM_TOOLS, REQUIRED_SYSTEM_TOOLS


def _all_tools(mapping, present):
    return {
        tool: present
        for group in mapping.values()
        for tool in group
    }


def test_python_version_ok_warn_and_fail():
    assert check_python((3, 10, 0)).status == "ok"
    assert check_python((3, 9, 18)).status == "fail"
    assert check_python((3, 11)).status == "ok"
    assert check_python(None).status == "warn"


def test_required_tools_fail_when_one_command_is_missing():
    present = _all_tools(REQUIRED_SYSTEM_TOOLS, True)
    present["hashcat"] = False
    checks = check_required_tools(present)

    assert all(check.status == "ok" for check in checks if not check.name.endswith("hashcat"))
    missing = [check for check in checks if check.name.endswith("hashcat")]
    assert len(missing) == 1
    assert missing[0].status == "fail"


def test_optional_tools_only_warn_when_missing():
    present = _all_tools(OPTIONAL_SYSTEM_TOOLS, False)
    checks = check_optional_tools(present)

    assert checks
    assert {check.status for check in checks} == {"warn"}


def test_root_and_venv_checks():
    assert check_root(True).status == "ok"
    assert check_root(False).status == "warn"
    assert check_venv("/srv/app/.venv/bin/python", True).status == "ok"
    assert check_venv("/usr/bin/python3", True).status == "warn"
    assert check_venv("/srv/app/.venv/bin/python", False).status == "warn"


def test_rfkill_parses_blocks():
    blocked = """0: phy0: Wireless LAN
\tSoft blocked: yes
\tHard blocked: no
"""
    clear = """0: phy0: Wireless LAN
\tSoft blocked: no
\tHard blocked: no
"""
    assert check_rfkill(blocked).status == "fail"
    assert check_rfkill(clear).status == "ok"
    assert check_rfkill("").status == "warn"


def test_regulatory_warns_on_world_domain():
    assert check_regulatory("country 00: DFS-UNSET\n").status == "warn"
    assert check_regulatory("country TR: DFS-ETSI\n").status == "ok"
    assert check_regulatory("").status == "warn"


def test_phy_bands_reports_each_band_and_optional_6ghz():
    checks = check_phy_bands("Frequencies:\n* 2412 MHz\n* 5180 MHz\n")
    statuses = {check.name: check.status for check in checks}
    assert statuses["phy band: 2.4 GHz"] == "ok"
    assert statuses["phy band: 5 GHz"] == "ok"
    assert statuses["phy band: 6 GHz"] == "warn"

    all_bands = check_phy_bands("* 2412 MHz\n* 5180 MHz\n* 5955 MHz\n")
    assert all(check.status == "ok" for check in all_bands)
    assert all(check.status == "warn" for check in check_phy_bands(""))


def test_hashcat_backend_and_disk_checks():
    assert check_hashcat_backend("OpenCL Platform #1\nBackend Device ID #1\n").status == "ok"
    assert check_hashcat_backend("CUDA Info:\n").status == "ok"
    assert check_hashcat_backend("").status == "warn"
    assert check_hashcat_backend("No devices found").status == "warn"
    assert check_disk_free(2 * 1024**3).status == "ok"
    assert check_disk_free(1024).status == "fail"
    assert check_disk_free("nope").status == "warn"


def test_run_checks_never_raises_with_empty_facts():
    checks = run_checks(facts={})

    assert checks
    assert all(check.status == "warn" for check in checks)
    assert all("not checked" in check.detail for check in checks)
    assert summarize(checks) == {"ok": 0, "warn": len(checks), "fail": 0}
    assert has_failures(checks) is False


def test_run_checks_assembles_a_full_fact_set():
    facts = {
        "python_version": (3, 11, 4),
        "required": _all_tools(REQUIRED_SYSTEM_TOOLS, True),
        "optional": _all_tools(OPTIONAL_SYSTEM_TOOLS, True),
        "is_root": True,
        "rfkill": "0: phy0: Wireless LAN\n\tSoft blocked: no\n\tHard blocked: no\n",
        "regulatory": "country TR: DFS-ETSI\n",
        "iw_phy": "* 2412 MHz\n* 5180 MHz\n* 5955 MHz\n",
        "hashcat": "OpenCL Platform #1\nBackend Device ID #1\n",
        "disk_free": 4 * 1024**3,
        "venv": "/srv/app/.venv/bin/python",
        "has_pip": True,
    }
    checks = run_checks(facts=facts)
    counts = summarize(checks)

    assert counts["fail"] == 0
    assert has_failures(checks) is False


def test_collect_facts_tolerates_missing_binaries():
    runner = Mock()
    runner.dry_run = False
    runner.which.return_value = None
    runner.check_output.side_effect = OSError("missing")
    app = SimpleNamespace(command_runner=runner, dry_run=False)

    facts = collect_facts(app)

    assert facts["python_version"]
    assert all(value is False for value in facts["required"].values())
    assert facts["rfkill"] == ""
    assert isinstance(facts["disk_free"], int)
    assert facts["has_pip"] in (True, False)


def test_collect_facts_skips_probes_in_dry_run():
    runner = Mock()
    runner.dry_run = True
    app = SimpleNamespace(command_runner=runner, dry_run=False)

    facts = collect_facts(app)

    assert facts["dry_run"] is True
    runner.check_output.assert_not_called()
    runner.which.assert_not_called()
    assert set(facts) == {"python_version", "dry_run"}


def test_doctor_report_has_one_line_per_check():
    checks = run_checks(facts={})
    lines = doctor_report({}).splitlines()

    assert len(lines) == len(checks) + 1
    for check in checks:
        assert any(check.name in line for line in lines)
    assert lines[-1] == f"ok: 0, warn: {len(checks)}, fail: 0"


def test_phy_bands_without_any_channel_list_is_a_warning_not_a_failure():
    """Some drivers report no channels; that must not read as "unsupported"."""
    checks = check_phy_bands("Wiphy phy0\n\tMax AMSDU length: 7935 bytes\n")
    assert {check.status for check in checks} == {"warn"}
    assert all("not reported" in check.detail for check in checks)


def test_phy_bands_report_support_when_channels_are_listed():
    checks = {check.name: check for check in check_phy_bands("\t* 2412 MHz [1]\n\t* 5180 MHz [36]\n")}
    assert checks["phy band: 2.4 GHz"].status == "ok"
    assert checks["phy band: 5 GHz"].status == "ok"
    assert checks["phy band: 6 GHz"].status == "warn"


def test_phy_bands_missing_output_is_not_checked():
    checks = check_phy_bands("")
    assert all(check.status == "warn" and "not checked" in check.detail for check in checks)
