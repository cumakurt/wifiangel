"""Tests for the defensive rogue AP analysis helpers."""

from wifi.rogue_ap import (
    RogueApFinding,
    analyze_rogue_aps,
    severity_counts,
)


def network(bssid, ssid, *, cipher="WPA2/CCMP/PSK", channel=1, wps=False):
    return {
        "bssid": bssid,
        "ssid": ssid,
        "cipher": cipher,
        "channel": channel,
        "wps": wps,
    }


def kinds(findings):
    return [finding.kind for finding in findings]


def test_duplicate_ssid_with_differing_security_is_high():
    findings = analyze_rogue_aps(
        [
            network("00:11:22:33:44:55", "Lab", cipher="WPA2/CCMP/PSK"),
            network("00:11:22:33:44:66", "Lab", cipher="WPA2/TKIP/PSK", channel=6),
        ]
    )

    duplicates = [finding for finding in findings if finding.kind == "duplicate_ssid"]
    assert len(duplicates) == 1
    assert duplicates[0].severity == "high"
    assert duplicates[0].ssid == "Lab"


def test_duplicate_ssid_with_same_security_is_medium():
    findings = analyze_rogue_aps(
        [
            network("00:11:22:33:44:55", "Lab"),
            network("00:11:22:33:44:66", "Lab", channel=6),
        ]
    )

    duplicates = [finding for finding in findings if finding.kind == "duplicate_ssid"]
    assert len(duplicates) == 1
    assert duplicates[0].severity == "medium"


def test_open_clone_of_secured_ssid_is_high():
    findings = analyze_rogue_aps(
        [
            network("00:11:22:33:44:55", "Lab", cipher="WPA2/CCMP/PSK"),
            network("00:11:22:33:44:66", "Lab", cipher="OPEN", channel=11),
        ]
    )

    clones = [finding for finding in findings if finding.kind == "open_clone"]
    assert len(clones) == 1
    assert clones[0].severity == "high"
    assert clones[0].bssid == "00:11:22:33:44:66"


def test_randomized_bssid_is_low():
    findings = analyze_rogue_aps([network("02:aa:bb:cc:dd:ee", "RandomNet")])

    randomized = [finding for finding in findings if finding.kind == "randomized_bssid"]
    assert len(randomized) == 1
    assert randomized[0].severity == "low"
    assert randomized[0].bssid == "02:aa:bb:cc:dd:ee"


def test_probed_ssid_with_more_than_three_bssids_is_medium():
    networks = [network(f"00:11:22:33:44:{index:02x}", "Cafe") for index in range(4)]

    findings = analyze_rogue_aps(networks, probes=["Cafe"])

    probed = [finding for finding in findings if finding.kind == "probed_ssid_many_bssids"]
    assert len(probed) == 1
    assert probed[0].severity == "medium"


def test_probed_ssid_with_three_bssids_does_not_trigger():
    networks = [network(f"00:11:22:33:44:{index:02x}", "Cafe") for index in range(3)]

    findings = analyze_rogue_aps(networks, probes=["Cafe"])

    assert "probed_ssid_many_bssids" not in kinds(findings)


def test_wps_with_open_security_is_medium():
    findings = analyze_rogue_aps([network("00:11:22:33:44:55", "OpenWPS", cipher="OPEN", wps=True)])

    wps = [finding for finding in findings if finding.kind == "wps_open"]
    assert len(wps) == 1
    assert wps[0].severity == "medium"


def test_findings_are_sorted_by_severity_and_counts_are_stable():
    findings = analyze_rogue_aps(
        [
            network("02:00:00:00:00:01", "RandomNet"),
            network("00:00:00:00:00:01", "CloneNet", cipher="OPEN"),
            network("00:00:00:00:00:02", "CloneNet", cipher="WPA2/CCMP/PSK"),
        ]
    )

    ranks = {"high": 0, "medium": 1, "low": 2}
    ordered = [ranks[finding.severity] for finding in findings]
    assert ordered == sorted(ordered)
    assert severity_counts(findings) == {"high": 2, "low": 1}
    assert all(isinstance(finding, RogueApFinding) for finding in findings)


def test_malformed_records_are_ignored():
    findings = analyze_rogue_aps(
        [
            None,
            {"bssid": "not-a-mac", "ssid": "Broken"},
            ("00:11:22:33:44:55", "not-a-mapping"),
            {"ssid": "MissingBssid"},
            {"bssid": "00:11:22:33:44:55"},
        ]
    )

    assert findings == ()


def test_mapping_input_and_empty_input():
    assert analyze_rogue_aps({}) == ()
    assert analyze_rogue_aps(None) == ()

    findings = analyze_rogue_aps(
        {
            "00:11:22:33:44:55": {"ssid": "MappingNet", "cipher": "WPA2/CCMP/PSK"},
        }
    )
    assert findings == ()
