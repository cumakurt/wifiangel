"""Deterministic, offline tests for external scan artifact import."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from rich.console import Console

from app.services.tools.import_service import import_file
from app.ui import TUI_THEME
from wifi import importers
from wifi.importers import (
    ImportedNetwork,
    deduplicate,
    detect_format,
    normalize_bssid,
    parse_imported_file,
    parse_kismet_netxml,
    parse_wigle_csv,
)

KISMET_XML = """<?xml version="1.0" encoding="UTF-8"?>
<detection-run kismet-version="2019.07.0">
  <wireless-network number="1" type="infrastructure" bssid="AA:BB:CC:DD:EE:01"
                    first-time="1700000000" last-time="1700000100">
    <SSID><essid>Office-Lab</essid></SSID>
    <channel>36</channel>
    <encryption>WPA2+PSK</encryption>
    <snr-info><last_signal_dbm>-61</last_signal_dbm></snr-info>
    <signal-strength><signal>-66</signal></signal-strength>
    <wireless-client number="1"><client-mac>aa:bb:cc:dd:ee:10</client-mac></wireless-client>
    <wireless-client number="2"><client-mac>aa:bb:cc:dd:ee:11</client-mac></wireless-client>
  </wireless-network>
  <wireless-network number="2" type="infrastructure" bssid="aa-bb-cc-dd-ee-02">
    <SSID cloaked="true"><essid></essid></SSID>
    <channel>11</channel>
    <encryption>OPN</encryption>
    <signal-strength><signal>-73</signal></signal-strength>
  </wireless-network>
  <wireless-network number="3" type="infrastructure" bssid="not-a-bssid">
    <SSID><essid>Skipped</essid></SSID>
    <channel>1</channel>
    <encryption>WEP</encryption>
  </wireless-network>
</detection-run>
"""

WIGLE_MAC_CSV = """WigleWifi-1.4,appRelease=1.0,model=test,release=1.0
MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,Type
00:11:22:33:44:55,Office,"[WPA2-PSK-CCMP][ESS]",2024-01-02 03:04:05,36,-55,0.0,0.0,WIFI
00-11-22-33-44-66,Cafe,"[WEP][ESS]",2024-01-02 03:04:05,1,-70,0.0,0.0,WIFI
AA:BB:CC:DD:EE:77,Gadget,"[WPA2-PSK-CCMP][ESS]",2024-01-02 03:04:05,0,-40,0.0,0.0,BT
not-a-mac,Broken,"[WPA2-PSK-CCMP][ESS]",2024-01-02 03:04:05,6,-60,0.0,0.0,WIFI
"""

WIGLE_BSSID_CSV = """BSSID,SSID,Encryption,Channel,RSSI,Type
00:11:22:33:44:99,Guest,"[WPA3-SAE-CCMP][ESS]",149,-62,WIFI
"""

AIRODUMP_CSV = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:03, 2024-01-01 10:00:00, 2024-01-01 11:00:00, 6, 54, WPA2, CCMP, PSK, -48, 100, 5, 0.0.0.0, 10, Lab-Net,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
"""


def make_app(tmp_path: Path, networks: dict | None = None):
    console = Console(file=StringIO(), width=100, height=40, theme=TUI_THEME, highlight=False)
    logger = SimpleNamespace(
        log_dir=tmp_path / "logs",
        info=Mock(),
        warning=Mock(),
        error=Mock(),
    )
    return SimpleNamespace(console=console, logger=logger, networks={} if networks is None else networks)


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_kismet_parses_networks_and_fields():
    networks = parse_kismet_netxml(KISMET_XML)
    assert len(networks) == 2

    office, hidden = networks
    assert office.bssid == "aa:bb:cc:dd:ee:01"
    assert office.ssid == "Office-Lab"
    assert office.channel == 36
    assert office.security == "WPA2/CCMP/PSK"
    # Strongest value wins even when the SNR hint is weaker.
    assert office.signal == -61
    assert office.clients == 2
    assert office.first_seen == datetime.fromtimestamp(1700000000)
    assert office.last_seen == datetime.fromtimestamp(1700000100)
    assert office.source == "kismet_netxml"

    assert hidden.bssid == "aa:bb:cc:dd:ee:02"
    assert hidden.ssid == "<Hidden Network>"
    assert hidden.channel == 11
    assert hidden.security == "OPEN"
    assert hidden.signal == -73
    assert hidden.clients == 0


def test_kismet_to_network_dict_shape():
    office = parse_kismet_netxml(KISMET_XML)[0]
    row = office.to_network_dict()
    assert row["clients"] == set()
    assert row["cipher"] == "WPA2/CCMP/PSK"
    assert row["wps"] is False
    assert row["data_packets"] == 0
    assert row["source"] == "kismet_netxml"
    assert row["last_seen"] >= row["first_seen"]


def test_kismet_truncated_document_keeps_closed_networks():
    truncated = KISMET_XML[: KISMET_XML.index("</detection-run>")]
    networks = parse_kismet_netxml(truncated)
    assert [network.ssid for network in networks] == ["Office-Lab", "<Hidden Network>"]

    cut_inside_second = KISMET_XML[
        : KISMET_XML.index('<wireless-network number="2"') + len('<wireless-network number="2"')
    ]
    assert [network.ssid for network in parse_kismet_netxml(cut_inside_second)] == ["Office-Lab"]


@pytest.mark.parametrize("text", ["", "\x00\x01\x02garbage", "<detection-run><wireless-network", "<"])
def test_kismet_hostile_input_never_raises(text):
    assert parse_kismet_netxml(text) == ()


def test_wigle_parses_header_variants_and_skips_noise():
    networks = parse_wigle_csv(WIGLE_MAC_CSV)
    assert [(n.bssid, n.ssid, n.signal) for n in networks] == [
        ("00:11:22:33:44:55", "Office", -55),
        ("00:11:22:33:44:66", "Cafe", -70),
    ]
    assert networks[0].channel == 36
    assert networks[0].security == "WPA2/CCMP/PSK"
    assert networks[0].first_seen == datetime(2024, 1, 2, 3, 4, 5)
    assert networks[1].security == "WEP"
    assert all(n.source == "wigle_csv" for n in networks)

    variant = parse_wigle_csv(WIGLE_BSSID_CSV)
    assert len(variant) == 1
    assert variant[0].bssid == "00:11:22:33:44:99"
    assert variant[0].security == "WPA3/CCMP/SAE"
    assert variant[0].signal == -62


@pytest.mark.parametrize("text", ["", "not,a,wigle,file\n1,2,3,4"])
def test_wigle_hostile_input_never_raises(text):
    assert parse_wigle_csv(text) == ()


def test_detect_format_by_suffix_and_content(tmp_path):
    kismet = write(tmp_path / "capture.netxml", KISMET_XML)
    wigle = write(tmp_path / "scan.wigle.csv", WIGLE_MAC_CSV)
    wigle_by_content = write(tmp_path / "export.csv", WIGLE_BSSID_CSV)
    airodump = write(tmp_path / "capture-01.csv", AIRODUMP_CSV)
    unknown = write(tmp_path / "notes.txt", "nothing to see here")
    empty = write(tmp_path / "empty.csv", "")

    assert detect_format(kismet) == "kismet_netxml"
    assert detect_format(wigle) == "wigle_csv"
    assert detect_format(wigle_by_content) == "wigle_csv"
    assert detect_format(airodump) == "airodump_csv"
    assert detect_format(unknown) == "unknown"
    assert detect_format(empty) == "unknown"


def test_parse_imported_file_dispatches_and_rejects_unknown(tmp_path):
    airodump = write(tmp_path / "capture-01.csv", AIRODUMP_CSV)
    networks = parse_imported_file(airodump)
    assert len(networks) == 1
    assert networks[0].bssid == "aa:bb:cc:dd:ee:03"
    assert networks[0].security == "WPA2/CCMP/PSK"

    with pytest.raises(ValueError):
        parse_imported_file(write(tmp_path / "notes.txt", "plain text"))


def test_parse_imported_file_rejects_oversized_files(tmp_path, monkeypatch):
    path = write(tmp_path / "capture.netxml", KISMET_XML)
    monkeypatch.setattr(importers, "MAX_IMPORT_BYTES", 32)
    with pytest.raises(ValueError):
        parse_imported_file(path)


def test_parse_imported_file_refuses_symlink(tmp_path):
    target = write(tmp_path / "capture.netxml", KISMET_XML)
    link = tmp_path / "link.netxml"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks are not supported on this filesystem")
    with pytest.raises(ValueError):
        parse_imported_file(link)


def test_normalize_bssid_accepts_common_forms():
    assert normalize_bssid("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_bssid("aa-bb-cc-dd-ee-ff") == "aa:bb:cc:dd:ee:ff"
    assert normalize_bssid("aabbccddeeff") == "aa:bb:cc:dd:ee:ff"
    assert normalize_bssid("not-a-mac") == ""
    assert normalize_bssid(None) == ""


def test_deduplicate_keeps_strongest_signal():
    def network(signal: int, ssid: str = "Office") -> ImportedNetwork:
        return ImportedNetwork(
            bssid="aa:bb:cc:dd:ee:01",
            ssid=ssid,
            channel=6,
            security="WPA2/CCMP/PSK",
            signal=signal,
            clients=0,
            first_seen=None,
            source="kismet_netxml",
        )

    result = deduplicate([network(-70), network(-40), network(-55)])
    assert len(result) == 1
    assert result[0].signal == -40
    assert len(deduplicate([network(-40, "Office"), network(-30, "Guest")])) == 2


class CountingLock:
    """Minimal lock stand-in that counts how often the merge enters it."""

    def __init__(self) -> None:
        self.entries = 0

    def __enter__(self):
        self.entries += 1
        return self

    def __exit__(self, *exc_info) -> bool:
        return False


def test_import_file_merges_without_clobbering_existing_fields(tmp_path):
    existing_first = datetime(2024, 1, 1, 12, 0, 0)
    richer = {
        "ssid": "Live-Net",
        "channel": 1,
        "cipher": "WPA2/CCMP/PSK",
        "signal": -35,
        "clients": {"aa:bb:cc:dd:ee:99"},
        "wps": True,
        "data_packets": 250,
        "first_seen": existing_first,
        "last_seen": existing_first,
    }
    app = make_app(tmp_path, {"aa:bb:cc:dd:ee:01": richer})
    lock = CountingLock()
    app._networks_lock = lock
    path = write(tmp_path / "capture.netxml", KISMET_XML)

    merged = import_file(app, path)

    assert lock.entries == 1
    assert merged == 2  # the existing record gets only missing keys; the hidden one is new
    assert "aa:bb:cc:dd:ee:01" in app.networks
    assert richer["ssid"] == "Live-Net"
    assert richer["channel"] == 1
    assert richer["signal"] == -35
    assert richer["clients"] == {"aa:bb:cc:dd:ee:99"}
    assert richer["wps"] is True
    assert richer["data_packets"] == 250
    assert richer["first_seen"] is existing_first
    assert richer["last_seen"] is existing_first
    assert richer["source"] == "kismet_netxml"

    added = app.networks["aa:bb:cc:dd:ee:02"]
    assert added["ssid"] == "<Hidden Network>"
    assert added["clients"] == set()
    assert added["data_packets"] == 0

    assert app._networks_lock is lock


def test_import_file_writes_provenance_with_sha256(tmp_path):
    app = make_app(tmp_path)
    path = write(tmp_path / "capture.netxml", KISMET_XML)

    count = import_file(app, path)

    provenance_path = tmp_path / "logs" / "imports.json"
    records = json.loads(provenance_path.read_text(encoding="utf-8"))
    assert count == 2
    assert len(records) == 1
    record = records[0]
    assert record["source"] == "import_external_evidence"
    assert record["format"] == "kismet_netxml"
    assert record["path"] == str(path)
    assert record["count"] == 2
    assert record["imported_at"]
    assert record["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()

    import_file(app, path)
    assert len(json.loads(provenance_path.read_text(encoding="utf-8"))) == 2


def test_import_file_honors_network_cap(tmp_path):
    rows = ["MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,Type"]
    for index in range(5001):
        rows.append(
            f"02:00:00:00:{index // 256:02x}:{index % 256:02x},Net{index},"
            f"\"[WPA2-PSK-CCMP][ESS]\",2024-01-01 00:00:00,6,-60,WIFI"
        )
    app = make_app(tmp_path)
    path = write(tmp_path / "big.wigle.csv", "\n".join(rows) + "\n")

    merged = import_file(app, path)

    assert merged == 5000
    assert len(app.networks) == 5000
    output = app.console.file.getvalue()
    assert "5000" in output and "1 was skipped" in output
    records = json.loads((tmp_path / "logs" / "imports.json").read_text(encoding="utf-8"))
    assert records[-1]["count"] == 5000


def test_import_file_rejects_oversized_file_and_symlink(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    path = write(tmp_path / "capture.netxml", KISMET_XML)
    monkeypatch.setattr(importers, "MAX_IMPORT_BYTES", 32)
    with pytest.raises(ValueError):
        import_file(app, path)
    monkeypatch.undo()

    target = write(tmp_path / "target.netxml", KISMET_XML)
    link = tmp_path / "link.netxml"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks are not supported on this filesystem")
    with pytest.raises(ValueError):
        import_file(app, link)
    assert app.networks == {}
