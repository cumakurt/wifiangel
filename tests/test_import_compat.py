"""Compatibility cases for real-world export formats.

Kismet's own ``.netxml`` writer emits the access point address as a child
element (``<BSSID>``), while some third-party exporters use a ``bssid``
attribute. Both must parse to the same record.
"""

from __future__ import annotations

from wifi.importers import parse_kismet_netxml

_CHILD_FORM = """<?xml version="1.0" encoding="UTF-8"?>
<detection-run start-time="Mon Jan  1 12:00:00 2026">
 <wireless-network number="1" type="infrastructure" first-time="Mon Jan  1 12:00:00 2026" last-time="Mon Jan  1 12:05:00 2026">
  <SSID>
   <type>Beacon</type>
   <max-rate>54.0</max-rate>
   <essid cloaked="false">Lab-Net</essid>
  </SSID>
  <BSSID>AA:BB:CC:DD:EE:01</BSSID>
  <manuf>Example</manuf>
  <channel>6</channel>
  <freqmhz>2437</freqmhz>
  <snr-info>
   <last_signal_dbm>-48</last_signal_dbm>
   <max_signal_dbm>-40</max_signal_dbm>
  </snr-info>
  <encryption>WPA2-PSK-CCMP</encryption>
  <wireless-client number="1" type="from-bssid" first-time="Mon Jan  1 12:00:00 2026" last-time="Mon Jan  1 12:05:00 2026">
   <client-mac>11:22:33:44:55:66</client-mac>
  </wireless-client>
 </wireless-network>
 <wireless-network number="2" type="infrastructure">
  <SSID><essid cloaked="true"></essid></SSID>
  <BSSID>aa:bb:cc:dd:ee:02</BSSID>
  <channel>36</channel>
  <encryption>WPA3-SAE-CCMP</encryption>
  <snr-info><last_signal_dbm>-70</last_signal_dbm></snr-info>
 </wireless-network>
</detection-run>
"""

_ATTRIBUTE_FORM = """<?xml version="1.0"?>
<detection-run>
 <wireless-network number="1" bssid="aa:bb:cc:dd:ee:01">
  <SSID><essid>Lab-Net</essid></SSID>
  <channel>6</channel>
  <encryption>WPA2-PSK-CCMP</encryption>
  <snr-info><last_signal_dbm>-48</last_signal_dbm></snr-info>
 </wireless-network>
</detection-run>
"""


def test_kismet_child_bssid_element_is_parsed():
    networks = parse_kismet_netxml(_CHILD_FORM)
    assert len(networks) == 2
    first, second = networks
    assert first.bssid == "aa:bb:cc:dd:ee:01"
    assert first.ssid == "Lab-Net"
    assert first.channel == 6
    assert first.signal == -48
    assert first.clients == 1
    assert first.security == "WPA2/CCMP/PSK"
    assert second.bssid == "aa:bb:cc:dd:ee:02"
    assert second.ssid == "<Hidden Network>"
    assert second.channel == 36


def test_attribute_and_child_forms_agree():
    from_child = parse_kismet_netxml(_CHILD_FORM)[0]
    from_attribute = parse_kismet_netxml(_ATTRIBUTE_FORM)[0]
    assert from_child.bssid == from_attribute.bssid
    assert from_child.ssid == from_attribute.ssid
    assert from_child.channel == from_attribute.channel
    assert from_child.signal == from_attribute.signal


def test_truncated_child_form_keeps_completed_networks():
    truncated = _CHILD_FORM.split("<wireless-network number=\"2\"")[0]
    networks = parse_kismet_netxml(truncated)
    assert [network.bssid for network in networks] == ["aa:bb:cc:dd:ee:01"]
