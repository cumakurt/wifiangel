import unittest

from attacks.parsers import (
    extract_hashcat_password_for_bssid,
    extract_wifi_password,
    has_aircrack_handshake,
    is_valid_wifi_password,
    parse_aircrack_network_info,
)


class AttackParserTests(unittest.TestCase):
    def test_parse_aircrack_network_info(self):
        output = """
Index number of target network ?

   BSSID              ESSID

   AA:BB:CC:DD:EE:FF  Test Network
"""

        info = parse_aircrack_network_info(output)

        self.assertEqual(info.bssid, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(info.essid, "Test Network")
        self.assertFalse(info.is_wpa3)

    def test_parse_aircrack_network_info_marks_wpa3(self):
        output = "BSSID              ESSID\nAA:BB:CC:DD:EE:FF  LabNet WPA3\nWPA3 SAE"

        info = parse_aircrack_network_info(output)

        self.assertTrue(info.is_wpa3)

    def test_has_aircrack_handshake(self):
        output = "WPA (1 handshake) AA:BB:CC:DD:EE:FF"

        self.assertTrue(has_aircrack_handshake(output))
        self.assertTrue(has_aircrack_handshake(output, "aa:bb:cc:dd:ee:ff"))
        self.assertFalse(has_aircrack_handshake(output, "00:11:22:33:44:55"))
        self.assertTrue(has_aircrack_handshake("WPA (2 handshake) AA:BB:CC:DD:EE:FF"))
        self.assertFalse(has_aircrack_handshake("WPA (0 handshake) AA:BB:CC:DD:EE:FF"))
        self.assertFalse(has_aircrack_handshake("no handshake data"))

    def test_extract_aircrack_password(self):
        output = "KEY FOUND! [ correct horse 1 ]"

        self.assertEqual(extract_wifi_password(output), "correct horse 1")

    def test_extract_context_password(self):
        output = "Status: Cracked\nHash line: SuperSecret123"

        self.assertEqual(extract_wifi_password(output), "SuperSecret123")

    def test_extract_hashcat_password_for_bssid(self):
        output = "aabbccddeeff:112233445566:TestNet:WifiPassword99"

        self.assertEqual(
            extract_hashcat_password_for_bssid(output, "AA:BB:CC:DD:EE:FF"),
            "WifiPassword99",
        )

    def test_extract_hashcat_password_for_bssid_keeps_colons_in_password(self):
        output = "aabbccddeeff:112233445566:TestNet:Strong:Pass:2026"

        self.assertEqual(
            extract_hashcat_password_for_bssid(output, "AA:BB:CC:DD:EE:FF"),
            "Strong:Pass:2026",
        )

    def test_invalid_password_filters_status_text(self):
        self.assertFalse(is_valid_wifi_password("00:00:05"))
        self.assertFalse(is_valid_wifi_password("10 seconds"))
        self.assertFalse(is_valid_wifi_password("progress 50%"))
        self.assertTrue(is_valid_wifi_password("masterkey123"))
        self.assertIsNone(extract_wifi_password("KEY FOUND! [ 00:00:05 ]"))


if __name__ == "__main__":
    unittest.main()


class HandshakeTargetMatchingTests(unittest.TestCase):
    """A count for another AP must never verify the selected target."""

    TABLE_OTHER = """
      BSSID              ESSID                     Encryption
 1    11:22:33:44:55:66  OtherNet                  WPA (1 handshake)
"""

    def test_count_for_another_ap_is_not_target_evidence(self):
        self.assertFalse(has_aircrack_handshake(self.TABLE_OTHER, "aa:bb:cc:dd:ee:ff"))

    def test_count_on_the_target_row_is_evidence(self):
        output = """
      BSSID              ESSID                     Encryption
 1    AA:BB:CC:DD:EE:FF  Target                    WPA (1 handshake)
 2    11:22:33:44:55:66  OtherNet                  WPA (0 handshake)
"""
        self.assertTrue(has_aircrack_handshake(output, "aa:bb:cc:dd:ee:ff"))

    def test_zero_on_the_target_row_is_not_evidence(self):
        output = """
      BSSID              ESSID                     Encryption
 1    AA:BB:CC:DD:EE:FF  Target                    WPA (0 handshake)
 2    11:22:33:44:55:66  OtherNet                  WPA (1 handshake)
"""
        self.assertFalse(has_aircrack_handshake(output, "aa:bb:cc:dd:ee:ff"))

    def test_without_a_target_any_positive_count_counts(self):
        self.assertTrue(has_aircrack_handshake(self.TABLE_OTHER))

    def test_uppercase_and_plain_mac_forms_match(self):
        output = "aa-bb-cc-dd-ee-ff  Target  WPA (3 handshake)"
        self.assertTrue(has_aircrack_handshake(output, "AA:BB:CC:DD:EE:FF"))
        self.assertTrue(has_aircrack_handshake(output, "aabbccddeeff"))
