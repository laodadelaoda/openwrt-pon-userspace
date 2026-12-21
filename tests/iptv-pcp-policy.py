#!/usr/bin/env python3
"""Source-level regression checks for IPTV VLAN allowlists and PCP policy."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
APPLY = ROOT / "luci-app-iptv/root/usr/libexec/iptv-apply"
LUCI = ROOT / "luci-app-iptv/htdocs/luci-static/resources/view/iptv/config.js"
CONFIG = ROOT / "luci-app-iptv/root/etc/config/iptv"
TRANSLATION = ROOT / "luci-app-iptv/po/zh_Hans/iptv.po"
ALLOWED_VLANS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255, 256, 300, 301, 400, 401, 500, 501, 600, 601, 700, 701, 800, 801, 900, 901, 1000, 1001, 2000, 2001, 3000, 3001, 3964, 4000, 4094]


class IptvPcpPolicyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.apply = APPLY.read_text(encoding="utf-8")
        cls.luci = LUCI.read_text(encoding="utf-8")
        cls.config = CONFIG.read_text(encoding="utf-8")
        cls.translation = TRANSLATION.read_text(encoding="utf-8")

    def test_service_vlan_default_and_allowlist(self):
        self.assertIn("option service_vlan '45'", self.config)
        self.assertIn("o.default = '45'", self.luci)
        self.assertIn("var COMMON_VLANS = [", self.luci)
        self.assertIn("COMMON_VLANS.forEach(function(vid)", self.luci)
        luci_match = re.search(r"var COMMON_VLANS = \\[([\\s\\S]*?)\\];", self.luci)
        self.assertIsNotNone(luci_match)
        luci_vlans = [int(value) for value in re.findall(r"\\d+", luci_match.group(1))]

        validator_match = re.search(
            r'validate_vlan\\(\\) \\{[\\s\\S]*?case "\\$vid" in\\s*(.*?)\\) return 0',
            self.apply,
        )
        self.assertIsNotNone(validator_match)
        backend_vlans = [int(value) for value in validator_match.group(1).split("|")]

        self.assertEqual(luci_vlans, ALLOWED_VLANS)
        self.assertEqual(backend_vlans, ALLOWED_VLANS)

    def test_non_numeric_and_unlisted_vlan_values_are_rejected(self):
        validator = self.apply.split("validate_vlan() {", 1)[1].split("\n}", 1)[0]
        self.assertIn("*) return 1 ;;", validator)
        self.assertIn("3964", validator)
        self.assertIn("4000", validator)
        self.assertIn("4094", validator)

    def test_multicast_and_igmp_defaults(self):
        self.assertIn("option multicast_vlan '47'", self.config)
        self.assertIn("option igmp_vlan '47'", self.config)
        self.assertIn("o.default = '47'", self.luci)

    def test_pcp_defaults_to_five_and_is_a_numeric_list(self):
        self.assertIn("option service_pcp '5'", self.config)
        self.assertRegex(self.apply, r'config_get SERVICE_PCP config service_pcp 5')
        self.assertIn("pcp.default = '5'", self.luci)
        self.assertIn("pcp.value(String(i))", self.luci)
        self.assertIn("for (i = 0; i <= 7; i++)", self.luci)

    def test_pcp_backend_validation_and_mapping_are_service_only(self):
        self.assertIn('validate_pcp "$SERVICE_PCP" || fail', self.apply)
        self.assertIn('egress_qos_mapping="$priority:$SERVICE_PCP"', self.apply)
        self.assertIn("network.luci_iptv_service_vlan.egress_qos_mapping", self.apply)
        multicast = self.apply.split("uci set network.luci_iptv_multicast_vlan='device'", 1)[1].split("\n\t\tfi", 1)[0]
        self.assertNotIn("egress_qos_mapping", multicast)

    def test_uplink_and_lan_port_are_device_selections(self):
        self.assertIn("form.ListValue, 'uplink'", self.luci)
        self.assertIn("form.ListValue, 'lan_port'", self.luci)
        self.assertNotIn("form.Value, 'uplink'", self.luci)

    def test_chinese_labels_are_present(self):
        self.assertIn('msgid "Service VLAN PCP"', self.translation)
        self.assertIn('msgstr "业务 VLAN PCP"', self.translation)
        self.assertIn('msgid "Choose Disabled when multicast and service use the same VLAN."', self.translation)


if __name__ == "__main__":
    unittest.main(verbosity=2)
