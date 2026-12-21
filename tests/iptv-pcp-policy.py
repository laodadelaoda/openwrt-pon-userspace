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
ALLOWED_VLANS = [1, 10, 20, 30, 35, 40, 41, 45, 46, 47, 50, 60, 85, 100, 101]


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
        validator = self.apply.split("validate_vlan() {", 1)[1].split("\n}", 1)[0]
        for vid in ALLOWED_VLANS:
            self.assertIn(str(vid), validator)

    def test_non_numeric_and_unlisted_vlan_values_are_rejected(self):
        validator = self.apply.split("validate_vlan() {", 1)[1].split("\n}", 1)[0]
        self.assertIn("*) return 1 ;;", validator)
        self.assertNotIn("[ \"$vid\" -le 4094 ]", validator)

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
