#!/usr/bin/env python3
"""Source-level regression checks for IPTV VLAN and service PCP defaults."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
APPLY = ROOT / "luci-app-iptv/root/usr/libexec/iptv-apply"
LUCI = ROOT / "luci-app-iptv/htdocs/luci-static/resources/view/iptv/config.js"
CONFIG = ROOT / "luci-app-iptv/root/etc/config/iptv"
TRANSLATION = ROOT / "luci-app-iptv/po/zh_Hans/iptv.po"


class IptvPcpPolicyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.apply = APPLY.read_text(encoding="utf-8")
        cls.luci = LUCI.read_text(encoding="utf-8")
        cls.config = CONFIG.read_text(encoding="utf-8")
        cls.translation = TRANSLATION.read_text(encoding="utf-8")

    def test_service_vlan_defaults_to_45_for_catchup_and_vod(self):
        self.assertRegex(self.config, r"option service_vlan '45'")
        self.assertIn("o.placeholder = '45'", self.luci)
        self.assertIn("video on demand", self.luci)

    def test_multicast_and_igmp_vlan_default_to_47(self):
        self.assertRegex(self.config, r"option multicast_vlan '47'")
        self.assertRegex(self.config, r"option igmp_vlan '47'")
        self.assertIn("o.placeholder = '47'", self.luci)

    def test_pcp_defaults_to_five_for_existing_and_new_configs(self):
        self.assertRegex(self.apply, r'config_get SERVICE_PCP config service_pcp 5')
        self.assertRegex(self.config, r"option service_pcp '5'")
        self.assertRegex(self.luci, r"pcp\.default = '5'")

    def test_pcp_is_validated_in_range_zero_to_seven(self):
        self.assertRegex(self.apply, r'\[ "\$pcp" -ge 0 \] && \[ "\$pcp" -le 7 \]')
        self.assertIn('validate_pcp "$SERVICE_PCP" || fail "Service VLAN PCP must be between 0 and 7"', self.apply)
        self.assertIn("for (var i = 0; i <= 7; i++)", self.luci)
        self.assertIn("pcp.value(String(i))", self.luci)

    def test_all_skb_priorities_map_to_selected_pcp(self):
        self.assertIn('for priority in 0 1 2 3 4 5 6 7; do', self.apply)
        self.assertIn('egress_qos_mapping="$priority:$SERVICE_PCP"', self.apply)
        self.assertIn('network.luci_iptv_service_vlan.egress_qos_mapping', self.apply)

    def test_multicast_vlan_has_no_forced_pcp_mapping(self):
        marker = "uci set network.luci_iptv_multicast_vlan='device'"
        self.assertIn(marker, self.apply)
        multicast_block = self.apply.split(marker, 1)[1].split("\n\t\tfi", 1)[0]
        self.assertNotIn("egress_qos_mapping", multicast_block)

    def test_pcp_mapping_is_scoped_to_service_vlan(self):
        mapping_lines = [
            line.strip()
            for line in self.apply.splitlines()
            if "egress_qos_mapping" in line
        ]
        self.assertEqual(len(mapping_lines), 1)
        self.assertIn("network.luci_iptv_service_vlan.", mapping_lines[0])

    def test_luci_explains_scope_default_and_translation(self):
        self.assertIn("Service VLAN PCP", self.luci)
        self.assertRegex(self.luci, r"Outbound 802\.1Q PCP for the Service VLAN only")
        self.assertIn("default is 5", self.luci)
        self.assertIn("multicast VLAN is not changed", self.luci)
        self.assertIn('msgid "Service VLAN PCP"', self.translation)
        self.assertIn('msgstr "业务 VLAN PCP"', self.translation)


if __name__ == "__main__":
    unittest.main(verbosity=2)
