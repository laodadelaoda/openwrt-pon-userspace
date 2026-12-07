#!/usr/bin/env python3
"""Source-level regression checks for IPTV service VLAN PCP policy."""

from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
APPLY = ROOT / "luci-app-iptv/root/usr/libexec/iptv-apply"
LUCI = ROOT / "luci-app-iptv/htdocs/luci-static/resources/view/iptv/config.js"


class IptvPcpPolicyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.apply = APPLY.read_text(encoding="utf-8")
        cls.luci = LUCI.read_text(encoding="utf-8")

    def test_service_vlan_maps_all_priorities_to_pcp5(self):
        start = "uci set network.luci_iptv_service_vlan='device'"
        end = 'if [ -n "$MULTICAST_VLAN" ]; then'
        self.assertIn(start, self.apply)
        self.assertIn(end, self.apply)
        service_block = self.apply.split(start, 1)[1].split(end, 1)[0]
        mappings = re.findall(
            r"uci add_list network\.luci_iptv_service_vlan\.egress_qos_mapping='([^']+)'",
            service_block,
        )
        self.assertEqual(
            mappings,
            [f"{priority}:5" for priority in range(8)],
            "Service VLAN must map skb priorities 0..7 to VLAN PCP 5 exactly once",
        )

    def test_multicast_vlan_has_no_forced_pcp_mapping(self):
        marker = "uci set network.luci_iptv_multicast_vlan='device'"
        self.assertIn(marker, self.apply)
        multicast_block = self.apply.split(marker, 1)[1].split("\n\t\tfi", 1)[0]
        self.assertNotIn(
            "egress_qos_mapping",
            multicast_block,
            "Do not override multicast VLAN PCP",
        )

    def test_pcp_mapping_is_scoped_to_service_vlan(self):
        mapping_lines = [
            line.strip()
            for line in self.apply.splitlines()
            if "egress_qos_mapping" in line
        ]
        self.assertEqual(len(mapping_lines), 8)
        self.assertTrue(
            all("network.luci_iptv_service_vlan." in line for line in mapping_lines),
            "Only the service VLAN may receive the PCP mapping",
        )

    def test_luci_explains_service_vlan_pcp5(self):
        self.assertRegex(self.luci, r"Service VLAN.{0,240}PCP is fixed to 5|PCP is fixed to 5")


if __name__ == "__main__":
    unittest.main(verbosity=2)
