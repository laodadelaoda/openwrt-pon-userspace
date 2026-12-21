// SPDX-License-Identifier: Apache-2.0

'use strict';
'require form';
'require network';
'require uci';
'require view';

var COMMON_VLANS = [
	1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255, 256, 300, 301, 400, 401, 500, 501, 600, 601, 700, 701, 800, 801, 900, 901, 1000, 1001, 2000, 2001, 3000, 3001, 3964, 4000, 4094
];

return view.extend({
	load: function() {
		return network.getDevices();
	},

	render: function(devices) {
		var m, s, o, currentPort, lanPorts, uplinks, pcp, i;

		m = new form.Map('iptv', _('IPTV'),
			_('Bind one LAN port to the operator IPTV VLAN. Applying the configuration removes the selected port from br-lan.'));

		s = m.section(form.NamedSection, 'config', 'iptv');
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('Enable'));
		o.default = '0';
		o.rmempty = false;

		currentPort = uci.get('iptv', 'config', 'lan_port');
		lanPorts = devices.map(function(device) {
			return device.getName();
		}).filter(function(name) {
			return /^lan[0-9]+$/.test(name);
		}).sort();

		o = s.option(form.ListValue, 'lan_port', _('IPTV LAN port'),
			_('The selected port is dedicated to the set-top box.'));
		o.rmempty = false;
		lanPorts.forEach(function(name) {
			o.value(name);
		});
		if (currentPort && lanPorts.indexOf(currentPort) < 0)
			o.value(currentPort);
		o.depends('enabled', '1');

		uplinks = devices.map(function(device) {
			return device.getName();
		}).filter(function(name) {
			return name && !/^br-|^lan[0-9]+$/.test(name);
		}).sort();

		o = s.option(form.ListValue, 'uplink', _('Uplink device'),
			_('Select the existing network device carrying the operator VLANs, normally pon0.'));
		o.default = 'pon0';
		o.rmempty = false;
		uplinks.forEach(function(name) {
			o.value(name);
		});
		o.depends('enabled', '1');

		o = s.option(form.ListValue, 'service_vlan', _('Service VLAN'),
			_('Carries DHCP, authentication, catch-up and video on demand.'));
		o.default = '45';
		o.rmempty = false;
		COMMON_VLANS.forEach(function(vid) {
			o.value(String(vid));
		});
		o.depends('enabled', '1');

		pcp = s.option(form.ListValue, 'service_pcp', _('Service VLAN PCP'),
			_('Outbound 802.1Q PCP for the Service VLAN only. Default 5; choose 0–7. The multicast VLAN is not changed.'));
		pcp.default = '5';
		pcp.rmempty = false;
		for (i = 0; i <= 7; i++)
			pcp.value(String(i));
		pcp.depends('enabled', '1');

		o = s.option(form.ListValue, 'multicast_vlan', _('Multicast VLAN'),
			_('Optional. Select a separate VLAN for downstream IPv4 multicast.'));
		o.value('', _('Disabled (use Service VLAN)'));
		COMMON_VLANS.forEach(function(vid) {
			o.value(String(vid));
		});
		o.default = '47';
		o.rmempty = false;
		o.depends('enabled', '1');
		o.validate = function(sectionId, value) {
			var serviceVlan = this.section.formvalue(sectionId, 'service_vlan');
			if (value && value === serviceVlan)
				return _('Choose Disabled when multicast and service use the same VLAN.');
			return true;
		};

		o = s.option(form.ListValue, 'igmp_vlan', _('IGMP upstream VLAN'),
			_('Select the VLAN for upstream IGMP. Default is the multicast VLAN.'));
		o.value('', _('Follow multicast VLAN'));
		COMMON_VLANS.forEach(function(vid) {
			o.value(String(vid));
		});
		o.default = '47';
		o.rmempty = false;
		o.depends('enabled', '1');

		return m.render();
	}
});
