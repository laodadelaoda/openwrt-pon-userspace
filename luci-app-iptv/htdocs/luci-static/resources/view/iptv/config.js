// SPDX-License-Identifier: Apache-2.0

'use strict';
'require form';
'require network';
'require uci';
'require view';

var COMMON_VLANS = [
	1, 10, 20, 30, 35, 40, 41, 45, 46, 47, 50, 60, 85, 100, 101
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
