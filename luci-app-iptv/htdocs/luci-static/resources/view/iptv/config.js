// SPDX-License-Identifier: Apache-2.0

'use strict';
'require form';
'require network';
'require uci';
'require view';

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

		o = s.option(form.Value, 'service_vlan', _('Service VLAN'),
			_('Carries DHCP, authentication, catch-up and video on demand.'));
		o.default = '45';
		o.rmempty = false;
		o.datatype = 'range(1,4094)';
		o.depends('enabled', '1');

		pcp = s.option(form.ListValue, 'service_pcp', _('Service VLAN PCP'),
			_('Outbound 802.1Q PCP for the Service VLAN only. Default 5; choose 0–7. The multicast VLAN is not changed.'));
		pcp.default = '5';
		pcp.rmempty = false;
		for (i = 0; i <= 7; i++)
			pcp.value(String(i));
		pcp.depends('enabled', '1');

		o = s.option(form.Value, 'multicast_vlan', _('Multicast VLAN'),
			_('Optional. Select a separate VLAN for downstream IPv4 multicast.'));
		o.datatype = 'range(1,4094)';
		o.placeholder = _('Same as service VLAN');
		o.default = '47';
		o.rmempty = true;
		o.depends('enabled', '1');
		o.validate = function(sectionId, value) {
			var serviceVlan = this.section.formvalue(sectionId, 'service_vlan');
			if (value && value === serviceVlan)
				return _('Leave the multicast VLAN empty when it matches the service VLAN.');
			return true;
		};

		o = s.option(form.Value, 'igmp_vlan', _('IGMP upstream VLAN'),
			_('Select the VLAN for upstream IGMP. Default is the multicast VLAN.'));
		o.datatype = 'range(1,4094)';
		o.placeholder = _('Follow multicast VLAN');
		o.default = '47';
		o.rmempty = true;
		o.depends('enabled', '1');

		return m.render();
	}
});
