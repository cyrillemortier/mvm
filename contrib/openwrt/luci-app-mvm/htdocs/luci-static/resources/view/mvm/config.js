'use strict';
'require view';
'require dom';
'require form';
'require poll';
'require rpc';
'require uci';

var callMvmStatus = rpc.declare({
	object: 'luci.mvm',
	method: 'status',
	expect: {}
});

function extractPrimaryStatus(resp) {
	if (!resp || !resp.ok || !resp.data)
		return null;

	if (Array.isArray(resp.data)) {
		if (resp.data.length === 0)
			return null;
		return resp.data[0].status || null;
	}

	return resp.data;
}

function formatBytes(bytes) {
	var n = Number(bytes || 0);
	if (n < 1024)
		return n + ' B';
	if (n < 1024 * 1024)
		return (n / 1024).toFixed(1) + ' KiB';
	if (n < 1024 * 1024 * 1024)
		return (n / (1024 * 1024)).toFixed(1) + ' MiB';
	return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GiB';
}

function buildStatusBanner(resp) {
	var ds = extractPrimaryStatus(resp);
	var state = ds ? (ds.state || 'unknown') : 'offline';
	var badgeBg = '#6c757d';
	var badgeLabel = _('Daemon Stopped');

	if (state === 'running') {
		badgeBg = '#198754';
		badgeLabel = _('Connected & Running');
	} else if (state === 'joining') {
		badgeBg = '#d97706';
		badgeLabel = ds && ds.pending_auth ? _('Awaiting OIDC Authentication') : _('Joining Mesh…');
	} else if (state === 'needs-join') {
		badgeBg = '#0284c7';
		badgeLabel = _('Awaiting Enrollment Invite');
	} else if (state === 'stopped' || state === 'starting') {
		badgeBg = '#ca8a04';
		badgeLabel = state === 'starting' ? _('Starting…') : _('Engine Paused (mesh down)');
	} else if (state === 'revoked' || state === 'error') {
		badgeBg = '#dc2626';
		badgeLabel = state === 'revoked' ? _('Certificate Revoked') : _('Error');
	}

	var mesh = (ds && ds.mesh) ? ds.mesh : null;
	var peers = (mesh && Array.isArray(mesh.peers)) ? mesh.peers : [];
	var onlinePeers = peers.filter(function(p) { return !p.offline; });

	var kvRows = [
		[_('Daemon State'), E('span', {
			'style': 'display:inline-block;padding:2px 10px;border-radius:12px;color:#fff;font-weight:600;font-size:0.85em;background:' + badgeBg
		}, badgeLabel)],
		[_('IPC Socket'), E('code', {}, (resp && resp.socket) ? resp.socket : '/run/rust-mesh/meshd.sock')]
	];

	if (mesh) {
		var ipText = mesh.mesh_ip || _('unassigned');
		if (mesh.mesh_ip6)
			ipText += ' / ' + mesh.mesh_ip6;

		var dnsText = mesh.dns_enabled
			? (_('Enabled') + (mesh.dns_suffix ? ' (' + mesh.dns_suffix + ')' : ''))
			: _('Disabled');
		if (mesh.dns_use_shared)
			dnsText += ' + ' + _('Shared DNS');

		var exitText = mesh.exit_route_on
			? (_('Active via tunnel') + (mesh.exit_mode ? ' [' + mesh.exit_mode + ']' : ''))
			: _('Direct WAN (no exit node)');

		kvRows.push(
			[_('Mesh Network'), mesh.mesh_name ? (mesh.mesh_name + (mesh.version ? ' (v' + mesh.version + ')' : '')) : '-'],
			[_('Node Identity'), (mesh.node_name || '-') + (mesh.node_id ? ' [' + String(mesh.node_id).slice(0, 12) + '…]' : '')],
			[_('Mesh Address'), E('code', {}, ipText)],
			[_('Reachable Peers'), String(onlinePeers.length) + ' / ' + String(peers.length)],
			[_('Mesh DNS'), dnsText],
			[_('Internet Egress'), exitText]
		);
	} else if (resp && resp.error) {
		kvRows.push([_('Diagnostic'), E('span', { 'style': 'color:#b91c1c' }, String(resp.error))]);
	}

	if (ds && ds.pending_auth && ds.pending_auth.verification_uri) {
		var authUrl = ds.pending_auth.verification_uri_complete || ds.pending_auth.verification_uri;
		kvRows.push([
			_('OIDC Verification'),
			E('span', {}, [
				E('a', { 'href': authUrl, 'target': '_blank', 'rel': 'noopener noreferrer' }, authUrl),
				ds.pending_auth.user_code ? E('strong', { 'style': 'margin-left:8px' }, _('Code: ') + ds.pending_auth.user_code) : ''
			])
		]);
	}

	var tableRows = kvRows.map(function(row) {
		return E('div', { 'class': 'tr' }, [
			E('div', { 'class': 'td left', 'style': 'width:33%;font-weight:600' }, row[0]),
			E('div', { 'class': 'td left' }, row[1])
		]);
	});

	var elements = [
		E('div', { 'class': 'table' }, tableRows)
	];

	if (peers.length > 0) {
		var peerTable = [
			E('div', { 'class': 'tr table-titles' }, [
				E('div', { 'class': 'th' }, _('Peer')),
				E('div', { 'class': 'th' }, _('Mesh IP')),
				E('div', { 'class': 'th' }, _('Path')),
				E('div', { 'class': 'th' }, _('RTT')),
				E('div', { 'class': 'th' }, _('Traffic (RX / TX)'))
			])
		];

		peers.slice(0, 16).forEach(function(p) {
			peerTable.push(E('div', { 'class': 'tr', 'style': p.offline ? 'opacity:0.55' : '' }, [
				E('div', { 'class': 'td' }, p.name || String(p.node_id || '').slice(0, 8)),
				E('div', { 'class': 'td' }, E('code', {}, p.mesh_ip || '-')),
				E('div', { 'class': 'td' }, p.offline ? _('offline') : (p.path || p.state || '-')),
				E('div', { 'class': 'td' }, (p.rtt_ms !== null && p.rtt_ms !== undefined) ? (p.rtt_ms + ' ms') : '-'),
				E('div', { 'class': 'td' }, formatBytes(p.rx_bytes) + ' / ' + formatBytes(p.tx_bytes))
			]));
		});

		elements.push(E('h4', { 'style': 'margin-top:14px' }, _('Mesh Peers')));
		elements.push(E('div', { 'class': 'table' }, peerTable));
	}

	return E('div', {}, elements);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('mvm'),
			L.resolveDefault(callMvmStatus(), { ok: false, daemon_running: false })
		]);
	},

	render: function(data) {
		var initialStatus = data[1] || { ok: false };

		if (!uci.get('mvm', 'main'))
			uci.add('mvm', 'mvm', 'main');

		var m = new form.Map(
			'mvm',
			_('MVM — Mortier VPN Mesh'),
			_('Zero-Trust P2P WireGuard VPN mesh daemon (rust-mesh). Private keys remain confined inside /etc/mvm and are never exposed to LuCI.')
		);

		var sStatus = m.section(form.NamedSection, 'main', 'mvm');
		sStatus.anonymous = true;
		sStatus.render = function() {
			return E('div', { 'class': 'cbi-section' }, [
				E('h3', { 'style': 'display:flex;align-items:center;gap:8px' }, [
					E('img', {
						'src': L.resource('mvm/icon.svg'),
						'width': '24',
						'height': '24',
						'alt': 'MVM',
						'style': 'flex-shrink:0'
					}),
					E('span', {}, _('Real-Time Mesh Status'))
				]),
				E('div', { 'id': 'mvm-status-content' }, [
					buildStatusBanner(initialStatus)
				])
			]);
		};

		poll.add(function() {
			return L.resolveDefault(callMvmStatus(), { ok: false }).then(function(res) {
				var target = document.getElementById('mvm-status-content');
				if (target)
					dom.content(target, buildStatusBanner(res));
			});
		}, 5);

		var s = m.section(form.NamedSection, 'main', 'mvm', _('Daemon & Mesh Configuration'));
		s.addremove = false;
		s.anonymous = false;

		s.tab('general', _('General'));
		s.tab('enrollment', _('Enrollment & Seeds'));
		s.tab('routing', _('DNS & Exit Node'));
		s.tab('advanced', _('Advanced'));

		var o;

		o = s.taboption('general', form.Flag, 'enabled', _('Enable MVM service'),
			_('Start the MVM mesh daemon automatically via procd at router boot.'));
		o.rmempty = false;
		o.default = '0';

		o = s.taboption('general', form.Value, 'node_name', _('Node name'),
			_('Logical name of this OpenWrt router in the mesh (leave empty to use system hostname).'));
		o.placeholder = 'openwrt-router';
		o.optional = true;
		o.rmempty = true;

		o = s.taboption('general', form.Value, 'listen_port', _('UDP listen port'),
			_('UDP port used for direct P2P WireGuard encrypted tunnels.'));
		o.datatype = 'port';
		o.placeholder = '51820';
		o.default = '51820';

		o = s.taboption('general', form.Flag, 'auto_up', _('Auto-bring up tunnel'),
			_('Bring the mesh0 TUN interface up automatically when the daemon starts.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('enrollment', form.Value, 'invite', _('Enrollment invitation'),
			_('One-time invitation token (rminv1.…) or enrollment link (https://vpn.mortier.live/j/…). Consumed only on initial join when no node certificate exists.'));
		o.password = true;
		o.placeholder = 'rminv1....';
		o.optional = true;
		o.rmempty = true;

		o = s.taboption('enrollment', form.DynamicList, 'seed', _('Bootstrap seeds'),
			_('Optional additional UDP entrypoints (host:port) used during peer discovery.'));
		o.placeholder = '203.0.113.10:51820';
		o.optional = true;

		o = s.taboption('routing', form.Value, 'exit_node', _('Exit Node'),
			_('Route router egress traffic through a mesh exit node: "off" (direct WAN), "auto" (fastest RTT), "all", or a specific peer name.'));
		o.default = 'off';
		o.placeholder = 'off';
		o.value('off', _('off — Direct WAN (disabled)'));
		o.value('auto', _('auto — Fastest available exit node'));
		o.value('all', _('all — All available exit nodes'));

		o = s.taboption('routing', form.Flag, 'mesh_dns', _('Enable Mesh DNS'),
			_('Enable internal mesh name resolution (<node>.<mesh>.mesh).'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('routing', form.Flag, 'use_shared_dns', _('Use peers shared DNS'),
			_('Resolve internal split-DNS domains advertised by authorized DNS peers in the mesh.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('routing', form.DynamicList, 'dns_share', _('Advertise shared DNS domains'),
			_('Split-DNS zones served through this router to mesh peers (format: domain=ip[,ip], requires the "dns" role on this node).'));
		o.placeholder = 'lan.example.internal=192.168.1.1';
		o.optional = true;

		o = s.taboption('advanced', form.ListValue, 'log_level', _('Log verbosity (RUST_LOG)'));
		o.default = 'info';
		o.value('error', 'error');
		o.value('warn', 'warn');
		o.value('info', 'info');
		o.value('debug', 'debug');
		o.value('trace', 'trace');

		o = s.taboption('advanced', form.Value, 'state_dir', _('Persistent state directory'),
			_('Directory storing node identity and certificates (chmod 0700, preserved across sysupgrade).'));
		o.default = '/etc/mvm';
		o.placeholder = '/etc/mvm';

		o = s.taboption('advanced', form.Value, 'socket', _('IPC Unix socket'),
			_('Local Unix domain socket path shared between mesh daemon, CLI, and rpcd.'));
		o.default = '/run/rust-mesh/meshd.sock';
		o.placeholder = '/run/rust-mesh/meshd.sock';

		return m.render();
	}
});
