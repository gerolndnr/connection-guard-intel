"""Offline tests: parsers on recorded formats (documentation addresses), classification rules, build guards, signing."""
import base64
import contextlib
import datetime
import io
import ipaddress
import json
import os
import re
import tempfile
import unittest
import zipfile

from intel import build, sources
from intel.model import ADDITIONAL, BOOSTER, CATEGORIES, HOSTING, MOBILE, P2P, RELAY, SHARED, TOR, VPN, Entry, net


def nets(entries):
    return sorted(str(e.network) for e in entries)


class Parsers(unittest.TestCase):
    def test_cloudflare_warp_only_inside_its_egress_blocks(self):
        body = json.dumps(dict(data=dict(prefixes=[dict(prefix='104.28.200.0/24'), dict(prefix='2a09:bac1::/32'),
                                                   dict(prefix='104.16.0.0/13'), dict(prefix='185.193.28.0/22')]))).encode()
        got = sources.parse_cloudflare_egress(body)
        self.assertEqual(sorted(str(e.network) for e in got), ['104.28.200.0/24', '2a09:bac1::/32'])
        self.assertEqual({e.category for e in got}, {RELAY})

    def test_tor_and_icloud(self):
        # Documentation and private ranges are not global and never listed; public exit addresses are.
        self.assertEqual(nets(sources.parse_tor(b'192.0.2.1\n# comment\n10.0.0.1\n')), [])
        self.assertEqual(nets(sources.parse_tor(b'185.220.101.1\n171.25.193.25\n')), ['171.25.193.25/32', '185.220.101.1/32'])
        relay = sources.parse_icloud(b'172.224.226.0/27,GB,GB-EN,London,\n2a02:26f7:b3c0:4000::/64,DE,DE-BE,Berlin,\n')
        self.assertEqual({e.category for e in relay}, {RELAY})
        self.assertEqual(len(relay), 2)

    def test_clouds_and_geofeeds(self):
        aws = json.dumps({'prefixes': [{'ip_prefix': '3.5.140.0/22'}], 'ipv6_prefixes': [{'ipv6_prefix': '2600:1f14::/35'}]}).encode()
        self.assertEqual(nets(sources.parse_aws(aws)), ['2600:1f14::/35', '3.5.140.0/22'])
        gcp = json.dumps({'prefixes': [{'ipv4Prefix': '34.80.0.0/15'}, {'ipv6Prefix': '2600:1900::/35'}]}).encode()
        self.assertEqual(len(sources.parse_gcp(gcp)), 2)
        oracle = json.dumps({'regions': [{'cidrs': [{'cidr': '129.146.0.0/21'}]}]}).encode()
        self.assertEqual(nets(sources.parse_oracle(oracle)), ['129.146.0.0/21'])
        feed = b'# geofeed\n5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n'
        self.assertEqual(nets(sources.parse_geofeed('digitalocean')(feed)), ['5.101.96.0/21'])
        ripe = json.dumps({'data': {'prefixes': [{'prefix': '5.9.0.0/16'}, {'prefix': '2a01:4f8::/32'}]}}).encode()
        self.assertEqual({e.category for e in sources.parse_ripestat('asn-24940')(ripe)}, {HOSTING})

    def test_vpn_operators(self):
        mullvad = json.dumps([{'active': True, 'ipv4_addr_in': '185.65.134.66', 'ipv6_addr_in': '2a03:1b20:4:f011::a01f'},
                              {'active': False, 'ipv4_addr_in': '185.65.134.67'}]).encode()
        got = sources.parse_mullvad(mullvad)
        self.assertEqual(nets(got), ['185.65.134.66/32', '2a03:1b20:4:f011::/64'])
        self.assertEqual({e.method for e in got}, {'exact', 'v6-subnet'})
        nord = json.dumps([{'station': '89.35.28.131', 'ipv6_station': ''}]).encode()
        self.assertEqual(nets(sources.parse_nordvpn(nord)), ['89.35.28.131/32'])
        ivpn = json.dumps({'wireguard': [{'hosts': [{'host': '185.102.219.26', 'ipv6': {'host': '2a07:b944::2:2'}}]}], 'openvpn': []}).encode()
        self.assertEqual(len(sources.parse_ivpn(ivpn)), 2)
        pia = (json.dumps({'regions': [{'servers': {'wg': [{'ip': '158.173.25.177'}], 'meta': [{'ip': '158.173.25.2'}]}}]}) + '\n\nsignature').encode()
        self.assertEqual(nets(sources.parse_pia(pia)), ['158.173.25.177/32', '158.173.25.2/32'])
        surf = json.dumps([{'connectionName': 'al-tia.prod.surfshark.com'}]).encode()
        self.assertEqual(nets(sources.parse_surfshark(surf, resolve=lambda hosts: ['31.171.154.10'])), ['31.171.154.10/32'])
        operator = json.dumps({'data': {'prefixes': [{'prefix': '146.70.0.0/16'}]}}).encode()
        self.assertEqual([(e.category, e.method) for e in sources.parse_operator_asn('operator-asn-1')(operator)], [(VPN, 'operator-asn')])

    def test_new_operator_lists(self):
        air = json.dumps({'servers': [{'ip_v4_in1': '185.65.134.66', 'ip_v4_in2': '185.65.134.67', 'ip_v6_in1': '2a03:1b20:4:f011::a01f', 'ip_v4_in3': ''}]}).encode()
        self.assertEqual(nets(sources.parse_airvpn(air)), ['185.65.134.66/32', '185.65.134.67/32', '2a03:1b20:4:f011::/64'])
        ws = json.dumps({'data': [{'groups': [{'nodes': [{'ip': '89.35.28.131', 'ip2': '89.35.28.132', 'ip3': '89.35.28.133'}]}]}, {'groups': None}]}).encode()
        self.assertEqual(len(sources.parse_windscribe(ws)), 3)
        nym = json.dumps([{'ip_addresses': ['89.36.162.71', '2a06:f902:4001:100::a93:a205'], 'role': 'Inactive'},
                          {'ip_addresses': None}, {}]).encode()
        self.assertEqual(nets(sources.parse_nym(nym)), ['2a06:f902:4001:100::/64', '89.36.162.71/32'])
        home = json.dumps([{'ip_addresses': ['62.2.85.7', '2a02:168:6c4a::1'], 'location': {'asn': {'asn': 'AS13030', 'kind': 'residential'}}},
                           {'ip_addresses': ['89.36.162.72'], 'location': {'asn': {'asn': 'AS8849', 'kind': 'other'}}}]).encode()
        self.assertEqual(sorted((str(e.network), e.category) for e in sources.parse_nym(home)),
                         [('2a02:168:6c4a::1/128', 'P2P'), ('62.2.85.7/32', 'P2P'), ('89.36.162.72/32', 'VPN')])
        pia = b'IP,Region,"Last seen"\n140.228.24.179,"CA Montreal",2026-11-24T20:32:08+01:00\n196.196.53.101,Latvia,2026-10-01T23:00:14+01:00\n'
        self.assertEqual(nets(sources.parse_pia_seen(pia)), ['140.228.24.179/32'])
        row = '<tr><td>{}</td><td><a href="https://api.ipapi.is/?q={ip}">{ip}</a></td><td>{}</td><td>x</td></tr>\n'
        table = (row.format('ExpressVPN', '2026-11-26 01:39', ip='196.244.192.5') + row.format('Mysterium', '2026-11-26 01:00', ip='89.36.162.71')
                 + row.format('NordVPN', '2026-11-01 10:00', ip='89.35.28.131')
                 + row.format('Windscribe', '2026-11-26 01:24', ip='46.182.186.127').replace('<td>x</td>', '<td>Reykjavik</td><td>Nova Customers NAT pool</td>')).encode()
        self.assertEqual(nets(sources.parse_ipapi_exits(table)), ['196.244.192.5/32'])
        p2p = sources.parse_ipapi_p2p(table)
        self.assertEqual([(str(e.network), e.category) for e in p2p], [('89.36.162.71/32', 'P2P')])
        gate = b'*vpn_servers\n#HostName,IP,Score,Ping\npublic-vpn-1,219.100.37.10,120,3\nlocal,10.0.0.1,1,1\n*\n'
        self.assertEqual([(str(e.network), e.category, e.source) for e in sources.parse_vpngate(gate)], [('219.100.37.10/32', 'P2P', 'vpngate')])
        ov = json.dumps({'datacenters': [{'servers': [{'ip': '37.120.212.227'}]}]}).encode()
        self.assertEqual(nets(sources.parse_ovpn(ov)), ['37.120.212.227/32'])
        az = json.dumps({'locations': [{'pool': 'ar-bue.azirevpn.net'}]}).encode()
        self.assertEqual(nets(sources.parse_azirevpn(az, resolve=lambda hosts: ['45.9.249.10'] if hosts == ['ar-bue.azirevpn.net'] else [])), ['45.9.249.10/32'])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as z:
            z.writestr('a.ovpn', 'client\nremote acc-c01.ipvanish.com 443\n')
            z.writestr('b.ovpn', 'remote 185.65.134.70 1194\n')
        parsed = sources.openvpn_zip('ipvanish', resolve=lambda hosts: ['89.35.28.140'] if hosts == ['acc-c01.ipvanish.com'] else [])(buf.getvalue())
        self.assertEqual(nets(parsed), ['185.65.134.70/32', '89.35.28.140/32'])
        page = b'<td>ae-dub.pvdata.host</td><td>evil.example.com</td>'
        self.assertEqual(nets(sources.page_hosts('privatevpn', r'[a-z0-9-]+\.pvdata\.host', resolve=lambda hosts: ['91.90.120.5'] if hosts == ['ae-dub.pvdata.host'] else [])(page)), ['91.90.120.5/32'])
        table = (b'<tr><td>Germany S1</td><td>116.203.253.222</td><td>de1.ocservvpn.com</td></tr>'
                 b'<tr><td>Contact</td><td>1.1.1.1</td></tr><tr><td>Austria</td><td>at1.ocservvpn.com</td></tr>')
        parsed = sources.page_table('worldvpn', r'\b[a-z0-9-]+\.ocservvpn\.com\b',
                                    resolve=lambda hosts: ['91.132.139.10'] if hosts == ['at1.ocservvpn.com', 'de1.ocservvpn.com'] else [])(table)
        self.assertEqual(nets(parsed), ['116.203.253.222/32', '91.132.139.10/32'])

    def test_gluetun_provider_files(self):
        now = 1_800_000_000
        body = lambda age_days: json.dumps({'timestamp': now - age_days * 86400, 'servers': [
            {'hostname': 'de1.example-vpn.net', 'ips': ['89.35.28.150', '89.35.28.151']}, {'ips': ['10.0.0.1']}]}).encode()
        resolve = lambda hosts: ['37.120.212.10'] if hosts == ['de1.example-vpn.net'] else []
        fresh = sources.parse_gluetun('cyberghost', resolve=resolve, now=now)(body(30))
        self.assertEqual(nets(fresh), ['37.120.212.10/32', '89.35.28.150/32', '89.35.28.151/32'])
        self.assertEqual({(e.category, e.source) for e in fresh}, {(VPN, 'cyberghost')})
        # A file not updated for longer than 120 days contributes only what its host names resolve to today.
        self.assertEqual(nets(sources.parse_gluetun('hidemyass', resolve=resolve, now=now)(body(200))), ['37.120.212.10/32'])
        self.assertEqual(sources.gluetun_source('vpn unlimited').id, 'vpnunlimited')
        self.assertTrue(sources.gluetun_source('vpn unlimited').url.endswith('/vpn%20unlimited.json'))

    def test_mudfish_node_hosts_come_from_the_status_table(self):
        body = (b'<tr role="row" data-name="AE Middle East (Dubai - Aliyun)">\n <td class="node-name" role="cell">\n'
                b'  <a href="/admin/serverstatus/421" data-sid="421"></a></td></tr>'
                b'<tr role="row" data-name="JP Tokyo (Vultr)">\n <td class="node-name"> <a href="/admin/serverstatus/7">')
        asked = []
        resolve = lambda hosts: asked.extend(hosts) or ['47.91.122.48', '10.0.0.1']
        got = sources.parse_mudfish(body, resolve)
        self.assertEqual(asked, ['node-ae-00421.mudfish.net', 'node-jp-00007.mudfish.net'])
        self.assertEqual([(str(e.network), e.category) for e in got], [('47.91.122.48/32', BOOSTER)])

    def test_signals_skip_prefixes_the_servers_own_rules_let_in(self):
        row = lambda p, allowed: dict(p=p, sources=3, logins=100, accounts=40, vpn=0, denied=0, banned=5, allowed_by_rule=allowed)
        body = json.dumps({'prefixes': [row('89.35.30.0/24', 0), row('89.35.31.0/24', 30), row('10.0.0.0/24', 0)]}).encode()
        self.assertEqual(nets(sources.parse_signals(body)), ['89.35.30.0/24'])
        self.assertEqual(sources.parse_signals(b'{"prefixes": []}'), [])

    def test_private_and_special_addresses_are_never_listed(self):
        for text in ('10.1.2.3', '192.168.0.1', '127.0.0.1', '::1', 'fe80::1', '224.0.0.1', 'not-an-ip'):
            self.assertIsNone(net(text), text)


class Rules(unittest.TestCase):
    def e(self, text, category=VPN, source='op', method='exact'):
        return Entry(ipaddress.ip_network(text), category, source, method)

    def test_a_24_is_inferred_from_a_published_server_only_inside_hosting(self):
        hosting = self.e('31.171.152.0/22', HOSTING, 'asn-x', 'prefix')
        one = [self.e('31.171.154.10/32')]
        self.assertEqual([str(x.network) for x in build.infer_vpn_prefixes(one + [hosting])], ['31.171.154.0/24'])
        self.assertEqual(build.infer_vpn_prefixes(one), [])                       # never outside a hosting range
        two_ops = [self.e('31.171.154.10/32', source='a'), self.e('31.171.154.20/32', source='b')]
        self.assertEqual([x.source for x in build.infer_vpn_prefixes(two_ops + [hosting])], ['several-operators'])

    def test_a_22_needs_two_vpn_24s_inside_hosting(self):
        hosting = self.e('31.171.152.0/22', HOSTING, 'asn-x', 'prefix')
        two = [self.e('31.171.153.10/32'), self.e('31.171.154.10/32')]
        got = sorted(str(x.network) for x in build.infer_vpn_prefixes(two + [hosting]))
        self.assertEqual(got, ['31.171.152.0/22', '31.171.153.0/24', '31.171.154.0/24'])
        self.assertNotIn('31.171.152.0/22', [str(x.network) for x in build.infer_vpn_prefixes(two[:1] + [hosting])])

    def test_dense_hosting_marks_a_whole_asn_only_with_enough_operators_and_never_an_excluded_one(self):
        net_a, net_b = self.e('5.0.0.0/16', HOSTING, 'asn-100', 'prefix'), self.e('6.0.0.0/16', HOSTING, 'asn-100', 'prefix')
        servers = [self.e('5.0.1.1/32', source='a'), self.e('5.0.2.1/32', source='b'), self.e('6.0.3.1/32', source='c')]
        got, dense = build.dense_hosting(servers + [net_a, net_b], min_operators=3, exclude=set())
        self.assertEqual(dense, {100: ['a', 'b', 'c']})
        self.assertEqual(sorted(str(x.network) for x in got), ['5.0.0.0/16', '6.0.0.0/16'])
        self.assertEqual(build.dense_hosting(servers + [net_a, net_b], min_operators=4, exclude=set())[0], [])
        self.assertEqual(build.dense_hosting(servers + [net_a, net_b], min_operators=3, exclude={100})[0], [])
        self.assertEqual(build.dense_hosting(servers + [net_a, net_b], min_operators=None)[0], [])

    def test_lists_collapse_per_category(self):
        result = build.lists([self.e('185.220.101.0/32', TOR, 'tor'), self.e('185.220.101.1/32', TOR, 'tor')])
        self.assertEqual([str(n) for n in result[TOR]], ['185.220.101.0/31'])

    def test_label_lists_leave_shared_exits_that_a_relay_or_mobile_network_explains(self):
        entries = [self.e('172.56.0.0/16', MOBILE, 'mobile-asn-21928', 'prefix'), self.e('47.91.122.48/32', BOOSTER, 'mudfish'),
                   self.e('172.56.10.0/24', SHARED, 'network-signals', 'signals'), self.e('104.28.1.0/24', SHARED, 'network-signals', 'signals'),
                   self.e('198.51.100.0/24', SHARED, 'network-signals', 'signals'), self.e('172.56.20.5/32', P2P, 'vpngate'),
                   self.e('104.28.2.3/32', P2P, 'ipapi-p2p'), self.e('219.100.37.10/32', P2P, 'vpngate')]
        result = {RELAY: [ipaddress.ip_network('104.28.0.0/16')]}
        labels = build.label_lists(entries, result)
        self.assertEqual([str(n) for n in labels[SHARED]], ['198.51.100.0/24'])
        self.assertEqual([str(n) for n in labels[BOOSTER]], ['47.91.122.48/32'])
        self.assertEqual([str(n) for n in labels[MOBILE]], ['172.56.0.0/16'])
        self.assertEqual([str(n) for n in labels[P2P]], ['219.100.37.10/32'])

    def test_booster_nodes_leave_inferred_vpn_ranges_but_not_published_servers(self):
        vpn = [ipaddress.ip_network('31.171.152.0/22'), ipaddress.ip_network('5.0.0.0/24')]
        entries = [self.e('31.171.154.10/32', BOOSTER, 'mudfish'), self.e('5.0.0.9/32', BOOSTER, 'mudfish'), self.e('5.0.0.9/32')]
        got = build.without_boosters(entries, vpn)
        self.assertEqual(sum(n.num_addresses for n in got), 1024 - 1 + 256)
        self.assertFalse(any(ipaddress.ip_address('31.171.154.10') in n for n in got))
        self.assertIn(ipaddress.ip_network('5.0.0.0/24'), got)
        self.assertEqual(build.punch(vpn, [ipaddress.ip_network('9.9.9.9/32')]), sorted(vpn))

    def test_time_split_scores_only_servers_the_earlier_build_did_not_see(self):
        from intel import timesplit
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'h.json')
            with open(path, 'w') as f:
                json.dump({'31.171.154.10/32': dict(source='op', method='exact', last_seen=0)}, f)
            today = [self.e('31.171.152.0/22', HOSTING, 'asn-100', 'prefix'), self.e('31.171.154.10/32'),
                     self.e('31.171.154.99/32'),             # new, inside the inferred /24
                     self.e('31.171.153.5/32'),              # new, hosting only
                     self.e('89.35.28.1/32'),                # new, missed
                     self.e('89.35.29.1/32', source='other')]  # an operator the earlier build did not have
            r = timesplit.simulate(path, today)
            self.assertEqual(r['rows'], {'op': dict(new=3, rules=1, networks=0, hosting_only=1)})

    def test_history_keeps_rotated_addresses_for_14_days(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'h.json')
            t0 = datetime.datetime(2026, 10, 1, tzinfo=datetime.timezone.utc)
            build.with_history([self.e('185.65.134.66/32')], path, t0)
            later, kept = build.with_history([], path, t0 + datetime.timedelta(days=13))
            self.assertEqual((nets(later), kept), (['185.65.134.66/32'], 1))
            gone, kept = build.with_history([], path, t0 + datetime.timedelta(days=15))
            self.assertEqual((gone, kept), ([], 0))


class Report(unittest.TestCase):
    def test_time_split_accepts_new_servers_from_both_address_families(self):
        from intel import timesplit
        with tempfile.TemporaryDirectory() as root:
            old, new = os.path.join(root, 'old'), os.path.join(root, 'new')
            for path, vpn in ((old, ''), (new, '89.35.28.7/32\n2a0d:5600::1/128\n')):
                os.makedirs(path)
                for name, text in (('vpn.txt', vpn), ('hosting.txt', ''), ('manifest.json', '{"as_of":"2026-10-25T00:00:00Z"}')):
                    with open(os.path.join(path, name), 'w') as output:
                        output.write(text)
            result = timesplit.split(old, new)
            self.assertEqual(result['new_servers'], 2)
            self.assertEqual(result['by_family'], {4: 1, 6: 1})
            self.assertEqual(result['missed'], 2)

    def manifest(self, as_of, vpn, sources, dense):
        lists = {c: dict(networks=n, addresses=n) for c, n in (('VPN', vpn), ('TOR', 10), ('RELAY', 5), ('HOSTING', 7))}
        return dict(as_of=as_of, lists=lists, additional_lists={}, inference=dict(dense_asns=dense, dense_asn_min_operators=4),
                    sources=[dict(id=i, category='VPN' if not i.startswith('mobile') else 'MOBILE', entries=e, status=st)
                             for i, e, st in sources])

    def test_monthly_report_compares_two_manifests(self):
        from intel import report
        old = self.manifest('2026-10-01T03:17:00Z', 100, [('mullvad', 50, 'ok'), ('operator-asn-1', 9, 'ok')], {'9009': []})
        new = self.manifest('2026-11-01T03:17:00Z', 150, [('mullvad', 60, 'ok'), ('nordvpn', 40, 'failed'), ('mobile-asn-1', 3, 'ok'),
                                                          ('mobile-asn-2', 3, 'ok'), ('operator-asn-1', 9, 'ok')], {'9009': [], '24940': []})
        text, month = report.report(old, new)
        self.assertEqual(month, '2026-10')
        self.assertIn('# Connection Guard Intel Local, October 2026', text)
        self.assertIn('| VPN servers and ranges (`vpn.txt`) | 150 | +50 (+50 %) |', text)
        self.assertIn('- 1 operator publishes their servers (1 a month before); together 60 server addresses (+10 (+20 %)).', text)
        self.assertIn('(new: AS24940)', text)
        self.assertIn('- Added: nordvpn, 2 mobile carrier networks.', text)
        self.assertIn('- Not answering in the latest build: nordvpn.', text)


class Guards(unittest.TestCase):
    def test_shrink_alarm(self):
        previous = {'lists': {VPN: {'networks': 1000}}}
        with self.assertRaises(SystemExit):
            build.check_shrink(previous, {VPN: 700}, force=False)
        self.assertEqual(build.check_shrink(previous, {VPN: 700}, force=True), ['VPN: 1000 -> 700 networks'])
        self.assertEqual(build.check_shrink(previous, {VPN: 800}, force=False), [])

    def test_fresh_output_compares_with_explicit_published_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            out, state, previous = (os.path.join(d, name) for name in ('dist', 'state', 'previous.json'))
            baseline = dict(evaluation_only=False, lists={c: dict(networks=0) for c in build.CATEGORIES})
            baseline['lists'][TOR]['networks'] = 2
            with open(previous, 'w') as f:
                json.dump(baseline, f)
            src = [sources.Source('tor', TOR, 'mem://tor', lambda b: sources.parse_tor(b'185.220.101.1\n'), 't', True)]
            orig = build.fetch
            build.fetch = lambda url, headers=None: b''
            try:
                with self.assertRaisesRegex(SystemExit, 'TOR: 2 -> 1 networks'):
                    build.build(out, sources=src, state=state, previous_manifest=previous)
                self.assertFalse(os.path.exists(os.path.join(out, 'manifest.json')))
                m = build.build(out, sources=src, state=state, previous_manifest=previous, force=True)
                self.assertEqual(m['warnings'], ['TOR: 2 -> 1 networks'])
            finally:
                build.fetch = orig

    def test_invalid_explicit_baseline_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            previous = os.path.join(d, 'previous.json')
            cases = [{}, dict(lists={c: dict(networks=0) for c in build.CATEGORIES}, evaluation_only=True),
                     dict(lists={c: dict(networks=True) for c in build.CATEGORIES}, evaluation_only=False)]
            for baseline in cases:
                with self.subTest(baseline=baseline):
                    with open(previous, 'w') as f:
                        json.dump(baseline, f)
                    with self.assertRaisesRegex(SystemExit, 'previous manifest must be a published manifest'):
                        build.build(d, previous_manifest=previous, force=True)
            with self.assertRaises(FileNotFoundError):
                build.build(d, previous_manifest=previous + '.missing')

    def test_render_is_the_plugin_list_format(self):
        body = build.render(TOR, [ipaddress.ip_network('185.220.101.1/32'), ipaddress.ip_network('185.220.100.0/24')],
                            [dict(category=TOR, status='ok', id='tor', url='u', terms='t')], '2026-10-06T00:00:00Z').decode()
        data = [l for l in body.splitlines() if l and not l.startswith('#')]
        self.assertEqual(data, ['185.220.101.1', '185.220.100.0/24'])

    def test_signature_verifies_with_the_public_key(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        sig = build.sign(b'manifest', pem)
        key.public_key().verify(base64.b64decode(sig), b'manifest', ec.ECDSA(hashes.SHA256()))
        with self.assertRaises(Exception):
            key.public_key().verify(base64.b64decode(sig), b'tampered', ec.ECDSA(hashes.SHA256()))

    def test_build_end_to_end_offline(self):
        src = [sources.Source('tor', TOR, 'mem://tor', lambda b: sources.parse_tor(b'185.220.101.1\n'), 't', True),
               sources.Source('hidden', VPN, 'mem://x', lambda b: sources.vpn(['89.35.28.131'], 'hidden'), 't', False)]
        orig = build.fetch
        build.fetch = lambda url, headers=None: b''
        try:
            with tempfile.TemporaryDirectory() as d:
                m = build.build(os.path.join(d, 'dist'), sources=src, state=os.path.join(d, 'state'))
                self.assertEqual(m['lists'][TOR]['networks'], 1)
                self.assertEqual(m['lists'][VPN]['networks'], 0)  # not cleared for redistribution
                self.assertFalse(os.path.exists(os.path.join(d, 'dist', 'vpn-history.json')))
        finally:
            build.fetch = orig


class FailedSources(unittest.TestCase):
    """Which failed sources stop the lists, and when one that a history covers raises an alert."""
    def run_main(self, d, report):
        orig = build.build
        build.build = lambda *args, **kw: dict(sources=report, lists={}, additional_lists={})
        try:
            build.main(['--out', os.path.join(d, 'dist'), '--state', d, '--alerts', os.path.join(d, 'alerts.txt')])
        finally:
            build.build = orig
        with open(os.path.join(d, 'alerts.txt')) as f:
            return f.read()

    def source(self, sid, category, status='failed', optional=False):
        return dict(id=sid, category=category, status=status, error='HTTPError: HTTP Error 403: Forbidden', entries=0, optional=optional)

    def test_a_vpn_operator_or_tor_failure_publishes_and_alerts_after_three_builds(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            report = [self.source('worldvpn', VPN), self.source('tor-bulk-exit-list', TOR), self.source('ipvanish', VPN, optional=True)]
            self.assertEqual(self.run_main(d, report), '')
            self.assertEqual(self.run_main(d, report), '')
            alerts = self.run_main(d, report)
            self.assertIn('worldvpn failed in 3 builds in a row', alerts)
            self.assertIn('tor-bulk-exit-list', alerts)
            self.assertNotIn('ipvanish', alerts)  # optional: never an alert
            # Answering again starts the count over.
            self.assertEqual(self.run_main(d, [self.source('worldvpn', VPN, status='ok'), self.source('tor-bulk-exit-list', TOR, status='ok')]), '')
            self.assertEqual(self.run_main(d, [self.source('worldvpn', VPN)]), '')

    def test_operators_that_refuse_automated_requests_never_alert(self):
        refusing = [s for s in sources.SOURCES if s.id in ('ipvanish', 'vpnac')]
        self.assertEqual(len(refusing), 2)
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            for _ in range(4):
                self.assertEqual(self.run_main(d, [self.source(s.id, s.category, optional=s.optional) for s in refusing]), '')

    def test_a_source_without_history_stops_the_lists(self):
        for sid, category in (('aws', HOSTING), ('icloud-private-relay', RELAY), ('operator-asn-9009', VPN)):
            with self.subTest(sid), tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    self.run_main(d, [self.source(sid, category)])
                self.assertEqual(stop.exception.code, 2)


class Proxies(unittest.TestCase):
    def test_proxy_lines(self):
        got = sources.parse_proxy_list('p')(b'1.2.3.4:8080\nsocks5://5.6.7.8:1080\nhttp://user@9.9.9.9:3128\n10.0.0.1:80\n# c\n8.8.4.4\n')
        self.assertEqual(sorted(str(e.network) for e in got), ['1.2.3.4/32', '5.6.7.8/32', '8.8.4.4/32', '9.9.9.9/32'])

    def build_with(self, d, lists, now=None):
        src = [sources.Source('tor', TOR, 'mem://tor', lambda b: sources.parse_tor(b'185.220.101.1\n'), 't', True),
               sources.Source('relay', RELAY, 'mem://relay', lambda b: sources.entries(['104.28.0.0/16'], RELAY, 'relay', 'prefix'), 't', True)]
        for i, (group, body) in enumerate(lists):
            src.append(sources.proxy_source(f'p{i}', group, f'mem://p{i}', 't', True))
            src[-1].parse = (lambda sid, body: lambda b: sources.parse_proxy_list(sid)(body))(f'p{i}', body)
        orig = build.fetch
        build.fetch = lambda url, headers=None: b''
        try:
            return build.build(os.path.join(d, 'dist'), sources=src, state=os.path.join(d, 'state'), now=now)
        finally:
            build.fetch = orig

    def test_two_maintainers_must_agree_and_relay_is_never_a_proxy(self):
        with tempfile.TemporaryDirectory() as d:
            m = self.build_with(d, [('a', b'45.90.28.7:80\n104.28.200.15:80\n45.90.28.9:8080\n'),
                                    ('a', b'45.90.29.44:80\n'),
                                    ('b', b'45.90.28.7:3128\n104.28.200.15:3128\n')])
            # 0.6.0 accepts exactly four `lists`; the proxy list is elsewhere.
            self.assertEqual(set(m['lists']), {VPN, TOR, RELAY, HOSTING})
            self.assertEqual(m['additional_lists']['PROXY']['networks'], 1)
            body = open(os.path.join(d, 'dist', 'proxy.txt')).read()
            self.assertIn('45.90.28.7', body)
            self.assertNotIn('104.28.200.15', body)   # inside a relay range
            self.assertNotIn('45.90.28.9', body)     # one maintainer only
            self.assertLess(len(open(os.path.join(d, 'dist', 'manifest.json'), 'rb').read()), build.MANIFEST_LIMIT)

    def test_history_keeps_a_proxy_seven_days(self):
        import datetime
        t0 = datetime.datetime(2026, 10, 7, tzinfo=datetime.timezone.utc)
        with tempfile.TemporaryDirectory() as d:
            self.build_with(d, [('a', b'45.90.28.7:80\n'), ('b', b'45.90.28.7:80\n')], now=t0)
            m = self.build_with(d, [('a', b'45.90.29.1:80\n'), ('b', b'45.90.29.2:80\n')], now=t0 + datetime.timedelta(days=6))
            self.assertEqual(m['additional_lists']['PROXY']['networks'], 1)
            self.assertEqual(m['proxy']['addresses_from_history'], 1)
            m = self.build_with(d, [('a', b'45.90.29.1:80\n'), ('b', b'45.90.29.2:80\n')], now=t0 + datetime.timedelta(days=8))
            self.assertNotIn('PROXY', m['additional_lists'])


class TorCollector(unittest.TestCase):
    def test_newest_exit_list_is_read(self):
        index = (b'<a href="2026-10-04-09-10-13"></a><a href="2026-10-05-09-10-13"></a><a href="2026-10-06-10-10-13"></a>'
                 b'<a href="2026-10-07-08-10-13"></a><a href="2026-10-07-09-10-13"></a>')
        asked = []
        def get(url):
            asked.append(url)
            return b'@type tordnsel 1.0\nExitNode AB\nExitAddress 171.25.193.25 2026-10-07 08:26:01\nExitAddress 10.0.0.1 2026-10-07 08:26:01\n'
        got = sources.parse_collector_exits(get)(index)
        # The newest, then the newest at least 24 h older (10-06 10:10 is only 23 h older) and 48 h older (the same file, once).
        self.assertEqual(asked, [sources.COLLECTOR + '2026-10-07-09-10-13', sources.COLLECTOR + '2026-10-05-09-10-13'])
        self.assertEqual([str(e.network) for e in got], ['171.25.193.25/32'])
        self.assertEqual({e.category for e in got}, {TOR})


class TorHistory(unittest.TestCase):
    def test_tor_exit_stays_three_days(self):
        import datetime
        t0 = datetime.datetime(2026, 10, 7, tzinfo=datetime.timezone.utc)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'tor-history.json')
            day0 = sources.parse_tor(b'185.220.101.1\n185.220.101.2\n')
            build.with_history(day0, path, t0, TOR, build.TOR_HISTORY_DAYS)
            day2, kept = build.with_history(sources.parse_tor(b'185.220.101.1\n'), path, t0 + datetime.timedelta(days=2), TOR, build.TOR_HISTORY_DAYS)
            self.assertEqual((sorted(str(e.network) for e in day2), kept), (['185.220.101.1/32', '185.220.101.2/32'], 1))
            day4, kept = build.with_history(sources.parse_tor(b'185.220.101.1\n'), path, t0 + datetime.timedelta(days=4), TOR, build.TOR_HISTORY_DAYS)
            self.assertEqual((sorted(str(e.network) for e in day4), kept), (['185.220.101.1/32'], 0))
            # VPN history is untouched by the Tor history.
            vpn = [Entry(net('89.35.28.131'), VPN, 'mullvad', 'exact')]
            out, _ = build.with_history(vpn + day4, os.path.join(d, 'vpn-history.json'), t0, VPN, build.HISTORY_DAYS)
            self.assertEqual({e.category for e in out}, {VPN, TOR})


class Refresh(unittest.TestCase):
    T0 = datetime.datetime(2026, 11, 29, 3, 17, tzinfo=datetime.timezone.utc)

    @staticmethod
    def sources(tor, proxies):
        src = [sources.Source('tor', TOR, 'mem://tor', lambda b: sources.parse_tor(tor), 't', True),
               sources.Source('relay', RELAY, 'mem://relay', lambda b: sources.entries(['104.28.0.0/16'], RELAY, 'relay', 'prefix'), 't', True),
               sources.Source('vpn', VPN, 'mem://vpn', lambda b: [Entry(net('89.35.28.131'), VPN, 'vpn', 'exact')], 't', True)]
        for i, (group, body) in enumerate(proxies):
            src.append(sources.proxy_source(f'p{i}', group, f'mem://p{i}', 't', True))
            src[-1].parse = (lambda sid, body: lambda b: sources.parse_proxy_list(sid)(body))(f'p{i}', body)
        return src

    @contextlib.contextmanager
    def offline(self):
        orig = build.fetch
        build.fetch = lambda url, headers=None: b''
        try:
            yield
        finally:
            build.fetch = orig

    def daily(self, d, now=None):
        with self.offline():
            return build.build(os.path.join(d, 'published'), now=now or self.T0, state=os.path.join(d, 'state'),
                               sources=self.sources(b'185.220.101.1\n', [('a', b'45.90.28.7:80\n'), ('b', b'45.90.28.7:3128\n')]))

    def refreshed(self, d, tor, proxies, now, out='dist'):
        from intel import refresh
        with self.offline():
            return refresh.refresh(os.path.join(d, out), os.path.join(d, 'published'), state=os.path.join(d, 'state'),
                                   sources=self.sources(tor, proxies), now=now)

    def test_refresh_replaces_only_tor_and_proxies(self):
        with tempfile.TemporaryDirectory() as d:
            daily = self.daily(d)
            self.assertEqual(daily['full_build_at'], daily['as_of'])
            later = self.T0 + datetime.timedelta(hours=1)
            m = self.refreshed(d, b'185.220.101.1\n185.220.101.9\n',
                               [('a', b'45.90.29.44:80\n104.28.200.15:80\n'), ('b', b'45.90.29.44:8080\n104.28.200.15:3128\n')], later)
            self.assertEqual((m['as_of'], m['full_build_at']), ('2026-11-29T04:17:00Z', daily['as_of']))
            for category in (VPN, RELAY, HOSTING):
                self.assertEqual(m['lists'][category], daily['lists'][category])
                with open(os.path.join(d, 'published', m['lists'][category]['file']), 'rb') as a, \
                        open(os.path.join(d, 'dist', m['lists'][category]['file']), 'rb') as b:
                    self.assertEqual(a.read(), b.read())
            self.assertEqual(m['lists'][TOR]['networks'], 2)
            body = open(os.path.join(d, 'dist', 'proxy.txt')).read()
            # The new proxy, the one from the daily build (7-day history), never a relay address.
            self.assertIn('45.90.29.44', body)
            self.assertIn('45.90.28.7', body)
            self.assertNotIn('104.28.200.15', body)
            self.assertEqual(m['proxy']['addresses_from_history'], 1)
            # The source report keeps the daily build's other sources and has the refreshed ones once.
            ids = [s['id'] for s in m['sources']]
            self.assertEqual(sorted(ids), sorted(s['id'] for s in daily['sources']))
            self.assertEqual(len(ids), len(set(ids)))

    def test_a_proxy_seen_in_a_refresh_stays_through_the_next_daily_build(self):
        with tempfile.TemporaryDirectory() as d:
            self.daily(d)
            self.refreshed(d, b'185.220.101.1\n', [('a', b'45.90.29.44:80\n'), ('b', b'45.90.29.44:8080\n')],
                           self.T0 + datetime.timedelta(hours=1))
            m = self.daily(d, now=self.T0 + datetime.timedelta(days=1))
            self.assertIn('45.90.29.44', open(os.path.join(d, 'published', 'proxy.txt')).read())
            self.assertEqual(m['proxy']['addresses_from_history'], 1)

    def test_refresh_stops_when_the_daily_build_is_old(self):
        from intel import refresh
        with tempfile.TemporaryDirectory() as d:
            self.daily(d)
            proxies = [('a', b'45.90.28.7:80\n'), ('b', b'45.90.28.7:3128\n')]
            self.refreshed(d, b'185.220.101.1\n', proxies, self.T0 + datetime.timedelta(hours=refresh.FULL_BUILD_MAX_AGE_HOURS))
            with self.assertRaisesRegex(SystemExit, 'more than 48 hours ago'):
                self.refreshed(d, b'185.220.101.1\n', proxies, self.T0 + datetime.timedelta(hours=refresh.FULL_BUILD_MAX_AGE_HOURS, minutes=1),
                               out='dist2')

    def test_refresh_never_reuses_as_of_and_checks_copied_lists(self):
        with tempfile.TemporaryDirectory() as d:
            self.daily(d)
            proxies = [('a', b'45.90.28.7:80\n'), ('b', b'45.90.28.7:3128\n')]
            # The plugin rejects a changed manifest whose as_of is not newer ("Intel rollback rejected").
            with self.assertRaisesRegex(SystemExit, 'not after the published'):
                self.refreshed(d, b'185.220.101.1\n', proxies, self.T0)
            with open(os.path.join(d, 'published', 'vpn.txt'), 'ab') as f:
                f.write(b'198.51.100.7\n')
            with self.assertRaisesRegex(SystemExit, 'vpn.txt does not match'):
                self.refreshed(d, b'185.220.101.1\n', proxies, self.T0 + datetime.timedelta(hours=1))

    def test_refresh_refuses_a_collapsed_proxy_list(self):
        with tempfile.TemporaryDirectory() as d:
            many = b''.join(f'45.90.{i}.7:80\n'.encode() for i in range(10))
            with self.offline():
                build.build(os.path.join(d, 'published'), now=self.T0, state=os.path.join(d, 'state'),
                            sources=self.sources(b'185.220.101.1\n', [('a', many), ('b', many)]))
            # Without the history only one proxy is agreed: a broken source, not a smaller internet.
            later = self.T0 + datetime.timedelta(hours=47)
            with open(os.path.join(d, 'state', 'proxy-history.json'), 'w') as f:
                json.dump({}, f)
            with self.assertRaisesRegex(SystemExit, 'PROXY: 10 -> 1 networks'):
                self.refreshed(d, b'185.220.101.1\n', [('a', b'45.90.200.7:80\n'), ('b', b'45.90.200.7:80\n')], later)


class Worker(unittest.TestCase):
    EVALUATION_ONLY = {SHARED}  # built, never published, so intel.connectionguard.net has no route for it

    def test_every_published_category_has_a_route(self):
        # The Worker serves only the files named in its LISTS map; a new label without a route stays in manifest.json
        # but answers 404, and plugins never get it (p2p.txt, 28-30 November 2026).
        with open(os.path.join(os.path.dirname(__file__), '..', 'worker', 'index.js')) as f:
            source = f.read()
        routes = {name: (group, category) for name, group, category in
                  re.findall(r'\["([a-z0-9]+\.txt)", \["((?:additional_)?lists)", "([A-Z0-9]+)"\]\]', source)}
        expected = {f'{c.lower()}.txt': ('additional_lists' if c in ADDITIONAL else 'lists', c)
                    for c in CATEGORIES + ADDITIONAL if c not in self.EVALUATION_ONLY}
        self.assertEqual(routes, expected)


if __name__ == '__main__':
    unittest.main()
