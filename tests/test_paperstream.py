import base64
import datetime
import gzip
import ipaddress
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from intel import build, paperstream
from intel.evaluate import Index
from intel.model import BOOSTER, HOSTING, MOBILE, PROXY, RELAY, TOR, VPN, Entry


NOW = datetime.datetime(2026, 11, 29, 16, 0, tzinfo=datetime.timezone.utc)


class PaperStream(TestCase):
    def setUp(self):
        key = Ed25519PrivateKey.generate()
        self.packed = gzip.compress(b'fixture mmdb')
        self.signature = base64.b64encode(key.sign(self.packed))
        trusted = patch.object(paperstream, 'PUBLIC_KEY', key.public_key().public_bytes_raw())
        trusted.start()
        self.addCleanup(trusted.stop)

    def test_signature_is_verified_before_opening_the_database(self):
        with patch.object(paperstream.maxminddb, 'open_database') as reader:
            with self.assertRaises(InvalidSignature):
                paperstream.read_open_proxies(self.packed + b'extra', self.signature, NOW)
            reader.assert_not_called()

    def test_only_small_public_open_proxy_records_are_imported(self):
        reader = MagicMock()
        reader.metadata.return_value = SimpleNamespace(database_type='PaperStream-Intel', build_epoch=NOW.timestamp())
        open_proxy = {'proxy': True, 'reasons': ['open-proxy']}
        reader.__iter__.return_value = iter([
            (ipaddress.ip_network('45.90.28.4/31'), open_proxy),
            (ipaddress.ip_network('45.90.29.0/24'), open_proxy),
            (ipaddress.ip_network('45.90.30.11'), {'proxy': True, 'reasons': ['reported-by-servers']}),
            (ipaddress.ip_network('45.90.31.11'), {'proxy': False, 'reasons': ['open-proxy']}),
            (ipaddress.ip_network('45.90.32.11'), {'proxy': 'true', 'reasons': ['open-proxy']}),
            (ipaddress.ip_network('10.0.0.1'), open_proxy),
        ])
        with patch.object(paperstream.maxminddb, 'open_database') as open_database:
            open_database.return_value.__enter__.return_value = reader
            addresses, as_of = paperstream.read_open_proxies(self.packed, self.signature, NOW)
            self.assertEqual(as_of, NOW)
            self.assertEqual(addresses, {ipaddress.ip_network('45.90.28.4'), ipaddress.ip_network('45.90.28.5')})
            for when in (NOW - datetime.timedelta(seconds=1), NOW + datetime.timedelta(hours=73)):
                with self.assertRaisesRegex(ValueError, 'unexpected type or age'):
                    paperstream.read_open_proxies(self.packed, self.signature, when)

    def test_download_failure_returns_no_supplemental_votes(self):
        def unavailable(url, **kwargs):
            raise OSError('feed unavailable')

        addresses, report = paperstream.collect(NOW, unavailable)
        self.assertEqual(addresses, set())
        self.assertEqual(report['status'], 'failed')
        self.assertTrue(report['optional'])

    def test_signed_votes_use_the_proxy_list_and_stay_out_of_protected_networks_and_history(self):
        records = dict(relay=(RELAY, '104.28.0.0/16'), mobile=(MOBILE, '45.90.31.0/24'),
                       booster=(BOOSTER, '45.90.32.2'), vpn=(VPN, '45.91.1.1'), tor=(TOR, '45.91.1.2'),
                       hosting=(HOSTING, '45.91.2.0/24'))
        entries = [Entry(ipaddress.ip_network(network), category, source, 'exact')
                   for source, (category, network) in records.items()]
        observed = {ipaddress.ip_network(ip) for ip in ['45.90.30.7', '104.28.1.2', '45.90.31.2', '45.90.32.2']}
        report = dict(id=paperstream.SOURCE_ID, category=PROXY, url=paperstream.URL, terms=paperstream.TERMS,
                      optional=True, status='ok', entries=len(observed))
        with TemporaryDirectory() as path:
            directory = Path(path)
            output = directory / 'dist'
            state = directory / 'state'
            with patch.object(build, 'collect', return_value=(entries, [])), \
                    patch.object(paperstream, 'collect', return_value=(observed, report)):
                manifest = build.build(output, state=state, now=NOW)
            self.assertEqual(set(manifest['lists']), {VPN, TOR, RELAY, HOSTING})
            self.assertEqual(manifest['additional_lists']['PROXY']['addresses'], 1)
            index = Index(ipaddress.ip_network(line) for line in (output / 'proxy.txt').read_text().splitlines()
                          if line and not line.startswith('#'))
            self.assertIn('45.90.30.7', index)
            for ip in ('104.28.1.2', '45.90.31.2', '45.90.32.2'):
                self.assertNotIn(ip, index)
            self.assertEqual((state / 'proxy-history.json').read_text(), '{}')
