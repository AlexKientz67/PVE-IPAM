import sqlite3
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

import discovery


def machine(name, cidr=None, address=None, manual=None):
    entries = [{'cidr': cidr, 'address': address}] if cidr or address else []
    return {'name': name, 'network_entries': entries, 'manual': manual or []}


class HelperTests(unittest.TestCase):
    def test_host_strips_prefix_and_rejects_garbage(self):
        self.assertEqual(discovery._host('192.168.1.5/24'), '192.168.1.5')
        self.assertEqual(discovery._host('10.0.0.1'), '10.0.0.1')
        self.assertEqual(discovery._host(''), '')
        self.assertEqual(discovery._host('pas une ip'), '')


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'disco.sqlite3'
        with self._connect() as db:
            db.executescript('''
            CREATE TABLE ip_reservations (scope TEXT, ip TEXT, label TEXT, updated_at TEXT, PRIMARY KEY(scope,ip));
            CREATE TABLE discovered_hosts (scope TEXT NOT NULL, ip TEXT NOT NULL, via TEXT NOT NULL DEFAULT '',
              mac TEXT NOT NULL DEFAULT '', hostname TEXT NOT NULL DEFAULT '', seen_at TEXT NOT NULL, PRIMARY KEY(scope,ip));
            ''')
        self.machines = [machine('grafana', '192.168.50.0/24', '192.168.50.1')]
        self.disco = discovery.Discovery(self._connect, lambda: {'machines': self.machines})
        # Sondes réseau simulées : aucun paquet réel pendant les tests.
        self._orig = (discovery._probe, discovery._neighbors, discovery._rdns_batch)
        discovery._neighbors = lambda: {'192.168.50.2': 'aa:bb:cc:dd:ee:ff'}
        discovery._rdns_batch = lambda ips: {ip: ('ghost.lan' if ip == '192.168.50.2' else '') for ip in ips}

    def tearDown(self):
        discovery._probe, discovery._neighbors, discovery._rdns_batch = self._orig
        self.tmp.cleanup()

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.db)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def test_subnets_lists_only_scannable_ipv4(self):
        self.machines = [
            machine('a', '192.168.50.0/24'),
            machine('b', '2001:db8::/64', '2001:db8::1'),   # IPv6 exclu
            machine('c', '10.0.0.0/16'),                     # trop grand exclu
            machine('d', '10.1.2.0/24')]
        self.assertEqual(self.disco.subnets(), ['10.1.2.0/24', '192.168.50.0/24'])

    def test_scan_rejects_ipv6_and_oversized_and_invalid(self):
        with self.assertRaises(ValueError):
            self.disco.scan({'cidr': 'nawak'})
        with self.assertRaises(ValueError):
            self.disco.scan({'cidr': '2001:db8::/120'})
        with self.assertRaises(ValueError):
            self.disco.scan({'cidr': '10.0.0.0/16'})

    def _pool(self):
        from address_pool import AddressPool
        return AddressPool(self._connect, lambda: {'machines': self.machines},
                           lambda: {'records': [], 'synced_records': []})

    def test_scan_auto_names_hosts_with_resolved_dns(self):
        pool = self._pool()
        disco = discovery.Discovery(self._connect, lambda: {'machines': self.machines}, namer=pool.reserve_discovered)
        discovery._probe = lambda ip: 'icmp' if ip in ('192.168.50.2', '192.168.50.3') else None
        discovery._rdns_batch = lambda ips: {ip: ('ghost.lan' if ip == '192.168.50.2' else '') for ip in ips}
        result = disco.scan({'cidr': '192.168.50.0/24'})
        by_ip = {h['ip']: h for h in result['hosts']}
        # .2 a un nom DNS résolu → réservé tout seul → connu avec ce libellé.
        self.assertTrue(by_ip['192.168.50.2']['known'])
        self.assertEqual(by_ip['192.168.50.2']['label'], 'ghost.lan')
        # .3 vivant mais sans nom DNS → laissé inconnu.
        self.assertFalse(by_ip['192.168.50.3']['known'])

    def test_auto_name_never_overwrites_existing_name(self):
        pool = self._pool()
        pool.reserve_discovered({'cidr': '192.168.50.0/24', 'ip': '192.168.50.2', 'label': 'mon switch'})
        disco = discovery.Discovery(self._connect, lambda: {'machines': self.machines}, namer=pool.reserve_discovered)
        discovery._probe = lambda ip: 'icmp' if ip == '192.168.50.2' else None
        discovery._rdns_batch = lambda ips: {ip: 'ghost.lan' for ip in ips}
        disco.scan({'cidr': '192.168.50.0/24'})
        self.assertEqual(disco._result('192.168.50.0/24')['hosts'][0]['label'], 'mon switch')

    def test_scan_classifies_known_and_unknown(self):
        # .1 connue (machine), .2 vivante mais inconnue → ghost.
        discovery._probe = lambda ip: 'icmp' if ip in ('192.168.50.1', '192.168.50.2') else None
        result = self.disco.scan({'cidr': '192.168.50.0/24'})
        self.assertEqual(result['alive'], 2)
        self.assertEqual(result['unknown'], 1)
        hosts = {h['ip']: h for h in result['hosts']}
        self.assertTrue(hosts['192.168.50.1']['known'])
        self.assertEqual(hosts['192.168.50.1']['label'], 'grafana')
        self.assertFalse(hosts['192.168.50.2']['known'])
        self.assertEqual(hosts['192.168.50.2']['mac'], 'aa:bb:cc:dd:ee:ff')
        self.assertEqual(hosts['192.168.50.2']['hostname'], 'ghost.lan')

    def test_latest_recomputes_known_against_current_inventory(self):
        discovery._probe = lambda ip: 'icmp' if ip == '192.168.50.2' else None
        self.disco.scan({'cidr': '192.168.50.0/24'})
        # .2 était inconnue ; on la réserve, puis latest doit la voir connue.
        with self._connect() as db:
            db.execute('INSERT INTO ip_reservations VALUES (?,?,?,?)',
                       ('s', '192.168.50.2', 'imprimante', '2026-01-01'))
        latest = self.disco.latest()
        host = latest['scans'][0]['hosts'][0]
        self.assertTrue(host['known'])
        self.assertEqual(host['label'], 'imprimante')

    def test_scan_replaces_previous_results_for_scope(self):
        discovery._probe = lambda ip: 'icmp' if ip == '192.168.50.2' else None
        self.disco.scan({'cidr': '192.168.50.0/24'})
        discovery._probe = lambda ip: 'icmp' if ip == '192.168.50.3' else None
        result = self.disco.scan({'cidr': '192.168.50.0/24'})
        self.assertEqual([h['ip'] for h in result['hosts']], ['192.168.50.3'])


if __name__ == '__main__':
    unittest.main()
