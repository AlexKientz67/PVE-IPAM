import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import app
from network import attach_interfaces, config_metadata, configured_guest_addresses, network_entries


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            'tags': 'prod;web;prod',
            'net0': 'virtio=AA:BB:CC:DD:EE:01,bridge=vmbr0,tag=20',
            'net1': 'virtio=AA:BB:CC:DD:EE:02,bridge=vmbr1,trunks=30;40',
            'ipconfig0': 'ip=192.168.20.15/24,ip6=2001:db8:20::15/64',
        }
        self.metadata = config_metadata(self.config)

    def machine(self, discovered=None, manual=None, metadata=None):
        return {'discovered': discovered or [], 'manual': manual or [],
                'metadata': self.metadata if metadata is None else metadata}

    def test_tags_access_vlan_and_trunks(self):
        self.assertEqual(self.metadata['tags'], ['prod', 'web'])
        nic, trunk = self.metadata['interfaces']
        self.assertEqual((nic['mac'], nic['bridge'], nic['vlan']), ('aa:bb:cc:dd:ee:01', 'vmbr0', 20))
        self.assertEqual(trunk['trunks'], [30, 40])
        self.assertIsNone(trunk['vlan'])

    def test_guest_discovery_excludes_docker_and_keeps_real_172_network(self):
        data = {'result': [
            {'name': name, 'hardware-address': mac,
             'ip-addresses': [{'ip-address': ip, 'prefix': prefix}]}
            for name, mac, ip, prefix in [
                ('ens18', 'aa:bb:cc:dd:ee:01', '172.24.10.5', 24),
                ('docker0', '02:42:aa:bb:cc:dd', '172.24.0.1', 16),
                ('br-aabbcc', '02:42:aa:bb:cc:ee', '172.25.0.1', 16),
                ('veth1234', '02:42:aa:bb:cc:ff', '10.0.0.1', 24),
            ]]}
        result = configured_guest_addresses(app.agent_addresses(data), self.metadata)
        self.assertEqual([a['address'] for a in result], ['172.24.10.5/24'])
        self.assertEqual(result[0]['nic'], 'net0')

    def test_guest_discovery_requires_a_unique_mac(self):
        for values in ({}, {'mac': 'aa:bb:cc:dd:ee:01', 'ambiguous_mac': True}):
            address = {'address': '10.0.0.5/24', 'source': 'Guest Agent', 'interface': 'ens18', **values}
            self.assertEqual(configured_guest_addresses([address], self.metadata), [])
        self.assertEqual(configured_guest_addresses([
            {'address': '10.0.0.5/24', 'mac': 'aa:bb:cc:dd:ee:01'}], {}), [])

    def test_ipv4_ipv6_networks_and_nic_association(self):
        addresses = attach_interfaces(app.config_addresses(self.config, 'qemu'), self.metadata)
        entries = network_entries(self.machine(addresses))
        networks = [e for e in entries if e['cidr']]
        self.assertEqual([e['cidr'] for e in networks], ['192.168.20.0/24', '2001:db8:20::/64'])
        self.assertTrue(all(e['bridge'] == 'vmbr0' and e['vlan'] == 20 for e in networks))
        self.assertEqual([e['vlan'] for e in entries if e['mode'] == 'trunk'], [30, 40])

    def test_mac_association_does_not_depend_on_guest_nic_name(self):
        data = {'result': [{'name': 'ens18', 'hardware-address': 'aa:bb:cc:dd:ee:01',
                           'ip-addresses': [{'ip-address': '192.168.20.15', 'prefix': 24}]}]}
        addresses = attach_interfaces(app.agent_addresses(data), self.metadata, agent=True)
        self.assertEqual(addresses[0]['nic'], 'net0')
        self.assertEqual(addresses[0]['vlan'], 20)
        data['result'][0]['hardware-address'] = '00:00:00:00:00:09'
        self.assertNotIn('mapped', attach_interfaces(app.agent_addresses(data), self.metadata, agent=True)[0])

    def test_shared_guest_mac_does_not_guess_vlan(self):
        data = {'result': [
            {'name': name, 'hardware-address': 'aa:bb:cc:dd:ee:01',
             'ip-addresses': [{'ip-address': '192.168.20.15', 'prefix': 24}]}
            for name in ('ens18', 'ens18.99')]}
        addresses = attach_interfaces(app.agent_addresses(data), self.metadata, agent=True)
        self.assertTrue(all(not a.get('mapped') for a in addresses))

    def test_trunk_address_does_not_claim_allowed_vlan(self):
        data = {'result': [{'name': 'ens19', 'hardware-address': 'aa:bb:cc:dd:ee:02',
                           'ip-addresses': [{'ip-address': '10.30.0.5', 'prefix': 24}]}]}
        addresses = attach_interfaces(app.agent_addresses(data), self.metadata, agent=True)
        entries = network_entries(self.machine(addresses))
        ip_entry = next(e for e in entries if e['address'])
        self.assertEqual(ip_entry['mode'], 'trunk-ip')
        self.assertIsNone(ip_entry['vlan'])
        self.assertEqual(ip_entry['bridge'], 'vmbr1')

    def test_manual_bare_ip_has_no_invented_mask_or_vlan(self):
        entries = network_entries(self.machine(manual=['192.168.1.15', '2001:db8::3/64'], metadata={}))
        self.assertEqual(entries[0]['cidr'], '')
        self.assertEqual(entries[1]['cidr'], '2001:db8::/64')
        self.assertTrue(all(e['mode'] == 'unknown' and e['vlan'] is None for e in entries))

    def test_stale_data_excluded(self):
        addresses = [{'address': '192.168.20.15/24', 'source': 'Configuration', 'stale': True}]
        self.metadata['stale'] = True
        self.assertEqual(network_entries(self.machine(addresses)), [])

    def test_lxc_dhcp_still_reports_vlan(self):
        config = {'net0': 'name=eth0,hwaddr=AA:BB:CC:DD:EE:03,bridge=vmbr0,tag=50,ip=dhcp'}
        entries = network_entries(self.machine(metadata=config_metadata(config)))
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0]['cidr'], entries[0]['vlan'], entries[0]['address']), ('', 50, ''))

    def test_invalid_vlan_is_not_reported_as_real_vlan(self):
        metadata = config_metadata({'net0': 'tag=4095,trunks=0;bad;4095;24;24'})
        self.assertIsNone(metadata['interfaces'][0]['vlan'])
        self.assertEqual(metadata['interfaces'][0]['trunks'], [24])

    def test_database_migration_is_idempotent_and_preserves_manual(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'old.sqlite3'
            with sqlite3.connect(path) as db:
                db.execute('''CREATE TABLE machines (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, node TEXT NOT NULL,
                    kind TEXT NOT NULL, status TEXT NOT NULL, discovered TEXT NOT NULL DEFAULT '[]',
                    manual TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '',
                    seen TEXT, active INTEGER NOT NULL DEFAULT 1, warning TEXT NOT NULL DEFAULT '')''')
                db.execute('INSERT INTO machines (id,name,node,kind,status,manual,notes) VALUES (?,?,?,?,?,?,?)',
                           ('qemu/10', 'old', 'pve', 'qemu', 'running', '["10.0.0.4/24"]', 'keep'))
            with patch.object(app, 'DB', path):
                app.init_db()
                app.init_db()
                machine = app.inventory()['machines'][0]
                self.assertEqual(machine['manual'], ['10.0.0.4/24'])
                self.assertEqual(machine['notes'], 'keep')
                self.assertEqual(machine['network_entries'][0]['cidr'], '10.0.0.0/24')
                self.assertEqual(machine['metadata'], {})
