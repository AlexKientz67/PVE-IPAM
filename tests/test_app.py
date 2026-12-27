import json
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch
import app


class FakeProxmox:
    def __init__(self):
        self.vms = [
            {'vmid': 100, 'node': 'pve', 'type': 'qemu', 'name': 'web', 'status': 'running'},
            {'vmid': 101, 'node': 'pve', 'type': 'lxc', 'name': 'dns', 'status': 'stopped'}]
        self.fail_config = False
        self.fail_agent = False
        self.fail_cluster = False
        self.permissions = {'/': {'VM.Audit': 1}}

    def get(self, path):
        if path == '/access/permissions':
            return self.permissions
        if path.startswith('/cluster/'):
            if self.fail_cluster:
                raise ValueError('cluster inaccessible')
            return self.vms
        if path.endswith('/config'):
            if self.fail_config:
                raise ValueError('config inaccessible')
            if '/qemu/' in path:
                return {'ipconfig0': 'ip=10.10.0.2/24,gw=10.10.0.1',
                        'net0': 'virtio=AA:BB:CC:DD:EE:01,bridge=vmbr0'}
            return {'net0': 'name=eth0,bridge=vmbr0,ip=10.10.0.3/24,ip6=auto'}
        if path.endswith('/agent/network-get-interfaces'):
            if self.fail_agent:
                raise ValueError('agent absent')
            return {'result': [{'name': 'eth0', 'hardware-address': 'aa:bb:cc:dd:ee:01', 'ip-addresses': [
                {'ip-address': '10.10.0.2', 'prefix': 24},
                {'ip-address': '127.0.0.1', 'prefix': 8},
                {'ip-address': 'fe80::1', 'prefix': 64}]}]}
        raise AssertionError(path)


class IPAMTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(app, 'DB', Path(self.tmp.name) / 'test.sqlite3')
        self.db_patch.start()
        self.env_patch = patch.dict(os.environ, {'IPAM_PASSWORD': ''})
        self.env_patch.start()
        app.init_db()
        self.client = FakeProxmox()

    def tearDown(self):
        self.db_patch.stop()
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_config_ignores_dhcp_gateway_and_mac(self):
        result = app.config_addresses({'net0': 'hwaddr=AA:BB:CC:DD:EE:FF,ip=dhcp,gw=10.0.0.1,ip6=auto',
                                       'net1': 'ip=10.0.0.4/24,ip6=2001:db8::4/64'}, 'lxc')
        self.assertEqual([a['address'] for a in result], ['10.0.0.4/24', '2001:db8::4/64'])
        self.assertEqual(app.config_addresses({'net0': 'ip=10.0.0.4', 'ipconfig0': 'ip=dhcp'}, 'qemu'), [])

    def test_agent_filters_non_routable_interfaces(self):
        result = app.agent_addresses(self.client.get('/agent/network-get-interfaces'))
        self.assertEqual([a['address'] for a in result], ['10.10.0.2/24'])

    def test_manual_data_survives_sync_and_migration(self):
        app.sync(self.client)
        with app.connect() as db:
            db.execute("UPDATE machines SET manual=?,notes=? WHERE id='qemu/100'", ('["192.168.1.15"]', 'réservation'))
        self.client.vms[0]['node'] = 'pve2'
        app.sync(self.client)
        vm = next(m for m in app.inventory()['machines'] if m['id'] == 'qemu/100')
        self.assertEqual(vm['manual'], ['192.168.1.15'])
        self.assertEqual(vm['notes'], 'réservation')
        self.assertEqual(vm['node'], 'pve2')

    def test_cached_docker_ip_is_hidden_but_manual_ip_is_preserved(self):
        app.sync(self.client)
        with app.connect() as db:
            row = db.execute("SELECT discovered FROM machines WHERE id='qemu/100'").fetchone()
            discovered = json.loads(row['discovered'])
            discovered.append({'address': '172.24.0.1/16', 'source': 'Guest Agent',
                               'interface': 'docker0', 'mac': '02:42:aa:bb:cc:dd'})
            db.execute("UPDATE machines SET discovered=?,manual=? WHERE id='qemu/100'",
                       (json.dumps(discovered), '["172.24.10.10/24"]'))
        vm = next(m for m in app.inventory()['machines'] if m['id'] == 'qemu/100')
        self.assertNotIn('172.24.0.1/16', [a['address'] for a in vm['discovered']])
        self.assertTrue(any(a['source'] == 'Guest Agent' for a in vm['discovered']))
        self.assertEqual(vm['manual'], ['172.24.10.10/24'])
        self.assertNotIn('172.24.0.0/16', [e['cidr'] for e in vm['network_entries']])

    def test_disappeared_machine_is_preserved(self):
        app.sync(self.client)
        self.client.vms = []
        app.sync(self.client)
        self.assertEqual(len(app.inventory()['machines']), 2)
        self.assertTrue(all(not m['active'] for m in app.inventory()['machines']))

    def test_failed_cluster_sync_keeps_inventory(self):
        app.sync(self.client)
        before = app.inventory()
        self.client.fail_cluster = True
        with self.assertRaises(ValueError):
            app.sync(self.client)
        self.assertEqual(before, app.inventory())
        self.assertFalse(app.SYNC_LOCK.locked())

    def test_empty_inventory_without_permissions_keeps_previous_data(self):
        app.sync(self.client)
        before = app.inventory()
        self.client.vms = []
        self.client.permissions = {}
        with self.assertRaisesRegex(ValueError, 'VM.Audit'):
            app.sync(self.client)
        self.assertEqual(before, app.inventory())
        self.assertFalse(app.SYNC_LOCK.locked())

    def test_empty_inventory_with_audit_reports_visibility_limit(self):
        self.client.vms = []
        result = app.sync(self.client)
        self.assertEqual(result['count'], 0)
        self.assertIn('aucune machine visible', result['message'])

    def test_failed_discovery_retains_stale_addresses(self):
        app.sync(self.client)
        self.client.fail_config = self.client.fail_agent = True
        app.sync(self.client)
        for vm in app.inventory()['machines']:
            self.assertTrue(vm['warning'])
            self.assertTrue(vm['discovered'])
            self.assertTrue(all(a['stale'] for a in vm['discovered']))

    def test_missing_agent_still_uses_config(self):
        self.client.fail_agent = True
        result = app.sync(self.client)
        self.assertEqual(result['warnings'], 1)
        vm = next(m for m in app.inventory()['machines'] if m['id'] == 'qemu/100')
        self.assertEqual(vm['discovered'][0]['address'], '10.10.0.2/24')

    def test_no_concurrent_sync(self):
        app.SYNC_LOCK.acquire()
        try:
            with self.assertRaisesRegex(ValueError, 'déjà'):
                app.sync(self.client)
        finally:
            app.SYNC_LOCK.release()

    def test_http_auth_sessions_and_roles(self):
        app.sync(self.client)
        app.THROTTLE.reset('127.0.0.1')
        app.ACCOUNTS.create_user({'username': 'admin', 'password': 'adminpass1234', 'role': 'admin'})
        app.ACCOUNTS.create_user({'username': 'viewer', 'password': 'viewerpass123', 'role': 'readonly'})
        server = app.ThreadingHTTPServer(('127.0.0.1', 0), app.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def request(path, body=None, headers=None):
            conn = HTTPConnection('127.0.0.1', server.server_port, timeout=5)
            conn.request('GET' if body is None else 'POST', path,
                         body=None if body is None else json.dumps(body),
                         headers={'Content-Type': 'application/json', **(headers or {})})
            response = conn.getresponse()
            result = response.status, response.read(), response.getheader('Set-Cookie')
            conn.close()
            return result

        def login(username, password):
            status, _, cookie = request('/api/login', {'username': username, 'password': password})
            self.assertEqual(status, 200)
            return cookie.split(';')[0]

        try:
            # Sans session : pages redirigées vers /login, API refusée (401).
            self.assertEqual(request('/')[0], 302)
            self.assertEqual(request('/login')[0], 200)
            self.assertEqual(request('/style.css')[0], 200)
            self.assertEqual(request('/api/inventory')[0], 401)
            self.assertEqual(request('/api/manual', {'id': 'qemu/100', 'addresses': [], 'notes': ''})[0], 401)
            self.assertEqual(request('/api/login', {'username': 'admin', 'password': 'faux'})[0], 401)

            admin = login('admin', 'adminpass1234')
            code, data, _ = request('/api/inventory', headers={'Cookie': admin})
            self.assertEqual(code, 200)
            self.assertEqual(len(json.loads(data)['machines']), 2)

            payload = {'id': 'qemu/100', 'addresses': ['192.168.1.22/24', '2001:0db8::1'], 'notes': 'Test'}
            self.assertEqual(request('/api/manual', payload, {'Cookie': admin})[0], 200)
            vm = next(m for m in app.inventory()['machines'] if m['id'] == 'qemu/100')
            self.assertEqual(vm['manual'], ['192.168.1.22/24', '2001:db8::1'])
            self.assertEqual(request('/api/manual', {**payload, 'addresses': ['not-an-ip']}, {'Cookie': admin})[0], 400)
            # CSRF : origine croisée refusée même avec une session valide.
            self.assertEqual(request('/api/manual', payload, {'Cookie': admin, 'Origin': 'https://other.example'})[0], 403)
            self.assertEqual(request('/api/users', headers={'Cookie': admin})[0], 200)

            # Compte en lecture seule : consultation permise, écriture et gestion refusées (403).
            viewer = login('viewer', 'viewerpass123')
            self.assertEqual(request('/api/inventory', headers={'Cookie': viewer})[0], 200)
            self.assertEqual(request('/api/manual', payload, {'Cookie': viewer})[0], 403)
            self.assertEqual(request('/api/users', headers={'Cookie': viewer})[0], 403)
            self.assertEqual(request('/api/users/create',
                                     {'username': 'x', 'password': 'xxxxxxxxxxxx', 'role': 'user'},
                                     {'Cookie': viewer})[0], 403)

            # Déconnexion : la session n'est plus valable.
            self.assertEqual(request('/api/logout', {}, {'Cookie': admin})[0], 200)
            self.assertEqual(request('/api/inventory', headers={'Cookie': admin})[0], 401)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == '__main__':
    unittest.main()
