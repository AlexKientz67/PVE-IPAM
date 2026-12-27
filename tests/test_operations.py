import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
import app
from address_pool import AddressPool
from sync_jobs import SyncJobs


class OperationsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = patch.object(app, 'DB', Path(self.tmp.name)/'test.sqlite3')
        self.db.start(); app.init_db()
        self.scope = {'cidr':'10.0.0.0/24','node':'pve','bridge':'vmbr0','vlan':20,'mode':'access'}
        self.machines = [{'id':'qemu/1','name':'web','active':True,'node':'pve','network_entries':[
            {**self.scope,'address':'10.0.0.10','source':'Configuration'}]}]
        self.dns = {'records':[], 'synced_records':[]}
        self.pool = AddressPool(app.connect, lambda:{'machines':self.machines}, lambda:self.dns)

    def tearDown(self):
        self.db.stop(); self.tmp.cleanup()

    def test_pool_pagination_counts_and_reserved_overlap(self):
        page = self.pool.view({'scope':self.scope})
        self.assertEqual(len(page['rows']),64)
        self.assertEqual(page['next'],'10.0.0.64')
        self.assertEqual(page['counts']['unrecorded'],'253')
        self.assertEqual(page['rows'][0]['status'],'infrastructure')
        self.pool.reserve({'scope':self.scope,'ip':'10.0.0.20','label':'future VM'})
        self.assertEqual(self.pool.view({'scope':self.scope,'filter':'reserved'})['rows'][0]['reservation']['label'],'future VM')
        self.machines[0]['network_entries'].append({**self.scope,'address':'10.0.0.20'})
        self.assertTrue(self.pool.view({'scope':self.scope,'filter':'reserved'})['rows'][0]['conflict'])
        self.pool.release({'scope':self.scope,'ip':'10.0.0.20'})
        self.assertEqual(self.pool.view({'scope':self.scope,'filter':'reserved'})['rows'],[])

    def test_reserve_discovered_names_ip_at_cidr_scope(self):
        out = self.pool.reserve_discovered({'cidr': '10.0.0.0/24', 'ip': '10.0.0.50', 'label': 'switch cœur'})
        self.assertTrue(out['ok'])
        cidr_scope = {'cidr': '10.0.0.0/24', 'bridge': '', 'vlan': None, 'mode': 'unknown'}
        rows = self.pool.view({'scope': cidr_scope, 'filter': 'reserved'})['rows']
        self.assertEqual(rows[0]['reservation']['label'], 'switch cœur')
        with self.assertRaises(ValueError):
            self.pool.reserve_discovered({'cidr': '10.0.0.0/24', 'ip': '192.168.1.1', 'label': 'hors sujet'})
        with self.assertRaises(ValueError):
            self.pool.reserve_discovered({'cidr': '10.0.0.0/24', 'ip': '10.0.0.51', 'label': ''})

    def test_known_dns_is_unscoped_hint_and_cannot_be_reserved(self):
        self.dns['synced_records']=[{'type':'A','ip':'10.0.0.1','fqdn':'router.home.arpa'}]
        page=self.pool.view({'scope':self.scope,'filter':'known'})
        self.assertEqual(len(page['rows']),2)
        self.assertEqual(page['rows'][0]['dns'],['router.home.arpa'])
        self.assertEqual(page['rows'][0]['machines'],[])
        with self.assertRaises(ValueError):
            self.pool.reserve({'scope':self.scope,'ip':'10.0.0.1','label':'no'})

    def test_reservations_are_separated_by_vlan_and_survive_discovery(self):
        other={**self.scope,'vlan':30}
        self.machines[0]['network_entries'].append({**other,'address':'10.0.0.11'})
        self.pool.reserve({'scope':self.scope,'ip':'10.0.0.20','label':'vlan20'})
        self.assertEqual(self.pool.view({'scope':other,'filter':'reserved'})['rows'],[])
        self.machines=[]
        self.assertEqual(self.pool.view({'scope':self.scope,'filter':'reserved'})['rows'][0]['ip'],'10.0.0.20')

    def test_validation_and_unrecorded_excludes_special_addresses(self):
        for ip in ['10.0.0.0','10.0.0.255','10.1.0.5','10.0.0.10']:
            with self.assertRaises(ValueError):
                self.pool.reserve({'scope':self.scope,'ip':ip,'label':'test'})
        with self.assertRaises(ValueError):
            self.pool.view({'scope':self.scope,'start':'10.1.0.0'})
        rows=self.pool.view({'scope':self.scope,'filter':'unrecorded'})['rows']
        self.assertEqual(rows[0]['ip'],'10.0.0.1')
        self.assertNotIn('10.0.0.10',[r['ip'] for r in rows])

    def test_large_ipv6_prefix_uses_bounded_page_and_exact_counts(self):
        scope={**self.scope,'cidr':'2001:db8::/64'}
        self.machines[0]['network_entries']=[{**scope,'address':'2001:db8::1'}]
        data=self.pool.view({'scope':scope,'filter':'unrecorded'})
        self.assertEqual(len(data['rows']),64)
        self.assertEqual(data['rows'][0]['ip'],'2001:db8::2')
        self.assertEqual(data['counts']['total'],str(2**64))
        self.assertEqual(data['counts']['unrecorded'],str(2**64-2))
        last=self.pool.view({'scope':scope,'start':'2001:db8::ffff:ffff:ffff:ffff'})
        self.assertIsNone(last['next'])

    def test_point_to_point_and_host_prefixes(self):
        for cidr,address,total in [('10.0.0.0/31','10.0.0.0',2),('10.0.0.1/32','10.0.0.1',1),('2001:db8::/127','2001:db8::',2)]:
            scope={**self.scope,'cidr':cidr}
            self.machines[0]['network_entries']=[{**scope,'address':address}]
            rows=self.pool.view({'scope':scope})['rows']
            self.assertEqual(len(rows),total)
            self.assertFalse(any(row['special'] for row in rows))

    def test_schedule_validation_persistence_and_partial_failure(self):
        result={'count':2,'warnings':0}
        jobs=SyncJobs(app.connect,{'proxmox':lambda:result,'dns':lambda:result})
        self.assertEqual(jobs.state()['jobs']['proxmox']['interval_minutes'],0)
        for value in [-1,10081,True,1.5]:
            with self.assertRaises(ValueError):jobs.configure({'proxmox':value,'dns':0})
        jobs.configure({'proxmox':5,'dns':10})
        jobs.run('proxmox')
        first=jobs.state()['jobs']['proxmox']['last_success']
        result['warnings']=1
        jobs.run('proxmox')
        state=jobs.state()['jobs']['proxmox']
        self.assertEqual(state['last_success'],first)
        self.assertTrue(state['warnings'])
        self.assertTrue(state['next_run'])
        self.assertEqual(SyncJobs(app.connect, jobs.callbacks).state()['jobs']['dns']['interval_minutes'],10)
        jobs.callbacks['proxmox']=lambda:(_ for _ in ()).throw(ValueError('service inaccessible'))
        with self.assertRaises(ValueError):jobs.run('proxmox')
        state=jobs.state()['jobs']['proxmox']
        self.assertEqual(state['error'],'service inaccessible')
        self.assertEqual(state['last_success'],first)
        self.assertFalse(state['running'])

    def test_schedule_due_and_overlap(self):
        entered,release,finished=threading.Event(),threading.Event(),threading.Event()
        calls=[]
        def callback():
            calls.append(1);entered.set();release.wait(3);return {'count':1}
        jobs=SyncJobs(app.connect,{'proxmox':callback,'dns':lambda:{'count':0}})
        jobs.configure({'proxmox':1,'dns':0})
        jobs.run_due();self.assertTrue(entered.wait(2))
        with self.assertRaises(ValueError):jobs.run('proxmox')
        jobs.run_due();self.assertEqual(len(calls),1)
        release.set()
        # Acquire/release waits for run's finally and ensures SQLite is closed before teardown.
        self.assertTrue(jobs.locks['proxmox'].acquire(timeout=3));jobs.locks['proxmox'].release()
        jobs.run_due();self.assertEqual(len(calls),1)
