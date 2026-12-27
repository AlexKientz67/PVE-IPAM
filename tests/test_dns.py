import copy
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs
import app
from technitium import DNSManager, Technitium, fqdn_for, normalized_settings, selected_ip


class FakeDNS:
    def __init__(self):
        self.data = []
        self.calls = []
        self.fail_after_write = False
        self.fail_read = False
        self.available_zones = ['home.arpa']

    def zones(self):
        return [z for z in self.available_zones if not z.endswith(('.in-addr.arpa', '.ip6.arpa'))]

    def all_zones(self):
        return [{'name': name, 'type': 'Primary', 'disabled': False} for name in self.available_zones]

    def records(self, zone, fqdn, read_only=False):
        if self.fail_read:
            raise ValueError('Lecture impossible')
        return copy.deepcopy([r for r in self.data if r['name'] == fqdn])

    def zone_records(self, zone):
        if self.fail_read:
            raise ValueError('Lecture impossible')
        return copy.deepcopy([r for r in self.data if r['name'] == zone or r['name'].endswith('.' + zone)])

    def call(self, endpoint, **params):
        self.calls.append((endpoint, params))
        if endpoint == 'zones/create':
            self.available_zones.append(params['zone'])
        elif endpoint.endswith('/add'):
            assert params['overwrite'] == 'false'
            key = 'ptrName' if params['type'] == 'PTR' else 'ipAddress'
            self.data.append({'name': params['domain'], 'type': params['type'], 'ttl': params['ttl'],
                              'comments': params['comments'], 'disabled': False,
                              'rData': {key: params[key]}})
        elif endpoint.endswith('/update'):
            key = 'ptrName' if params['type'] == 'PTR' else 'ipAddress'
            record = next(r for r in self.data if r['name'] == params['domain'] and r['type'] == params['type']
                          and r['rData'][key] == params[key])
            record.update(name=params.get('newDomain',params['domain']), ttl=params['ttl'], comments=params['comments'], disabled=False)
            record['rData'][key] = params['newPtrName' if key == 'ptrName' else 'newIpAddress']
        elif endpoint.endswith('/delete'):
            key = 'ptrName' if params['type'] == 'PTR' else 'ipAddress'
            self.data = [r for r in self.data if not (r['name'] == params['domain'] and r['type'] == params['type']
                                                    and r['rData'][key] == params[key])]
        else:
            raise AssertionError(endpoint)
        if self.fail_after_write:
            self.fail_after_write = False
            raise ValueError('Résultat incertain : délai dépassé')
        return {}


class DNSTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = patch.object(app, 'DB', Path(self.tmp.name) / 'ipam.sqlite3')
        self.db.start()
        self.env = patch.dict(os.environ, {'TECHNITIUM_URL': '', 'TECHNITIUM_TOKEN': ''})
        self.env.start()
        app.init_db()
        with app.connect() as db:
            db.execute('INSERT INTO machines (id,name,node,kind,status,manual) VALUES (?,?,?,?,?,?)',
                       ('qemu/100','web','pve','qemu','running',json.dumps(['10.0.0.5/24','10.20.0.5/24','2001:db8::5/64'])))
        self.client = FakeDNS()
        self.manager = DNSManager(app.connect, app.inventory, lambda settings: self.client)
        self.manager.save_settings({'url': 'https://dns.example.test:53443', 'token': 'secret-test-token', 'verify_tls': True})
        self.body = {'machine_id': 'qemu/100', 'zone':'home.arpa', 'name':'web', 'ip':'10.20.0.5', 'ttl':300}

    def tearDown(self):
        self.db.stop()
        self.env.stop()
        self.tmp.cleanup()

    def binding(self):
        return self.manager.state()['records'][0]

    def test_publish_device_without_machine_is_healthy(self):
        # IP « nue » non rattachée à une machine (équipement réseau découvert).
        result = self.manager.publish({'ip': '10.20.0.250', 'zone': 'home.arpa', 'name': 'switch', 'ttl': 300})
        self.assertTrue(result['ok'])
        state = self.manager.state()
        record = next(r for r in state['records'] if r['fqdn'] == 'switch.home.arpa')
        self.assertEqual(record['machine_id'], '')
        self.assertEqual(record['ip'], '10.20.0.250')
        # Sain malgré l'absence de machine (pas « sans machine associée »).
        self.assertEqual(state['health']['records'][record['id']]['forward'], 'ok')
        self.assertEqual(self.client.data[0]['rData']['ipAddress'], '10.20.0.250')

    def test_publish_device_rejects_unroutable_ip(self):
        with self.assertRaises(ValueError):
            self.manager.publish({'ip': '127.0.0.1', 'zone': 'home.arpa', 'name': 'lo', 'ttl': 300})

    def test_device_name_cannot_collide_with_machine_record(self):
        self.manager.publish(self.body)  # web.home.arpa → machine qemu/100
        with self.assertRaisesRegex(ValueError, 'autre machine'):
            self.manager.publish({'ip': '10.20.0.250', 'zone': 'home.arpa', 'name': 'web', 'ttl': 300})

    def test_device_record_supports_ptr(self):
        self.manager.publish({'ip': '10.20.0.250', 'zone': 'home.arpa', 'name': 'switch', 'ttl': 300})
        record = next(r for r in self.manager.state()['records'] if r['fqdn'] == 'switch.home.arpa')
        plan = self.manager.reverse_preview({'record_id': record['id']})
        out = self.manager.reverse({'record_id': record['id'], 'zone': plan['zone'], 'create_zone': True})
        self.assertTrue(out['ok'])
        ptr = next(r for r in self.manager.state()['records'] if r['type'] == 'PTR')
        self.assertEqual(ptr['target'], 'switch.home.arpa')
        self.assertEqual(ptr['machine_id'], '')

    def test_sync_imports_existing_records_and_matches_vm_without_writes(self):
        self.client.data = [
            {'name':'old.home.arpa','type':'A','ttl':600,'rData':{'ipAddress':'10.20.0.5'}},
            {'name':'alias.home.arpa','type':'CNAME','ttl':60,'rData':{'cname':'old.home.arpa'}},
            {'name':'txt.home.arpa','type':'TXT','ttl':60,'rData':{'text':'<script>test</script>'}},
            {'name':'v6.home.arpa','type':'AAAA','ttl':60,'rData':{'ipAddress':'2001:0db8::5'}}]
        self.assertEqual(self.manager.sync_records()['count'],4)
        state=self.manager.state()
        self.assertEqual(len(state['synced_records']),4)
        self.assertEqual(next(r for r in state['synced_records'] if r['type']=='A')['machine_ids'],['qemu/100'])
        self.assertEqual(next(r for r in state['synced_records'] if r['type']=='AAAA')['machine_ids'],['qemu/100'])
        self.assertEqual(self.client.calls,[])
        self.assertNotIn('secret-test-token',json.dumps(state))
        self.assertTrue(all('marker' not in r for r in state['synced_records']))

    def test_sync_reconciles_owned_records_and_removes_deleted_external_records(self):
        self.manager.publish(self.body)
        self.client.data.append({'name':'other.home.arpa','type':'A','ttl':60,'rData':{'ipAddress':'10.0.0.9'}})
        self.manager.sync_records()
        self.assertEqual(len(self.manager.state()['synced_records']),1)
        self.assertEqual(self.binding()['status'],'published')
        self.client.data=[]
        self.manager.sync_records()
        self.assertEqual(self.manager.state()['synced_records'],[])
        self.assertEqual(self.binding()['status'],'error')

    def test_sync_preserves_failed_zone_as_stale_and_isolates_servers(self):
        self.client.data=[{'name':'old.home.arpa','type':'A','ttl':60,'rData':{'ipAddress':'10.20.0.5'}}]
        self.manager.sync_records()
        self.client.fail_read=True
        result=self.manager.sync_records()
        self.assertTrue(result['warnings'])
        self.assertTrue(self.manager.state()['synced_records'][0]['stale'])
        with self.assertRaises(ValueError):
            self.manager.reverse_preview({'external_id':self.manager.state()['synced_records'][0]['id']})
        self.client.fail_read=False
        self.manager.save_settings({'url':'https://other.example.test','token':'different'})
        self.assertEqual(self.manager.state()['synced_records'],[])

    def test_external_reverse_preserves_original_and_deduplicates_managed_ptr(self):
        original={'name':'old.home.arpa','type':'A','ttl':600,'rData':{'ipAddress':'10.20.0.5'}}
        self.client.data=[copy.deepcopy(original)]
        self.manager.sync_records()
        external=self.manager.state()['synced_records'][0]
        plan=self.manager.reverse_preview({'external_id':external['id']})
        self.manager.reverse({'external_id':external['id'],'zone':plan['zone'],'create_zone':True})
        self.assertEqual(self.client.data[0],original)
        self.assertEqual(self.binding()['type'],'PTR')
        self.manager.sync_records()
        self.assertEqual(len(self.manager.state()['synced_records']),1)
        self.manager.delete({'record_id':self.binding()['id']})
        self.assertEqual(self.client.data,[original])

    def test_external_reverse_rechecks_live_forward(self):
        self.client.data=[{'name':'old.home.arpa','type':'A','ttl':60,'rData':{'ipAddress':'10.20.0.5'}}]
        self.manager.sync_records()
        ident=self.manager.state()['synced_records'][0]['id']
        self.client.data=[]
        with self.assertRaises(ValueError):
            self.manager.reverse_preview({'external_id':ident})
        self.assertEqual(self.client.calls,[])

    def test_edit_imported_record_preserves_comment_and_does_not_adopt(self):
        self.client.data=[{'name':'old.home.arpa','type':'A','ttl':300,'comments':'keep-me','rData':{'ipAddress':'10.20.0.5'}}]
        self.manager.sync_records()
        record=self.manager.state()['synced_records'][0]
        self.manager.update_external({'external_id':record['id'],'machine_id':'qemu/100','ip':'10.0.0.5','ttl':600})
        self.assertEqual(self.client.data[0]['comments'],'keep-me')
        self.assertEqual(self.client.data[0]['rData']['ipAddress'],'10.0.0.5')
        self.assertEqual(self.manager.state()['records'],[])
        self.assertEqual(self.manager.state()['synced_records'][0]['ttl'],600)

    def test_edit_imported_record_rejects_changed_or_multivalue_record(self):
        self.client.data=[{'name':'old.home.arpa','type':'A','ttl':300,'rData':{'ipAddress':'10.20.0.5'}}]
        self.manager.sync_records()
        record=self.manager.state()['synced_records'][0]
        request={'external_id':record['id'],'machine_id':'qemu/100','ip':'10.0.0.5','ttl':600}
        self.client.data[0]['ttl']=400
        with self.assertRaises(ValueError):
            self.manager.update_external(request)
        self.client.data[0]['ttl']=300
        self.client.data.append({'name':'old.home.arpa','type':'A','ttl':300,'rData':{'ipAddress':'10.0.0.9'}})
        with self.assertRaises(ValueError):
            self.manager.update_external(request)
        self.assertEqual(self.client.calls,[])

    def test_rename_managed_and_retry_after_timeout(self):
        self.manager.publish(self.body)
        ident=self.binding()['id']
        request={**self.body,'record_id':ident,'name':'renamed'}
        self.client.fail_after_write=True
        with self.assertRaises(ValueError):
            self.manager.publish(request)
        self.manager.publish(request)
        self.assertEqual(self.binding()['fqdn'],'renamed.home.arpa')
        self.assertEqual([r['name'] for r in self.client.data],['renamed.home.arpa'])

    def test_rename_external_and_conflict(self):
        self.client.data=[{'name':'old.home.arpa','type':'A','ttl':300,'rData':{'ipAddress':'10.20.0.5'}}]
        self.manager.sync_records()
        record=self.manager.state()['synced_records'][0]
        request={'external_id':record['id'],'machine_id':'qemu/100','ip':'10.0.0.5','ttl':600,'name':'new'}
        self.client.data.append({'name':'new.home.arpa','type':'CNAME','ttl':300,'rData':{'cname':'other.home.arpa'}})
        with self.assertRaises(ValueError):
            self.manager.update_external(request)
        self.client.data.pop()
        self.manager.update_external(request)
        self.assertEqual(self.client.data[0]['name'],'new.home.arpa')
        self.assertEqual(self.manager.state()['synced_records'][0]['fqdn'],'new.home.arpa')

    def test_health_unknown_then_missing_then_matching_ptr(self):
        self.manager.publish(self.body)
        ident=self.binding()['id']
        self.assertEqual(self.manager.state()['health']['records'][ident]['reverse'],'unknown')
        self.manager.sync_records()
        self.assertEqual(self.manager.state()['health']['records'][ident]['reverse'],'missing')
        self.manager.reverse({'record_id':ident,'zone':'0.20.10.in-addr.arpa','create_zone':True})
        self.assertEqual(self.manager.state()['health']['records'][ident]['reverse'],'ok')
        self.assertEqual(self.manager.state()['health']['machines']['qemu/100'],'ok')

    def test_health_mismatched_ptr_and_outdated_machine_ip(self):
        self.manager.publish(self.body)
        ident=self.binding()['id']
        self.client.available_zones.append('0.20.10.in-addr.arpa')
        self.client.data.append({'name':'5.0.20.10.in-addr.arpa','type':'PTR','ttl':300,'rData':{'ptrName':'other.home.arpa'}})
        self.manager.sync_records()
        health=self.manager.state()['health']['records'][ident]
        self.assertEqual(health['reverse'],'mismatch')
        self.assertEqual(health['ptr_targets'],['other.home.arpa'])
        with app.connect() as db:
            db.execute("UPDATE machines SET manual='[]'")
        self.assertEqual(self.manager.state()['health']['records'][ident]['forward'],'ip_mismatch')

    def test_health_partial_sync_does_not_claim_missing_ptr(self):
        self.manager.publish(self.body)
        self.manager.sync_records()
        self.client.fail_read=True
        self.manager.sync_records()
        self.assertEqual(self.manager.state()['health']['records'][self.binding()['id']]['reverse'],'unknown')

    def test_selected_address_is_published_and_persisted(self):
        self.manager.publish(self.body)
        self.assertEqual(self.client.data[0]['rData']['ipAddress'], '10.20.0.5')
        self.assertEqual(self.client.data[0]['name'], 'web.home.arpa')
        self.assertEqual(self.client.data[0]['type'], 'A')
        self.assertEqual(self.binding()['status'], 'published')
        self.assertEqual(self.binding()['machine_id'], 'qemu/100')
        params = self.client.calls[0][1]
        self.assertEqual((params['ptr'],params['overwrite'],params['updateSvcbHints']),('false','false','false'))

    def test_ipv6_generates_aaaa_and_coexists_with_a(self):
        self.manager.publish(self.body)
        self.manager.publish({**self.body,'ip':'2001:0db8::5'})
        self.assertEqual({r['type'] for r in self.client.data}, {'A','AAAA'})
        self.assertEqual(len(self.manager.state()['records']),2)

    def test_idempotent_publish_and_retry_after_uncertain_write(self):
        self.client.fail_after_write = True
        with self.assertRaisesRegex(ValueError,'incertain'):
            self.manager.publish(self.body)
        self.assertEqual(self.binding()['status'],'error')
        self.manager.publish(self.body)
        self.manager.publish(self.body)
        self.assertEqual(len(self.client.data),1)
        self.assertEqual(len(self.client.calls),1)
        self.assertEqual(self.binding()['status'],'published')

    def test_update_changes_only_managed_ip_and_ttl(self):
        self.manager.publish(self.body)
        ident = self.binding()['id']
        self.manager.publish({**self.body,'record_id':ident,'ip':'10.0.0.5','ttl':600})
        self.assertEqual(self.binding()['ip'],'10.0.0.5')
        self.assertEqual(self.client.data[0]['ttl'],600)
        self.assertEqual(self.client.calls[-1][0],'zones/records/update')
        self.assertEqual(len(self.client.data),1)

    def test_cname_or_foreign_record_is_never_overwritten(self):
        for kind in ('CNAME','A'):
            with self.subTest(kind=kind):
                self.client.data = [{'name':'web.home.arpa','type':kind,'ttl':300,'rData':{'ipAddress':'10.0.0.9'},'comments':'external'}]
                before = copy.deepcopy(self.client.data)
                with self.assertRaises(ValueError):
                    self.manager.publish(self.body)
                self.assertEqual(self.client.data,before)
                self.assertEqual(self.client.calls,[])

    def test_delete_is_owned_record_only(self):
        self.manager.publish(self.body)
        foreign = {'name':'web.home.arpa','type':'AAAA','rData':{'ipAddress':'2001:db8::8'},'comments':'external'}
        self.client.data.append(copy.deepcopy(foreign))
        self.manager.delete({'record_id':self.binding()['id']})
        self.assertEqual(self.client.data,[foreign])
        self.assertEqual(self.manager.state()['records'],[])

    def test_delete_after_timeout_can_be_retried(self):
        self.manager.publish(self.body)
        ident = self.binding()['id']
        self.client.fail_after_write = True
        with self.assertRaises(ValueError):
            self.manager.delete({'record_id':ident})
        self.assertEqual(self.client.data,[])
        self.manager.delete({'record_id':ident})
        self.assertEqual(self.manager.state()['records'],[])

    def test_removed_ownership_is_not_deleted(self):
        self.manager.publish(self.body)
        self.client.data[0]['comments'] = 'edited-outside-ipam'
        self.manager.delete({'record_id':self.binding()['id']})
        self.assertEqual(len(self.client.data),1)
        self.assertEqual(len(self.client.calls),1)

    def test_invalid_ip_absent_machine_unknown_zone_and_ttl(self):
        for update in ({'ip':'192.168.9.9'}, {'ip':'10.0.0.5/24'}, {'zone':'other.test'}, {'ttl':True},
                       {'ttl':0}, {'ttl':86401}, {'machine_id':'qemu/999'}, {'name':'<script>'}):
            with self.subTest(update=update):
                with self.assertRaises(ValueError):
                    self.manager.publish({**self.body,**update})
        with app.connect() as db:
            db.execute('UPDATE machines SET active=0')
        with self.assertRaises(ValueError):
            self.manager.publish(self.body)
        self.assertEqual(self.client.calls,[])

    def test_stale_ip_is_not_a_candidate(self):
        machine={'active':1,'manual':[], 'discovered':[{'address':'10.20.0.5/24','stale':True}]}
        with self.assertRaises(ValueError):
            selected_ip(machine,'10.20.0.5')

    def test_settings_never_expose_secret_and_blank_preserves_it(self):
        public=json.dumps(self.manager.state())
        self.assertNotIn('secret-test-token',public)
        self.assertNotIn('marker',public)
        self.manager.save_settings({'url':'https://dns.example.test:53443','token':'','verify_tls':True})
        self.assertEqual(self.manager.settings()['token'],'secret-test-token')
        with self.assertRaises(ValueError):
            self.manager.save_settings({'url':'https://another.test','token':'','verify_tls':True})
        self.assertEqual(self.manager.settings()['url'],'https://dns.example.test:53443')

    def test_server_change_does_not_modify_old_records(self):
        self.manager.publish(self.body)
        ident=self.binding()['id']
        self.manager.save_settings({'url':'https://another.test','token':'different-token','verify_tls':True})
        self.assertFalse(self.binding()['current_server'])
        with self.assertRaises(ValueError):
            self.manager.delete({'record_id':ident})
        with self.assertRaises(ValueError):
            self.manager.publish({**self.body,'record_id':ident})
        self.assertEqual(len(self.client.calls),1)

    def test_other_machine_cannot_claim_binding(self):
        self.manager.publish(self.body)
        with app.connect() as db:
            db.execute('INSERT INTO machines (id,name,node,kind,status,manual) VALUES (?,?,?,?,?,?)',
                       ('qemu/200','other','pve','qemu','running','["10.20.0.5/24"]'))
        with self.assertRaises(ValueError):
            self.manager.publish({**self.body,'machine_id':'qemu/200'})
        self.assertEqual(len(self.client.calls),1)

    def test_domain_normalization_and_boundaries(self):
        self.assertEqual(fqdn_for('HOME.ARPA','Web'),'web.home.arpa')
        self.assertEqual(fqdn_for('home.arpa','web.home.arpa.'),'web.home.arpa')
        self.assertEqual(fqdn_for('home.arpa','@'),'home.arpa')
        self.assertEqual(fqdn_for('home.arpa','café'),'xn--caf-dma.home.arpa')
        with self.assertRaises(ValueError):
            fqdn_for('home.arpa','evil.test.')
        for url in ('file:///etc/passwd','https://user:pass@dns.test','https://dns.test/api','https://dns.test?x=1'):
            with self.assertRaises(ValueError):
                normalized_settings({'url':url,'token':'test','verify_tls':True})

    def test_reverse_existing_zone_adds_ptr_without_changing_forward(self):
        self.manager.publish(self.body)
        forward = copy.deepcopy(self.client.data[0])
        ident = self.binding()['id']
        self.client.available_zones += ['10.in-addr.arpa', '0.20.10.in-addr.arpa']
        plan = self.manager.reverse_preview({'record_id':ident})
        self.assertEqual(plan['zone'], '0.20.10.in-addr.arpa')
        self.assertEqual(plan['owner'], '5.0.20.10.in-addr.arpa')
        self.assertTrue(plan['zone_exists'])
        self.manager.reverse({'record_id':ident,'zone':plan['zone']})
        self.assertEqual(self.client.data[0],forward)
        ptr = next(r for r in self.client.data if r['type']=='PTR')
        self.assertEqual(ptr['rData']['ptrName'],'web.home.arpa')
        self.assertEqual(ptr['name'],plan['owner'])
        self.manager.reverse({'record_id':ident,'zone':plan['zone']})
        self.assertEqual(len(self.client.calls),2)

    def test_reverse_zone_creation_requires_explicit_choice(self):
        self.manager.publish(self.body)
        ident=self.binding()['id']
        plan=self.manager.reverse_preview({'record_id':ident})
        self.assertFalse(plan['zone_exists'])
        self.assertEqual(plan['zone'],'0.20.10.in-addr.arpa')
        with self.assertRaisesRegex(ValueError,'Autorisez'):
            self.manager.reverse({'record_id':ident,'zone':plan['zone']})
        self.assertEqual(len(self.client.calls),1)
        self.manager.reverse({'record_id':ident,'zone':plan['zone'],'create_zone':True})
        self.assertEqual(self.client.calls[1][0],'zones/create')
        self.assertEqual(self.client.calls[2][1]['type'],'PTR')

    def test_ipv6_ptr_uses_full_reverse_pointer(self):
        import ipaddress
        self.manager.publish({**self.body,'ip':'2001:db8::5'})
        ident=self.binding()['id']
        plan=self.manager.reverse_preview({'record_id':ident})
        self.assertTrue(plan['zone'].endswith('.ip6.arpa'))
        self.assertEqual(plan['proposal'],'/64')
        self.manager.reverse({'record_id':ident,'zone':plan['zone'],'create_zone':True})
        ptr=next(r for r in self.client.data if r['type']=='PTR')
        self.assertEqual(ptr['name'],ipaddress.ip_address('2001:db8::5').reverse_pointer)

    def test_reverse_conflict_does_not_replace_foreign_ptr(self):
        self.manager.publish(self.body)
        ident=self.binding()['id']
        self.client.available_zones.append('0.20.10.in-addr.arpa')
        foreign={'name':'5.0.20.10.in-addr.arpa','type':'PTR','rData':{'ptrName':'other.home.arpa'},'comments':'external'}
        self.client.data.append(copy.deepcopy(foreign))
        with self.assertRaisesRegex(ValueError,'n’appartient pas'):
            self.manager.reverse({'record_id':ident,'zone':'0.20.10.in-addr.arpa'})
        self.assertIn(foreign,self.client.data)
        self.assertEqual(len(self.client.calls),1)

    def test_reverse_retry_after_uncertain_zone_creation(self):
        self.manager.publish(self.body)
        ident=self.binding()['id']
        self.client.fail_after_write=True
        request={'record_id':ident,'zone':'0.20.10.in-addr.arpa','create_zone':True}
        with self.assertRaises(ValueError):
            self.manager.reverse(request)
        self.manager.reverse(request)
        self.assertEqual(self.client.available_zones.count(request['zone']),1)
        self.assertEqual(sum(r['type']=='PTR' for r in self.client.data),1)

    def test_reverse_delete_preserves_forward_and_zone(self):
        self.manager.publish(self.body)
        ident=self.binding()['id']
        zone='0.20.10.in-addr.arpa'
        self.manager.reverse({'record_id':ident,'zone':zone,'create_zone':True})
        reverse=next(r for r in self.manager.state()['records'] if r['type']=='PTR')
        self.manager.delete({'record_id':reverse['id']})
        self.assertEqual(len(self.client.data),1)
        self.assertEqual(self.client.data[0]['type'],'A')
        self.assertIn(zone,self.client.available_zones)
        self.assertEqual(self.client.calls[-1][1]['ptrName'],'web.home.arpa')

    def test_reverse_refuses_changed_forward_wrong_zone_and_readonly_zone(self):
        self.manager.publish(self.body)
        ident=self.binding()['id']
        with self.assertRaises(ValueError):
            self.manager.reverse({'record_id':ident,'zone':'8.8.8.in-addr.arpa','create_zone':True})
        with patch.object(self.client,'all_zones',return_value=[{'name':'10.in-addr.arpa','type':'Secondary'}]):
            with self.assertRaises(ValueError):
                self.manager.reverse_preview({'record_id':ident})
        self.client.data[0]['rData']['ipAddress']='10.0.0.99'
        with self.assertRaisesRegex(ValueError,'a changé'):
            self.manager.reverse_preview({'record_id':ident})
        self.assertEqual(len(self.client.calls),1)


class TransportTests(unittest.TestCase):
    def test_http_form_auth_zones_record_shape_and_secret_redaction(self):
        seen=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def do_POST(self):
                form=parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
                seen.append((self.path,form,self.headers.get('Authorization')))
                if self.path == '/api/zones/list':
                    result={'status':'ok','response':{'zones':[
                        {'name':'home.arpa','type':'Primary'}, {'name':'disabled.test','type':'Primary','disabled':True},
                        {'name':'secondary.test','type':'Secondary'}, {'name':'0.10.in-addr.arpa','type':'Primary'}]}}
                elif self.path == '/api/zones/records/get':
                    result={'status':'ok','response':{'zone':{'name':'home.arpa','type':'Primary','disabled':False},
                        'records':[{'name':'web.home.arpa','type':'A','ttl':300,'comments':'pve-ipam:test',
                                    'rData':{'ipAddress':'10.0.0.5'}}]}}
                elif self.path == '/api/invalid':
                    result={'status':'invalid-token'}
                else:
                    result={'status':'error','errorMessage':'secret-transport','stackTrace':'sensitive details'}
                body=json.dumps(result).encode()
                self.send_response(200)
                self.send_header('Content-Length',str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            client=Technitium({'url':f'http://127.0.0.1:{server.server_port}','token':'secret-transport','verify_tls':True})
            self.assertEqual(client.zones(),['home.arpa'])
            records=client.records('home.arpa','web.home.arpa')
            self.assertEqual(records[0]['comments'],'pve-ipam:test')
            with self.assertRaisesRegex(ValueError,'invalide ou expiré'):
                client.call('invalid')
            with self.assertRaises(ValueError) as error:
                client.call('error')
            self.assertNotIn('secret-transport',str(error.exception))
            self.assertNotIn('sensitive',str(error.exception))
            self.assertTrue(all('?' not in path for path,_,_ in seen))
            self.assertTrue(all(form['token']==['secret-transport'] and auth=='Bearer secret-transport' for _,form,auth in seen))
            self.assertEqual(seen[1][1]['listZone'],['false'])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
