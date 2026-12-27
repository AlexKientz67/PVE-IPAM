"""Publication explicite de noms de machines dans Technitium DNS."""
import ipaddress
import json
import os
import re
import ssl
import threading
import uuid
import secretbox
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

DNS_LOCK = threading.RLock()


def now():
    return datetime.now(timezone.utc).isoformat()


def hostname(value):
    if not isinstance(value, str):
        raise ValueError('Nom DNS invalide.')
    try:
        name = value.strip().rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError:
        raise ValueError('Nom DNS invalide.') from None
    if not name or len(name) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                         for label in name.split('.')):
        raise ValueError('Nom DNS invalide : utilisez des lettres, chiffres et tirets, sans espace.')
    return name


def fqdn_for(zone, name):
    zone = hostname(zone)
    if name in ('', '@'):
        return zone
    label = hostname(name)
    if label == zone or label.endswith('.' + zone):
        return label
    if isinstance(name, str) and name.endswith('.'):
        raise ValueError('Le nom complet doit appartenir à la zone choisie.')
    return hostname(label + '.' + zone)


def normalized_settings(value):
    url, token = value.get('url', ''), value.get('token', '')
    verify = value.get('verify_tls', True)
    if not isinstance(url, str) or not isinstance(token, str) or type(verify) is not bool:
        raise ValueError('Paramètres Technitium invalides.')
    url = url.strip().rstrip('/')
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        raise ValueError('Port Technitium invalide.') from None
    if (parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment or parts.path or any(c.isspace() for c in url)):
        raise ValueError('Adresse attendue : http://dns.local:5380 ou https://dns.local:53443, sans chemin.')
    token = token.strip()
    if not token or len(token) > 4096 or any(ord(c) < 33 or ord(c) > 126 for c in token):
        raise ValueError('Renseignez un jeton API Technitium valide.')
    host = parts.hostname.lower()
    netloc = '[' + host + ']' if ':' in host else host
    if port and port != (443 if parts.scheme == 'https' else 80):
        netloc += ':' + str(port)
    return {'url': parts.scheme + '://' + netloc, 'token': token, 'verify_tls': verify}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Technitium:
    def __init__(self, settings):
        self.settings = normalized_settings(settings)
        try:
            context = ssl.create_default_context(cafile=os.getenv('TECHNITIUM_CA_FILE') or None)
        except (OSError, ssl.SSLError):
            raise ValueError('Impossible de charger le certificat CA Technitium. Vérifiez TECHNITIUM_CA_FILE.') from None
        if not self.settings['verify_tls']:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=context))

    def call(self, endpoint, **params):
        # Form token works with older versions too; it never appears in URLs or browser responses.
        form = urlencode({'token': self.settings['token'], **params}).encode()
        req = Request(self.settings['url'] + '/api/' + endpoint, data=form, headers={
            'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json',
            'Authorization': 'Bearer ' + self.settings['token']})
        try:
            with self.opener.open(req, timeout=12) as response:
                result = json.load(response)
        except HTTPError as exc:
            raise ValueError(f'Technitium : HTTP {exc.code}. Vérifiez l’adresse et les permissions du jeton.') from None
        except (URLError, TimeoutError, OSError):
            raise ValueError('Technitium inaccessible : vérifiez adresse, réseau et certificat TLS. Le résultat d’une écriture peut être incertain ; réessayez pour le vérifier.') from None
        except (ValueError, UnicodeError):
            raise ValueError('Réponse Technitium invalide. Vérifiez l’adresse de sa console web.') from None
        if not isinstance(result, dict):
            raise ValueError('Réponse Technitium invalide.')
        if result.get('status') == 'invalid-token':
            raise ValueError('Jeton Technitium invalide ou expiré.')
        if result.get('status') != 'ok':
            # Never forward upstream stack traces or messages which may contain a secret.
            raise ValueError('Technitium a refusé cette opération. Vérifiez les permissions sur la zone et les enregistrements existants.')
        response = result.get('response', {})
        if not isinstance(response, dict):
            raise ValueError('Réponse Technitium invalide.')
        return response

    def all_zones(self):
        data = self.call('zones/list')  # No pagination parameter: request all visible zones.
        zones = data.get('zones')
        if not isinstance(zones, list):
            raise ValueError('Liste des zones Technitium invalide.')
        return zones

    def zones(self):
        zones = self.all_zones()
        return sorted({hostname(z['name']) for z in zones if z.get('name') and z.get('type') == 'Primary'
                       and not z.get('disabled') and not z.get('internal')
                       and not z['name'].lower().rstrip('.').endswith(('.in-addr.arpa', '.ip6.arpa'))})

    def zone_records(self, zone):
        data = self.call('zones/records/get', zone=zone, domain=zone, listZone='true')
        if hostname(data.get('zone', {}).get('name', '')) != zone or not isinstance(data.get('records'), list):
            raise ValueError('Réponse de zone Technitium invalide.')
        return data['records']

    def records(self, zone, fqdn, read_only=False):
        data = self.call('zones/records/get', zone=zone, domain=fqdn, listZone='false')
        zone_data = data.get('zone', {})
        if (hostname(zone_data.get('name', '')) != zone or (not read_only and zone_data.get('type') != 'Primary')
                or zone_data.get('disabled') or zone_data.get('internal')):
            raise ValueError('La zone DNS est absente, désactivée ou non modifiable.')
        records = data.get('records')
        if not isinstance(records, list):
            raise ValueError('Liste des enregistrements Technitium invalide.')
        return [r for r in records if str(r.get('name', '')).lower().rstrip('.') == fqdn]


def selected_ip(machine, value):
    if not isinstance(value, str):
        raise ValueError('Choisissez une IP de la machine.')
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError('Adresse IP DNS invalide.') from None
    known = [a['address'] for a in machine['discovered'] if not a.get('stale')] + machine['manual']
    if not machine['active'] or str(ip) not in {str(ipaddress.ip_interface(a).ip) for a in known}:
        raise ValueError('Cette IP n’est plus disponible sur cette machine. Rechargez son inventaire.')
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or getattr(ip, 'scope_id', None):
        raise ValueError('Cette adresse ne peut pas être publiée pour une machine.')
    return str(ip), 'A' if ip.version == 4 else 'AAAA'


def device_ip(value):
    """Valide une IP « nue » (hôte réseau sans machine Proxmox) pour publication DNS."""
    try:
        ip = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        raise ValueError('Adresse IP DNS invalide.') from None
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or getattr(ip, 'scope_id', None):
        raise ValueError('Cette adresse ne peut pas être publiée.')
    return str(ip), 'A' if ip.version == 4 else 'AAAA'


def record_ip(record):
    try:
        return str(ipaddress.ip_address(record.get('rData', {}).get('ipAddress', '')))
    except ValueError:
        return ''


def imported_record(server, zone, record):
    name = str(record.get('name', '')).lower().rstrip('.')
    kind = str(record.get('type', ''))
    data = record.get('rData', {})
    ip = record_ip(record) if kind in ('A', 'AAAA') else ''
    target = str(data.get('ptrName' if kind == 'PTR' else 'cname', '')).lower().rstrip('.') if kind in ('PTR', 'CNAME') else ''
    value = ip or target or str(data.get('text') or data.get('nameServer') or json.dumps(data, ensure_ascii=False))
    ident = str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps([server, zone['name'], name, kind, data], sort_keys=True)))
    return {'id': ident, 'server': server, 'zone': zone['name'], 'fqdn': name, 'type': kind,
            'ip': ip, 'target': target, 'value': value[:1000], 'ttl': record.get('ttl', 300),
            'disabled': bool(record.get('disabled') or zone.get('disabled')), 'stale': False,
            'marker': record.get('comments', '')}


def dns_health(records, imported, machines, snapshot):
    """Compare saved DNS observations with current inventory; never perform DNS writes."""
    current = [r for r in records if r['current_server']]
    all_records = current + imported
    result, summaries = {}, {}
    machine_ips = {m['id']: {str(ipaddress.ip_interface(a).ip) for a in m['manual'] +
                    [a['address'] for a in m['discovered'] if not a.get('stale')]} for m in machines if m['active']}
    for record in all_records:
        if record['type'] not in ('A', 'AAAA'):
            continue
        ids = record.get('machine_ids', [record.get('machine_id')])
        ids = [ident for ident in ids if ident in machine_ips]
        uncertain = record.get('stale') or record.get('status', 'published') != 'published'
        # Enregistrement « équipement » : publié par l'IPAM pour une IP sans machine
        # Proxmox (nommé depuis la découverte). Sain par nature, pas « sans machine ».
        is_device = 'machine_ids' not in record and record.get('machine_id') == ''
        forward = ('unknown' if uncertain else 'disabled' if record.get('disabled') else
                   'ok' if is_device else
                   'unlinked' if not ids else 'ip_mismatch' if any(record['ip'] not in machine_ips[i] for i in ids)
                   else 'shared_ip' if len(ids) > 1 else 'ok')
        try:
            owner = ipaddress.ip_address(record['ip']).reverse_pointer
        except ValueError:
            owner = ''
        ptrs = [r for r in all_records if r['type'] == 'PTR' and r['fqdn'] == owner]
        targets = sorted({r.get('target', '') for r in ptrs})
        if not owner or any(r.get('stale') or r.get('status', 'published') != 'published' for r in ptrs):
            reverse = 'unknown'
        elif ptrs:
            reverse = ('disabled' if all(r.get('disabled') for r in ptrs) else
                       'ok' if len(ptrs) == 1 and not ptrs[0].get('disabled') and targets == [record['fqdn']]
                       else 'mismatch')
        else:
            reverse = 'missing' if snapshot.get('updated_at') and not snapshot.get('warnings') else 'unknown'
        result[record['id']] = {'forward': forward, 'reverse': reverse, 'ptr_targets': targets,
                                'machine_ids': ids}
        for ident in ids:
            summaries.setdefault(ident, []).append(result[record['id']])
    return {'records': result, 'machines': {ident: (
        'attention' if any(r['forward'] in ('disabled','ip_mismatch','shared_ip') or r['reverse'] in ('missing','mismatch','disabled') for r in items)
        else 'unknown' if any(r['forward'] != 'ok' or r['reverse'] != 'ok' for r in items) else 'ok'
    ) for ident, items in summaries.items()}, 'checked_at': snapshot.get('updated_at')}


class DNSManager:
    def __init__(self, connect, inventory, client_factory=Technitium):
        self.connect, self.inventory, self.client_factory = connect, inventory, client_factory

    def settings(self):
        with self.connect() as db:
            row = db.execute("SELECT value FROM metadata WHERE key='technitium_settings'").fetchone()
        settings = json.loads(row['value']) if row else {
            'url': os.getenv('TECHNITIUM_URL', ''), 'token': os.getenv('TECHNITIUM_TOKEN', ''),
            'verify_tls': os.getenv('TECHNITIUM_VERIFY_TLS', 'true').lower() != 'false'}
        try:
            settings['token'] = secretbox.unseal(settings.get('token', ''))
        except ValueError:
            settings['token'] = ''  # secret illisible : on force une ressaisie plutôt que de planter.
        if settings['url'] and settings['token']:
            try:
                return normalized_settings(settings)
            except ValueError:
                pass  # Keep the settings form usable to repair an invalid environment setting.
        return settings

    def state(self):
        settings = self.settings()
        with self.connect() as db:
            records = [dict(row) for row in db.execute('SELECT * FROM dns_records ORDER BY fqdn,type')]
        snapshot = self._snapshot(settings['url'])
        machines = self.inventory()['machines']
        owners = {}
        for machine in machines:
            if not machine['active']:
                continue
            addresses = machine['manual'] + [a['address'] for a in machine['discovered'] if not a.get('stale')]
            for address in addresses:
                owners.setdefault(str(ipaddress.ip_interface(address).ip), set()).add(machine['id'])
        imported = []
        for record in snapshot.get('records', []):
            if any(r['marker'] == record.get('marker') and r['server'] == record['server'] and
                   r['zone'] == record['zone'] and r['fqdn'] == record['fqdn'] and r['type'] == record['type'] and
                   (r['target'] == record['target'] if r['type'] == 'PTR' else r['ip'] == record['ip'])
                   for r in records):
                continue
            public = dict(record)
            public.pop('marker', None)
            public['machine_ids'] = sorted(owners.get(public['ip'], []))
            imported.append(public)
        for record in records:
            record.pop('marker', None)
            record['current_server'] = record['server'] == settings['url']
        return {'configured': bool(settings['url'] and settings['token']),
                'url': settings['url'], 'verify_tls': settings['verify_tls'],
                'has_token': bool(settings['token']), 'records': records, 'synced_records': imported,
                'last_dns_sync': snapshot.get('updated_at'), 'dns_warnings': snapshot.get('warnings', []),
                'health': dns_health(records, imported, machines, snapshot)}

    def _snapshot(self, server):
        with self.connect() as db:
            row = db.execute("SELECT value FROM metadata WHERE key='technitium_snapshot'").fetchone()
        snapshot = json.loads(row['value']) if row else {}
        return snapshot if snapshot.get('server') == server else {}

    def sync_records(self, body=None):
        with DNS_LOCK:
            settings = normalized_settings(self.settings())
            client = self.client_factory(settings)
            zones = [dict(z, name=hostname(z['name'])) for z in client.all_zones() if z.get('name') and
                     not z.get('internal') and z.get('type') in ('Primary', 'Secondary', 'Forwarder')]
            previous = self._snapshot(settings['url']).get('records', [])
            def read_zone(zone):
                try:
                    return zone, [imported_record(settings['url'], zone, r) for r in client.zone_records(zone['name'])], None
                except ValueError as exc:
                    return zone, [], str(exc)
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(read_zone, zones))
            imported, warnings, completed = [], [], set()
            for zone, records, error in results:
                if error:
                    warnings.append(f'{zone["name"]} : {error}')
                    imported.extend(dict(r, stale=True) for r in previous if r['zone'] == zone['name'])
                else:
                    imported.extend(records)
                    completed.add(zone['name'])
            missing = {r['zone'] for r in previous} - {z['name'] for z in zones}
            imported.extend(dict(r, stale=True) for r in previous if r['zone'] in missing)
            warnings.extend(f'{zone} : zone absente ou inaccessible ; ancien relevé conservé.' for zone in sorted(missing))
            if not zones:
                warnings.append('Aucune zone visible : vérifiez les permissions du jeton.')
            snapshot = {'server': settings['url'], 'updated_at': now(), 'records': imported, 'warnings': warnings}
            with self.connect() as db:
                db.execute("INSERT OR REPLACE INTO metadata VALUES ('technitium_snapshot',?)", (json.dumps(snapshot),))
                bindings = [dict(r) for r in db.execute('SELECT * FROM dns_records WHERE server=?', (settings['url'],))]
                for binding in bindings:
                    if binding['zone'] not in completed:
                        continue
                    matches = [r for r in imported if r['zone'] == binding['zone'] and r['fqdn'] == binding['fqdn']
                               and r['type'] == binding['type'] and r.get('marker') == binding['marker']]
                    valid = len(matches) == 1 and not matches[0]['disabled'] and matches[0]['ttl'] == binding['ttl'] and (
                        matches[0]['target'] == binding['target'] if binding['type'] == 'PTR' else matches[0]['ip'] == binding['ip'])
                    db.execute('UPDATE dns_records SET status=?,error=?,updated_at=? WHERE id=?',
                               ('published' if valid else 'error', '' if valid else
                                'Enregistrement absent, désactivé ou modifié dans Technitium.', snapshot['updated_at'], binding['id']))
            return {'ok': True, 'count': len(imported), 'warnings': warnings,
                    'message': f'{len(imported)} enregistrement(s) DNS relevé(s) dans {len(completed)} zone(s).'
                               + (f' {len(warnings)} avertissement(s) : relevé partiel.' if warnings else '')}

    def save_settings(self, body):
        with DNS_LOCK:
            old = self.settings()
            settings = dict(body)
            if not settings.get('token'):
                if settings.get('url', '').strip().rstrip('/') != old['url']:
                    raise ValueError('Renseignez un nouveau jeton lorsque vous changez de serveur.')
                settings['token'] = old['token']
            settings = normalized_settings(settings)
            zones = self.client_factory(settings).zones()
            stored = dict(settings)
            stored['token'] = secretbox.seal(settings['token'])  # chiffré au repos
            with self.connect() as db:
                db.execute("INSERT OR REPLACE INTO metadata VALUES ('technitium_settings',?)", (json.dumps(stored),))
            return {'ok': True, 'zones': zones, 'message': f'Connexion enregistrée. {len(zones)} zone(s) primaire(s) disponible(s).'}

    def zones(self):
        return {'zones': self.client_factory(self.settings()).zones()}

    def _machine(self, ident):
        if not isinstance(ident, str):
            raise ValueError('Machine invalide.')
        machine = next((m for m in self.inventory()['machines'] if m['id'] == ident), None)
        if not machine:
            raise ValueError('Machine introuvable.')
        return machine

    def _binding(self, ident):
        if not isinstance(ident, str):
            raise ValueError('Enregistrement invalide.')
        with self.connect() as db:
            row = db.execute('SELECT * FROM dns_records WHERE id=?', (ident,)).fetchone()
        if not row:
            raise ValueError('Enregistrement introuvable.')
        return dict(row)

    def _status(self, ident, status, message='', ip=None, ttl=None):
        with self.connect() as db:
            db.execute('''UPDATE dns_records SET status=?,error=?,updated_at=?,
                          ip=COALESCE(?,ip),ttl=COALESCE(?,ttl) WHERE id=?''',
                       (status, message, now(), ip, ttl, ident))

    def _checked_records(self, client, binding):
        records = client.records(binding['zone'], binding['fqdn'])
        if any(r.get('type') in ('CNAME', 'DNAME', 'ANAME') for r in records):
            raise ValueError('Ce nom possède déjà un alias DNS. Choisissez un autre nom.')
        same = [r for r in records if r.get('type') == binding['type']]
        if any(r.get('comments') != binding['marker'] for r in same):
            raise ValueError('Un enregistrement de ce type existe déjà pour ce nom et n’appartient pas à cet IPAM.')
        if len(same) > 1:
            raise ValueError('Plusieurs enregistrements existent pour ce nom. Vérifiez-les dans Technitium.')
        return same

    def _reverse_context(self, body):
        settings = normalized_settings(self.settings())
        external_id = body.get('external_id')
        if external_id:
            imported = next((r for r in self._snapshot(settings['url']).get('records', []) if r['id'] == external_id), None)
            if not imported or imported.get('stale') or imported.get('disabled') or imported['type'] not in ('A', 'AAAA'):
                raise ValueError('Synchronisez le DNS et choisissez un A ou AAAA actif.')
            binding = dict(imported, id='', machine_id='', status='published')
            owners = [m['id'] for m in self.inventory()['machines'] if m['active'] and binding['ip'] in
                      {str(ipaddress.ip_interface(a).ip) for a in m['manual'] +
                       [a['address'] for a in m['discovered'] if not a.get('stale')]}]
            if len(owners) == 1:
                binding['machine_id'] = owners[0]
        else:
            binding = self._binding(body.get('record_id'))
        if binding['server'] != settings['url'] or binding['type'] not in ('A', 'AAAA'):
            raise ValueError('Choisissez une publication A ou AAAA du serveur actuellement connecté.')
        if binding['status'] != 'published':
            raise ValueError('Vérifiez d’abord la publication DNS directe.')
        client = self.client_factory(settings)
        if external_id or binding['machine_id'] == '':
            forward = [r for r in client.records(binding['zone'], binding['fqdn'], read_only=True)
                       if r.get('type') == binding['type'] and record_ip(r) == binding['ip'] and not r.get('disabled')]
        else:
            selected_ip(self._machine(binding['machine_id']), binding['ip'])
            forward = self._checked_records(client, binding)
        if len(forward) != 1 or record_ip(forward[0]) != binding['ip'] or forward[0].get('disabled'):
            raise ValueError('La publication directe a changé dans Technitium. Republiez-la avant de créer le PTR.')
        owner = ipaddress.ip_address(binding['ip']).reverse_pointer
        matches = [z for z in client.all_zones() if z.get('name') and
                   (owner == hostname(z['name']) or owner.endswith('.' + hostname(z['name'])))]
        closest = max(matches, key=lambda z: len(hostname(z['name'])), default=None)
        if closest and (closest.get('type') != 'Primary' or closest.get('disabled') or closest.get('internal')):
            raise ValueError('La zone inverse la plus proche est désactivée, interne ou non primaire. Configurez-la dans Technitium.')
        return binding, client, owner, hostname(closest['name']) if closest else None

    def reverse_preview(self, body):
        with DNS_LOCK:
            binding, _, owner, zone = self._reverse_context(body)
            # Explicit administrative proposal, not an inferred interface netmask.
            suggested = '.'.join(owner.split('.')[1 if binding['type'] == 'A' else 16:])
            return {'record_id': binding['id'], 'external_id': body.get('external_id'), 'ip': binding['ip'], 'target': binding['fqdn'],
                    'owner': owner, 'zone': zone or suggested, 'zone_exists': zone is not None,
                    'proposal': '/24' if binding['type'] == 'A' else '/64', 'ttl': binding['ttl']}

    def reverse(self, body):
        with DNS_LOCK:
            forward, client, owner, existing_zone = self._reverse_context(body)
            zone = hostname(body.get('zone'))
            create_zone = body.get('create_zone', False)
            if type(create_zone) is not bool:
                raise ValueError('Option de création de zone invalide.')
            if len(zone.split('.')) <= 2 or not (owner == zone or owner.endswith('.' + zone)):
                raise ValueError('La zone inverse doit contenir l’adresse IP choisie.')
            if existing_zone and zone != existing_zone:
                raise ValueError('Une zone inverse existe déjà pour cette IP. Rechargez l’aperçu.')
            if not existing_zone and not create_zone:
                raise ValueError('La zone inverse n’existe pas. Autorisez sa création ou créez-la dans Technitium.')
            with self.connect() as db:
                row = db.execute("SELECT * FROM dns_records WHERE server=? AND zone=? AND fqdn=? AND type='PTR'",
                                 (forward['server'], zone, owner)).fetchone()
                if row:
                    binding = dict(row)
                    if binding['target'] != forward['fqdn'] or binding['machine_id'] != forward['machine_id']:
                        raise ValueError('Cette IP possède déjà une publication inverse vers un autre nom dans l’IPAM.')
                else:
                    ident = str(uuid.uuid4())
                    binding = dict(id=ident, machine_id=forward['machine_id'], server=forward['server'], zone=zone,
                                   fqdn=owner, type='PTR', ip=forward['ip'], target=forward['fqdn'], ttl=forward['ttl'],
                                   marker='pve-ipam:' + ident, status='pending', error='', updated_at=now())
                    db.execute('''INSERT INTO dns_records
                        (id,machine_id,server,zone,fqdn,type,ip,target,ttl,marker,status,error,updated_at)
                        VALUES (:id,:machine_id,:server,:zone,:fqdn,:type,:ip,:target,:ttl,:marker,:status,:error,:updated_at)''', binding)
            try:
                self._status(binding['id'], 'pending')
                if not existing_zone:
                    client.call('zones/create', zone=zone, type='Primary')
                existing = self._checked_records(client, binding)
                params = dict(zone=zone, domain=owner, type='PTR', ttl=forward['ttl'], comments=binding['marker'])
                if existing:
                    current = existing[0]
                    target = str(current.get('rData', {}).get('ptrName', '')).lower().rstrip('.')
                    if target != binding['target']:
                        raise ValueError('Le PTR géré pointe maintenant vers un autre nom. Vérifiez-le dans Technitium.')
                    if current.get('disabled') or current.get('ttl') != forward['ttl']:
                        client.call('zones/records/update', **params, ptrName=target, newPtrName=target, disable='false')
                else:
                    client.call('zones/records/add', **params, ptrName=binding['target'], overwrite='false')
                verified = self._checked_records(client, binding)
                if (len(verified) != 1 or verified[0].get('disabled') or verified[0].get('ttl') != forward['ttl']
                        or str(verified[0].get('rData', {}).get('ptrName', '')).lower().rstrip('.') != binding['target']):
                    raise ValueError('Création du PTR non confirmée. Réessayez pour vérifier son état.')
                self._status(binding['id'], 'published', ttl=forward['ttl'])
                return {'ok': True, 'message': f'Reverse DNS publié : {forward["ip"]} → {forward["fqdn"]} (PTR).'}
            except ValueError as exc:
                self._status(binding['id'], 'error', str(exc))
                raise

    def _rename_managed(self, client, binding, fqdn, ip, ttl):
        target = dict(binding, fqdn=fqdn)
        with self.connect() as db:
            if db.execute('SELECT id FROM dns_records WHERE server=? AND zone=? AND fqdn=? AND type=?',
                          (binding['server'], binding['zone'], fqdn, binding['type'])).fetchone():
                raise ValueError('Le nouveau nom est déjà utilisé dans l’IPAM.')
        destination = self._checked_records(client, target)
        source = self._checked_records(client, binding)
        if destination and source:
            raise ValueError('Le nouveau nom possède déjà un enregistrement.')
        if not source and not destination:
            raise ValueError('Enregistrement introuvable. Synchronisez le DNS.')
        try:
            if source:
                client.call('zones/records/update', zone=binding['zone'], domain=binding['fqdn'], newDomain=fqdn,
                            type=binding['type'], ipAddress=record_ip(source[0]), newIpAddress=ip, ttl=ttl,
                            comments=binding['marker'], disable='false', ptr='false', createPtrZone='false', updateSvcbHints='false')
            verified = self._checked_records(client, target)
            if (len(verified) != 1 or record_ip(verified[0]) != ip or verified[0].get('ttl') != ttl
                    or verified[0].get('disabled') or self._checked_records(client, binding)):
                raise ValueError('Renommage non confirmé. Réessayez pour vérifier son état.')
            with self.connect() as db:
                db.execute("UPDATE dns_records SET fqdn=?,ip=?,ttl=?,status='published',error='',updated_at=? WHERE id=?",
                           (fqdn, ip, ttl, now(), binding['id']))
            return {'ok': True, 'record_id': binding['id'], 'message': 'Enregistrement DNS mis à jour.'}
        except ValueError as exc:
            self._status(binding['id'], 'error', str(exc))
            raise

    def publish(self, body):
        with DNS_LOCK:
            # machine_id vide ou absent : publication pour une IP « nue » (équipement
            # réseau découvert, sans machine Proxmox). Sinon : chemin machine habituel.
            if body.get('machine_id') in (None, ''):
                ip, kind = device_ip(body.get('ip'))
                owner_id = ''
            else:
                machine = self._machine(body.get('machine_id'))
                ip, kind = selected_ip(machine, body.get('ip'))
                owner_id = machine['id']
            ttl = body.get('ttl', 300)
            if type(ttl) is not int or not 30 <= ttl <= 86400:
                raise ValueError('Le TTL doit être un nombre entier entre 30 et 86400 secondes.')
            settings = normalized_settings(self.settings())
            client = self.client_factory(settings)
            zone = hostname(body.get('zone'))
            fqdn = fqdn_for(zone, body.get('name'))
            if zone not in client.zones():
                raise ValueError('Choisissez une zone primaire active et accessible dans Technitium.')
            if body.get('record_id'):
                binding = self._binding(body['record_id'])
                if (binding['machine_id'], binding['server'], binding['zone'], binding['type']) != (
                        owner_id, settings['url'], zone, kind):
                    raise ValueError('Pour changer de zone ou famille IP, créez un autre enregistrement.')
                if binding['fqdn'] != fqdn:
                    return self._rename_managed(client, binding, fqdn, ip, ttl)
            else:
                with self.connect() as db:
                    existing = db.execute('SELECT * FROM dns_records WHERE server=? AND zone=? AND fqdn=? AND type=?',
                                          (settings['url'], zone, fqdn, kind)).fetchone()
                    if existing:
                        binding = dict(existing)
                        if binding['machine_id'] != owner_id:
                            raise ValueError('Ce nom est déjà associé à une autre machine dans l’IPAM.')
                        if binding['ip'] != ip:
                            raise ValueError('Ce nom est déjà publié. Utilisez Modifier sur son enregistrement DNS.')
                    else:
                        ident = str(uuid.uuid4())
                        binding = dict(id=ident, machine_id=owner_id, server=settings['url'], zone=zone,
                                       fqdn=fqdn, type=kind, ip=ip, ttl=ttl, marker='pve-ipam:' + ident,
                                       status='pending', error='', updated_at=now())
                        db.execute('''INSERT INTO dns_records
                            (id,machine_id,server,zone,fqdn,type,ip,ttl,marker,status,error,updated_at)
                            VALUES (:id,:machine_id,:server,:zone,:fqdn,:type,:ip,:ttl,:marker,:status,:error,:updated_at)''', binding)
            try:
                self._status(binding['id'], 'pending')
                existing = self._checked_records(client, binding)
                params = dict(zone=zone, domain=fqdn, type=kind, ttl=ttl, comments=binding['marker'],
                              ptr='false', createPtrZone='false', updateSvcbHints='false')
                if existing:
                    current = existing[0]
                    if record_ip(current) != ip or current.get('ttl') != ttl or current.get('disabled'):
                        client.call('zones/records/update', **params, ipAddress=record_ip(current), newIpAddress=ip, disable='false')
                else:
                    client.call('zones/records/add', **params, ipAddress=ip, overwrite='false')
                verified = self._checked_records(client, binding)
                if (len(verified) != 1 or record_ip(verified[0]) != ip or verified[0].get('disabled')
                        or verified[0].get('ttl') != ttl):
                    raise ValueError('Publication non confirmée par Technitium. Réessayez pour vérifier son état.')
                self._status(binding['id'], 'published', ip=ip, ttl=ttl)
                return {'ok': True, 'record_id': binding['id'], 'message': f'{fqdn} → {ip} publié dans Technitium ({kind}).'}
            except ValueError as exc:
                self._status(binding['id'], 'error', str(exc))
                raise

    def update_external(self, body):
        """Explicitly edit a synchronized A/AAAA without adopting its ownership."""
        with DNS_LOCK:
            settings = normalized_settings(self.settings())
            snapshot = self._snapshot(settings['url'])
            record = next((r for r in snapshot.get('records', []) if r['id'] == body.get('external_id')), None)
            if not record or record['type'] not in ('A', 'AAAA') or record['stale'] or record['disabled']:
                raise ValueError('Synchronisez le DNS et choisissez un A ou AAAA actif.')
            machine = self._machine(body.get('machine_id'))
            selected_ip(machine, record['ip'])
            ip, kind = selected_ip(machine, body.get('ip'))
            ttl = body.get('ttl')
            if kind != record['type'] or type(ttl) is not int or not 30 <= ttl <= 86400:
                raise ValueError('Conservez la famille IP et un TTL entre 30 et 86400 secondes.')
            client = self.client_factory(settings)
            if record['zone'] not in client.zones():
                raise ValueError('Choisissez une zone primaire active et accessible dans Technitium.')
            current = [r for r in client.records(record['zone'], record['fqdn']) if r.get('type') == kind]
            # Refuse multi-value RRsets: TTL changes affect the whole RRset.
            if (len(current) != 1 or record_ip(current[0]) != record['ip'] or current[0].get('disabled')
                    or current[0].get('ttl') != record['ttl'] or current[0].get('comments', '') != record['marker']):
                raise ValueError('Le DNS a changé ou possède plusieurs valeurs. Synchronisez avant de modifier.')
            fqdn = fqdn_for(record['zone'], body.get('name', record['fqdn']))
            if body.get('zone', record['zone']) != record['zone']:
                raise ValueError('Pour changer de zone, créez un autre enregistrement.')
            if fqdn != record['fqdn']:
                target = client.records(record['zone'], fqdn)
                if any(r.get('type') in (kind, 'CNAME', 'DNAME', 'ANAME') for r in target):
                    raise ValueError('Le nouveau nom possède déjà un enregistrement.')
            client.call('zones/records/update', zone=record['zone'], domain=record['fqdn'], newDomain=fqdn, type=kind,
                        ipAddress=record['ip'], newIpAddress=ip, ttl=ttl, comments=record['marker'],
                        disable='false', ptr='false', createPtrZone='false', updateSvcbHints='false')
            verified = [r for r in client.records(record['zone'], fqdn) if r.get('type') == kind]
            if (len(verified) != 1 or record_ip(verified[0]) != ip or verified[0].get('ttl') != ttl
                    or verified[0].get('disabled') or verified[0].get('comments', '') != record['marker']):
                raise ValueError('Publication non confirmée par Technitium. Synchronisez pour vérifier son état.')
            updated = imported_record(settings['url'], {'name':record['zone']}, verified[0])
            snapshot['records'] = [updated if r['id'] == record['id'] else r for r in snapshot['records']]
            with self.connect() as db:
                db.execute("INSERT OR REPLACE INTO metadata VALUES ('technitium_snapshot',?)", (json.dumps(snapshot),))
            return {'ok': True, 'external_id': updated['id'], 'message': 'Enregistrement DNS mis à jour.'}

    def delete(self, body):
        with DNS_LOCK:
            binding = self._binding(body.get('record_id'))
            settings = normalized_settings(self.settings())
            if binding['server'] != settings['url']:
                raise ValueError('Reconnectez le serveur DNS d’origine pour retirer cet enregistrement.')
            client = self.client_factory(settings)
            try:
                records = client.records(binding['zone'], binding['fqdn'])
                owned = [r for r in records if r.get('type') == binding['type'] and r.get('comments') == binding['marker']]
                if len(owned) > 1:
                    raise ValueError('Plusieurs enregistrements gérés existent. Vérifiez-les dans Technitium.')
                if owned:
                    rdata = ({'ptrName': owned[0].get('rData', {}).get('ptrName', '')} if binding['type'] == 'PTR'
                             else {'ipAddress': record_ip(owned[0])})
                    client.call('zones/records/delete', zone=binding['zone'], domain=binding['fqdn'], type=binding['type'],
                                **rdata, updateSvcbHints='false')
                remaining = client.records(binding['zone'], binding['fqdn'])
                if any(r.get('comments') == binding['marker'] for r in remaining):
                    raise ValueError('Suppression non confirmée par Technitium. Réessayez pour vérifier son état.')
                with self.connect() as db:
                    db.execute('DELETE FROM dns_records WHERE id=?', (binding['id'],))
                message = (f'Publication IPAM de {binding["fqdn"]} retirée.' if owned else
                           f'Lien local de {binding["fqdn"]} retiré. Aucun enregistrement géré trouvé ; '
                           'les éventuels enregistrements externes ont été conservés.')
                return {'ok': True, 'message': message}
            except ValueError as exc:
                self._status(binding['id'], 'error', str(exc))
                raise
