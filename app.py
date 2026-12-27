#!/usr/bin/env python3
"""Petit IPAM Proxmox — Python 3.11+, sans dépendances externes."""
import ipaddress
import json
import os
import re
import sqlite3
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener
import secretbox
from network import attach_interfaces, config_metadata, configured_guest_addresses, network_entries
from technitium import DNSManager
from sync_jobs import SyncJobs
from address_pool import AddressPool
from auth import Accounts, LoginThrottle, ROLES, public_user as auth_public
from audit import Audit, summarize, target_of
from discovery import Discovery
from oidc import OIDC

ROOT = Path(__file__).resolve().parent
for line in (ROOT / '.env').read_text().splitlines() if (ROOT / '.env').exists() else []:
    if line.strip() and not line.lstrip().startswith('#') and '=' in line:
        key, value = line.split('=', 1)
        os.environ.setdefault(key.strip(), value.strip().strip('\"\''))
DB = Path(os.getenv('IPAM_DB', str(ROOT / 'data/ipam.sqlite3')))
SYNC_LOCK = threading.Lock()


@contextmanager
def connect():
    db = sqlite3.connect(DB, timeout=30)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()


def init_db():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS machines (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, node TEXT NOT NULL,
          kind TEXT NOT NULL, status TEXT NOT NULL, discovered TEXT NOT NULL DEFAULT '[]',
          manual TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '',
          seen TEXT, active INTEGER NOT NULL DEFAULT 1, warning TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS ip_reservations (scope TEXT NOT NULL, ip TEXT NOT NULL, label TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(scope,ip));
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
          must_change INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, last_login TEXT);
        CREATE TABLE IF NOT EXISTS sessions (
          token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created_at TEXT NOT NULL,
          expires_at TEXT NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS dns_records (
          id TEXT PRIMARY KEY, machine_id TEXT NOT NULL, server TEXT NOT NULL,
          zone TEXT NOT NULL, fqdn TEXT NOT NULL, type TEXT NOT NULL,
          ip TEXT NOT NULL, ttl INTEGER NOT NULL, marker TEXT NOT NULL,
          status TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL,
          UNIQUE(server,zone,fqdn,type));
        CREATE TABLE IF NOT EXISTS audit_log (
          id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL,
          username TEXT NOT NULL, role TEXT NOT NULL DEFAULT '', action TEXT NOT NULL,
          target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
          ip TEXT NOT NULL DEFAULT '', outcome TEXT NOT NULL DEFAULT 'ok');
        CREATE INDEX IF NOT EXISTS idx_audit_id ON audit_log(id DESC);
        CREATE TABLE IF NOT EXISTS discovered_hosts (
          scope TEXT NOT NULL, ip TEXT NOT NULL, via TEXT NOT NULL DEFAULT '',
          mac TEXT NOT NULL DEFAULT '', hostname TEXT NOT NULL DEFAULT '',
          seen_at TEXT NOT NULL, PRIMARY KEY(scope, ip));
        CREATE TABLE IF NOT EXISTS oidc_flows (
          state TEXT PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL,
          redirect_uri TEXT NOT NULL, created_at TEXT NOT NULL);
        ''')
        user_columns = {row['name'] for row in db.execute('PRAGMA table_info(users)')}
        if 'auth_source' not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local'")
        if 'oidc_sub' not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN oidc_sub TEXT")
        columns = {row['name'] for row in db.execute('PRAGMA table_info(machines)')}
        if 'metadata' not in columns:
            db.execute("ALTER TABLE machines ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}'")
        dns_columns = {row['name'] for row in db.execute('PRAGMA table_info(dns_records)')}
        if 'target' not in dns_columns:
            db.execute("ALTER TABLE dns_records ADD COLUMN target TEXT NOT NULL DEFAULT ''")
    os.chmod(DB, 0o600)
    secretbox.init(DB.parent)


def normalize_ip(value):
    interface = ipaddress.ip_interface(value.strip())
    return str(interface) if '/' in value else str(interface.ip)


def config_addresses(config, kind):
    addresses = []
    for key, value in config.items():
        if not re.fullmatch(r'net\d+' if kind == 'lxc' else r'ipconfig\d+', key):
            continue
        for item in str(value).split(','):
            field, _, raw = item.partition('=')
            if field not in ('ip', 'ip6') or raw in ('dhcp', 'auto', 'manual', ''):
                continue
            try:
                address = normalize_ip(raw)
            except ValueError:
                continue
            addresses.append({'address': address, 'source': 'Configuration', 'interface': key})
    return addresses


def agent_addresses(data):
    addresses = []
    interfaces = (data or {}).get('result', [])
    mac_names = {}
    for interface in interfaces:
        mac_names.setdefault(interface.get('hardware-address', '').lower(), set()).add(interface.get('name'))
    for interface in interfaces:
        for entry in interface.get('ip-addresses', []):
            try:
                ip = ipaddress.ip_address(entry['ip-address'])
                if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
                    continue
                address = normalize_ip(f"{ip}/{entry['prefix']}")
                mac = interface.get('hardware-address', '').lower()
                addresses.append({'address': address, 'source': 'Guest Agent', 'interface': interface.get('name', ''),
                                  'mac': mac, 'ambiguous_mac': len(mac_names.get(mac, ())) != 1})
            except (ValueError, KeyError):
                continue
    return addresses


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Proxmox:
    def __init__(self):
        self.url = os.getenv('PROXMOX_URL', '').rstrip('/')
        self.token_id = os.getenv('PROXMOX_TOKEN_ID', '')
        self.secret = os.getenv('PROXMOX_TOKEN_SECRET', '')
        if not all((self.url, self.token_id, self.secret)):
            raise ValueError('Renseignez PROXMOX_URL, PROXMOX_TOKEN_ID et PROXMOX_TOKEN_SECRET dans .env, puis redémarrez.')
        parsed = urlsplit(self.url)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.query or parsed.fragment or parsed.path not in ('', '/'):
            raise ValueError('PROXMOX_URL doit être une origine HTTPS, par exemple https://pve.local:8006.')
        context = ssl.create_default_context(cafile=os.getenv('PROXMOX_CA_FILE') or None)
        if os.getenv('PROXMOX_VERIFY_TLS', 'true').lower() == 'false':
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=context))

    def get(self, path):
        request = Request(self.url + '/api2/json' + path, headers={
            'Authorization': f'PVEAPIToken={self.token_id}={self.secret}', 'Accept': 'application/json'})
        try:
            with self.opener.open(request, timeout=12) as response:
                return json.load(response)['data']
        except HTTPError as exc:
            raise ValueError(f'API Proxmox : HTTP {exc.code} sur {path}. Vérifiez les permissions du jeton.') from None
        except (URLError, TimeoutError, OSError):
            raise ValueError('Proxmox inaccessible : vérifiez adresse, réseau et certificat TLS.') from None


def sync(client=None):
    if not SYNC_LOCK.acquire(blocking=False):
        raise ValueError('Une synchronisation est déjà en cours.')
    try:
        client = client or Proxmox()
        resources = client.get('/cluster/resources?type=vm')
        if not isinstance(resources, list):
            raise ValueError('Réponse Proxmox invalide.')
        stamp = datetime.now(timezone.utc).isoformat()
        def inspect(vm):
            kind, vmid, node = vm['type'], vm['vmid'], vm['node']
            path = f'/nodes/{quote(node, safe="")}/{kind}/{int(vmid)}'
            warnings, addresses = [], []
            config_ok = False
            metadata = config_metadata({}, vm)
            try:
                config = client.get(path + '/config')
                metadata = config_metadata(config, vm)
                addresses = attach_interfaces(config_addresses(config, kind), metadata)
                config_ok = True
            except ValueError as exc:
                warnings.append(str(exc))
            if kind == 'qemu' and vm.get('status') == 'running':
                try:
                    addresses += configured_guest_addresses(
                        agent_addresses(client.get(path + '/agent/network-get-interfaces')), metadata)
                except ValueError:
                    warnings.append('Guest Agent indisponible ou permission manquante.')
            return (f'{kind}/{vmid}', vm.get('name') or f'{kind}-{vmid}', node, kind,
                    vm.get('status', 'unknown'), addresses, '; '.join(warnings), config_ok, metadata)
        machines = [vm for vm in resources if vm.get('type') in ('qemu', 'lxc')]
        if not machines:
            try:
                permissions = client.get('/access/permissions')
            except ValueError:
                raise ValueError(
                    'Aucune machine visible et impossible de vérifier les permissions du jeton. '
                    'Vérifiez PVEAuditor sur / avec propagation pour l’utilisateur et le jeton API. '
                    'L’inventaire précédent est conservé.'
                ) from None
            if not isinstance(permissions, dict) or not any(
                isinstance(privileges, dict) and privileges.get('VM.Audit')
                for privileges in permissions.values()
            ):
                raise ValueError(
                    'Connexion Proxmox réussie, mais le jeton ne dispose d’aucun droit VM.Audit. '
                    'Dans Datacenter → Permissions, attribuez PVEAuditor sur / avec propagation '
                    'à l’utilisateur ET au jeton API. L’inventaire précédent est conservé.'
                )
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(inspect, machines))
        with connect() as db:
            db.execute('UPDATE machines SET active=0')
            for ident, name, node, kind, status, addresses, warning, config_ok, metadata in results:
                if not config_ok:
                    old_metadata = db.execute('SELECT metadata FROM machines WHERE id=?', (ident,)).fetchone()
                    if old_metadata:
                        metadata = json.loads(old_metadata['metadata'])
                    metadata['stale'] = True
                # Preserve the last known addresses if all discovery failed; mark them stale.
                if not config_ok and not addresses:
                    old = db.execute('SELECT discovered FROM machines WHERE id=?', (ident,)).fetchone()
                    if old:
                        addresses = [dict(a, stale=True) for a in json.loads(old['discovered'])]
                db.execute('''INSERT INTO machines (id,name,node,kind,status,discovered,seen,warning,metadata)
                  VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,
                  node=excluded.node,kind=excluded.kind,status=excluded.status,discovered=excluded.discovered,
                  seen=excluded.seen,active=1,warning=excluded.warning,metadata=excluded.metadata''',
                  (ident, name, node, kind, status, json.dumps(addresses), stamp, warning, json.dumps(metadata)))
            db.execute("INSERT OR REPLACE INTO metadata VALUES ('last_sync',?)", (stamp,))
        return {'count': len(results), 'warnings': sum(bool(row[6]) for row in results),
                'message': '' if results else
                'Proxmox ne retourne aucune machine visible pour ce jeton. '
                'Vérifiez le cluster ciblé et la portée des permissions sur / avec propagation.'}
    finally:
        SYNC_LOCK.release()


def inventory():
    with connect() as db:
        rows = [dict(row) for row in db.execute('SELECT * FROM machines ORDER BY node,name')]
        last = db.execute("SELECT value FROM metadata WHERE key='last_sync'").fetchone()
    for row in rows:
        row['discovered'] = json.loads(row['discovered'])
        row['manual'] = json.loads(row['manual'])
        row['metadata'] = json.loads(row['metadata'])
        # Also filter cached observations collected before NIC filtering was introduced.
        row['discovered'] = [a for a in row['discovered'] if a.get('source') != 'Guest Agent'] + configured_guest_addresses(
            [a for a in row['discovered'] if a.get('source') == 'Guest Agent'], row['metadata'])
        row['network_entries'] = network_entries(row)
    return {'machines': rows, 'last_sync': last[0] if last else None,
            'configured': all(os.getenv(k) for k in ('PROXMOX_URL', 'PROXMOX_TOKEN_ID', 'PROXMOX_TOKEN_SECRET')),
            'host': urlsplit(os.getenv('PROXMOX_URL', '')).hostname}


JOBS = SyncJobs(connect, {'proxmox': lambda: sync(), 'dns': lambda: DNSManager(connect, inventory).sync_records()})
POOL = AddressPool(connect, inventory, lambda: DNSManager(connect, inventory).state())
DISCOVERY = Discovery(connect, inventory, namer=POOL.reserve_discovered)
ACCOUNTS = Accounts(connect)
OIDC_MGR = OIDC(connect, ACCOUNTS)
AUDIT = Audit(connect)
THROTTLE = LoginThrottle()
COOKIE_NAME = 'ipam_session'
PUBLIC_GET = {'/login', '/login.js', '/style.css'}
# Endpoints POST en lecture seule : autorisés aux comptes « readonly ».
READ_POST = {'/api/addresses/view', '/api/dns/reverse/preview'}
# Endpoints POST réservés aux administrateurs (gestion des comptes).
ADMIN_POST = {'/api/users/create', '/api/users/update', '/api/users/password', '/api/users/delete',
              '/api/oidc/settings'}
# Endpoints POST qui modifient l'état : journalisés (succès comme échecs).
AUDITED = ADMIN_POST | {'/api/logout', '/api/account/password', '/api/sync', '/api/sync/settings',
                        '/api/addresses/reserve', '/api/addresses/release', '/api/dns/settings',
                        '/api/dns/publish', '/api/dns/delete', '/api/dns/reverse',
                        '/api/dns/sync', '/api/dns/external/update', '/api/manual',
                        '/api/discovery/scan', '/api/discovery/name'}


class Handler(BaseHTTPRequestHandler):
    def _security_headers(self):
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        # no-referrer : empêche la fuite de l'URL (dont ?code=&state= du callback
        # OIDC) dans l'en-tête Referer vers un tiers ou l'IdP.
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        self.send_header('Permissions-Policy', 'geolocation=(), camera=(), microphone=(), payment=()')
        self.send_header('Content-Security-Policy',
                         "default-src 'self'; style-src 'self'; script-src 'self'; "
                         "img-src 'self' data:; object-src 'none'; frame-src 'none'; "
                         "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if os.getenv('IPAM_COOKIE_SECURE', 'false').lower() == 'true':
            self.send_header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')

    def send(self, code, data, mime='application/json; charset=utf-8'):
        body = json.dumps(data).encode() if mime.startswith('application/json') else data
        self.send_response(code)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(body)))
        self._security_headers()
        for cookie in getattr(self, '_cookies', ()):
            self.send_header('Set-Cookie', cookie)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def redirect(self, location):
        self.send_response(302)
        self.send_header('Location', location)
        self.send_header('Content-Length', '0')
        self._security_headers()
        for cookie in getattr(self, '_cookies', ()):
            self.send_header('Set-Cookie', cookie)
        self.end_headers()

    def cookie(self, name):
        for part in self.headers.get('Cookie', '').split(';'):
            key, _, value = part.strip().partition('=')
            if key == name:
                return value
        return ''

    def _cookie_attr(self, name, value, max_age, path='/', samesite='Strict'):
        attr = f'{name}={value}; Path={path}; HttpOnly; SameSite={samesite}; Max-Age={max_age}'
        if os.getenv('IPAM_COOKIE_SECURE', 'false').lower() == 'true':
            attr += '; Secure'
        return attr

    def set_session_cookie(self, token, max_age):
        self._cookies = [self._cookie_attr(COOKIE_NAME, token, max_age)]

    def base_url(self):
        """URL publique de l'IPAM, pour composer l'URL de redirection OIDC.

        Priorité : IPAM_PUBLIC_URL, puis l'URL de base configurée, puis déduction
        depuis la requête (X-Forwarded-Proto honoré derrière un reverse-proxy).
        """
        configured = (os.getenv('IPAM_PUBLIC_URL', '').strip() or OIDC_MGR.settings().get('base_url', '').strip()).rstrip('/')
        if configured:
            return configured
        proto = self.headers.get('X-Forwarded-Proto') or (
            'https' if os.getenv('IPAM_COOKIE_SECURE', 'false').lower() == 'true' else 'http')
        host = self.headers.get('Host') or f'{self.server.server_address[0]}:{self.server.server_address[1]}'
        return f'{proto}://{host}'

    def oidc_login(self):
        ip = self.client_address[0]
        wait = THROTTLE.retry_after(ip)
        if wait:
            self.redirect('/login?sso_error=' + quote(f'Trop de tentatives. Réessayez dans {wait} s.'))
            return
        try:
            url, state = OIDC_MGR.begin(self.base_url() + '/oidc/callback')
        except ValueError as exc:
            THROTTLE.fail(ip)
            self.redirect('/login?sso_error=' + quote(str(exc)[:200]))
            return
        self._cookies = [self._cookie_attr('oidc_state', state, 600, path='/oidc/callback', samesite='Lax')]
        self.redirect(url)

    def oidc_callback(self):
        ip = self.client_address[0]
        query = dict(parse_qsl(urlsplit(self.path).query))
        expire_state = self._cookie_attr('oidc_state', '', 0, path='/oidc/callback', samesite='Lax')
        wait = THROTTLE.retry_after(ip)
        if wait:
            self._cookies = [expire_state]
            self.redirect('/login?sso_error=' + quote(f'Trop de tentatives. Réessayez dans {wait} s.'))
            return
        try:
            user = OIDC_MGR.complete(query, self.base_url() + '/oidc/callback', self.cookie('oidc_state'))
        except ValueError as exc:
            THROTTLE.fail(ip)
            try:
                AUDIT.record(username=str(query.get('state', ''))[:16] or '—', role='', action='/oidc/login',
                             target='', detail=str(exc)[:200], ip=self.client_address[0], outcome='échec')
            except Exception:
                pass
            self._cookies = [expire_state]
            self.redirect('/login?sso_error=' + quote(str(exc)[:200]))
            return
        THROTTLE.reset(ip)
        token, max_age = ACCOUNTS.create_session(user['id'])
        self._cookies = [self._cookie_attr(COOKIE_NAME, token, max_age), expire_state]
        try:
            AUDIT.record(username=user['username'], role=user['role'], action='/oidc/login',
                         target=user['username'], detail='SSO', ip=self.client_address[0], outcome='ok')
        except Exception:
            pass
        self.redirect('/')

    def current_user(self):
        return ACCOUNTS.session_user(self.cookie(COOKIE_NAME))

    def audit(self, action, body, user, outcome='ok', detail=None):
        # La journalisation ne doit jamais interrompre la requête : on avale toute
        # erreur d'écriture plutôt que de la laisser remonter (sinon double envoi).
        try:
            AUDIT.record(username=user['username'], role=user['role'], action=action,
                         target=target_of(body), detail=summarize(body) if detail is None else detail,
                         ip=self.client_address[0], outcome=outcome)
        except Exception:
            self.log_error('Échec d’écriture du journal d’audit')

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in PUBLIC_GET:
            self.serve_static(path)
            return
        if path == '/oidc/login':
            self.oidc_login()
            return
        if path == '/oidc/callback':
            self.oidc_callback()
            return
        if path == '/oidc/logout':
            ACCOUNTS.destroy_session(self.cookie(COOKIE_NAME))
            self.set_session_cookie('', 0)
            try:
                destination = OIDC_MGR.logout_url(self.base_url() + '/login')
            except ValueError:
                destination = None
            self.redirect(destination or '/login')
            return
        if path == '/api/oidc/public':
            self.send(200, {'enabled': OIDC_MGR.is_enabled()})
            return
        user = self.current_user()
        if not user:
            if path.startswith('/api/'):
                self.send(401, {'error': 'Authentification requise.'})
            else:
                self.redirect('/login')
            return
        if path == '/api/session':
            self.send(200, {'user': auth_public(user), 'roles': list(ROLES)})
            return
        if path == '/api/users':
            if user['role'] != 'admin':
                self.send(403, {'error': 'Réservé aux administrateurs.'})
                return
            self.send(200, {'users': ACCOUNTS.list_users()})
            return
        if path == '/api/audit':
            if user['role'] != 'admin':
                self.send(403, {'error': 'Réservé aux administrateurs.'})
                return
            query = dict(parse_qsl(urlsplit(self.path).query))
            self.send(200, AUDIT.list(limit=query.get('limit'), before=query.get('before')))
            return
        if path == '/api/oidc/settings':
            if user['role'] != 'admin':
                self.send(403, {'error': 'Réservé aux administrateurs.'})
                return
            self.send(200, OIDC_MGR.status(self.base_url() + '/oidc/callback'))
            return
        if path == '/api/inventory':
            self.send(200, inventory())
        elif path == '/api/sync/settings':
            self.send(200, JOBS.state())
        elif path == '/api/addresses/scopes':
            self.send(200, {'scopes': list(POOL.catalog().values())})
        elif path == '/api/discovery':
            self.send(200, DISCOVERY.latest())
        elif path in ('/api/dns/state', '/api/dns/zones'):
            try:
                dns = DNSManager(connect, inventory)
                self.send(200, dns.state() if path.endswith('/state') else dns.zones())
            except ValueError as exc:
                self.send(400, {'error': str(exc)})
        else:
            self.serve_static(path)

    STATIC = {'/': ('index.html', 'text/html'), '/app.js': ('app.js', 'text/javascript'),
              '/inventory.js': ('inventory.js', 'text/javascript'), '/style.css': ('style.css', 'text/css'),
              '/map': ('map.html', 'text/html'), '/map.js': ('map.js', 'text/javascript'),
              '/map.css': ('map.css', 'text/css'), '/topology.js': ('topology.js', 'text/javascript'),
              '/preferences.js': ('preferences.js', 'text/javascript'), '/operations.js': ('operations.js', 'text/javascript'),
              '/account.js': ('account.js', 'text/javascript'),
              '/login': ('login.html', 'text/html'), '/login.js': ('login.js', 'text/javascript')}

    def serve_static(self, path):
        if path in self.STATIC:
            filename, mime = self.STATIC[path]
            self.send(200, (ROOT / 'static' / filename).read_bytes(), mime + '; charset=utf-8')
        elif re.fullmatch(r'/icons/[a-z0-9-]+\.png', path) and (ROOT / 'static' / path.lstrip('/')).is_file():
            self.send(200, (ROOT / 'static' / path.lstrip('/')).read_bytes(), 'image/png')
        else:
            self.send(404, {'error': 'Page introuvable.'})

    def do_POST(self):
        origin = self.headers.get('Origin')
        if (origin and urlsplit(origin).netloc != self.headers.get('Host')) or self.headers.get('Sec-Fetch-Site') == 'cross-site':
            self.send(403, {'error': 'Origine non autorisée.'})
            return
        if self.headers.get('Content-Type', '').split(';')[0] != 'application/json':
            self.send(415, {'error': 'JSON requis.'})
            return
        actor, body = None, {}
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 16384:
                raise ValueError('Requête vide ou trop volumineuse.')
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError('Objet JSON requis.')
            if self.path == '/api/login':
                self.login(body)
                return
            user = self.current_user()
            if not user:
                self.send(401, {'error': 'Authentification requise.'})
                return
            actor = user
            if self.path == '/api/logout':
                ACCOUNTS.destroy_session(self.cookie(COOKIE_NAME))
                self.set_session_cookie('', 0)
                self.send(200, {'ok': True})
                self.audit('/api/logout', body, user)
                return
            if self.path == '/api/account/password':
                ACCOUNTS.change_own_password(user, body)
                # La session en cours a été invalidée : on en ouvre une nouvelle.
                token, max_age = ACCOUNTS.create_session(user['id'])
                self.set_session_cookie(token, max_age)
                self.send(200, {'ok': True})
                self.audit('/api/account/password', body, user)
                return
            if self.path in ADMIN_POST:
                if user['role'] != 'admin':
                    self.send(403, {'error': 'Réservé aux administrateurs.'})
                    self.audit(self.path, body, user, outcome='refusé', detail='réservé aux administrateurs')
                    return
                action = {'/api/users/create': ACCOUNTS.create_user, '/api/users/update': ACCOUNTS.update_user,
                          '/api/users/password': ACCOUNTS.reset_password, '/api/users/delete': ACCOUNTS.delete_user,
                          '/api/oidc/settings': OIDC_MGR.save_settings}[self.path]
                self.send(200, action(body))
                self.audit(self.path, body, user)
                return
            if user['role'] == 'readonly' and self.path not in READ_POST:
                self.send(403, {'error': 'Compte en lecture seule : action non autorisée.'})
                if self.path in AUDITED:
                    self.audit(self.path, body, user, outcome='refusé', detail='compte en lecture seule')
                return
            if self.path == '/api/sync':
                self.send(200, JOBS.run('proxmox'))
                self.audit('/api/sync', body, user)
            elif self.path == '/api/sync/settings':
                self.send(200, JOBS.configure(body))
                self.audit('/api/sync/settings', body, user)
            elif self.path in ('/api/addresses/view', '/api/addresses/reserve', '/api/addresses/release'):
                action = {'/api/addresses/view': POOL.view, '/api/addresses/reserve': POOL.reserve, '/api/addresses/release': POOL.release}[self.path]
                self.send(200, action(body))
                if self.path != '/api/addresses/view':
                    self.audit(self.path, body, user)
            elif self.path in ('/api/dns/settings', '/api/dns/publish', '/api/dns/delete',
                               '/api/dns/reverse/preview', '/api/dns/reverse', '/api/dns/sync', '/api/dns/external/update'):
                dns = DNSManager(connect, inventory)
                action = {'/api/dns/settings': dns.save_settings, '/api/dns/publish': dns.publish,
                          '/api/dns/delete': dns.delete, '/api/dns/reverse/preview': dns.reverse_preview,
                          '/api/dns/reverse': dns.reverse, '/api/dns/sync': lambda body: JOBS.run('dns'), '/api/dns/external/update': dns.update_external}[self.path]
                self.send(200, action(body))
                if self.path != '/api/dns/reverse/preview':
                    self.audit(self.path, body, user)
            elif self.path == '/api/discovery/scan':
                self.send(200, DISCOVERY.scan(body))
                self.audit('/api/discovery/scan', body, user)
            elif self.path == '/api/discovery/name':
                self.send(200, POOL.reserve_discovered(body))
                self.audit('/api/discovery/name', body, user)
            elif self.path == '/api/manual':
                addresses = body.get('addresses', [])
                notes = body.get('notes', '')
                ident = body.get('id')
                if not isinstance(ident, str) or not isinstance(addresses, list) or len(addresses) > 64 or not all(isinstance(a, str) for a in addresses) or not isinstance(notes, str) or len(notes) > 4000:
                    raise ValueError('Adresses ou notes invalides.')
                addresses = list(dict.fromkeys(normalize_ip(a) for a in addresses if a.strip()))
                with connect() as db:
                    result = db.execute('UPDATE machines SET manual=?,notes=? WHERE id=?', (json.dumps(addresses), notes, ident))
                    if not result.rowcount:
                        self.send(404, {'error': 'Machine introuvable.'})
                        return
                self.send(200, {'ok': True})
                self.audit('/api/manual', body, user)
            else:
                self.send(404, {'error': 'Route introuvable.'})
        except PermissionError as exc:
            if actor and self.path in AUDITED:
                self.audit(self.path, body, actor, outcome='refusé', detail=str(exc))
            self.send(403, {'error': str(exc)})
        except (ValueError, TypeError) as exc:
            if actor and self.path in AUDITED:
                self.audit(self.path, body, actor, outcome='échec', detail=str(exc))
            self.send(400, {'error': str(exc)})
        except Exception:
            if actor and self.path in AUDITED:
                self.audit(self.path, body, actor, outcome='erreur', detail='erreur interne')
            self.log_error('Erreur interne pendant la requête')
            self.send(500, {'error': 'Erreur interne. Consultez le service et réessayez.'})

    def login(self, body):
        ip = self.client_address[0]
        # L'identifiant tenté est journalisé ; le mot de passe ne l'est jamais.
        attempted = str(body.get('username', ''))[:64]
        def log(outcome, username, role=''):
            try:
                AUDIT.record(username=username, role=role, action='/api/login',
                             target=username, detail='', ip=ip, outcome=outcome)
            except Exception:
                self.log_error('Échec d’écriture du journal d’audit')
        wait = THROTTLE.retry_after(ip)
        if wait:
            log('bloqué', attempted)
            self.send(429, {'error': f'Trop de tentatives. Réessayez dans {wait} s.'})
            return
        user = ACCOUNTS.authenticate(body.get('username', ''), body.get('password', ''))
        if not user:
            THROTTLE.fail(ip)
            log('échec', attempted)
            self.send(401, {'error': 'Identifiant ou mot de passe incorrect.'})
            return
        THROTTLE.reset(ip)
        token, max_age = ACCOUNTS.create_session(user['id'])
        self.set_session_cookie(token, max_age)
        log('ok', user['username'], user['role'])
        self.send(200, {'ok': True, 'user': auth_public(user)})


if __name__ == '__main__':
    host = os.getenv('IPAM_HOST', '127.0.0.1')
    port = int(os.getenv('IPAM_PORT', '8080'))
    init_db()
    created = ACCOUNTS.bootstrap()
    if created:
        username, generated = created
        if generated:
            print(f'Compte admin initial créé : « {username} » / mot de passe « {generated} ».', flush=True)
            print('Notez-le : il n’est affiché qu’une fois. Changez-le à la première connexion.', flush=True)
        else:
            print(f'Compte admin initial « {username} » créé depuis IPAM_PASSWORD.', flush=True)
            print('Changez ce mot de passe à la première connexion (changement imposé).', flush=True)
    if host not in ('127.0.0.1', 'localhost') and os.getenv('IPAM_COOKIE_SECURE', 'false').lower() != 'true':
        print('Avertissement : écoute réseau en HTTP. Placez l’IPAM derrière HTTPS et '
              'définissez IPAM_COOKIE_SECURE=true (sinon identifiants et données transitent en clair).', flush=True)
    print(f'PVE IPAM disponible sur http://{host}:{port}', flush=True)
    server = ThreadingHTTPServer((host, port), Handler)
    JOBS.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        JOBS.stop()
        server.server_close()
