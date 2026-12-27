"""Découverte réseau active, bornée et sans dépendance externe.

On ne scanne qu'un sous-réseau IPv4 explicitement choisi et de taille limitée.
Un hôte est considéré « vivant » si un ping ICMP aboutit, ou à défaut si une
sonde TCP obtient une réponse (connexion établie OU refusée — dans les deux cas
la pile IP de l'hôte a répondu). Les résultats du dernier scan par sous-réseau
sont conservés en base ; l'appartenance à l'inventaire (connue/inconnue) est
recalculée à la lecture, pour refléter l'inventaire courant.
"""
import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

# ICMP d'abord (1 sonde, rapide à échouer sur hôte mort) ; TCP en repli pour les
# hôtes qui bloquent l'ICMP mais répondent sur un port courant.
PROBE_PORTS = (80, 443, 22, 445)
MAX_HOSTS = 512          # ~ /23 : borne le temps de scan d'une requête.
WORKERS = 96
TCP_TIMEOUT = 0.5        # secondes, par port
PING_TIMEOUT = 1         # secondes
IS_DARWIN = platform.system() == 'Darwin'
IS_WINDOWS = platform.system() == 'Windows'


def _host(value):
    """Adresse d'hôte (sans préfixe) d'une valeur, ou '' si invalide."""
    if not value:
        return ''
    try:
        return str(ipaddress.ip_interface(str(value)).ip)
    except ValueError:
        return ''


def _ping_cmd(ip):
    if IS_DARWIN:
        return ['ping', '-c', '1', '-n', '-t', str(PING_TIMEOUT), ip]
    if IS_WINDOWS:
        return ['ping', '-n', '1', '-w', str(PING_TIMEOUT * 1000), ip]
    return ['ping', '-c', '1', '-n', '-W', str(PING_TIMEOUT), ip]


def _ping_alive(ip):
    try:
        done = subprocess.run(_ping_cmd(ip), stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=PING_TIMEOUT + 1)
        return 'icmp' if done.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def _tcp_alive(ip):
    for port in PROBE_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=TCP_TIMEOUT):
                return f'tcp/{port}'
        except ConnectionRefusedError:
            return f'tcp/{port} (refusé)'   # l'hôte a répondu : il est vivant
        except (OSError, socket.timeout):
            continue
    return None


def _probe(ip):
    return _ping_alive(ip) or _tcp_alive(ip)


def _neighbors():
    """Table IP → MAC lue depuis le cache de voisinage du système (best-effort)."""
    table = {}
    try:
        if IS_DARWIN:
            out = subprocess.run(['arp', '-an'], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                m = re.search(r'\(([0-9.]+)\) at ([0-9a-fA-F:]{11,17})', line)
                if m and m.group(2).lower() != 'ff:ff:ff:ff:ff:ff':
                    table[m.group(1)] = m.group(2).lower()
        elif IS_WINDOWS:
            out = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                m = re.search(r'([0-9.]+)\s+([0-9a-fA-F-]{11,17})', line)
                if m:
                    table[m.group(1)] = m.group(2).lower().replace('-', ':')
        else:
            out = subprocess.run(['ip', 'neigh'], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                parts = line.split()
                if 'lladdr' in parts:
                    table[parts[0]] = parts[parts.index('lladdr') + 1].lower()
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return table


def _rdns_batch(ips):
    """DNS inverse borné : chaque résolution a une limite de temps stricte afin
    qu'un résolveur lent ne bloque jamais la réponse HTTP."""
    names = {}
    if not ips:
        return names

    def one(ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except (OSError, socket.herror, socket.gaierror):
            return ''
    with ThreadPoolExecutor(max_workers=min(32, len(ips))) as pool:
        futures = {ip: pool.submit(one, ip) for ip in ips}
        for ip, future in futures.items():
            try:
                names[ip] = future.result(timeout=1.5)
            except Exception:
                names[ip] = ''
    return names


class Discovery:
    def __init__(self, connect, inventory, namer=None):
        self.connect = connect
        self.inventory = inventory
        # Rappel optionnel pour nommer (réserver) une IP : {cidr, ip, label}.
        self.namer = namer

    def subnets(self):
        """Sous-réseaux IPv4 scannables (de taille raisonnable) de l'inventaire."""
        nets = set()
        for machine in self.inventory()['machines']:
            for entry in machine.get('network_entries', []):
                cidr = entry.get('cidr')
                if not cidr or ':' in cidr:
                    continue
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                if net.version == 4 and net.num_addresses <= MAX_HOSTS + 2:
                    nets.add(str(net))
        return sorted(nets, key=lambda c: ipaddress.ip_network(c))

    def _known_ips(self):
        """IP connues de l'inventaire → libellé (nom de machine ou réservation)."""
        known = {}
        for machine in self.inventory()['machines']:
            for entry in machine.get('network_entries', []):
                ip = _host(entry.get('address'))
                if ip:
                    known.setdefault(ip, machine['name'])
            for address in machine.get('manual', []):
                ip = _host(address)
                if ip:
                    known.setdefault(ip, machine['name'])
        with self.connect() as db:
            for row in db.execute('SELECT ip,label FROM ip_reservations'):
                known.setdefault(row['ip'], row['label'])
        return known

    def scan(self, body):
        cidr = (body or {}).get('cidr', '')
        try:
            net = ipaddress.ip_network(str(cidr), strict=False)
        except ValueError:
            raise ValueError('Sous-réseau invalide.')
        if net.version != 4:
            raise ValueError('Le scan ne prend en charge que l’IPv4.')
        hosts = list(net.hosts()) or list(net)
        if not hosts:
            raise ValueError('Sous-réseau sans hôte à scanner.')
        if len(hosts) > MAX_HOSTS:
            raise ValueError(f'Sous-réseau trop grand ({len(hosts)} hôtes, maximum {MAX_HOSTS}). '
                             'Choisissez un préfixe plus précis.')
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            probed = list(pool.map(lambda ip: (str(ip), _probe(str(ip))), hosts))
        alive = [(ip, via) for ip, via in probed if via]
        macs = _neighbors()
        names = _rdns_batch([ip for ip, _ in alive])
        # Nommage automatique : un hôte dont le reverse DNS a résolu (donc déjà un
        # nom/PTR dans le DNS) est réservé tout seul avec ce nom, sauf s'il est déjà
        # connu (machine ou nom posé à la main : on n'écrase jamais). Purement local,
        # aucune écriture Technitium. Les erreurs (IP d'infra, etc.) sont ignorées.
        if self.namer:
            known = self._known_ips()
            for ip, _ in alive:
                name = (names.get(ip) or '').strip().rstrip('.')
                if name and ip not in known:
                    try:
                        self.namer({'cidr': str(net), 'ip': ip, 'label': name})
                    except ValueError:
                        pass
        at = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute('DELETE FROM discovered_hosts WHERE scope=?', (str(net),))
            db.executemany(
                'INSERT INTO discovered_hosts (scope,ip,via,mac,hostname,seen_at) VALUES (?,?,?,?,?,?)',
                [(str(net), ip, via, macs.get(ip, ''), names.get(ip, ''), at) for ip, via in alive])
        return self._result(str(net))

    def latest(self):
        with self.connect() as db:
            scopes = [row['scope'] for row in
                      db.execute('SELECT DISTINCT scope FROM discovered_hosts ORDER BY scope')]
        return {'subnets': self.subnets(), 'scans': [self._result(scope) for scope in scopes]}

    def _result(self, scope):
        known = self._known_ips()
        with self.connect() as db:
            rows = [dict(r) for r in db.execute(
                'SELECT ip,via,mac,hostname,seen_at FROM discovered_hosts WHERE scope=?', (scope,))]
        rows.sort(key=lambda r: int(ipaddress.ip_address(r['ip'])))
        for row in rows:
            row['known'] = row['ip'] in known
            row['label'] = known.get(row['ip'], '')
        at = rows[0]['seen_at'] if rows else None
        return {'scope': scope, 'at': at, 'hosts': rows, 'alive': len(rows),
                'unknown': sum(not r['known'] for r in rows)}
