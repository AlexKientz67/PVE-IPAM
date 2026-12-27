"""Scoped, paginated address inventory. Unrecorded never means free."""
import ipaddress
import json
from datetime import datetime, timezone


def scope_for(entry):
    # Une portée identifie un sous-réseau par (CIDR, bridge, VLAN, mode), sans le
    # nœud : un même réseau de cluster est partagé par tous les nœuds.
    return {'cidr': str(ipaddress.ip_network(entry['cidr'], strict=False)),
            'bridge': entry.get('bridge', ''), 'vlan': entry.get('vlan'), 'mode': entry.get('mode', 'unknown')}


def scope_key(scope):
    return json.dumps(scope, sort_keys=True, separators=(',', ':'))


class AddressPool:
    def __init__(self, connect, inventory, dns_state):
        self.connect, self.inventory, self.dns_state = connect, inventory, dns_state

    def catalog(self):
        scopes = {}
        for machine in self.inventory()['machines']:
            if machine['active']:
                for entry in machine['network_entries']:
                    if entry.get('cidr'):
                        scope = scope_for(entry)
                        scopes[scope_key(scope)] = scope
        with self.connect() as db:
            for row in db.execute('SELECT DISTINCT scope FROM ip_reservations'):
                scopes[row['scope']] = json.loads(row['scope'])
        return scopes

    def _scope(self, value):
        if not isinstance(value, dict):
            raise ValueError('Choisissez un sous-réseau découvert.')
        try:
            scope = scope_for(value)
        except (ValueError, KeyError, TypeError):
            raise ValueError('Sous-réseau invalide.') from None
        key = scope_key(scope)
        if key not in self.catalog():
            raise ValueError('Sous-réseau absent du relevé. Rechargez les réseaux.')
        return scope, key, ipaddress.ip_network(scope['cidr'])

    def _known(self, scope, network):
        known = {}
        for machine in self.inventory()['machines']:
            if not machine['active']:
                continue
            for entry in machine['network_entries']:
                if (entry.get('cidr') and entry.get('address') and
                        all(scope_for(entry)[k] == scope[k] for k in ('bridge','vlan','mode'))
                        and ipaddress.ip_address(entry['address']) in network):
                    known.setdefault(entry['address'], set()).add(machine['name'])
        dns = self.dns_state()
        records = [r for r in dns['records'] if r['current_server'] and r['status'] == 'published'] + [
            r for r in dns.get('synced_records', []) if not r.get('stale') and not r.get('disabled')]
        hints = {}
        for record in records:
            if record['type'] in ('A', 'AAAA'):
                try:
                    if ipaddress.ip_address(record['ip']) in network:
                        hints.setdefault(record['ip'], set()).add(record['fqdn'])
                except ValueError:
                    pass
        return known, hints

    @staticmethod
    def infrastructure(ip, network):
        if network.version == 4 and network.prefixlen < 31:
            return ip in (network.network_address, network.broadcast_address)
        return network.version == 6 and network.prefixlen < 127 and ip == network.network_address

    def view(self, body):
        scope, key, network = self._scope(body.get('scope'))
        mode = body.get('filter', 'all')
        if mode not in ('all', 'known', 'reserved', 'unrecorded'):
            raise ValueError('Filtre invalide.')
        try:
            start = ipaddress.ip_address(body.get('start') or str(network.network_address))
        except ValueError:
            raise ValueError('Adresse de départ invalide.') from None
        if start not in network:
            raise ValueError('L’adresse de départ est hors du sous-réseau.')
        known, hints = self._known(scope, network)
        with self.connect() as db:
            reserved = {r['ip']: dict(r) for r in db.execute('SELECT ip,label,updated_at FROM ip_reservations WHERE scope=?', (key,))}
        observed = set(known) | set(hints)
        occupied = observed | set(reserved)
        limit, end = 64, int(network.broadcast_address)
        if mode in ('known', 'reserved'):
            candidates = sorted(int(ipaddress.ip_address(ip)) for ip in (observed if mode == 'known' else reserved))
            candidates = [i for i in candidates if i >= int(start)]
            values, next_value = candidates[:limit], candidates[limit] if len(candidates) > limit else None
        else:
            values, cursor = [], int(start)
            while cursor <= end and len(values) < limit:
                ip = ipaddress.ip_address(cursor) if network.version == 4 else ipaddress.IPv6Address(cursor)
                if mode != 'unrecorded' or (str(ip) not in occupied and not self.infrastructure(ip, network)):
                    values.append(cursor)
                cursor += 1
            next_value = cursor if cursor <= end else None
        def address(value):
            return str(ipaddress.IPv4Address(value) if network.version == 4 else ipaddress.IPv6Address(value))
        rows = []
        for value in values:
            ip = address(value)
            special = self.infrastructure(ipaddress.ip_address(ip), network)
            rows.append({'ip': ip, 'known': ip in observed, 'machines': sorted(known.get(ip, [])),
                         'dns': sorted(hints.get(ip, [])), 'reservation': reserved.get(ip), 'special': special,
                         'status': 'infrastructure' if special else 'known' if ip in observed else 'reserved' if ip in reserved else 'unrecorded',
                         'conflict': ip in observed and ip in reserved})
        special_count = 2 if network.version == 4 and network.prefixlen < 31 else 1 if network.version == 6 and network.prefixlen < 127 else 0
        usable_occupied = sum(not self.infrastructure(ipaddress.ip_address(ip), network) for ip in occupied)
        return {'scope': scope, 'rows': rows, 'next': address(next_value) if next_value is not None else None,
                'counts': {'total': str(network.num_addresses), 'known': len(observed), 'reserved': len(reserved),
                           'unrecorded': str(network.num_addresses-special_count-usable_occupied)},
                'dns_network_unconfirmed': True}

    def reserve(self, body):
        scope, key, network = self._scope(body.get('scope'))
        try:
            ip = ipaddress.ip_address(body.get('ip', ''))
        except ValueError:
            raise ValueError('Adresse IP invalide.') from None
        if ip not in network or self.infrastructure(ip, network):
            raise ValueError('Adresse hors du sous-réseau ou réservée au réseau.')
        label = body.get('label', '')
        if not isinstance(label, str) or not label.strip() or len(label) > 200:
            raise ValueError('Indiquez un libellé de réservation (200 caractères maximum).')
        known, hints = self._known(scope, network)
        with self.connect() as db:
            existing = db.execute('SELECT ip FROM ip_reservations WHERE scope=? AND ip=?', (key, str(ip))).fetchone()
            if str(ip) in set(known) | set(hints) and not existing:
                raise ValueError('Adresse déjà recensée. Choisissez une autre IP.')
            db.execute('INSERT INTO ip_reservations VALUES (?,?,?,?) ON CONFLICT(scope,ip) DO UPDATE SET label=excluded.label,updated_at=excluded.updated_at',
                       (key, str(ip), label.strip(), datetime.now(timezone.utc).isoformat()))
        return {'ok': True}

    def reserve_discovered(self, body):
        """Nomme une IP issue de la découverte : réservation dans une portée au
        niveau du CIDR (sans bridge/VLAN, car un équipement réseau n'en a pas)."""
        try:
            network = ipaddress.ip_network(str(body.get('cidr', '')), strict=False)
        except (ValueError, TypeError):
            raise ValueError('Sous-réseau invalide.') from None
        scope = {'cidr': str(network), 'bridge': '', 'vlan': None, 'mode': 'unknown'}
        key = scope_key(scope)
        try:
            ip = ipaddress.ip_address(body.get('ip', ''))
        except ValueError:
            raise ValueError('Adresse IP invalide.') from None
        if ip not in network or self.infrastructure(ip, network):
            raise ValueError('Adresse hors du sous-réseau ou réservée au réseau.')
        label = body.get('label', '')
        if not isinstance(label, str) or not label.strip() or len(label) > 200:
            raise ValueError('Indiquez un libellé (200 caractères maximum).')
        with self.connect() as db:
            db.execute('INSERT INTO ip_reservations VALUES (?,?,?,?) ON CONFLICT(scope,ip) DO UPDATE SET label=excluded.label,updated_at=excluded.updated_at',
                       (key, str(ip), label.strip(), datetime.now(timezone.utc).isoformat()))
        return {'ok': True}

    def release(self, body):
        _, key, _ = self._scope(body.get('scope'))
        try:
            ip = str(ipaddress.ip_address(body.get('ip', '')))
        except ValueError:
            raise ValueError('Adresse IP invalide.') from None
        with self.connect() as db:
            db.execute('DELETE FROM ip_reservations WHERE scope=? AND ip=?', (key, ip))
        return {'ok': True}
