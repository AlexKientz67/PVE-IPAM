"""Lecture des interfaces Proxmox et normalisation des réseaux observés."""
import ipaddress
import re


def fields(value):
    return dict(item.split('=', 1) for item in str(value).split(',') if '=' in item)


def vlan_id(value):
    try:
        number = int(value)
        return number if 1 <= number <= 4094 else None
    except (ValueError, TypeError):
        return None


def config_metadata(config, resource=None):
    interfaces = []
    for key, raw in config.items():
        if not re.fullmatch(r'net\d+', key):
            continue
        values = fields(raw)
        mac = values.get('hwaddr') or values.get('macaddr')
        if not mac:
            mac = next((v for v in values.values() if re.fullmatch(r'(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}', v)), '')
        interfaces.append({
            'id': key, 'name': values.get('name', ''), 'bridge': values.get('bridge', ''),
            'mac': mac.lower(), 'vlan': vlan_id(values.get('tag')),
            'trunks': sorted({v for raw_vlan in values.get('trunks', '').split(';')
                              if (v := vlan_id(raw_vlan)) is not None}),
        })
    tags = config.get('tags', (resource or {}).get('tags', '')) or ''
    return {'ostype': str(config.get('ostype', '')), 'tags': sorted(set(filter(None, re.split(r'[;\s]+', tags)))),
            'interfaces': sorted(interfaces, key=lambda item: int(item['id'][3:])), 'stale': False}


def attach_interfaces(addresses, metadata, agent=False):
    """Only associate a guest NIC when its MAC identifies one configured NIC."""
    interfaces = metadata.get('interfaces', [])
    for address in addresses:
        matches = []
        if agent:
            mac = address.get('mac', '').lower()
            if mac and not address.get('ambiguous_mac'):
                matches = [nic for nic in interfaces if nic['mac'] == mac]
        else:
            ident = address['interface'].replace('ipconfig', 'net')
            matches = [nic for nic in interfaces if nic['id'] == ident]
        if len(matches) == 1:
            nic = matches[0]
            address.update(bridge=nic['bridge'], nic=nic['id'], trunks=nic['trunks'],
                           vlan=nic['vlan'], mapped=True)
    return addresses


def configured_guest_addresses(addresses, metadata):
    """Keep only guest IPs that can be tied to a configured Proxmox NIC."""
    candidates = [dict(address, mapped=False) for address in addresses]
    return [address for address in attach_interfaces(candidates, metadata, agent=True)
            if address.get('mapped')]


def network_entries(machine):
    """No inferred mask or VLAN; stale observations are excluded from the summary."""
    entries, covered = [], set()
    addresses = machine['discovered'] + [{'address': a, 'source': 'Manuelle'} for a in machine['manual']]
    for address in addresses:
        if address.get('stale'):
            continue
        try:
            interface = ipaddress.ip_interface(address['address'])
        except ValueError:
            continue
        cidr = str(interface.network) if '/' in address['address'] else ''
        mapped = address.get('mapped', False)
        # A trunk permits several VLANs: it does not locate an observed IP on one of them.
        mode = 'trunk-ip' if mapped and address.get('trunks') else 'access' if mapped else 'unknown'
        entries.append({'cidr': cidr, 'bridge': address.get('bridge', ''),
                        'vlan': address.get('vlan') if mode == 'access' else None, 'mode': mode,
                        'address': str(interface.ip), 'source': address['source']})
        if mode == 'access':
            covered.add(address.get('nic'))
    metadata = machine.get('metadata', {})
    if not metadata.get('stale'):
        for nic in metadata.get('interfaces', []):
            if nic['id'] not in covered:
                entries.append({'cidr': '', 'bridge': nic['bridge'], 'vlan': nic['vlan'],
                                'mode': 'access', 'address': '', 'source': 'Configuration'})
            for vlan in nic['trunks']:
                entries.append({'cidr': '', 'bridge': nic['bridge'], 'vlan': vlan,
                                'mode': 'trunk', 'address': '', 'source': 'Trunk déclaré'})
    return entries
