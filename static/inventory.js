/* Shared, DOM-free inventory and network filtering. */
(function (root) {
  const addresses = m => [...m.discovered, ...m.manual.map(address => ({address, source: 'Manuelle'}))];
  const bare = address => address.split('/')[0];
  const vlanKey = e => ['unknown', 'trunk-ip'].includes(e.mode) ? 'unknown' : e.vlan == null ? 'untagged' : String(e.vlan);
  const networkMatch = (entry, filters) => (!filters.subnet || (entry.cidr || 'unknown') === filters.subnet)
    && (!filters.vlan || vlanKey(entry) === filters.vlan);
  function duplicateIPs(machines) {
    const owners = new Map();
    machines.filter(m => m.active).forEach(m => new Set(addresses(m).filter(a => !a.stale).map(a => bare(a.address)))
      .forEach(ip => owners.set(ip, (owners.get(ip) || 0) + 1)));
    return new Set([...owners].filter(([, count]) => count > 1).map(([ip]) => ip));
  }
  function selectMachines(machines, filters, duplicates = duplicateIPs(machines)) {
    const query = (filters.search || '').toLowerCase().trim();
    return machines.filter(m => {
      if (filters.filter === 'archived' ? m.active : !m.active) return false;
      if (filters.node && m.node !== filters.node) return false;
      if (filters.tag && !(m.metadata.tags || []).includes(filters.tag)) return false;
      if ((filters.subnet || filters.vlan) && !m.network_entries.some(e => networkMatch(e, filters))) return false;
      if (filters.filter === 'missing' && addresses(m).length) return false;
      if (filters.filter === 'conflict' && !addresses(m).some(a => !a.stale && duplicates.has(bare(a.address)))) return false;
      if (['qemu', 'lxc'].includes(filters.filter) && m.kind !== filters.filter) return false;
      return [m.name, m.id, m.node, m.notes, ...(m.metadata.tags || []),
        ...addresses(m).map(a => a.address), ...m.network_entries.map(e => e.cidr),
        ...(m.metadata.interfaces || []).map(n => n.bridge)].join(' ').toLowerCase().includes(query);
    });
  }
  function networkSummary(machines, filters = {}) {
    // Un même sous-réseau (CIDR + bridge + VLAN + mode) est regroupé sur une
    // seule ligne, même s'il est présent sur plusieurs nœuds du cluster.
    const groups = new Map();
    for (const m of machines.filter(m => m.active)) {
      for (const entry of m.network_entries.filter(e => networkMatch(e, filters))) {
        const key = JSON.stringify([entry.cidr, entry.bridge, entry.vlan, entry.mode]);
        if (!groups.has(key)) groups.set(key, {...entry, nodes: new Set(), machines: new Map(), ips: new Set(), sources: new Set()});
        const group = groups.get(key);
        group.nodes.add(m.node);
        group.machines.set(m.id, m.name);
        if (entry.address) group.ips.add(entry.address);
        group.sources.add(entry.source);
      }
    }
    // node reste défini quand le sous-réseau n'existe que sur un nœud (utile au
    // ciblage de l'explorateur d'IP, dont les réservations sont par nœud).
    for (const group of groups.values()) group.node = group.nodes.size === 1 ? [...group.nodes][0] : null;
    return [...groups.values()].sort((a, b) => Number(!a.cidr) - Number(!b.cidr)
      || [a.cidr, a.bridge, a.vlan ?? ''].join('|')
      .localeCompare([b.cidr, b.bridge, b.vlan ?? ''].join('|'), undefined, {numeric: true}));
  }
  const api = {addresses, bare, vlanKey, networkMatch, duplicateIPs, selectMachines, networkSummary};
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.IPAM = api;
})(globalThis);
