const $ = id => document.getElementById(id);
const {addresses, bare, vlanKey, duplicateIPs, selectMachines, networkSummary} = IPAM;
let state = {machines: []}, editing = null, duplicates = new Set(), visible = [], networks = [];
let dnsState = {configured: false, records: []}, dnsMachine = null, dnsEditing = null;
let discoverySummary = {scans: []};
const filterIds = ['node', 'filter', 'subnet', 'vlan', 'tag'];
const requestedMachine = new URLSearchParams(location.search).get('machine');
if (requestedMachine) $('search').value = requestedMachine;
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const vlanLabel = value => value === 'unknown' ? 'Inconnu' : value === 'untagged' ? 'Sans tag explicite' : `VLAN ${value}`;
const modeLabel = mode => ({access: 'Interface configurée', trunk: 'Trunk déclaré', 'trunk-ip': 'IP sur trunk · VLAN inconnu', unknown: 'Interface non associée'}[mode] || mode);
const filters = () => Object.fromEntries(['search', ...filterIds].map(id => [id, $(id).value]));
let canWrite = true;
let canAdmin = false;
async function api(path, body) {
  const response = await fetch('/api/' + path, body === undefined ? {} : {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  if (response.status === 401) { location.replace('/login'); throw new Error('Session expirée.'); }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Erreur de connexion.');
  return data;
}
function notice(message, error=false) { $('notice').textContent = message; $('notice').className = error ? 'error' : ''; $('notice').hidden = false; }
function options(id, values, placeholder, label = value => value) {
  const selected = $(id).value;
  const choices = [...new Set(values)].sort((a,b) => a.localeCompare(b, undefined, {numeric:true}));
  $(id).innerHTML = `<option value="">${placeholder}</option>` + choices.map(v => `<option value="${esc(v)}">${esc(label(v))}</option>`).join('');
  if (choices.includes(selected)) $(id).value = selected;
}
async function refresh() {
  state = await api('inventory');
  try { dnsState = await api('dns/state'); }
  catch { dnsState = {configured: false, records: [], unavailable: true}; }
  try { discoverySummary = await api('discovery'); }
  catch { discoverySummary = {scans: []}; }
  // Keep the table usable if a previously started backend has not been restarted yet.
  const needsRestart = state.machines.some(m => !m.metadata || !m.network_entries);
  state.machines.forEach(m => { m.metadata ||= {}; m.network_entries ||= []; });
  if (needsRestart) notice('Redémarrez l’application, puis synchronisez pour charger les tags, VLAN et sous-réseaux.');
  $('setup').hidden = state.configured;
  options('node', state.machines.map(m => m.node), 'Tous les nœuds');
  options('tag', state.machines.flatMap(m => m.metadata.tags || []), 'Tous les tags');
  const entries = state.machines.flatMap(m => m.network_entries);
  options('subnet', entries.map(e => e.cidr || 'unknown'), 'Tous les sous-réseaux', v => v === 'unknown' ? 'Préfixe inconnu' : v);
  options('vlan', entries.map(vlanKey), 'Tous les VLAN', vlanLabel);
  $('last-sync').textContent = state.last_sync ? `${state.host || 'Proxmox'} · Relevé du ${new Date(state.last_sync).toLocaleString('fr-FR')}` : 'Aucune synchronisation';
  const active = state.machines.filter(m => m.active);
  duplicates = duplicateIPs(state.machines);
  $('total').textContent = active.length;
  $('addresses').textContent = new Set(active.flatMap(m => addresses(m).filter(a => !a.stale).map(a => bare(a.address)))).size;
  $('missing').textContent = active.filter(m => !addresses(m).length).length; $('conflicts').textContent = duplicates.size;
  render();
}
window.refresh = refresh;
const forwardLabels = {ok:'IP conforme', unknown:'DNS à vérifier', disabled:'DNS désactivé', unlinked:'Sans machine associée', ip_mismatch:'IP différente de la machine', shared_ip:'IP partagée entre machines'};
const reverseLabels = {ok:'PTR conforme', unknown:'PTR à vérifier', missing:'PTR manquant', mismatch:'PTR incohérent', disabled:'PTR désactivé'};
function healthMarkup(id) {
  const health = dnsState.health?.records[id];
  if (!health) return '';
  return `<div class="dns-health"><span class="${health.forward === 'ok' ? 'muted' : 'warning'}">${esc(forwardLabels[health.forward])}</span><span class="${health.reverse === 'ok' ? 'muted' : 'warning'}">${esc(reverseLabels[health.reverse])}</span>${health.ptr_targets.length && health.reverse !== 'ok' ? `<code>${health.ptr_targets.map(esc).join(', ')}</code>` : ''}${['mismatch','disabled'].includes(health.reverse) ? `<a href="${esc(dnsState.url)}" target="_blank" rel="noopener noreferrer">Corriger le PTR dans Technitium</a>` : ''}</div>`;
}
function render() {
  const selected = filters();
  visible = selectMachines(state.machines, selected, duplicates);
  $('count').textContent = `${visible.length} / ${state.machines.length}`;
  $('rows').innerHTML = visible.map(m => {
    const service = Topology.serviceFor(m);
    const identity = `<div class="machine-identity">${service.logo ? `<img src="${service.logo}" alt="" title="${esc(service.name + ' · ' + service.source)}" width="28" height="28">` : ''}<strong>${esc(m.name)}</strong></div>`;
    const nics = (m.metadata.interfaces || []).map(n => `<div class="nic-line"><code>${esc(n.id)} · ${esc(n.bridge || 'bridge inconnu')}</code><small>${esc(vlanLabel(n.vlan == null ? 'untagged' : String(n.vlan)))}${n.trunks.length ? ` · trunk ${esc(n.trunks.join(', '))}` : ''}</small></div>`).join('');
    const ips = addresses(m).map(a => `<div class="ip-line"><code>${esc(a.address)}</code><span class="source" title="${esc(a.interface || '')}">${esc(a.source)}${a.stale ? ' · ancienne' : ''}</span>${m.active && !a.stale && duplicates.has(bare(a.address)) ? '<span class="warning" title="Adresse présente sur plusieurs machines, éventuellement dans des réseaux isolés.">Partagée</span>' : ''}</div>`).join('');
    const healthState = dnsState.health?.machines[m.id];
    const healthBadge = `<button class="edit dns-health-button" data-dns-health="${esc(m.id)}" ${!m.active ? 'disabled' : ''}>${esc({ok:'DNS / PTR conformes',attention:'DNS à corriger',unknown:'DNS à vérifier'}[healthState] || 'Aucun DNS associé')}</button>`;
    const names = [...dnsState.records.filter(r => r.machine_id === m.id && r.current_server && r.status === 'published' && r.type !== 'PTR'), ...(dnsState.synced_records || []).filter(r => r.machine_ids.includes(m.id) && !r.stale && !r.disabled)].map(r => `<code class="dns-name">${esc(r.fqdn)}</code>`).join('');
    return `<tr><td>${identity}<small>${m.kind === 'qemu' ? 'VM' : 'LXC'} ${esc(m.id.split('/')[1])}</small>${names}${healthBadge}${m.notes ? `<div class="muted notes">${esc(m.notes)}</div>` : ''}</td><td>${esc(m.node)}</td><td>${ips || '<span class="muted">Aucune adresse</span>'}${m.warning ? `<div class="warning">${esc(m.warning)}</div>` : ''}</td><td class="col-adv">${nics || '<span class="muted">Non renseigné</span>'}${m.metadata.stale ? '<div class="warning">Dernière configuration connue</div>' : ''}</td><td class="col-adv">${(m.metadata.tags || []).map(t => `<span class="badge">${esc(t)}</span>`).join('') || '<span class="muted">—</span>'}</td><td><span class="state ${m.status !== 'running' || !m.active ? 'off' : ''}">${!m.active ? 'Absente' : m.status === 'running' ? 'En marche' : m.status === 'stopped' ? 'Arrêtée' : esc(m.status)}</span></td><td><div class="row-actions">${canWrite ? `<button class="edit" data-id="${esc(m.id)}">Modifier</button><button class="edit" data-dns-machine="${esc(m.id)}" ${!m.active ? 'disabled' : ''}>DNS</button>` : ''}</div></td></tr>`;
  }).join('');
  $('empty').hidden = !!visible.length;
  $('empty').querySelector('h3').textContent = state.machines.length ? 'Aucune machine dans cette vue' : 'Aucune machine';
  $('empty').querySelector('p').textContent = state.machines.length ? 'Modifiez les filtres pour élargir la recherche.' : 'Lancez une synchronisation pour charger l’inventaire Proxmox.';
  networks = networkSummary(visible, selected);
  $('network-count').textContent = networks.length;
  $('network-empty').hidden = !!networks.length;
  $('network-rows').innerHTML = networks.map((n,index) => `<tr><td>${n.cidr ? `<button class="link-button" data-pool-network="${index}" title="Ouvrir les adresses de ce sous-réseau"><code>${esc(n.cidr)}</code></button>` : '<span class="muted">Préfixe inconnu</span>'}</td><td class="col-adv"><code>${esc(n.bridge || 'Non associé')}</code><small>${esc([...n.nodes].join(', '))}</small></td><td>${esc(vlanLabel(vlanKey(n)))}</td><td class="col-adv">${esc(modeLabel(n.mode))}</td><td><span class="number">${n.machines.size}</span><div class="member-list">${[...n.machines.values()].map(esc).join(', ')}</div></td><td class="number">${n.ips.size}</td><td class="col-adv"><span class="source">${[...n.sources].map(esc).join(' · ')}</span></td></tr>`).join('');
  renderDNS();
  renderOverview();
}
function renderOverview() {
  const active = state.machines.filter(m => m.active);
  $('ov-machines').textContent = active.length;
  $('ov-machines-foot').textContent = `${state.machines.length} au total`;
  $('ov-ips').textContent = $('addresses').textContent;
  $('ov-subnets').textContent = networks.length;
  $('ov-conflicts').textContent = duplicates.size;
  $('ov-conflicts-card').classList.toggle('alert', duplicates.size > 0);
  const scans = discoverySummary.scans || [];
  const unknown = scans.reduce((sum, s) => sum + (s.unknown || 0), 0);
  $('ov-unknown').textContent = scans.length ? unknown : '—';
  $('ov-unknown-foot').textContent = scans.length ? `sur ${scans.length} sous-réseau(x) scanné(s)` : 'aucun scan effectué';
  $('ov-unknown-card').classList.toggle('alert', unknown > 0);
  const dnsRecords = [...(dnsState.records || []), ...(dnsState.synced_records || [])].filter(r => r.type !== 'PTR').length;
  $('ov-dns').textContent = dnsState.configured ? dnsRecords : '—';
  $('ov-dns-foot').textContent = dnsState.unavailable ? 'à réactiver' : dnsState.configured ? 'enregistrement(s)' : 'non configuré';
  $('ov-dns-connect').textContent = dnsState.configured ? 'Synchroniser le DNS' : 'Connecter Technitium';
}
$('ov-sync').onclick = () => $('sync').click();
$('ov-discovery').onclick = () => { location.hash = 'discovery'; };
$('ov-dns-connect').onclick = () => { if (dnsState.configured) $('dns-sync').click(); else showDNSSettings(); };
$('sync').onclick = async () => {
  $('sync').disabled = true; $('sync').textContent = 'Synchronisation…';
  try { const result = await api('sync', {}); await refresh(); notice(result.message || `${result.count} machine(s) synchronisée(s).${result.warnings ? ` ${result.warnings} avec une découverte partielle : consultez les indications dans le tableau.` : ''}`, result.count === 0); }
  catch (error) { notice(error.message, true); }
  finally { $('sync').disabled = false; $('sync').textContent = 'Synchroniser'; }
};
$('search').oninput = render;
filterIds.forEach(id => $(id).onchange = render);
$('reset').onclick = () => { ['search', ...filterIds].forEach(id => $(id).value = id === 'filter' ? 'all' : ''); render(); };
function applyDetails(on) {
  document.body.classList.toggle('details', on);
  $('toggle-details').setAttribute('aria-pressed', String(on));
  $('toggle-details').textContent = on ? 'Masquer les détails' : 'Afficher les détails';
  try { localStorage.setItem('ipam-details', on ? '1' : '0'); } catch { /* stockage indisponible */ }
}
$('toggle-details').onclick = () => applyDetails(!document.body.classList.contains('details'));
applyDetails((() => { try { return localStorage.getItem('ipam-details') === '1'; } catch { return false; } })());
$('network-rows').onclick = event => {
  const pool = event.target.closest('[data-pool-network]');
  if (pool) window.openAddressPool(networks[Number(pool.dataset.poolNetwork)]);
};
$('rows').onclick = event => {
  const dnsButton = event.target.closest('[data-dns-machine],[data-dns-health]');
  if (dnsButton) { openDNS(dnsButton.dataset.dnsMachine || dnsButton.dataset.dnsHealth); return; }
  const button = event.target.closest('[data-id]'); if (!button) return;
  editing = state.machines.find(m => m.id === button.dataset.id);
  $('edit-title').textContent = editing.name; $('manual').value = editing.manual.join('\n'); $('notes').value = editing.notes; $('edit-error').textContent = ''; $('editor').showModal();
};
$('close').onclick = $('cancel').onclick = () => $('editor').close();
$('edit-form').onsubmit = async event => {
  event.preventDefault(); $('save').disabled = true;
  try {
    await api('manual', {id:editing.id, addresses:$('manual').value.split(/\n/).map(a => a.trim()).filter(Boolean), notes:$('notes').value});
    $('editor').close(); await refresh(); notice('Adresses et notes enregistrées.');
  } catch(error) { if ($('editor').open) $('edit-error').textContent = error.message; else notice(error.message,true); }
  finally { $('save').disabled = false; }
};
function downloadCsv(filename, lines) {
  const cell = value => '"' + String(value ?? '').replace(/^[=+@\-\t\r]/, "'$&").replace(/"/g, '""') + '"';
  const url = URL.createObjectURL(new Blob(['\ufeff' + lines.map(row => row.map(cell).join(';')).join('\r\n')], {type:'text/csv;charset=utf-8'}));
  const link = document.createElement('a'); link.href=url; link.download=filename; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
$('export').onclick = () => {
  const lines = [['Machine','VMID','Type','Nœud','État','Adresse IP','Source','Interface','Bridge associé','VLAN associé','Trunks interface','Tags','Notes']];
  visible.forEach(m => (addresses(m).length ? addresses(m) : [{address:'',source:''}]).forEach(a => lines.push([
    m.name,m.id.split('/')[1],m.kind,m.node,m.status,a.address,a.source,a.interface || '',a.bridge || '',
    a.mapped && !a.trunks?.length ? vlanLabel(a.vlan == null ? 'untagged' : String(a.vlan)) : 'Inconnu',
    (a.trunks || []).join(' / '),(m.metadata.tags || []).join(' / '),m.notes])));
  downloadCsv('pve-ipam-machines.csv', lines);
};
$('export-networks').onclick = () => downloadCsv('pve-ipam-reseaux.csv', [
  ['Sous-réseau','Nœuds','Bridge','VLAN','Association','Nombre de machines','Machines','IP uniques','Adresses','Sources'],
  ...networks.map(n => [n.cidr || 'Préfixe inconnu',[...n.nodes].join(' / '),n.bridge,vlanLabel(vlanKey(n)),modeLabel(n.mode),n.machines.size,
    [...n.machines.values()].join(' / '),n.ips.size,[...n.ips].join(' / '),[...n.sources].join(' / ')])
]);
(window.IPAM_SESSION || Promise.resolve(null))
  .then(me => { if (me) { canWrite = me.role !== 'readonly'; canAdmin = me.role === 'admin'; } })
  .catch(() => {})
  .finally(() => { showView(); refresh().catch(error => notice(error.message, true)); });

function renderDNS() {
  const all = [...dnsState.records, ...(dnsState.synced_records || []).map(r => ({...r, external:true}))].filter(r => r.type !== 'PTR');
  options('dns-type', all.map(r => r.type), 'Tous les types');
  const query = $('dns-search').value.trim().toLowerCase();
  const machineNames = r => state.machines.filter(m => r.external ? r.machine_ids.includes(m.id) : m.id === r.machine_id).map(m => m.name).join(', ');
  const linkedOnly = $('dns-linked-only').getAttribute('aria-pressed') === 'true';
  const linkedToMachine = r => (r.external || r.current_server) && state.machines.some(m => m.active && (r.external ? (r.machine_ids || []).includes(m.id) : m.id === r.machine_id));
  const issuesOnly = $('dns-issues-only').getAttribute('aria-pressed') === 'true';
  const records = all.filter(r => (!issuesOnly || (dnsState.health?.records[r.id] && (dnsState.health.records[r.id].forward !== 'ok' || dnsState.health.records[r.id].reverse !== 'ok'))) && (!linkedOnly || linkedToMachine(r)) && (!$('dns-type').value || r.type === $('dns-type').value) &&
    [r.fqdn,r.zone,r.ip,r.target,r.value,machineNames(r)].join(' ').toLowerCase().includes(query));
  $('dns-count').textContent = `${records.length} / ${all.length}`;
  $('dns-server-status').textContent = dnsState.unavailable ? 'Redémarrez l’application pour activer Technitium DNS.'
    : dnsState.configured ? `Technitium · ${dnsState.url}` : 'Technitium DNS · non configuré';
  $('dns-settings-open').textContent = dnsState.configured ? 'Paramètres Technitium' : 'Connecter Technitium';
  $('dns-sync').disabled = !dnsState.configured;
  $('dns-sync-status').textContent = [dnsState.last_dns_sync ? `Dernier relevé DNS : ${new Date(dnsState.last_dns_sync).toLocaleString('fr-FR')}` : 'Aucun relevé DNS', ...(dnsState.dns_warnings || [])].join(' · ');
  $('dns-empty').hidden = !!records.length;
  $('dns-rows').innerHTML = records.map(record => {
    const machine = state.machines.find(m => m.id === record.machine_id);
    const isPTR = record.type === 'PTR';
    const name = isPTR ? record.target : record.fqdn;
    const reverse = ['A','AAAA'].includes(record.type) ? `<button class="edit" data-dns-reverse="${esc(record.id)}" data-external="${!!record.external}" ${(record.external ? record.stale || record.disabled || !record.ip : !record.current_server || !machine?.active || record.status !== 'published') ? 'disabled' : ''}>Reverse DNS</button>` : '';
    const linkedMachine = record.external && state.machines.find(m => m.active && record.machine_ids.includes(m.id));
    const actions = record.external ? `${linkedMachine && ['A','AAAA'].includes(record.type) ? `<button class="edit" data-dns-external-edit="${esc(record.id)}" ${record.stale || record.disabled ? 'disabled' : ''}>Modifier</button>` : '<span class="muted">Lecture seule</span>'}${reverse}` :
      `${isPTR ? '' : `<button class="edit" data-dns-edit="${esc(record.id)}" ${!record.current_server || !machine?.active ? 'disabled' : ''}>Modifier</button>`}${reverse}<button class="edit" data-dns-delete="${esc(record.id)}" ${!record.current_server ? 'disabled' : ''}>Retirer</button>`;
    const status = record.external ? record.stale ? 'Ancien relevé' : record.disabled ? 'Désactivé' : 'Synchronisé'
      : !record.current_server ? 'Autre serveur' : record.status === 'published' ? 'Publication confirmée' : record.status === 'pending' ? 'À vérifier' : 'Erreur · à vérifier';
    return `<tr><td><code>${esc(name)}</code>${isPTR ? `<small>${esc(record.fqdn)}</small>` : ''}<small>${esc(record.zone)}</small></td><td>${esc(machineNames(record) || '—')}</td><td><code>${esc(record.external ? record.value : record.ip)}</code></td><td>${esc(record.type)}<small>${esc(record.ttl)} s</small></td><td><span class="state ${record.stale || record.disabled ? 'off' : record.status === 'error' ? 'failed' : ''}">${status}</span>${healthMarkup(record.id)}${record.updated_at ? `<small>${esc(new Date(record.updated_at).toLocaleString('fr-FR'))}</small>` : ''}${record.error ? `<p class="form-error">${esc(record.error)}</p>` : ''}</td><td><div class="row-actions">${actions}</div></td></tr>`;
  }).join('');
}
$('dns-search').oninput = $('dns-type').onchange = renderDNS;
$('dns-issues-only').onclick = () => {
  const button = $('dns-issues-only');
  button.setAttribute('aria-pressed',String(button.getAttribute('aria-pressed') !== 'true'));
  renderDNS();
};
$('dns-linked-only').onclick = () => {
  const button = $('dns-linked-only');
  button.setAttribute('aria-pressed', String(button.getAttribute('aria-pressed') !== 'true'));
  renderDNS();
};
$('dns-sync').onclick = async () => {
  $('dns-sync').disabled = true; $('dns-sync').textContent = 'Synchronisation…';
  try { const result = await api('dns/sync', {}); await refresh(); notice(result.message); }
  catch (error) { notice(error.message, true); }
  finally { $('dns-sync').disabled = !dnsState.configured; $('dns-sync').textContent = 'Synchroniser le DNS'; }
};
function populateDnsSettings() {
  $('dns-settings-error').textContent = '';
  $('dns-url').value = dnsState.url || '';
  $('dns-token').value = '';
  $('dns-token').placeholder = dnsState.has_token ? 'Laisser vide pour conserver le jeton' : 'Votre jeton Technitium';
  $('dns-token-help').textContent = dnsState.has_token ? 'Un jeton est déjà enregistré. Laissez ce champ vide pour le conserver sur le même serveur.' : 'Le jeton est conservé côté serveur et n’est jamais renvoyé au navigateur.';
  $('dns-verify-tls').checked = dnsState.verify_tls !== false;
  $('admin-dns-state').textContent = dnsState.unavailable ? 'à redémarrer' : dnsState.configured ? `connecté · ${dnsState.url}` : 'non configuré';
}
function showDNSSettings() { location.hash = 'admin'; }
const OIDC_FIELDS = {issuer:'oidc-issuer', client_id:'oidc-client-id', scopes:'oidc-scopes', base_url:'oidc-base-url', group_claim:'oidc-group-claim', username_claim:'oidc-username-claim', group_admin:'oidc-group-admin', group_user:'oidc-group-user', group_readonly:'oidc-group-readonly'};
function populateOidc(s) {
  $('oidc-error').textContent = '';
  $('oidc-enabled').checked = !!s.enabled;
  for (const [key, id] of Object.entries(OIDC_FIELDS)) $(id).value = s[key] || '';
  $('oidc-client-secret').value = '';
  $('oidc-client-secret').placeholder = s.has_secret ? 'Laisser vide pour conserver le secret' : 'Votre secret client';
  $('oidc-secret-help').textContent = s.has_secret ? 'Un secret est déjà enregistré. Laissez ce champ vide pour le conserver.' : 'Le secret est conservé côté serveur et n’est jamais renvoyé au navigateur.';
  $('oidc-redirect').textContent = s.redirect_uri || '—';
  $('oidc-state').textContent = s.configured ? 'activé' : s.enabled ? 'incomplet' : 'désactivé';
}
async function loadOidc() {
  try { populateOidc(await api('oidc/settings')); }
  catch (error) { $('oidc-error').textContent = error.message; }
}
$('oidc-form').onsubmit = async event => {
  event.preventDefault();
  const body = {enabled: $('oidc-enabled').checked, client_secret: $('oidc-client-secret').value};
  for (const [key, id] of Object.entries(OIDC_FIELDS)) body[key] = $(id).value.trim();
  $('oidc-save').disabled = true; $('oidc-error').textContent = '';
  try { const result = await api('oidc/settings', body); await loadOidc(); notice(result.message); }
  catch (error) { $('oidc-error').textContent = error.message; }
  finally { $('oidc-save').disabled = false; }
};
window.loadAdmin = () => { populateDnsSettings(); if (window.loadSchedule) window.loadSchedule(); if (window.loadUsers) window.loadUsers(); if (canAdmin) loadOidc(); };
$('dns-settings-open').onclick = showDNSSettings;
$('dns-settings-form').onsubmit = async event => {
  event.preventDefault();
  const body = {url:$('dns-url').value.trim(), token:$('dns-token').value, verify_tls:$('dns-verify-tls').checked};
  $('dns-settings-save').disabled = true; $('dns-settings-error').textContent = '';
  try {
    const result = await api('dns/settings',body);
    await refresh(); populateDnsSettings(); notice(result.message);
  } catch(error) { $('dns-settings-error').textContent = error.message; }
  finally { $('dns-settings-save').disabled = false; }
};
function dnsIPOptions(machine, type) {
  const choices = new Map();
  addresses(machine).filter(a => !a.stale).forEach(a => {
    const ip = bare(a.address);
    if (type && (ip.includes(':') ? 'AAAA' : 'A') !== type) return;
    if (!choices.has(ip)) choices.set(ip, new Set());
    choices.get(ip).add([a.interface, a.source].filter(Boolean).join(' · '));
  });
  return [...choices].map(([ip, sources]) => ({ip, label:`${ip} — ${[...sources].join(' / ')}`}));
}
async function loadDNSZones() {
  $('dns-publish').disabled = true;
  $('dns-refresh-zones').disabled = true;
  const chosen = dnsEditing?.zone || $('dns-zone').value;
  try {
    const result = await api('dns/zones');
    if (!$('dns-dialog').open) return;
    $('dns-zone').innerHTML = '<option value="">Choisir une zone</option>' + result.zones.map(zone => `<option value="${esc(zone)}">${esc(zone)}</option>`).join('');
    if (result.zones.includes(chosen)) $('dns-zone').value = chosen;
    else if (!dnsEditing && result.zones.length === 1) $('dns-zone').value = result.zones[0];
    $('dns-zone').disabled = !!dnsEditing;
    $('dns-error').textContent = !result.zones.length ? 'Aucune zone primaire active accessible. Créez la zone dans Technitium ou vérifiez les permissions du jeton.'
      : dnsEditing && !result.zones.includes(chosen) ? 'La zone de cet enregistrement n’est plus disponible.' : '';
    updateDNSPreview();
  } catch(error) { $('dns-error').textContent = error.message; }
  finally { $('dns-refresh-zones').disabled = false; }
}
async function openDNS(machineId, record = null, createNew = false) {
  if (!dnsState.configured) { showDNSSettings(); return; }
  dnsMachine = state.machines.find(m => m.id === machineId);
  if (!dnsMachine?.active) { notice('Cette machine n’est plus présente dans l’inventaire.',true); return; }
  const existing = [...dnsState.records.filter(r => r.current_server && r.machine_id === machineId && ['A','AAAA'].includes(r.type)),
    ...(dnsState.synced_records || []).filter(r => r.machine_ids.includes(machineId) && ['A','AAAA'].includes(r.type)).map(r => ({...r, external:true}))];
  if (!record && !createNew && existing.length) record = existing[0];
  dnsEditing = record;
  $('dns-create-ptr').checked = false;
  $('dns-existing').hidden = !existing.length;
  $('dns-existing').innerHTML = existing.map(r => `<div class="dns-existing-row"><div><code>${esc(r.fqdn)}</code><small>${esc(r.type)} · ${esc(r.ip)} · TTL ${esc(r.ttl)} s</small>${healthMarkup(r.id)}</div><button type="button" data-existing="${esc(r.id)}">Consulter / modifier</button></div>`).join('');
  $('dns-existing').onclick = event => {
    const button = event.target.closest('[data-existing]');
    if (button) openDNS(machineId, existing.find(r => r.id === button.dataset.existing));
  };
  $('dns-health-detail').innerHTML = record ? healthMarkup(record.id) : '';
  $('dns-form-ptr').hidden = !record;
  $('dns-form-ptr').disabled = !!record && (record.external ? record.stale || record.disabled : record.status !== 'published');
  $('dns-machine-name').textContent = `${dnsMachine.name} · ${dnsMachine.id}`;
  $('dns-title').textContent = record ? 'Modifier la publication DNS' : 'Publier un nom DNS';
  $('dns-name').value = record ? record.fqdn : dnsMachine.name.toLowerCase();
  $('dns-name').disabled = false;
  $('dns-zone').innerHTML = '<option value="">Chargement…</option>';
  $('dns-zone').disabled = true;
  $('dns-ttl').value = record?.ttl || 300;
  $('dns-error').textContent = '';
  $('dns-preview').textContent = 'Chargement des zones…';
  const choices = dnsIPOptions(dnsMachine, record?.type);
  $('dns-ip').innerHTML = '<option value="">Choisir une adresse IP</option>' + choices.map(a => `<option value="${esc(a.ip)}">${esc(a.label)}</option>`).join('');
  if (record && choices.some(a => a.ip === record.ip)) $('dns-ip').value = record.ip;
  else if (choices.length === 1) $('dns-ip').value = choices[0].ip;
  $('dns-publish').textContent = record ? 'Mettre à jour le DNS' : 'Publier dans le DNS';
  $('dns-publish').disabled = true;
  if (!$('dns-dialog').open) $('dns-dialog').showModal();
  await loadDNSZones();
  if (!choices.length) { $('dns-error').textContent = 'Aucune IP actuelle disponible. Complétez les adresses de cette machine avant de publier.'; $('dns-publish').disabled = true; }
}
function updateDNSPreview() {
  const zone = $('dns-zone').value;
  const name = $('dns-name').value.trim().toLowerCase().replace(/\.$/,'');
  const ip = $('dns-ip').value;
  const fqdn = !name || name === '@' ? zone : name === zone || name.endsWith('.'+zone) ? name : `${name}.${zone}`;
  $('dns-preview').textContent = zone && ip ? `${fqdn}  →  ${ip}\n${ip.includes(':') ? 'AAAA' : 'A'} · TTL ${$('dns-ttl').value} s` : 'Choisissez une zone et une adresse IP.';
  $('dns-publish').disabled = !zone || !ip || !!(dnsEditing?.external && (dnsEditing.stale || dnsEditing.disabled));
}
['dns-name','dns-zone','dns-ip','dns-ttl'].forEach(id => $(id).addEventListener('input',updateDNSPreview));
$('dns-refresh-zones').onclick = loadDNSZones;
$('dns-close').onclick = $('dns-cancel').onclick = () => $('dns-dialog').close();
$('dns-form').onsubmit = async event => {
  event.preventDefault();
  const body = {machine_id:dnsMachine.id, zone:$('dns-zone').value, name:$('dns-name').value.trim(),
    ip:$('dns-ip').value, ttl:Number($('dns-ttl').value), ...(dnsEditing ? dnsEditing.external ? {external_id:dnsEditing.id} : {record_id:dnsEditing.id} : {})};
  const createPTR = $('dns-create-ptr').checked;
  $('dns-publish').disabled = true; $('dns-error').textContent = '';
  try {
    const result = await api(dnsEditing?.external ? 'dns/external/update' : 'dns/publish',body);
    $('dns-dialog').close();
    notice(result.message);
    if (createPTR) await openReverse(result.external_id || result.record_id, !!result.external_id, true);
    await refresh();
  } catch(error) {
    if ($('dns-dialog').open) $('dns-error').textContent = error.message; else notice(error.message,true);
    try { await refresh(); } catch { /* Keep the publication error visible. */ }
  } finally { updateDNSPreview(); }
};
$('dns-rows').onclick = async event => {
  const externalEdit = event.target.closest('[data-dns-external-edit]');
  if (externalEdit) {
    const record = dnsState.synced_records.find(r => r.id === externalEdit.dataset.dnsExternalEdit);
    const machine = state.machines.find(m => m.active && record?.machine_ids.includes(m.id));
    if (machine) await openDNS(machine.id, {...record, external:true});
    return;
  }
  const reverse = event.target.closest('[data-dns-reverse]');
  if (reverse) { await openReverse(reverse.dataset.dnsReverse, reverse.dataset.external === 'true'); return; }
  const edit = event.target.closest('[data-dns-edit]');
  if (edit) {
    const record = dnsState.records.find(r => r.id === edit.dataset.dnsEdit);
    if (record) await openDNS(record.machine_id,record);
    return;
  }
  const remove = event.target.closest('[data-dns-delete]');
  if (!remove) return;
  const record = dnsState.records.find(r => r.id === remove.dataset.dnsDelete);
  if (!record || !window.confirm(`${IPAMLocale.t('Retirer la publication DNS gérée par l’IPAM ?')}\n${record.type === 'PTR' ? record.target : record.fqdn} (${record.type}) ↔ ${record.ip}`)) return;
  remove.disabled = true;
  try { const result = await api('dns/delete',{record_id:record.id}); await refresh(); notice(result.message); }
  catch(error) { notice(error.message,true); remove.disabled = false; try { await refresh(); } catch {} }
};

let reversePlan = null;
async function openReverse(recordId, external = false, autoCreate = false) {
  reversePlan = null;
  $('reverse-error').textContent = '';
  $('reverse-preview').textContent = 'Vérification de la zone inverse…';
  $('reverse-zone').value = '';
  $('reverse-zone').disabled = true;
  $('reverse-zone-help').textContent = '';
  $('reverse-create-label').hidden = true;
  $('reverse-create-zone').checked = false;
  $('reverse-publish').disabled = true;
  $('reverse-dialog').showModal();
  try {
    const plan = await api('dns/reverse/preview', external ? {external_id: recordId} : {record_id: recordId});
    if (!$('reverse-dialog').open) return;
    reversePlan = plan;
    $('reverse-preview').textContent = `${plan.ip} → ${plan.target}\nPTR · TTL ${plan.ttl} s`;
    $('reverse-zone').value = plan.zone;
    $('reverse-zone').disabled = plan.zone_exists;
    $('reverse-create-label').hidden = plan.zone_exists;
    $('reverse-zone-help').textContent = plan.zone_exists ? 'Zone inverse existante. Le PTR sera ajouté sans remplacer les autres enregistrements.'
      : `Aucune zone inverse visible. Proposition ${plan.proposal}, modifiable selon ton plan DNS. La création nécessite le droit Modify sur la section Zones.`;
    updateReverseButton();
    if (autoCreate && plan.zone_exists) $('reverse-form').requestSubmit();
  } catch(error) { $('reverse-error').textContent = error.message; }
}
function updateReverseButton() {
  $('reverse-publish').disabled = !reversePlan || !($('reverse-zone').value.trim()) || (!reversePlan.zone_exists && !$('reverse-create-zone').checked);
}
$('reverse-zone').oninput = $('reverse-create-zone').onchange = updateReverseButton;
$('reverse-close').onclick = $('reverse-cancel').onclick = () => $('reverse-dialog').close();
$('reverse-form').onsubmit = async event => {
  event.preventDefault();
  if (!reversePlan) return;
  $('reverse-publish').disabled = true;
  $('reverse-error').textContent = '';
  try {
    const result = await api('dns/reverse', {record_id:reversePlan.record_id, external_id:reversePlan.external_id, zone:$('reverse-zone').value.trim(), create_zone:$('reverse-create-zone').checked});
    $('reverse-dialog').close(); await refresh(); notice(result.message);
  } catch(error) {
    if ($('reverse-dialog').open) $('reverse-error').textContent = error.message; else notice(error.message,true);
    try { await refresh(); } catch {}
  } finally { updateReverseButton(); }
};

const VIEWS = ['overview','machines','networks','discovery','dns','admin','audit'];
const VIEW_TITLES = {overview:'Vue d’ensemble', machines:'Inventaire réseau', networks:'Réseaux découverts', discovery:'Découverte réseau', dns:'Enregistrements DNS', admin:'Administration', audit:'Journal d’audit'};
function showView() {
  let view = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'overview';
  if (view === 'admin' && !canWrite) view = 'overview';
  if (view === 'audit' && !canAdmin) view = 'overview';
  VIEWS.forEach(id => $(id).hidden = id !== view);
  const inventory = view === 'machines' || view === 'networks';
  $('inventory-stats').hidden = !inventory;
  $('inventory-filters').hidden = !inventory;
  $('sync').hidden = !inventory || !canWrite;
  $('page-title').textContent = VIEW_TITLES[view];
  document.querySelectorAll('.side-nav a[data-view]').forEach(link => {
    if (link.dataset.view === view) link.setAttribute('aria-current','page'); else link.removeAttribute('aria-current');
  });
  if (view === 'discovery' && window.loadDiscovery) window.loadDiscovery();
  if (view === 'admin' && window.loadAdmin) window.loadAdmin();
  if (view === 'audit' && window.loadAudit) window.loadAudit();
  window.scrollTo(0,0);
}
window.showView = showView;
window.addEventListener('hashchange', showView);
showView();
document.querySelectorAll('.side-nav a[href^="#"]').forEach(link => link.addEventListener('click', event => {
  event.preventDefault();
  history.pushState(null, '', link.hash);
  showView();
}));
window.addEventListener('load', () => window.scrollTo(0,0));

$('dns-new').onclick = () => openDNS(dnsMachine.id, null, true);
$('dns-form-ptr').onclick = () => {
  if (dnsEditing) openReverse(dnsEditing.id, !!dnsEditing.external);
};
