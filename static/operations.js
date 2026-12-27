/* Automatic synchronization controls and scoped address reservations. */
(() => {
  let jobs = {}, lastFinished = '', polling = false;
  const date = value => value ? new Date(value).toLocaleString(document.documentElement.lang === 'en' ? 'en-GB' : 'fr-FR') : '—';
  function showJobs() {
    const running = Object.values(jobs).some(job => job.running);
    const failed = Object.values(jobs).some(job => job.error || job.warnings?.length);
    $('schedule-summary').innerHTML = Object.entries(jobs).filter(([,job])=>job.interval_minutes || job.error || job.warnings?.length).map(([name,job])=>`<span>${name === 'dns' ? 'Technitium' : 'Proxmox'} · <span>Dernier succès complet</span> : ${esc(date(job.last_success))}</span>`).join(' · ') + (running ? '<br><span>Synchronisation en cours…</span>' : failed ? '<br><span class="warning">Synchronisation à vérifier — consultez Planification.</span>' : '');
    for (const [name, job] of Object.entries(jobs)) {
      $(`schedule-${name}-status`).innerHTML = `<p><span>Dernier succès complet</span> : ${esc(date(job.last_success))}</p><p><span>Dernière tentative</span> : ${esc(date(job.last_attempt))}</p><p><span>Prochaine exécution</span> : ${job.interval_minutes ? esc(job.next_run ? date(job.next_run) : 'Dès activation') : '<span>Désactivée</span>'}</p>${job.running ? '<p>Synchronisation en cours…</p>' : ''}${job.error ? `<p class="form-error">${esc(job.error)}</p>` : ''}${(job.warnings || []).map(w => `<p class="warning">${esc(w)}</p>`).join('')}`;
    }
  }
  async function loadJobs() {
    const result = await api('sync/settings'); jobs = result.jobs; showJobs(); return result;
  }
  window.loadSchedule = async () => {
    $('schedule-error').textContent = '';
    try { await loadJobs(); for (const name of ['proxmox','dns']) $(`schedule-${name}`).value = jobs[name].interval_minutes; }
    catch (error) { $('schedule-error').textContent = error.message; }
  };
  $('schedule-form').onsubmit = async event => {
    event.preventDefault(); $('schedule-save').disabled = true; $('schedule-error').textContent = '';
    try {
      const result = await api('sync/settings', {proxmox:Number($('schedule-proxmox').value),dns:Number($('schedule-dns').value)});
      jobs = result.jobs; showJobs(); notice('Planification enregistrée.');
    } catch (error) { $('schedule-error').textContent = error.message; }
    finally { $('schedule-save').disabled = false; }
  };
  async function pollJobs() {
    if (polling || document.hidden) return;
    polling = true;
    try {
      await loadJobs();
      const finished = JSON.stringify(Object.values(jobs).map(j => j.last_finished));
      // Do not replace an in-progress form while a background sync finishes.
      if (!document.querySelector('dialog[open]')) {
        if (lastFinished && lastFinished !== finished) await refresh();
        lastFinished = finished;
      }
    } catch { $('schedule-summary').textContent = 'État des synchronisations indisponible.'; }
    finally { polling = false; }
  }
  pollJobs(); setInterval(pollJobs, 10000);
  document.addEventListener('visibilitychange', pollJobs);

  let scopes = [], pool = null, history = [], currentStart = '', requestNumber = 0;
  const scopeMatches = (a,b) => ['cidr','bridge','vlan','mode'].every(k => (a[k] ?? null) === (b[k] ?? null));
  const currentScope = () => scopes[Number($('pool-scope').value)];
  const statusLabel = {known:'Connue',reserved:'Réservée',unrecorded:'Non recensée',infrastructure:'Adresse réseau / spéciale'};
  window.openAddressPool = async scope => {
    $('pool-error').textContent = ''; $('pool-rows').innerHTML = ''; $('pool-dialog').showModal();
    $('reservation-ip').value = ''; $('reservation-label').value = '';
    try {
      scopes = (await api('addresses/scopes')).scopes;
      // On affiche juste l'adresse du sous-réseau ; on n'ajoute le VLAN que
      // lorsqu'un même CIDR existe sur plusieurs VLAN (sinon indistinguables).
      const cidrCounts = {};
      scopes.forEach(s => { cidrCounts[s.cidr] = (cidrCounts[s.cidr] || 0) + 1; });
      $('pool-scope').innerHTML = scopes.map((s,i) => {
        let label = s.cidr;
        if (cidrCounts[s.cidr] > 1) label += s.mode === 'access'
          ? ` · ${vlanLabel(s.vlan == null ? 'untagged' : String(s.vlan))}`
          : ' · VLAN inconnu';
        return `<option value="${i}">${esc(label)}</option>`;
      }).join('');
      if (!scopes.length) throw new Error('Aucun sous-réseau connu. Synchronisez Proxmox.');
      if (scope) { const index = scopes.findIndex(s => scopeMatches(s, scope)); if (index >= 0) $('pool-scope').value = index; }
      $('pool-filter').value = 'all'; resetPool();
    } catch (error) { $('pool-error').textContent = error.message; }
  };
  function resetPool() { history = []; $('pool-start').value = ''; loadPool(''); }
  async function loadPool(start) {
    const serial = ++requestNumber;
    pool = null; $('pool-rows').innerHTML = ''; $('pool-counts').textContent = '';
    $('pool-error').textContent = ''; $('pool-prev').disabled = $('pool-next').disabled = true;
    $('pool-go').disabled = $('reservation-save').disabled = true;
    try {
      const data = await api('addresses/view', {scope:currentScope(),start,filter:$('pool-filter').value});
      if (serial !== requestNumber || !$('pool-dialog').open) return;
      pool = data; currentStart = start;
      $('pool-counts').innerHTML = `<span>Connues</span> : ${data.counts.known} · <span>Réservées</span> : ${data.counts.reserved} · <span>Non recensées</span> : ${esc(data.counts.unrecorded)} · <span>Total</span> : ${esc(data.counts.total)}`;
      $('pool-rows').innerHTML = data.rows.map(row => `<tr><td><code>${esc(row.ip)}</code></td><td>${esc(statusLabel[row.status])}${row.conflict ? '<small class="warning">Réservation et adresse recensée</small>' : ''}</td><td>${row.machines.map(name=>`<div class="pool-machine">${esc(name)}</div>`).join('')}${row.dns.length ? `<small>DNS — réseau non confirmé</small>${row.dns.map(name=>`<code>${esc(name)}</code>`).join('<br>')}` : ''}</td><td><span class="reservation-label">${esc(row.reservation?.label || '—')}</span></td><td>${row.reservation ? `<button data-reserve="${esc(row.ip)}">Modifier</button><button data-release="${esc(row.ip)}">Libérer la réservation</button>` : !row.known && !row.special ? `<button data-reserve="${esc(row.ip)}">Réserver</button>` : ''}</td></tr>`).join('');
      $('pool-prev').disabled = !history.length; $('pool-next').disabled = !data.next;
    } catch (error) { if (serial === requestNumber) $('pool-error').textContent = error.message; }
    finally { if (serial === requestNumber) { $('pool-go').disabled = false; $('reservation-save').disabled = !pool; } }
  }
  $('pool-open').onclick = () => window.openAddressPool();
  $('pool-close').onclick = () => { ++requestNumber; $('pool-dialog').close(); };
  $('pool-filter').onchange = resetPool;
  $('pool-scope').onchange = () => { $('reservation-ip').value = ''; $('reservation-label').value = ''; resetPool(); };
  $('pool-go').onclick = () => { history = []; loadPool($('pool-start').value.trim()); };
  $('pool-next').onclick = () => { if(pool?.next) { history.push(currentStart); loadPool(pool.next); } };
  $('pool-prev').onclick = () => { if(history.length) loadPool(history.pop()); };
  $('pool-rows').onclick = async event => {
    const edit = event.target.closest('[data-reserve]');
    if (edit) { $('reservation-ip').value = edit.dataset.reserve; $('reservation-label').value = pool.rows.find(r => r.ip === edit.dataset.reserve)?.reservation?.label || ''; $('reservation-label').focus(); return; }
    const release = event.target.closest('[data-release]');
    if (release) {
      release.disabled = true;
      try { await api('addresses/release',{scope:currentScope(),ip:release.dataset.release}); await loadPool(currentStart); }
      catch(error) { $('pool-error').textContent = error.message; release.disabled = false; }
    }
  };
  $('reservation-form').onsubmit = async event => {
    event.preventDefault(); $('reservation-save').disabled = true;
    try { await api('addresses/reserve',{scope:currentScope(),ip:$('reservation-ip').value.trim(),label:$('reservation-label').value.trim()}); await loadPool(currentStart); }
    catch(error) { $('pool-error').textContent = error.message; }
    finally { $('reservation-save').disabled = !pool; }
  };

  // --- Découverte réseau (scan actif borné) ---
  let scans = {};   // scope -> dernier résultat de scan
  function viaLabel(via) {
    if (!via) return '—';
    if (via === 'icmp') return 'ping';
    return via.replace('tcp/', 'TCP ').replace(' (refusé)', ' (refus)');
  }
  function renderScan(result) {
    if (!result || !result.hosts.length) {
      $('discovery-rows').innerHTML = '<tr><td colspan="6" class="help">' +
        (result ? 'Aucun hôte vivant détecté dans ce sous-réseau.' : 'Lancez un scan pour détecter les hôtes vivants.') + '</td></tr>';
      return;
    }
    $('discovery-rows').innerHTML = result.hosts.map(h => `<tr class="${h.known ? '' : 'ghost'}">
      <td><code>${esc(h.ip)}</code></td>
      <td>${esc(viaLabel(h.via))}</td>
      <td>${h.mac ? `<code>${esc(h.mac)}</code>` : '—'}</td>
      <td>${h.hostname ? esc(h.hostname) : '—'}</td>
      <td>${h.known ? `<span class="audit-tag ok">connue</span>${h.label ? ' ' + esc(h.label) : ''}`
        : '<span class="audit-tag bad">inconnue</span>'}</td>
      <td><div class="row-actions"><button data-name-ip="${esc(h.ip)}">Nommer</button><button data-dns-ip="${esc(h.ip)}">DNS</button></div></td></tr>`).join('');
  }
  function showScanSummary(result) {
    $('discovery-status').textContent = result
      ? `${result.alive} hôte(s) vivant(s), dont ${result.unknown} inconnu(s) de l’inventaire · scan du ${date(result.at)}`
      : '';
  }
  function selectedScope() { return $('discovery-scope').value; }
  function showSelected() {
    const result = scans[selectedScope()] || null;
    renderScan(result); showScanSummary(result);
  }
  async function loadDiscovery() {
    const {subnets, scans: done} = await api('discovery');
    scans = Object.fromEntries((done || []).map(s => [s.scope, s]));
    const previous = $('discovery-scope').value;
    const options = subnets.length ? subnets : Object.keys(scans);
    $('discovery-scope').innerHTML = options.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('')
      || '<option value="">Aucun sous-réseau IPv4 détecté</option>';
    if (options.includes(previous)) $('discovery-scope').value = previous;
    showSelected();
  }
  // Montée par app.js à l'entrée dans la vue Découverte.
  window.loadDiscovery = async () => {
    $('discovery-error').textContent = '';
    try { await loadDiscovery(); } catch (error) { $('discovery-error').textContent = error.message; }
  };
  $('discovery-scope').onchange = showSelected;
  $('discovery-scan').onclick = async () => {
    const scope = selectedScope();
    if (!scope) return;
    $('discovery-error').textContent = '';
    $('discovery-scan').disabled = true;
    $('discovery-status').textContent = `Scan de ${scope} en cours… (cela peut prendre quelques secondes)`;
    try {
      const result = await api('discovery/scan', {cidr: scope});
      scans[result.scope] = result;
      renderScan(result); showScanSummary(result);
    } catch (error) {
      $('discovery-error').textContent = error.message; $('discovery-status').textContent = '';
    } finally { $('discovery-scan').disabled = false; }
  };
  // Actions par hôte : nommer (réservation) ou publier un DNS.
  $('discovery-rows').onclick = async event => {
    const button = event.target.closest('button');
    if (!button) return;
    $('discovery-error').textContent = '';
    if (button.dataset.nameIp) {
      const label = prompt(`Nom / libellé pour ${button.dataset.nameIp} :`);
      if (!label || !label.trim()) return;
      try {
        await api('discovery/name', {cidr: selectedScope(), ip: button.dataset.nameIp, label: label.trim()});
        await loadDiscovery();
        if (window.refresh) window.refresh();
      } catch (error) { $('discovery-error').textContent = error.message; }
    } else if (button.dataset.dnsIp) {
      openDeviceDns(button.dataset.dnsIp);
    }
  };

  // --- Publication DNS pour une IP « nue » (équipement réseau) ---
  let deviceIp = '';
  async function openDeviceDns(ip) {
    deviceIp = ip;
    $('device-dns-ip').textContent = ip;
    $('device-dns-error').textContent = '';
    $('device-dns-form').reset();
    $('device-dns-zone').innerHTML = '<option value="">Chargement…</option>';
    $('device-dns-dialog').showModal();
    try {
      const {zones} = await api('dns/zones');
      $('device-dns-zone').innerHTML = (zones.length ? zones : []).map(z => `<option value="${esc(z)}">${esc(z)}</option>`).join('')
        || '<option value="">Aucune zone — connectez Technitium</option>';
    } catch (error) { $('device-dns-error').textContent = error.message; }
  }
  $('device-dns-close').onclick = $('device-dns-cancel').onclick = () => $('device-dns-dialog').close();
  $('device-dns-form').onsubmit = async event => {
    event.preventDefault();
    $('device-dns-error').textContent = '';
    $('device-dns-publish').disabled = true;
    try {
      const published = await api('dns/publish', {ip: deviceIp, name: $('device-dns-name').value.trim(),
        zone: $('device-dns-zone').value, ttl: Number($('device-dns-ttl').value)});
      if ($('device-dns-ptr').checked) {
        const plan = await api('dns/reverse/preview', {record_id: published.record_id});
        await api('dns/reverse', {record_id: published.record_id, zone: plan.zone, create_zone: !plan.zone_exists});
      }
      $('device-dns-dialog').close();
      if (window.loadDiscovery) window.loadDiscovery();
      if (window.refresh) window.refresh();
    } catch (error) { $('device-dns-error').textContent = error.message; }
    finally { $('device-dns-publish').disabled = false; }
  };
})();
