// Barre de compte, déconnexion, changement de mot de passe et gestion des
// comptes (admin). Isolé dans une IIFE pour ne pas entrer en conflit avec les
// déclarations globales de app.js.
(() => {
  const el = id => document.getElementById(id);
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const roleLabels = {admin: 'Administrateur', user: 'Utilisateur', readonly: 'Lecture seule'};

  async function api(path, body) {
    const response = await fetch('/api/' + path, body === undefined ? {} :
      {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    if (response.status === 401 && path !== 'session') { location.replace('/login'); throw new Error('Session expirée.'); }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || 'Erreur de connexion.');
    return data;
  }

  // Exposé à app.js pour adapter l'affichage au rôle avant le premier rendu.
  window.IPAM_SESSION = fetch('/api/session')
    .then(r => r.ok ? r.json() : Promise.reject(new Error('unauthenticated')))
    .then(data => data.user)
    .catch(() => { location.replace('/login'); throw new Error('unauthenticated'); });

  window.IPAM_SESSION.then(setup).catch(() => {});

  function setup(me) {
    el('account-name').textContent = me.username;
    const roleTag = el('account-role');
    roleTag.textContent = roleLabels[me.role] || me.role;
    roleTag.hidden = false;
    const menu = el('account');
    menu.hidden = false;
    document.addEventListener('click', event => { if (menu.open && !menu.contains(event.target)) menu.open = false; });
    if (me.role === 'readonly') {
      ['sync', 'dns-sync', 'dns-settings-open', 'dns-new', 'pool-open', 'reservation-form',
       'discovery-scan', 'ov-sync', 'ov-dns-connect']
        .forEach(id => { const n = el(id); if (n) n.hidden = true; });
    }

    el('account-logout').onclick = async () => {
      try { await api('logout', {}); } catch { /* on redirige quand même */ }
      // Pour un compte SSO, on termine aussi la session chez le fournisseur.
      location.replace(me.auth_source === 'oidc' ? '/oidc/logout' : '/login');
    };

    const pwd = el('password-dialog');
    // Comptes SSO : pas de mot de passe local à changer, on masque l'entrée.
    if (me.auth_source === 'oidc') el('account-password').hidden = true;
    el('account-password').onclick = () => { menu.open = false; el('password-error').textContent = ''; el('password-form').reset(); pwd.showModal(); };
    el('password-close').onclick = el('password-cancel').onclick = () => pwd.close();
    el('password-form').onsubmit = async event => {
      event.preventDefault();
      el('password-error').textContent = '';
      if (el('pwd-new').value !== el('pwd-confirm').value) {
        el('password-error').textContent = 'Les deux mots de passe ne correspondent pas.';
        return;
      }
      try {
        await api('account/password', {current_password: el('pwd-current').value, new_password: el('pwd-new').value});
        pwd.close();
      } catch (error) { el('password-error').textContent = error.message; }
    };

    // La carte réseau partage la même barre latérale sans être la SPA : les
    // entrées admin y renvoient vers l'application plutôt que de changer le hash.
    const inApp = !!el('overview');
    const go = hash => { menu.open = false; if (inApp) location.hash = hash; else location.href = '/#' + hash; };
    if (me.role !== 'readonly') {
      el('account-admin').hidden = false;
      el('account-admin').onclick = () => go('admin');
    }
    if (me.role === 'admin') {
      el('account-audit').hidden = false;
      el('account-audit').onclick = () => go('audit');
      if (el('admin-users')) { el('admin-users').hidden = false; setupUsers(); }
      if (el('admin-oidc')) el('admin-oidc').hidden = false;
      if (el('audit-rows')) setupAudit();
    }
  }

  function setupUsers() {
    const roleSelect = user => `<select data-role="${user.id}">` +
      ['admin', 'user', 'readonly'].map(r => `<option value="${r}" ${user.role === r ? 'selected' : ''}>${roleLabels[r]}</option>`).join('') + '</select>';
    const rowHTML = user => `<tr>
      <td><b>${esc(user.username)}</b>${user.auth_source === 'oidc' ? ' <span class="badge">SSO</span>' : ''}${user.must_change ? ' <span class="help">(mot de passe à changer)</span>' : ''}</td>
      <td>${roleSelect(user)}</td>
      <td>${user.active ? 'Actif' : 'Désactivé'}</td>
      <td>${user.last_login ? esc(new Date(user.last_login).toLocaleString('fr-FR')) : '—'}</td>
      <td><div class="row-actions">
        <button data-toggle="${user.id}" data-active="${user.active ? 1 : 0}">${user.active ? 'Désactiver' : 'Activer'}</button>
        ${user.auth_source === 'oidc' ? '' : `<button data-reset="${user.id}">Réinit. MDP</button>`}
        <button data-del="${user.id}" data-name="${esc(user.username)}">Supprimer</button>
      </div></td></tr>`;

    async function load() {
      el('users-error').textContent = '';
      try {
        const {users} = await api('users');
        el('users-rows').innerHTML = users.map(rowHTML).join('');
      } catch (error) { el('users-error').textContent = error.message; }
    }
    // Montée par app.js à l'entrée dans la vue Administration.
    window.loadUsers = load;

    el('users-rows').onchange = async event => {
      const sel = event.target.closest('[data-role]');
      if (!sel) return;
      try { await api('users/update', {id: Number(sel.dataset.role), role: sel.value}); }
      catch (error) { el('users-error').textContent = error.message; }
      load();
    };

    el('users-rows').onclick = async event => {
      const button = event.target.closest('button');
      if (!button) return;
      try {
        if (button.dataset.toggle) {
          await api('users/update', {id: Number(button.dataset.toggle), active: button.dataset.active === '0'});
        } else if (button.dataset.reset) {
          const password = prompt('Nouveau mot de passe (12 caractères minimum) :');
          if (!password) return;
          await api('users/password', {id: Number(button.dataset.reset), password});
          el('users-error').textContent = 'Mot de passe réinitialisé : l’utilisateur devra le changer à sa prochaine connexion.';
        } else if (button.dataset.del) {
          if (!confirm(`Supprimer définitivement le compte « ${button.dataset.name} » ?`)) return;
          await api('users/delete', {id: Number(button.dataset.del)});
        } else { return; }
        load();
      } catch (error) { el('users-error').textContent = error.message; }
    };

    el('users-create').onsubmit = async event => {
      event.preventDefault();
      el('users-error').textContent = '';
      try {
        await api('users/create', {
          username: el('new-username').value,
          password: el('new-user-password').value,
          role: el('new-user-role').value});
        el('users-create').reset();
        load();
      } catch (error) { el('users-error').textContent = error.message; }
    };
  }

  function setupAudit() {
    const actionLabels = {
      '/api/login': 'Connexion', '/api/logout': 'Déconnexion',
      '/api/account/password': 'Mot de passe (soi)', '/api/users/create': 'Création de compte',
      '/api/users/update': 'Modification de compte', '/api/users/password': 'Réinit. mot de passe',
      '/api/users/delete': 'Suppression de compte', '/api/sync': 'Synchronisation Proxmox',
      '/api/sync/settings': 'Réglages de synchro', '/api/addresses/reserve': 'Réservation d’IP',
      '/api/addresses/release': 'Libération d’IP', '/api/dns/settings': 'Réglages DNS',
      '/api/dns/publish': 'Publication DNS', '/api/dns/delete': 'Suppression DNS',
      '/api/dns/reverse': 'DNS inverse', '/api/dns/sync': 'Synchronisation DNS',
      '/api/dns/external/update': 'MàJ DNS externe', '/api/manual': 'Adresses manuelles',
      '/api/discovery/scan': 'Scan réseau', '/api/discovery/name': 'Nommage d’IP',
      '/api/oidc/settings': 'Réglages SSO', '/oidc/login': 'Connexion SSO'};
    const outcomeClass = o => o === 'ok' ? 'ok' : 'bad';

    const rowHTML = e => `<tr>
      <td>${esc(new Date(e.at).toLocaleString('fr-FR'))}</td>
      <td><b>${esc(e.username || '—')}</b>${e.role ? ` <span class="help">${esc(roleLabels[e.role] || e.role)}</span>` : ''}</td>
      <td>${esc(actionLabels[e.action] || e.action)}</td>
      <td>${e.target ? `<code>${esc(e.target)}</code>` : '—'}</td>
      <td><span class="audit-tag ${outcomeClass(e.outcome)}">${esc(e.outcome)}</span></td>
      <td>${e.detail ? `<code class="audit-detail">${esc(e.detail)}</code>` : '—'}${e.ip ? `<span class="help"> · ${esc(e.ip)}</span>` : ''}</td></tr>`;

    let cursor = null;
    async function load(more = false) {
      el('audit-error').textContent = '';
      try {
        const query = more && cursor ? `audit?before=${cursor}` : 'audit';
        const {entries, next} = await api(query);
        const html = entries.map(rowHTML).join('') || (more ? '' : '<tr><td colspan="6" class="help">Aucune entrée pour le moment.</td></tr>');
        if (more) el('audit-rows').insertAdjacentHTML('beforeend', html);
        else el('audit-rows').innerHTML = html;
        cursor = next;
        el('audit-load').hidden = !next;
      } catch (error) { el('audit-error').textContent = error.message; }
    }

    // Montée par app.js à l'entrée dans la vue Journal.
    window.loadAudit = () => { cursor = null; load(); };
    el('audit-reload').onclick = () => { cursor = null; load(); };
    el('audit-load').onclick = () => load(true);
  }
})();
