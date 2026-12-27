const $ = id => document.getElementById(id);
let pendingPassword = '';

async function send(path, body) {
  const response = await fetch('/api/' + path, {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || 'Erreur de connexion.');
  return data;
}

function showChange(prefill) {
  $('login-form').hidden = true;
  $('change-form').hidden = false;
  if (prefill) { $('current-password').value = prefill; $('new-password').focus(); }
  else $('current-password').focus();
}

// Affiche le bouton SSO si un fournisseur OIDC est configuré.
fetch('/api/oidc/public').then(r => r.ok ? r.json() : null).then(data => {
  if (data && data.enabled) $('sso-area').hidden = false;
}).catch(() => {});

// Message d'erreur renvoyé par le flux SSO (?sso_error=…).
const ssoError = new URLSearchParams(location.search).get('sso_error');
if (ssoError) $('login-error').textContent = ssoError;

// Déjà connecté ? On redirige, sauf si un changement de mot de passe est imposé.
fetch('/api/session').then(r => r.ok ? r.json() : null).then(data => {
  if (!data) return;
  if (data.user.must_change) showChange('');
  else location.replace('/');
}).catch(() => {});

$('login-form').onsubmit = async event => {
  event.preventDefault();
  $('login-error').textContent = '';
  $('login-submit').disabled = true;
  try {
    const password = $('password').value;
    const data = await send('login', {username: $('username').value, password});
    pendingPassword = password;
    if (data.user.must_change) showChange(password);
    else location.replace('/');
  } catch (error) {
    $('login-error').textContent = error.message;
  } finally {
    $('login-submit').disabled = false;
  }
};

$('change-form').onsubmit = async event => {
  event.preventDefault();
  $('change-error').textContent = '';
  if ($('new-password').value !== $('confirm-password').value) {
    $('change-error').textContent = 'Les deux mots de passe ne correspondent pas.';
    return;
  }
  $('change-submit').disabled = true;
  try {
    await send('account/password', {
      current_password: $('current-password').value || pendingPassword,
      new_password: $('new-password').value});
    location.replace('/');
  } catch (error) {
    $('change-error').textContent = error.message;
  } finally {
    $('change-submit').disabled = false;
  }
};
