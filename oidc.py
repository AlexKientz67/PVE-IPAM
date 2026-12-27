"""SSO OpenID Connect (flux Authorization Code + PKCE) — stdlib uniquement.

Objectif : permettre la connexion via un fournisseur OIDC (Authentik, Keycloak,
Authelia, Pocket ID, Google…) et attribuer l'un des trois rôles de l'IPAM à
partir d'un claim de groupes. Chaque niveau d'autorisation est associé à un nom
de groupe configurable depuis la page d'administration.

Choix de sécurité :
  - Flux Authorization Code avec PKCE (S256) ; `state` et `nonce` anti-rejeu.
  - L'`état` est stocké côté serveur (table oidc_flows, usage unique, TTL court)
    et lié au navigateur par un cookie `oidc_state` ; la requête de retour doit
    présenter les deux.
  - L'ID token est validé : signature RSA (RS256/384/512) vérifiée contre le
    JWKS du fournisseur (implémentation RSA pure-Python, aucune dépendance),
    puis `iss`, `aud`, `azp`, `exp`, `iat`, `nbf` et `nonce`.
  - Tous les échanges (découverte, JWKS, jeton) se font en HTTPS avec
    vérification du certificat. Le `http://` n'est toléré que pour un émetteur
    local (localhost / 127.0.0.1) afin de permettre les tests.
  - Aucun secret (client_secret) n'est renvoyé au navigateur.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import time
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPSHandler

import secretbox

LEEWAY = 120                       # tolérance d'horloge (secondes)
FLOW_TTL = 600                     # durée de vie d'un flux en cours (secondes)
DEFAULT_SCOPES = 'openid profile email groups'
# Un User-Agent explicite : le défaut « Python-urllib » est bloqué par certains
# WAF (p. ex. Cloudflare, erreur 1010) devant les émetteurs OIDC.
USER_AGENT = 'pveipam-oidc/1.0'
MAX_RESPONSE = 1 << 20             # plafond de lecture d'une réponse OIDC (1 Mio)


def _read_json_capped(response):
    """Lit une réponse HTTP avec un plafond de taille (anti-déni de service /
    réponse pathologique d'un émetteur) puis la décode en JSON."""
    data = response.read(MAX_RESPONSE + 1)
    if len(data) > MAX_RESPONSE:
        raise ValueError('réponse trop volumineuse')
    return json.loads(data.decode('utf-8'))

# Préfixes DigestInfo PKCS#1 v1.5 (DER) par algorithme, pour la vérification RSA.
_DIGEST_INFO = {
    'RS256': (bytes.fromhex('3031300d060960864801650304020105000420'), 'sha256'),
    'RS384': (bytes.fromhex('3041300d060960864801650304020205000430'), 'sha384'),
    'RS512': (bytes.fromhex('3051300d060960864801650304020305000440'), 'sha512'),
}


def _now():
    return datetime.now(timezone.utc)


def _iso(value):
    return value.isoformat()


def _b64u_decode(data):
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64decode(data + b'=' * (-len(data) % 4))


def _b64u_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def _is_local_host(host):
    host = (host or '').split(':')[0].lower()
    return host in ('localhost', '127.0.0.1', '::1') or host.endswith('.localhost')


def _https_only(url, label):
    parts = urlsplit(url)
    if parts.scheme == 'https':
        return
    if parts.scheme == 'http' and _is_local_host(parts.hostname):
        return
    raise ValueError(f'{label} doit utiliser HTTPS.')


def _as_groups(value):
    """Un claim de groupes peut être une liste ou une chaîne séparée."""
    if isinstance(value, list):
        return [str(v) for v in value]
    if isinstance(value, str):
        return [part for part in re.split(r'[\s,]+', value) if part]
    return []


# --------------------------------------------------------------------- RSA/JWT
def _rsa_verify(signing_input, signature, n, e, alg):
    """Vérifie une signature RSASSA-PKCS1-v1_5 (RS256/384/512) sans dépendance."""
    try:
        prefix, hname = _DIGEST_INFO[alg]
    except KeyError:
        return False
    digest = hashlib.new(hname, signing_input).digest()
    sig = int.from_bytes(signature, 'big')
    if sig >= n or sig < 0:
        return False
    k = (n.bit_length() + 7) // 8
    em = pow(sig, e, n).to_bytes(k, 'big')
    # EM = 0x00 || 0x01 || 0xFF… || 0x00 || DigestInfo || H
    expected = b'\x00\x01' + b'\xff' * (k - 3 - len(prefix) - len(digest)) + b'\x00' + prefix + digest
    return len(expected) == k and hmac.compare_digest(em, expected)


def _select_jwk(jwks, kid):
    # On ignore les clés de chiffrement (use="enc") : seule la clé de signature
    # nous intéresse (Keycloak, par exemple, publie les deux).
    keys = [k for k in jwks.get('keys', []) if k.get('kty') == 'RSA' and k.get('use') in (None, 'sig')]
    if kid:
        for key in keys:
            if key.get('kid') == kid:
                return key
    return keys[0] if len(keys) == 1 else None


class OIDC:
    """Configuration et flux OIDC. S'appuie sur la base pour l'état transitoire."""

    def __init__(self, connect, accounts):
        self.connect = connect
        self.accounts = accounts
        try:
            context = ssl.create_default_context(cafile=os.getenv('OIDC_CA_FILE') or None)
        except (OSError, ssl.SSLError):
            context = ssl.create_default_context()
        self.opener = build_opener(HTTPSHandler(context=context))

    # ------------------------------------------------------------- réglages
    def settings(self):
        with self.connect() as db:
            row = db.execute("SELECT value FROM metadata WHERE key='oidc_settings'").fetchone()
        base = {'enabled': False, 'issuer': '', 'client_id': '', 'client_secret': '',
                'scopes': DEFAULT_SCOPES, 'group_claim': 'groups', 'username_claim': 'preferred_username',
                'group_admin': '', 'group_user': '', 'group_readonly': '', 'base_url': ''}
        if row:
            base.update(json.loads(row['value']))
        try:
            base['client_secret'] = secretbox.unseal(base.get('client_secret', ''))
        except ValueError:
            base['client_secret'] = ''  # secret illisible : forcer une ressaisie.
        return base

    def is_enabled(self):
        s = self.settings()
        return bool(s['enabled'] and s['issuer'] and s['client_id'])

    def status(self, redirect_uri=''):
        """État destiné à l'interface admin : jamais le secret en clair."""
        s = self.settings()
        return {'enabled': bool(s['enabled']), 'configured': self.is_enabled(),
                'issuer': s['issuer'], 'client_id': s['client_id'], 'has_secret': bool(s['client_secret']),
                'scopes': s['scopes'], 'group_claim': s['group_claim'], 'username_claim': s['username_claim'],
                'group_admin': s['group_admin'], 'group_user': s['group_user'],
                'group_readonly': s['group_readonly'], 'base_url': s['base_url'], 'redirect_uri': redirect_uri}

    def save_settings(self, body):
        if not isinstance(body, dict):
            raise ValueError('Réglages OIDC invalides.')
        old = self.settings()
        enabled = bool(body.get('enabled'))
        issuer = str(body.get('issuer', '')).strip().rstrip('/')
        client_id = str(body.get('client_id', '')).strip()
        scopes = str(body.get('scopes', '') or DEFAULT_SCOPES).strip()
        group_claim = str(body.get('group_claim', '') or 'groups').strip()
        username_claim = str(body.get('username_claim', '') or 'preferred_username').strip()
        base_url = str(body.get('base_url', '')).strip().rstrip('/')
        groups = {role: str(body.get('group_' + role, '')).strip()
                  for role in ('admin', 'user', 'readonly')}

        secret = body.get('client_secret')
        if secret in (None, ''):
            secret = old['client_secret']               # on conserve le secret existant
        else:
            secret = str(secret)
        for text, label in ((issuer, 'Émetteur'), (client_id, 'Identifiant client'),
                            (scopes, 'Scopes'), (group_claim, 'Claim de groupes'),
                            (username_claim, 'Claim d’identifiant')):
            if len(text) > 2048 or any(ord(c) < 32 for c in text):
                raise ValueError(f'{label} invalide.')
        if base_url and len(base_url) > 2048:
            raise ValueError('URL de base invalide.')

        if enabled:
            if not issuer or not client_id:
                raise ValueError('Émetteur et identifiant client sont requis pour activer le SSO.')
            if not secret:
                raise ValueError('Renseignez le secret client.')
            if 'openid' not in scopes.split():
                raise ValueError('Le scope « openid » est obligatoire.')
            if not any(groups.values()):
                raise ValueError('Associez au moins un groupe à un rôle.')
            _https_only(issuer, 'L’émetteur')
            if base_url:
                _https_only(base_url, 'L’URL de base')
            self._discover(issuer)                       # valide que l'émetteur répond

        settings = {'enabled': enabled, 'issuer': issuer, 'client_id': client_id,
                    'client_secret': secretbox.seal(secret), 'scopes': scopes, 'group_claim': group_claim,
                    'username_claim': username_claim, 'base_url': base_url,
                    'group_admin': groups['admin'], 'group_user': groups['user'],
                    'group_readonly': groups['readonly']}
        with self.connect() as db:
            db.execute("INSERT OR REPLACE INTO metadata VALUES ('oidc_settings',?)", (json.dumps(settings),))
        message = ('SSO activé et émetteur validé.' if enabled
                   else 'Réglages enregistrés. SSO désactivé.')
        return {'ok': True, 'message': message}

    # ----------------------------------------------------------- client HTTP
    def _get_json(self, url, label):
        _https_only(url, label)
        req = Request(url, headers={'Accept': 'application/json', 'User-Agent': USER_AGENT})
        try:
            with self.opener.open(req, timeout=12) as response:
                return _read_json_capped(response)
        except HTTPError:
            raise ValueError(f'{label} : réponse HTTP invalide du fournisseur.') from None
        except (URLError, TimeoutError, OSError):
            raise ValueError(f'{label} : fournisseur OIDC inaccessible (réseau ou certificat TLS).') from None
        except (ValueError, UnicodeError):
            raise ValueError(f'{label} : réponse du fournisseur illisible.') from None

    def _discover(self, issuer):
        doc = self._get_json(issuer + '/.well-known/openid-configuration', 'Découverte OIDC')
        if not isinstance(doc, dict) or doc.get('issuer', '').rstrip('/') != issuer:
            raise ValueError('L’émetteur annoncé ne correspond pas à l’URL configurée.')
        for key in ('authorization_endpoint', 'token_endpoint', 'jwks_uri'):
            if not isinstance(doc.get(key), str) or not doc[key]:
                raise ValueError('Configuration OIDC du fournisseur incomplète.')
        return doc

    def _post_token(self, token_endpoint, data, client_id, client_secret):
        _https_only(token_endpoint, 'Point de jeton')
        auth = base64.b64encode(f'{client_id}:{client_secret}'.encode()).decode()
        req = Request(token_endpoint, data=urlencode(data).encode(), headers={
            'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json',
            'User-Agent': USER_AGENT, 'Authorization': 'Basic ' + auth})
        try:
            with self.opener.open(req, timeout=12) as response:
                return _read_json_capped(response)
        except HTTPError:
            raise ValueError('Échange du code refusé par le fournisseur OIDC.') from None
        except (URLError, TimeoutError, OSError):
            raise ValueError('Point de jeton OIDC inaccessible (réseau ou certificat TLS).') from None
        except (ValueError, UnicodeError):
            raise ValueError('Réponse du point de jeton illisible.') from None

    # --------------------------------------------------------- état transitoire
    def _store_flow(self, state, nonce, verifier, redirect_uri):
        cutoff = datetime.fromtimestamp(time.time() - FLOW_TTL, timezone.utc)
        with self.connect() as db:
            db.execute("DELETE FROM oidc_flows WHERE created_at<=?", (_iso(cutoff),))
            db.execute('INSERT OR REPLACE INTO oidc_flows (state,nonce,verifier,redirect_uri,created_at) '
                       'VALUES (?,?,?,?,?)', (state, nonce, verifier, redirect_uri, _iso(_now())))

    def _take_flow(self, state):
        if not state or not isinstance(state, str):
            return None
        with self.connect() as db:
            row = db.execute('SELECT * FROM oidc_flows WHERE state=?', (state,)).fetchone()
            if row:
                db.execute('DELETE FROM oidc_flows WHERE state=?', (state,))
        if not row:
            return None
        created = datetime.fromisoformat(row['created_at'])
        if (_now() - created).total_seconds() > FLOW_TTL:
            return None
        return dict(row)

    # ----------------------------------------------------------------- flux
    def begin(self, redirect_uri):
        """Prépare la redirection vers le fournisseur. Renvoie (url, state)."""
        s = self.settings()
        if not self.is_enabled():
            raise ValueError('SSO non configuré.')
        _https_only(redirect_uri, 'URL de redirection')
        doc = self._discover(s['issuer'])
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = _b64u_encode(hashlib.sha256(verifier.encode()).digest())
        self._store_flow(state, nonce, verifier, redirect_uri)
        params = {'response_type': 'code', 'client_id': s['client_id'], 'redirect_uri': redirect_uri,
                  'scope': s['scopes'], 'state': state, 'nonce': nonce,
                  'code_challenge': challenge, 'code_challenge_method': 'S256'}
        sep = '&' if '?' in doc['authorization_endpoint'] else '?'
        return doc['authorization_endpoint'] + sep + urlencode(params), state

    def logout_url(self, post_logout_redirect_uri):
        """URL de déconnexion côté fournisseur (RP-initiated logout), ou None.

        Termine la session SSO chez l'IdP puis ramène l'utilisateur à `post_...`.
        Renvoie None si le SSO est désactivé, injoignable, ou sans endpoint.
        """
        s = self.settings()
        if not self.is_enabled():
            return None
        try:
            doc = self._discover(s['issuer'])
        except ValueError:
            return None
        endpoint = doc.get('end_session_endpoint')
        if not isinstance(endpoint, str) or not endpoint:
            return None
        params = {'client_id': s['client_id'], 'post_logout_redirect_uri': post_logout_redirect_uri}
        sep = '&' if '?' in endpoint else '?'
        return endpoint + sep + urlencode(params)

    def _verify_id_token(self, id_token, doc, client_id, nonce):
        parts = id_token.split('.')
        if len(parts) != 3:
            raise ValueError('ID token malformé.')
        try:
            header = json.loads(_b64u_decode(parts[0]))
            claims = json.loads(_b64u_decode(parts[1]))
            signature = _b64u_decode(parts[2])
        except (ValueError, UnicodeError):
            raise ValueError('ID token illisible.') from None
        alg = header.get('alg')
        if alg not in _DIGEST_INFO:
            raise ValueError(f'Algorithme de signature non pris en charge : {alg}.')
        jwks = self._get_json(doc['jwks_uri'], 'JWKS')
        jwk = _select_jwk(jwks, header.get('kid'))
        if not jwk:
            raise ValueError('Clé de signature OIDC introuvable.')
        n = int.from_bytes(_b64u_decode(jwk['n']), 'big')
        e = int.from_bytes(_b64u_decode(jwk['e']), 'big')
        signing_input = (parts[0] + '.' + parts[1]).encode()
        if not _rsa_verify(signing_input, signature, n, e, alg):
            raise ValueError('Signature de l’ID token invalide.')
        # Claims
        if claims.get('iss', '').rstrip('/') != doc['issuer'].rstrip('/'):
            raise ValueError('Émetteur de l’ID token inattendu.')
        aud = claims.get('aud')
        aud = aud if isinstance(aud, list) else [aud]
        if client_id not in aud:
            raise ValueError('Audience de l’ID token inattendue.')
        if 'azp' in claims and claims['azp'] != client_id:
            raise ValueError('Partie autorisée de l’ID token inattendue.')
        if nonce and claims.get('nonce') != nonce:
            raise ValueError('Nonce de l’ID token invalide.')
        now = time.time()
        if not isinstance(claims.get('exp'), (int, float)) or claims['exp'] + LEEWAY < now:
            raise ValueError('ID token expiré.')
        if isinstance(claims.get('nbf'), (int, float)) and claims['nbf'] - LEEWAY > now:
            raise ValueError('ID token pas encore valide.')
        if isinstance(claims.get('iat'), (int, float)) and claims['iat'] - LEEWAY > now:
            raise ValueError('ID token daté dans le futur.')
        return claims

    def _role_for(self, groups, settings):
        """Rôle le plus privilégié dont le groupe figure dans le jeton."""
        present = set(groups)
        for role in ('admin', 'user', 'readonly'):
            name = settings['group_' + role]
            if name and name in present:
                return role
        return None

    def complete(self, query, redirect_uri, state_cookie):
        """Traite le retour du fournisseur. Renvoie la ligne utilisateur (dict).

        `query` : paramètres de /oidc/callback. Lève ValueError en cas d'échec.
        """
        s = self.settings()
        if not self.is_enabled():
            raise ValueError('SSO non configuré.')
        if query.get('error'):
            raise ValueError('Le fournisseur a refusé la connexion.')
        code = query.get('code')
        state = query.get('state')
        if not code or not state:
            raise ValueError('Réponse OIDC incomplète.')
        if not state_cookie or not hmac.compare_digest(str(state), str(state_cookie)):
            raise ValueError('État OIDC absent ou incohérent (navigateur différent ?).')
        flow = self._take_flow(state)
        if not flow:
            raise ValueError('Session OIDC expirée ou déjà utilisée. Réessayez.')
        if not hmac.compare_digest(flow['redirect_uri'], redirect_uri):
            raise ValueError('URL de redirection incohérente.')
        doc = self._discover(s['issuer'])
        tokens = self._post_token(doc['token_endpoint'], {
            'grant_type': 'authorization_code', 'code': code, 'redirect_uri': redirect_uri,
            'client_id': s['client_id'], 'code_verifier': flow['verifier']},
            s['client_id'], s['client_secret'])
        if not isinstance(tokens, dict) or not tokens.get('id_token'):
            raise ValueError('Aucun ID token renvoyé par le fournisseur.')
        claims = self._verify_id_token(tokens['id_token'], doc, s['client_id'], flow['nonce'])
        groups = _as_groups(claims.get(s['group_claim']))
        role = self._role_for(groups, s)
        if not role:
            raise ValueError('Aucun groupe autorisé : accès refusé. Contactez un administrateur.')
        base_username = (claims.get(s['username_claim']) or claims.get('preferred_username')
                         or claims.get('email') or claims.get('sub') or '')
        return self.accounts.upsert_oidc_user(doc['issuer'].rstrip('/'), claims.get('sub'),
                                              base_username, role)
