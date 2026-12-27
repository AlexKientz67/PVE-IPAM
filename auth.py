"""Comptes locaux, sessions et limitation des tentatives — stdlib uniquement.

Remplace l'authentification HTTP Basic par des comptes nominatifs hachés en
scrypt et des sessions serveur (cookie opaque, stockées en base). Trois rôles :
  - admin    : accès complet + gestion des comptes ;
  - user     : accès complet à l'IPAM, sans gestion des comptes ;
  - readonly : consultation seule, aucune écriture.
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

ROLES = ('admin', 'user', 'readonly')
SESSION_TTL = timedelta(hours=12)
PASSWORD_MIN = 12
PASSWORD_MAX = 256
USERNAME_RE = re.compile(r'[a-z0-9][a-z0-9._-]{1,31}')
_SCRYPT = {'n': 2 ** 14, 'r': 8, 'p': 1, 'maxmem': 64 * 1024 * 1024, 'dklen': 32}


def now():
    return datetime.now(timezone.utc)


def _iso(value):
    return value.isoformat()


def _raw_hash(password):
    """Hache sans contrôle de politique (amorçage et vérifications internes)."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return 'scrypt${n}${r}${p}${salt}${hash}'.format(
        n=_SCRYPT['n'], r=_SCRYPT['r'], p=_SCRYPT['p'],
        salt=base64.b64encode(salt).decode(), hash=base64.b64encode(digest).decode())


def hash_password(password):
    if not isinstance(password, str) or not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        raise ValueError(f'Mot de passe : {PASSWORD_MIN} à {PASSWORD_MAX} caractères.')
    return _raw_hash(password)


def verify_password(password, stored):
    """Comparaison en temps constant, robuste à un condensé malformé."""
    try:
        scheme, n, r, p, salt_b64, hash_b64 = stored.split('$')
        if scheme != 'scrypt':
            return False
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(hash_b64)
        digest = hashlib.scrypt(password.encode(), salt=salt, n=int(n), r=int(r), p=int(p),
                                maxmem=_SCRYPT['maxmem'], dklen=len(expected))
    except (ValueError, TypeError, base64.binascii.Error):
        return False
    return hmac.compare_digest(digest, expected)


# Condensé factice : on le vérifie quand l'utilisateur n'existe pas afin que le
# temps de réponse ne révèle pas l'existence d'un compte.
_DUMMY_HASH = _raw_hash('placeholder-absent-account')


def oidc_username(base):
    """Dérive un identifiant local valide depuis un claim OIDC (email, sub…)."""
    name = str(base or '').strip().lower()
    if '@' in name:
        name = name.split('@', 1)[0]
    name = re.sub(r'[^a-z0-9._-]', '-', name)
    name = re.sub(r'^[^a-z0-9]+', '', name)[:32]
    return name if len(name) >= 2 else 'sso-user'


def normalize_username(value):
    if not isinstance(value, str):
        raise ValueError('Identifiant invalide.')
    name = value.strip().lower()
    if not USERNAME_RE.fullmatch(name):
        raise ValueError('Identifiant : 2 à 32 caractères (lettres, chiffres, . _ -).')
    return name


def _auth_source(row):
    keys = row.keys() if hasattr(row, 'keys') else ()
    return row['auth_source'] if 'auth_source' in keys else 'local'


def public_user(row):
    keys = row.keys() if hasattr(row, 'keys') else ()
    return {'id': row['id'], 'username': row['username'], 'role': row['role'],
            'active': bool(row['active']), 'must_change': bool(row['must_change']),
            'last_login': row['last_login'],
            'auth_source': row['auth_source'] if 'auth_source' in keys else 'local'}


class LoginThrottle:
    """Limite les tentatives de connexion par adresse IP (en mémoire)."""

    def __init__(self, limit=8, window=900, penalty=0.3):
        self.limit, self.window, self.penalty = limit, window, penalty
        self._fails = {}
        self._lock = threading.Lock()

    def retry_after(self, ip):
        with self._lock:
            stamps = [t for t in self._fails.get(ip, ()) if t > time.monotonic() - self.window]
            if stamps:
                self._fails[ip] = stamps
            elif ip in self._fails:
                del self._fails[ip]
            if len(stamps) >= self.limit:
                return int(self.window - (time.monotonic() - stamps[0])) + 1
            return 0

    def fail(self, ip):
        with self._lock:
            self._fails.setdefault(ip, []).append(time.monotonic())
        time.sleep(self.penalty)

    def reset(self, ip):
        with self._lock:
            self._fails.pop(ip, None)


class Accounts:
    def __init__(self, connect):
        self.connect = connect

    # ------------------------------------------------------------------ comptes
    def _active_admins(self, db, exclude=None):
        return db.execute(
            'SELECT COUNT(*) AS c FROM users WHERE role="admin" AND active=1 AND id IS NOT ?',
            (exclude,)).fetchone()['c']

    def _get(self, db, user_id):
        row = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        if not row:
            raise ValueError('Compte introuvable.')
        return row

    def _insert(self, db, username, password_hash, role, must_change):
        if role not in ROLES:
            raise ValueError('Rôle invalide.')
        try:
            cur = db.execute(
                'INSERT INTO users (username,password_hash,role,active,must_change,created_at) '
                'VALUES (?,?,?,1,?,?)', (username, password_hash, role, int(must_change), _iso(now())))
        except Exception as exc:  # contrainte UNIQUE
            if 'UNIQUE' in str(exc):
                raise ValueError('Cet identifiant existe déjà.') from None
            raise
        return cur.lastrowid

    def bootstrap(self):
        """Crée un admin initial si la base ne contient aucun compte.

        Renvoie (identifiant, mot_de_passe_généré|None) si un compte a été créé,
        sinon None. Le mot de passe est repris de IPAM_PASSWORD s'il est défini,
        faute de quoi il est généré aléatoirement et renvoyé pour affichage.
        """
        with self.connect() as db:
            if db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
                return None
            username = normalize_username(os.getenv('IPAM_ADMIN_USER', 'admin') or 'admin')
            password = (os.getenv('IPAM_PASSWORD', '') or '').strip()
            generated = password or secrets.token_urlsafe(12)
            self._insert(db, username, _raw_hash(generated), 'admin', must_change=True)
            return (username, None if password else generated)

    def list_users(self):
        with self.connect() as db:
            rows = db.execute('SELECT * FROM users ORDER BY username').fetchall()
        return [public_user(r) for r in rows]

    def create_user(self, body):
        username = normalize_username(body.get('username'))
        role = body.get('role', 'user')
        password_hash = hash_password(body.get('password', ''))
        with self.connect() as db:
            user_id = self._insert(db, username, password_hash, role, must_change=False)
            return public_user(self._get(db, user_id))

    def update_user(self, body):
        user_id = body.get('id')
        role = body.get('role')
        active = body.get('active')
        with self.connect() as db:
            row = self._get(db, user_id)
            new_role = role if role is not None else row['role']
            new_active = row['active'] if active is None else int(bool(active))
            if new_role not in ROLES:
                raise ValueError('Rôle invalide.')
            losing_admin = row['role'] == 'admin' and row['active'] and (new_role != 'admin' or not new_active)
            if losing_admin and self._active_admins(db, exclude=user_id) == 0:
                raise PermissionError('Au moins un administrateur actif doit subsister.')
            db.execute('UPDATE users SET role=?, active=? WHERE id=?', (new_role, new_active, user_id))
            # Désactivation ou changement de rôle : on révoque les sessions en
            # cours pour que la perte (ou le gain) de privilège prenne effet tout
            # de suite, sans attendre l'expiration.
            if not new_active or new_role != row['role']:
                db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
            return public_user(self._get(db, user_id))

    def reset_password(self, body):
        user_id = body.get('id')
        password_hash = hash_password(body.get('password', ''))
        with self.connect() as db:
            row = self._get(db, user_id)
            if _auth_source(row) != 'local':
                raise ValueError('Compte SSO : le mot de passe est géré par le fournisseur d’identité.')
            db.execute('UPDATE users SET password_hash=?, must_change=1 WHERE id=?', (password_hash, user_id))
            db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
        return {'ok': True}

    def delete_user(self, body):
        user_id = body.get('id')
        with self.connect() as db:
            row = self._get(db, user_id)
            if row['role'] == 'admin' and row['active'] and self._active_admins(db, exclude=user_id) == 0:
                raise PermissionError('Impossible de supprimer le dernier administrateur actif.')
            db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
            db.execute('DELETE FROM users WHERE id=?', (user_id,))
        return {'ok': True}

    def change_own_password(self, user, body):
        current = body.get('current_password', '')
        if not isinstance(current, str):
            raise ValueError('Mot de passe actuel requis.')
        new_hash = hash_password(body.get('new_password', ''))
        with self.connect() as db:
            row = self._get(db, user['id'])
            if _auth_source(row) != 'local':
                raise ValueError('Compte SSO : le mot de passe est géré par le fournisseur d’identité.')
            if not verify_password(current, row['password_hash']):
                raise PermissionError('Mot de passe actuel incorrect.')
            db.execute('UPDATE users SET password_hash=?, must_change=0 WHERE id=?', (new_hash, user['id']))
            # Invalide les autres sessions, conserve celle en cours (rotée à part).
            db.execute('DELETE FROM sessions WHERE user_id=?', (user['id'],))
        return {'ok': True}

    # ----------------------------------------------------------------- sessions
    def authenticate(self, username, password):
        if not isinstance(username, str) or not isinstance(password, str):
            verify_password('', _DUMMY_HASH)
            return None
        with self.connect() as db:
            row = db.execute('SELECT * FROM users WHERE username=?', (username.strip().lower(),)).fetchone()
            stored = row['password_hash'] if row else _DUMMY_HASH
            if not verify_password(password, stored) or not row or not row['active']:
                return None
            # Comptes SSO : la connexion par mot de passe local est interdite —
            # ils ne peuvent entrer que par le fournisseur (qui fixe leur rôle).
            if _auth_source(row) != 'local':
                return None
            db.execute('UPDATE users SET last_login=? WHERE id=?', (_iso(now()), row['id']))
            return dict(row)

    def upsert_oidc_user(self, issuer, subject, base_username, role):
        """Crée ou met à jour un compte lié à une identité OIDC (clé issuer+sub).

        Le rôle provient du mapping de groupes du fournisseur et est réappliqué à
        chaque connexion. L'appariement se fait sur l'identifiant stable (sub),
        jamais sur le nom : un compte local homonyme ne peut donc être détourné.
        """
        if role not in ROLES:
            raise ValueError('Rôle invalide.')
        if not subject:
            raise ValueError('Identité OIDC sans sujet (sub).')
        key = f'{issuer}\x1f{subject}'
        with self.connect() as db:
            row = db.execute('SELECT * FROM users WHERE oidc_sub=?', (key,)).fetchone()
            if row:
                # Si le fournisseur a changé le rôle (ou réactivé le compte), on
                # révoque les sessions existantes : l'ancien niveau d'accès ne doit
                # pas survivre à la reconnexion.
                if row['role'] != role or not row['active']:
                    db.execute('DELETE FROM sessions WHERE user_id=?', (row['id'],))
                db.execute('UPDATE users SET role=?, active=1, last_login=? WHERE id=?',
                           (role, _iso(now()), row['id']))
                return dict(self._get(db, row['id']))
            base = oidc_username(base_username)
            name, i = base, 2
            while db.execute('SELECT 1 FROM users WHERE username=?', (name,)).fetchone():
                suffix = '-' + str(i)
                name = base[:32 - len(suffix)] + suffix
                i += 1
            cur = db.execute(
                'INSERT INTO users (username,password_hash,role,active,must_change,created_at,'
                'last_login,auth_source,oidc_sub) VALUES (?,?,?,1,0,?,?,?,?)',
                (name, _raw_hash(secrets.token_urlsafe(32)), role, _iso(now()), _iso(now()), 'oidc', key))
            return dict(self._get(db, cur.lastrowid))

    def create_session(self, user_id):
        token = secrets.token_urlsafe(32)
        expires = now() + SESSION_TTL
        with self.connect() as db:
            db.execute('DELETE FROM sessions WHERE expires_at<=?', (_iso(now()),))
            db.execute('INSERT INTO sessions (token,user_id,created_at,expires_at) VALUES (?,?,?,?)',
                       (token, user_id, _iso(now()), _iso(expires)))
        return token, int(SESSION_TTL.total_seconds())

    def session_user(self, token):
        if not token or not isinstance(token, str):
            return None
        with self.connect() as db:
            row = db.execute(
                'SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id '
                'WHERE s.token=? AND s.expires_at>? AND u.active=1', (token, _iso(now()))).fetchone()
        return dict(row) if row else None

    def destroy_session(self, token):
        if token:
            with self.connect() as db:
                db.execute('DELETE FROM sessions WHERE token=?', (token,))
