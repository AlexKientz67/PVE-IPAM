"""Chiffrement authentifié des secrets au repos — Python stdlib uniquement.

Objectif : les secrets (jeton Technitium, secret client OIDC) ne doivent plus
être lisibles dans la base SQLite. La clé maître est tenue **hors de la base**
(variable d'environnement `IPAM_SECRET_KEY`, sinon fichier `secret.key` en 0600
à côté de la base) : une fuite du seul fichier de base ne révèle donc aucun
secret.

Construction (sans dépendance externe, pas d'AES dans la stdlib) :
  - deux sous-clés dérivées par HKDF-SHA256 (chiffrement + authentification) ;
  - flux de chiffrement = HMAC-SHA256 en mode compteur (chiffrement de Vernam) ;
  - encrypt-then-MAC : HMAC-SHA256 sur nonce‖ciphertext, comparé en temps
    constant au déchiffrement (détecte toute altération).
Format stocké : ``sb1$<nonce_b64>$<ct_b64>$<tag_b64>``.
"""
import base64
import hashlib
import hmac
import os
import secrets
import threading

SCHEME = 'sb1'
_NONCE_LEN = 16
_KEY_LEN = 32
_lock = threading.Lock()
_master = None          # bytes | None : clé maître en mémoire
_key_path = None        # chemin du fichier de clé, si on en gère un


def init(directory):
    """Initialise la clé maître pour un répertoire de données donné.

    Appelée une fois au démarrage. Priorité : variable d'environnement, sinon
    fichier `secret.key` (créé en 0600 s'il manque)."""
    global _master, _key_path
    with _lock:
        env = os.getenv('IPAM_SECRET_KEY', '').strip()
        if env:
            _master = hashlib.sha256(env.encode('utf-8')).digest()
            return
        _key_path = os.path.join(str(directory), 'secret.key')
        _master = _load_or_create_keyfile(_key_path)


def _load_or_create_keyfile(path):
    try:
        with open(path, 'r') as handle:
            raw = base64.b64decode(handle.read().strip())
            if len(raw) >= _KEY_LEN:
                return raw
    except FileNotFoundError:
        pass
    except Exception:
        pass
    key = secrets.token_bytes(_KEY_LEN)
    # Écriture atomique en 0600 (umask-safe).
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, base64.b64encode(key))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def _get_key():
    global _master
    if _master is not None:
        return _master
    with _lock:
        if _master is not None:
            return _master
        env = os.getenv('IPAM_SECRET_KEY', '').strip()
        if env:
            _master = hashlib.sha256(env.encode('utf-8')).digest()
        else:
            # Repli (tests, usage hors serveur) : clé éphémère de process.
            _master = secrets.token_bytes(_KEY_LEN)
        return _master


def _hkdf(master, salt, info, length):
    prk = hmac.new(salt, master, hashlib.sha256).digest()
    okm, block, counter = b'', b'', 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def _keystream(enc_key, nonce, length):
    out, counter = b'', 0
    while len(out) < length:
        out += hmac.new(enc_key, nonce + counter.to_bytes(8, 'big'), hashlib.sha256).digest()
        counter += 1
    return out[:length]


def _xor(data, stream):
    return bytes(a ^ b for a, b in zip(data, stream))


def is_sealed(value):
    return isinstance(value, str) and value.startswith(SCHEME + '$')


def seal(plaintext):
    """Chiffre une chaîne. Une valeur vide reste vide (rien à protéger)."""
    if not plaintext:
        return ''
    master = _get_key()
    nonce = secrets.token_bytes(_NONCE_LEN)
    enc_key = _hkdf(master, nonce, b'pveipam-enc', _KEY_LEN)
    mac_key = _hkdf(master, nonce, b'pveipam-mac', _KEY_LEN)
    ct = _xor(plaintext.encode('utf-8'), _keystream(enc_key, nonce, len(plaintext.encode('utf-8'))))
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    return '$'.join([SCHEME] + [base64.b64encode(x).decode() for x in (nonce, ct, tag)])


def unseal(value):
    """Déchiffre une valeur scellée. Une valeur non scellée (ancien format en
    clair, ou jeton issu d'une variable d'environnement) est renvoyée telle
    quelle — migration transparente. Lève ValueError si une valeur scellée a
    été altérée."""
    if not is_sealed(value):
        return value
    try:
        _, nb, cb, tb = value.split('$')
        nonce, ct, tag = base64.b64decode(nb), base64.b64decode(cb), base64.b64decode(tb)
    except Exception:
        raise ValueError('Secret chiffré illisible.')
    master = _get_key()
    mac_key = _hkdf(master, nonce, b'pveipam-mac', _KEY_LEN)
    if not hmac.compare_digest(hmac.new(mac_key, nonce + ct, hashlib.sha256).digest(), tag):
        raise ValueError('Secret chiffré altéré (authentification échouée).')
    enc_key = _hkdf(master, nonce, b'pveipam-enc', _KEY_LEN)
    return _xor(ct, _keystream(enc_key, nonce, len(ct))).decode('utf-8')
