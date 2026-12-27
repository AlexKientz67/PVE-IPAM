"""Journal d'audit : trace les actions qui modifient l'état.

On ne stocke JAMAIS de secret : la fonction redact() masque toute valeur dont la
clé évoque un mot de passe, un jeton ou un hash, de façon récursive, avant que le
corps de requête ne soit résumé puis écrit en base.
"""
import json
from datetime import datetime, timezone

# Sous-chaînes (insensibles à la casse) marquant une clé sensible à masquer.
SENSITIVE = ('password', 'passwd', 'secret', 'token', 'hash', 'cookie', 'authorization')


def redact(value):
    """Copie de `value` où toute valeur sous une clé sensible devient '***'."""
    if isinstance(value, dict):
        return {k: ('***' if any(s in str(k).lower() for s in SENSITIVE) else redact(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def summarize(body, limit=600):
    """Résumé JSON compact et expurgé du corps de requête, tronqué à `limit`."""
    try:
        text = json.dumps(redact(body), ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return ''
    return text if len(text) <= limit else text[:limit - 1] + '…'


def target_of(body):
    """Identifiant lisible de la cible de l'action, pour la colonne « Cible »."""
    if not isinstance(body, dict):
        return ''
    for key in ('id', 'username', 'scope', 'ip', 'fqdn', 'server', 'name'):
        value = body.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            return str(value)[:120]
    return ''


class Audit:
    def __init__(self, connect):
        self.connect = connect

    def record(self, *, username, role, action, target='', detail='', ip='', outcome='ok'):
        with self.connect() as db:
            db.execute(
                'INSERT INTO audit_log (at,username,role,action,target,detail,ip,outcome) '
                'VALUES (?,?,?,?,?,?,?,?)',
                (datetime.now(timezone.utc).isoformat(), str(username)[:64], str(role)[:16],
                 str(action)[:80], str(target)[:120], str(detail)[:600], str(ip)[:64], str(outcome)[:16]))

    def list(self, limit=None, before=None):
        try:
            limit = max(1, min(int(limit), 500))
        except (TypeError, ValueError):
            limit = 100
        try:
            before = int(before)
        except (TypeError, ValueError):
            before = None
        with self.connect() as db:
            if before is not None:
                rows = db.execute('SELECT * FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT ?',
                                  (before, limit + 1)).fetchall()
            else:
                rows = db.execute('SELECT * FROM audit_log ORDER BY id DESC LIMIT ?',
                                  (limit + 1,)).fetchall()
        entries = [dict(r) for r in rows[:limit]]
        return {'entries': entries, 'next': entries[-1]['id'] if len(rows) > limit else None}
