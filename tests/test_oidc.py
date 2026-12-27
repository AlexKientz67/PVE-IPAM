import base64
import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import app
import oidc
from auth import Accounts

# Clé RSA de test (2048 bits) générée hors ligne : sert à signer un ID token
# que la vérification pure-Python doit accepter, et à le falsifier pour vérifier
# qu'elle rejette. Aucun secret réel.
N = 21001938025158114807766017341719753264959581350661115401209558030635971075488885664893684391167700555896657286583581594156514191893709475696469518802484506970909565828053484616904163118427088657284670701582984825953576084140124106687553424698462126172958942720951797775557317760426621048504288120621505107300506321738957810900834905222789870418971366751592332204879983629743088705098161308586872465702693036789470913974265404925169997178149949237895249838020551585285903817724816376016854433756638748522911385189290220982483506714327470037761380731597988857942046749163882340218888655434659312871857430290471818361597
D = 10336092727214395456149734094325784241085285211166571801434503940066414560764431057806748803770740402061290326402899747286635164034662945040418814707040836288504465206189436392169719047587581328899091639972192693841748066250447273099170669396282976297093515701383634976468647131312086840997563346545097055569543512388825873255967482601707795866182820740114308330549037707428829646734084617855185214676478215654912947858458462627808185185146612339079247828502790945159095354778931007400995346248868827861015547784017781295255582402481304225757910255468288674991501763628877900093680205623547923071036030786372746145353
E = 65537


def b64u(data):
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def sign_jwt(payload, alg='RS256', kid='test-key'):
    header = {'alg': alg, 'kid': kid, 'typ': 'JWT'}
    signing_input = b64u(json.dumps(header)) + '.' + b64u(json.dumps(payload))
    prefix, hname = oidc._DIGEST_INFO[alg]
    digest = hashlib.new(hname, signing_input.encode()).digest()
    k = (N.bit_length() + 7) // 8
    em = b'\x00\x01' + b'\xff' * (k - 3 - len(prefix) - len(digest)) + b'\x00' + prefix + digest
    signature = pow(int.from_bytes(em, 'big'), D, N).to_bytes(k, 'big')
    return signing_input + '.' + b64u(signature)


DOC = {'issuer': 'https://id.example.test', 'authorization_endpoint': 'https://id.example.test/auth',
       'token_endpoint': 'https://id.example.test/token', 'jwks_uri': 'https://id.example.test/jwks'}
JWKS = {'keys': [{'kty': 'RSA', 'kid': 'test-key', 'n': b64u(N.to_bytes(256, 'big')), 'e': b64u(E.to_bytes(3, 'big'))}]}


class OIDCUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = patch.object(app, 'DB', Path(self.tmp.name) / 'test.sqlite3')
        self.db.start(); app.init_db()
        self.accounts = Accounts(app.connect)
        self.oidc = oidc.OIDC(app.connect, self.accounts)

    def tearDown(self):
        self.db.stop(); self.tmp.cleanup()

    def _claims(self, **over):
        base = {'iss': DOC['issuer'], 'aud': 'client-xyz', 'sub': 'user-1',
                'exp': time.time() + 300, 'iat': time.time(), 'nonce': 'N1',
                'preferred_username': 'alice', 'groups': ['ipam-admins', 'other']}
        base.update(over)
        return base

    # --------------------------------------------------------- RSA / JWT
    def test_valid_id_token_passes(self):
        with patch.object(self.oidc, '_get_json', return_value=JWKS):
            claims = self.oidc._verify_id_token(sign_jwt(self._claims()), DOC, 'client-xyz', 'N1')
        self.assertEqual(claims['preferred_username'], 'alice')

    def test_tampered_signature_rejected(self):
        token = sign_jwt(self._claims())
        token = token[:-4] + ('AAAA' if token[-4:] != 'AAAA' else 'BBBB')
        with patch.object(self.oidc, '_get_json', return_value=JWKS):
            with self.assertRaises(ValueError):
                self.oidc._verify_id_token(token, DOC, 'client-xyz', 'N1')

    def test_wrong_audience_rejected(self):
        with patch.object(self.oidc, '_get_json', return_value=JWKS):
            with self.assertRaisesRegex(ValueError, 'Audience'):
                self.oidc._verify_id_token(sign_jwt(self._claims(aud='autre')), DOC, 'client-xyz', 'N1')

    def test_nonce_mismatch_rejected(self):
        with patch.object(self.oidc, '_get_json', return_value=JWKS):
            with self.assertRaisesRegex(ValueError, 'Nonce'):
                self.oidc._verify_id_token(sign_jwt(self._claims(nonce='autre')), DOC, 'client-xyz', 'N1')

    def test_expired_token_rejected(self):
        with patch.object(self.oidc, '_get_json', return_value=JWKS):
            with self.assertRaisesRegex(ValueError, 'expir'):
                self.oidc._verify_id_token(sign_jwt(self._claims(exp=time.time() - 3600)), DOC, 'client-xyz', 'N1')

    def test_unsupported_alg_rejected(self):
        header = b64u(json.dumps({'alg': 'none'})) + '.' + b64u(json.dumps(self._claims())) + '.'
        with patch.object(self.oidc, '_get_json', return_value=JWKS):
            with self.assertRaisesRegex(ValueError, 'Algorithme'):
                self.oidc._verify_id_token(header, DOC, 'client-xyz', 'N1')

    def test_logout_url_built_when_enabled(self):
        self._enable()
        doc = dict(DOC, end_session_endpoint='https://id.example.test/logout')
        with patch.object(self.oidc, '_discover', return_value=doc):
            url = self.oidc.logout_url('https://ipam/login')
        self.assertIn('https://id.example.test/logout?', url)
        self.assertIn('client_id=client-xyz', url)
        self.assertIn('post_logout_redirect_uri=https%3A%2F%2Fipam%2Flogin', url)

    def test_logout_url_none_when_disabled(self):
        self.assertIsNone(self.oidc.logout_url('https://ipam/login'))

    # --------------------------------------------------------- mapping / helpers
    def test_role_mapping_prefers_highest_privilege(self):
        settings = {'group_admin': 'ipam-admins', 'group_user': 'ipam-users', 'group_readonly': 'ipam-ro'}
        self.assertEqual(self.oidc._role_for(['ipam-users', 'ipam-admins'], settings), 'admin')
        self.assertEqual(self.oidc._role_for(['ipam-users'], settings), 'user')
        self.assertIsNone(self.oidc._role_for(['rien'], settings))

    def test_select_jwk_skips_encryption_key(self):
        sig = JWKS['keys'][0]
        mixed = {'keys': [{'kty': 'RSA', 'use': 'enc', 'kid': 'test-key', 'n': 'x', 'e': 'AQAB'}, sig]}
        chosen = oidc._select_jwk(mixed, 'test-key')
        self.assertEqual(chosen['use'] if 'use' in chosen else 'sig', 'sig')
        self.assertEqual(chosen['n'], sig['n'])

    def test_groups_claim_accepts_list_or_string(self):
        self.assertEqual(oidc._as_groups(['a', 'b']), ['a', 'b'])
        self.assertEqual(oidc._as_groups('a b,c'), ['a', 'b', 'c'])
        self.assertEqual(oidc._as_groups(None), [])

    def test_https_only_allows_localhost_http(self):
        oidc._https_only('http://localhost:9000/x', 'X')      # ne lève pas
        oidc._https_only('https://id.example.test', 'X')      # ne lève pas
        with self.assertRaises(ValueError):
            oidc._https_only('http://id.example.test', 'X')

    # --------------------------------------------------------- réglages
    def test_save_rejects_enable_without_fields(self):
        with self.assertRaises(ValueError):
            self.oidc.save_settings({'enabled': True, 'issuer': '', 'client_id': ''})

    def test_save_disabled_keeps_secret_and_hides_it(self):
        self.oidc.save_settings({'enabled': False, 'issuer': 'https://id.example.test',
                                 'client_id': 'c', 'client_secret': 'SECRET',
                                 'group_admin': 'a'})
        status = self.oidc.status('https://ipam/oidc/callback')
        self.assertTrue(status['has_secret'])
        self.assertNotIn('client_secret', status)
        # Un ré-enregistrement sans secret conserve l'ancien.
        self.oidc.save_settings({'enabled': False, 'issuer': 'https://id.example.test',
                                 'client_id': 'c', 'client_secret': ''})
        self.assertEqual(self.oidc.settings()['client_secret'], 'SECRET')

    # --------------------------------------------------- provisioning utilisateur
    def test_upsert_creates_then_updates_role_by_subject(self):
        u1 = self.accounts.upsert_oidc_user('https://id.example.test', 'sub-1', 'alice@example.test', 'user')
        self.assertEqual(u1['username'], 'alice')
        self.assertEqual(u1['role'], 'user')
        u2 = self.accounts.upsert_oidc_user('https://id.example.test', 'sub-1', 'alice@example.test', 'admin')
        self.assertEqual(u2['id'], u1['id'])        # même compte (apparié par sub)
        self.assertEqual(u2['role'], 'admin')       # rôle resynchronisé

    def test_upsert_role_change_revokes_sessions(self):
        u1 = self.accounts.upsert_oidc_user('https://id.example.test', 'sub-9', 'gina@example.test', 'admin')
        token, _ = self.accounts.create_session(u1['id'])
        self.assertIsNotNone(self.accounts.session_user(token))
        # Le fournisseur rétrograde l'utilisateur : la session admin doit tomber.
        self.accounts.upsert_oidc_user('https://id.example.test', 'sub-9', 'gina@example.test', 'readonly')
        self.assertIsNone(self.accounts.session_user(token))

    def test_sso_account_cannot_use_local_password(self):
        u = self.accounts.upsert_oidc_user('https://id.example.test', 'sub-local', 'hank@example.test', 'user')
        # Réinitialiser le mot de passe d'un compte SSO est refusé…
        with self.assertRaises(ValueError):
            self.accounts.reset_password({'id': u['id'], 'password': 'motdepasse12'})
        self.assertIsNone(self.accounts.authenticate(u['username'], 'motdepasse12'))
        with self.assertRaises(ValueError):
            self.accounts.change_own_password(u, {'current_password': 'x', 'new_password': 'motdepasse12'})

    def test_upsert_does_not_hijack_local_homonym(self):
        self.accounts.create_user({'username': 'bob', 'password': 'x' * 12, 'role': 'readonly'})
        sso = self.accounts.upsert_oidc_user('https://id.example.test', 'sub-bob', 'bob', 'admin')
        self.assertNotEqual(sso['username'], 'bob')  # un suffixe évite la collision
        self.assertTrue(sso['username'].startswith('bob'))

    def _enable(self):
        with patch.object(self.oidc, '_discover', return_value=DOC):
            self.oidc.save_settings({'enabled': True, 'issuer': DOC['issuer'], 'client_id': 'client-xyz',
                                     'client_secret': 'SECRET', 'group_admin': 'ipam-admins'})

    def test_full_complete_flow_provisions_user(self):
        self._enable()
        self.oidc._store_flow('S1', 'N1', 'verifier', 'https://ipam/oidc/callback')
        with patch.object(self.oidc, '_discover', return_value=DOC), \
             patch.object(self.oidc, '_post_token', return_value={'id_token': sign_jwt(self._claims())}), \
             patch.object(self.oidc, '_get_json', return_value=JWKS):
            user = self.oidc.complete({'code': 'CODE', 'state': 'S1'}, 'https://ipam/oidc/callback', 'S1')
        self.assertEqual(user['role'], 'admin')
        self.assertEqual(user['username'], 'alice')
        # Le flux est à usage unique : rejouer le même state échoue.
        with patch.object(self.oidc, '_discover', return_value=DOC):
            with self.assertRaises(ValueError):
                self.oidc.complete({'code': 'CODE', 'state': 'S1'}, 'https://ipam/oidc/callback', 'S1')

    def test_complete_rejects_state_cookie_mismatch(self):
        self._enable()
        self.oidc._store_flow('S1', 'N1', 'verifier', 'https://ipam/oidc/callback')
        with self.assertRaisesRegex(ValueError, 'État'):
            self.oidc.complete({'code': 'C', 'state': 'S1'}, 'https://ipam/oidc/callback', 'DIFFERENT')

    def test_complete_rejects_when_no_group_matches(self):
        self._enable()
        self.oidc._store_flow('S2', 'N1', 'verifier', 'https://ipam/oidc/callback')
        with patch.object(self.oidc, '_discover', return_value=DOC), \
             patch.object(self.oidc, '_post_token', return_value={'id_token': sign_jwt(self._claims(groups=['rien']))}), \
             patch.object(self.oidc, '_get_json', return_value=JWKS):
            with self.assertRaisesRegex(ValueError, 'groupe'):
                self.oidc.complete({'code': 'C', 'state': 'S2'}, 'https://ipam/oidc/callback', 'S2')


if __name__ == '__main__':
    unittest.main()
