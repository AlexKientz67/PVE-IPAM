import os
import sqlite3
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import auth


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'auth.sqlite3'
        with self._connect() as db:
            db.executescript('''
            CREATE TABLE users (
              id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
              password_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
              must_change INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, last_login TEXT);
            CREATE TABLE sessions (
              token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
            ''')
        self.accounts = auth.Accounts(self._connect)

    def tearDown(self):
        self.tmp.cleanup()

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.db)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def test_password_hashing_roundtrip(self):
        stored = auth.hash_password('corrects horse battery')
        self.assertTrue(auth.verify_password('corrects horse battery', stored))
        self.assertFalse(auth.verify_password('mauvais', stored))
        self.assertFalse(auth.verify_password('x', 'condensé-invalide'))

    def test_password_policy(self):
        with self.assertRaises(ValueError):
            auth.hash_password('court')

    def test_username_normalisation_and_validation(self):
        self.assertEqual(auth.normalize_username('  Admin '), 'admin')
        with self.assertRaises(ValueError):
            auth.normalize_username('a')
        with self.assertRaises(ValueError):
            auth.normalize_username('espace interdit')

    def test_authenticate_and_session_lifecycle(self):
        self.accounts.create_user({'username': 'bob', 'password': 'motdepasse12', 'role': 'user'})
        self.assertIsNone(self.accounts.authenticate('bob', 'faux'))
        self.assertIsNone(self.accounts.authenticate('absent', 'motdepasse12'))
        user = self.accounts.authenticate('BOB', 'motdepasse12')
        self.assertEqual(user['username'], 'bob')
        token, ttl = self.accounts.create_session(user['id'])
        self.assertGreater(ttl, 0)
        self.assertEqual(self.accounts.session_user(token)['username'], 'bob')
        self.accounts.destroy_session(token)
        self.assertIsNone(self.accounts.session_user(token))

    def test_deactivated_user_cannot_authenticate_or_keep_session(self):
        created = self.accounts.create_user({'username': 'carol', 'password': 'motdepasse12', 'role': 'user'})
        token, _ = self.accounts.create_session(created['id'])
        self.accounts.update_user({'id': created['id'], 'active': False})
        self.assertIsNone(self.accounts.session_user(token))
        self.assertIsNone(self.accounts.authenticate('carol', 'motdepasse12'))

    def test_role_change_revokes_sessions(self):
        created = self.accounts.create_user({'username': 'erin', 'password': 'motdepasse12', 'role': 'admin'})
        self.accounts.create_user({'username': 'erin2', 'password': 'motdepasse12', 'role': 'admin'})
        token, _ = self.accounts.create_session(created['id'])
        self.assertIsNotNone(self.accounts.session_user(token))
        self.accounts.update_user({'id': created['id'], 'role': 'readonly'})
        # La rétrogradation doit invalider la session en cours immédiatement.
        self.assertIsNone(self.accounts.session_user(token))

    def test_same_role_update_keeps_sessions(self):
        created = self.accounts.create_user({'username': 'frank', 'password': 'motdepasse12', 'role': 'user'})
        token, _ = self.accounts.create_session(created['id'])
        self.accounts.update_user({'id': created['id'], 'role': 'user'})
        self.assertIsNotNone(self.accounts.session_user(token))

    def test_last_admin_is_protected(self):
        admin = self.accounts.create_user({'username': 'root', 'password': 'motdepasse12', 'role': 'admin'})
        with self.assertRaises(PermissionError):
            self.accounts.update_user({'id': admin['id'], 'role': 'user'})
        with self.assertRaises(PermissionError):
            self.accounts.delete_user({'id': admin['id']})
        # Avec un second admin, la rétrogradation redevient possible.
        self.accounts.create_user({'username': 'root2', 'password': 'motdepasse12', 'role': 'admin'})
        self.assertEqual(self.accounts.update_user({'id': admin['id'], 'role': 'user'})['role'], 'user')

    def test_change_own_password_requires_current(self):
        user = self.accounts.create_user({'username': 'dana', 'password': 'motdepasse12', 'role': 'user'})
        with self.assertRaises(PermissionError):
            self.accounts.change_own_password(user, {'current_password': 'faux', 'new_password': 'nouveaumotdepasse'})
        self.accounts.change_own_password(user, {'current_password': 'motdepasse12', 'new_password': 'nouveaumotdepasse'})
        self.assertIsNotNone(self.accounts.authenticate('dana', 'nouveaumotdepasse'))

    def test_duplicate_username_rejected(self):
        self.accounts.create_user({'username': 'eve', 'password': 'motdepasse12', 'role': 'user'})
        with self.assertRaisesRegex(ValueError, 'existe déjà'):
            self.accounts.create_user({'username': 'eve', 'password': 'motdepasse12', 'role': 'user'})

    def test_bootstrap_uses_env_password_then_is_idempotent(self):
        with patch.dict(os.environ, {'IPAM_ADMIN_USER': 'patron', 'IPAM_PASSWORD': 'motdepasseinitial'}):
            created = self.accounts.bootstrap()
        self.assertEqual(created, ('patron', None))
        user = self.accounts.authenticate('patron', 'motdepasseinitial')
        self.assertEqual(user['role'], 'admin')
        self.assertTrue(user['must_change'])
        self.assertIsNone(self.accounts.bootstrap())

    def test_bootstrap_generates_password_when_absent(self):
        with patch.dict(os.environ, {'IPAM_PASSWORD': '', 'IPAM_ADMIN_USER': 'admin'}):
            username, generated = self.accounts.bootstrap()
        self.assertEqual(username, 'admin')
        self.assertTrue(generated)
        self.assertIsNotNone(self.accounts.authenticate('admin', generated))

    def test_login_throttle_blocks_after_limit(self):
        throttle = auth.LoginThrottle(limit=3, window=900, penalty=0)
        self.assertEqual(throttle.retry_after('1.2.3.4'), 0)
        for _ in range(3):
            throttle.fail('1.2.3.4')
        self.assertGreater(throttle.retry_after('1.2.3.4'), 0)
        throttle.reset('1.2.3.4')
        self.assertEqual(throttle.retry_after('1.2.3.4'), 0)


if __name__ == '__main__':
    unittest.main()
