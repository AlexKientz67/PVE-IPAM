import sqlite3
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

import audit


class RedactionTests(unittest.TestCase):
    def test_sensitive_keys_are_masked_recursively(self):
        source = {'username': 'ivan', 'password': 'hunter2', 'role': 'admin',
                  'nested': {'api_token': 'abcd', 'keep': 'ok'},
                  'list': [{'secret': 'x', 'y': 1}]}
        clean = audit.redact(source)
        self.assertEqual(clean['username'], 'ivan')
        self.assertEqual(clean['password'], '***')
        self.assertEqual(clean['nested']['api_token'], '***')
        self.assertEqual(clean['nested']['keep'], 'ok')
        self.assertEqual(clean['list'][0]['secret'], '***')
        self.assertEqual(clean['list'][0]['y'], 1)
        # L'original n'est pas modifié.
        self.assertEqual(source['password'], 'hunter2')

    def test_summarize_never_leaks_a_password(self):
        text = audit.summarize({'username': 'ivan', 'password': 'TopSecret!2026', 'token': 'T0k3n'})
        self.assertNotIn('TopSecret!2026', text)
        self.assertNotIn('T0k3n', text)
        self.assertIn('ivan', text)
        self.assertIn('***', text)

    def test_summarize_truncates(self):
        self.assertLessEqual(len(audit.summarize({'notes': 'a' * 5000}, limit=100)), 100)

    def test_target_picks_first_meaningful_key(self):
        self.assertEqual(audit.target_of({'id': 42, 'username': 'x'}), '42')
        self.assertEqual(audit.target_of({'scope': '10.0.0.0/24'}), '10.0.0.0/24')
        self.assertEqual(audit.target_of({'nothing': True}), '')
        self.assertEqual(audit.target_of('not a dict'), '')


class AuditStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'audit.sqlite3'
        with self._connect() as db:
            db.executescript('''
            CREATE TABLE audit_log (
              id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL,
              username TEXT NOT NULL, role TEXT NOT NULL DEFAULT '', action TEXT NOT NULL,
              target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
              ip TEXT NOT NULL DEFAULT '', outcome TEXT NOT NULL DEFAULT 'ok');
            ''')
        self.audit = audit.Audit(self._connect)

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

    def test_record_and_list_newest_first(self):
        for i in range(3):
            self.audit.record(username='ivan', role='admin', action='/api/sync',
                              target=str(i), outcome='ok')
        result = self.audit.list()
        self.assertEqual([e['target'] for e in result['entries']], ['2', '1', '0'])
        self.assertIsNone(result['next'])

    def test_pagination_cursor(self):
        for i in range(5):
            self.audit.record(username='ivan', role='admin', action='/api/sync', target=str(i))
        first = self.audit.list(limit=2)
        self.assertEqual([e['target'] for e in first['entries']], ['4', '3'])
        self.assertIsNotNone(first['next'])
        second = self.audit.list(limit=2, before=first['next'])
        self.assertEqual([e['target'] for e in second['entries']], ['2', '1'])

    def test_list_tolerates_bad_params(self):
        self.audit.record(username='ivan', role='admin', action='/api/sync')
        self.assertEqual(len(self.audit.list(limit='abc', before='xyz')['entries']), 1)

    def test_long_values_are_truncated_on_write(self):
        self.audit.record(username='x' * 200, role='admin', action='/api/sync',
                          detail='d' * 2000, outcome='ok')
        row = self.audit.list()['entries'][0]
        self.assertLessEqual(len(row['username']), 64)
        self.assertLessEqual(len(row['detail']), 600)


if __name__ == '__main__':
    unittest.main()
