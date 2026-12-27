import os
import tempfile
import unittest
import unittest.mock

import secretbox


class SecretBoxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        secretbox.init(self.tmp.name)

    def tearDown(self):
        secretbox._master = None
        secretbox._key_path = None
        self.tmp.cleanup()

    def test_roundtrip(self):
        sealed = secretbox.seal('jeton-très-secret-é')
        self.assertTrue(sealed.startswith('sb1$'))
        self.assertNotIn('jeton', sealed)
        self.assertEqual(secretbox.unseal(sealed), 'jeton-très-secret-é')

    def test_empty_stays_empty(self):
        self.assertEqual(secretbox.seal(''), '')
        self.assertEqual(secretbox.unseal(''), '')

    def test_legacy_plaintext_passthrough(self):
        # Une valeur non scellée (ancien format en clair) est renvoyée telle quelle.
        self.assertEqual(secretbox.unseal('ancien-jeton-en-clair'), 'ancien-jeton-en-clair')

    def test_tampering_is_detected(self):
        sealed = secretbox.seal('valeur')
        scheme, nonce, ct, tag = sealed.split('$')
        flipped = ct[:-2] + ('AA' if not ct.endswith('AA') else 'BB')
        with self.assertRaises(ValueError):
            secretbox.unseal('$'.join([scheme, nonce, flipped, tag]))

    def test_keyfile_created_private(self):
        path = os.path.join(self.tmp.name, 'secret.key')
        self.assertTrue(os.path.exists(path))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_wrong_key_cannot_decrypt(self):
        sealed = secretbox.seal('valeur')
        secretbox._master = b'\x00' * 32  # clé différente
        with self.assertRaises(ValueError):
            secretbox.unseal(sealed)

    def test_env_key_overrides_file(self):
        secretbox._master = None
        with unittest.mock.patch.dict(os.environ, {'IPAM_SECRET_KEY': 'ma-phrase'}):
            secretbox.init(self.tmp.name)
            sealed = secretbox.seal('x')
            self.assertEqual(secretbox.unseal(sealed), 'x')


if __name__ == '__main__':
    unittest.main()
