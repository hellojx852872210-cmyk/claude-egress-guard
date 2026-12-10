import os
from pathlib import Path
import secrets
import tempfile
import unittest

from isolation import keychain


class IsolatedKeychainTests(unittest.TestCase):
    def test_isolated_home_gets_own_default_and_real_config_is_untouched(self):
        before = keychain.real_configuration()
        with tempfile.TemporaryDirectory(prefix='c68kc-') as home:
            password = secrets.token_hex(16)
            path = keychain.ensure(home, password)
            self.assertTrue(path.exists())
            self.assertEqual(Path(keychain.default_for(home)).resolve(), path.resolve())
            # Idempotent second launch (existing keychain, unlock again).
            keychain.ensure(home, password)
            keychain.remove(home)
            self.assertFalse(path.exists())
        self.assertEqual(keychain.real_configuration(), before)

    def test_refuses_real_home(self):
        with self.assertRaises(ValueError):
            keychain.ensure(Path(os.path.expanduser('~')), 'x')


class OpenSafeStorageTests(unittest.TestCase):
    def test_item_is_precreated_readable_and_stable(self):
        before = keychain.real_configuration()
        with tempfile.TemporaryDirectory(prefix='c68kc-') as home:
            password = secrets.token_hex(16)
            self.assertTrue(keychain.ensure_open_safe_storage(home, password))
            read = lambda: keychain._security(Path(home), 'find-generic-password', '-s', keychain.SAFE_STORAGE_SERVICE,
                                              '-a', keychain.SAFE_STORAGE_ACCOUNT, '-w').strip()
            first = read()
            self.assertEqual(len(first), 24)
            # Second launch: no recreation, same secret.
            self.assertFalse(keychain.ensure_open_safe_storage(home, password))
            self.assertEqual(read(), first)
            # security-created items only carry apple-tool:; the app's cdhash must be added.
            self.assertEqual(keychain.partition_list(home), ['apple-tool:'])
            keychain.allow_app_partition(home, password, 'ab' * 20)
            self.assertEqual(keychain.partition_list(home), ['apple-tool:', 'apple:', 'cdhash:' + 'ab' * 20])
            with self.assertRaises(ValueError):
                keychain.allow_app_partition(home, password, 'not-a-hash')
            keychain.remove(home)
        self.assertEqual(keychain.real_configuration(), before)


class NameMigrationTests(unittest.TestCase):
    def test_key_moves_from_claudeguarded_to_official_name(self):
        before = keychain.real_configuration()
        with tempfile.TemporaryDirectory(prefix='c68kc-') as home:
            password = secrets.token_hex(16)
            path = keychain.ensure(home, password)
            keychain._security(Path(home), 'add-generic-password', '-a', keychain.LEGACY_ACCOUNT, '-s',
                               keychain.LEGACY_SERVICE, '-w', 'old-secret-value', '-A', str(path))
            self.assertTrue(keychain.migrate_safe_storage_name(home))
            read = keychain._security(Path(home), 'find-generic-password', '-s', keychain.SAFE_STORAGE_SERVICE,
                                      '-a', keychain.SAFE_STORAGE_ACCOUNT, '-w').strip()
            self.assertEqual(read, 'old-secret-value')
            self.assertFalse(keychain.migrate_safe_storage_name(home))  # idempotent
            keychain.remove(home)
        self.assertEqual(keychain.real_configuration(), before)


class SecretHandlingTests(unittest.TestCase):
    def test_timeout_never_exposes_the_password(self):
        from unittest import mock
        import subprocess
        secret = 'secret-' + secrets.token_hex(8)
        timeout = subprocess.TimeoutExpired(['/usr/bin/security', 'unlock-keychain', '-p', secret], 30)
        with mock.patch('subprocess.run', side_effect=timeout):
            with self.assertRaises(RuntimeError) as caught:
                keychain._security(Path('/tmp/none'), 'unlock-keychain', '-p', secret, secret=secret)
        self.assertNotIn(secret, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)


if __name__ == '__main__':
    unittest.main()
