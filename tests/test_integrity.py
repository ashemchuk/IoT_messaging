import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cs_proto.store import IntegrityError, Store, canonical
from cs_proto.verifier import examine


class IntegrityTests(unittest.TestCase):
    # Создаёт временную БД и ключ контроля целостности.
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'iot.sqlite'
        self.integrity = secrets.token_bytes(32)
        self.store = Store(self.path, secrets.token_bytes(32), self.integrity)
        self.addCleanup(self.store.db.close)

    # Проверяет отказ регистрации по записи токена без действительного HMAC.
    def test_IT5_unsigned_token_is_rejected(self):
        token = secrets.token_bytes(16)
        with self.store.transaction():
            revision, _ = self.store.verify_critical()
            self.store.db.execute('INSERT INTO tokens VALUES (?, 0, ?, 0, 0, ?)',
                                  (hashlib.sha256(token).digest(), 2**62, bytes(32)))
            # Keep the outer fixture valid so registration reaches the token HMAC.
            self.store.seal(revision + 1)
        with patch.object(self.store, 'token_mac', wraps=self.store.token_mac) as token_mac:
            with self.assertRaisesRegex(IntegrityError, 'record authentication failed'):
                self.store.register(token)
            token_mac.assert_called_once()
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM devices').fetchone()[0], 0)

    # Проверяет аутентификацию шифротекста и его привязку к идентификатору.
    def test_IT6_IT7_device_ciphertext_and_id_binding(self):
        first, _ = self.store.register(self.store.issue())
        second, _ = self.store.register(self.store.issue())
        _, nonce, ciphertext = self.store.device(first)
        damaged = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        for target, value in ((first, damaged), (second, ciphertext)):
            with self.subTest(device=target):
                # Authenticate the fixture metadata to exercise the AEAD layer independently.
                mac = self.store.device_mac(target, 'ACTIVE', nonce, value)
                self.store.db.execute('UPDATE devices SET nonce=?, ciphertext=?, mac=? WHERE id=?',
                                      (nonce, value, mac, target))
                with self.assertRaisesRegex(IntegrityError, 'device credential failed authentication'):
                    self.store.key_for(target)

    # Проверяет, что независимая точка фиксирует подтверждённую историю аудита.
    def test_IT11_confirmed_checkpoint_independently_binds_audit(self):
        self.store.issue()
        self.store.audit('additional_event', 'tester')
        committed = examine(self.path, self.integrity, None)
        rows = self.store.db.execute(
            'SELECT id, timestamp, event, actor, device FROM security_events ORDER BY id'
        ).fetchall()
        digest = bytes(32)
        for identifier, timestamp, _, actor, device in rows:
            event = 'different_fixture'
            digest = hashlib.sha256(digest + canonical(identifier, timestamp, event, actor, device)).digest()
            self.store.db.execute('UPDATE security_events SET event=?, digest=? WHERE id=?',
                                  (event, digest, identifier))
        self.assertNotEqual(examine(self.path, self.integrity, None)['audit'], committed['audit'])
        with self.assertRaisesRegex(IntegrityError, 'confirmed audit prefix changed'):
            examine(self.path, self.integrity, committed)

    # Проверяет, что HMAC защищает каждое значимое поле записи токена.
    def test_IT14_all_token_fields_are_authenticated(self):
        token = self.store.issue()
        digest = hashlib.sha256(token).digest()
        revision, _ = self.store.verify_critical()
        changes = (
            'purpose=1', 'expires=expires+1', 'used=1', 'device=1',
        )
        for change in changes:
            with self.subTest(change=change):
                original = self.store.db.execute(
                    'SELECT purpose, expires, used, device FROM tokens WHERE digest=?', (digest,)
                ).fetchone()
                try:
                    self.store.db.execute(f'UPDATE tokens SET {change} WHERE digest=?', (digest,))
                    self.store.seal(revision)
                    with patch.object(self.store, 'token_mac', wraps=self.store.token_mac) as token_mac:
                        with self.assertRaisesRegex(IntegrityError, 'record authentication failed'):
                            self.store.register(token)
                        token_mac.assert_called_once()
                finally:
                    self.store.db.execute(
                        'UPDATE tokens SET purpose=?, expires=?, used=?, device=? WHERE digest=?',
                        (*original, digest),
                    )
                    self.store.seal(revision)
        self.assertIsNotNone(self.store.register(token))


@unittest.skipUnless(os.geteuid() == 0, 'requires a privileged fixture with a separate OS account')
class PermissionsTests(unittest.TestCase):
    # Проверяет запреты записи и чтения из отдельной учётной записи ОС.
    def test_IT12_IT13_CT5_independent_accounts(self):
        import pwd

        try:
            account = pwd.getpwnam('nobody')
        except KeyError:
            account = pwd.getpwnam('_nobody')
        with tempfile.TemporaryDirectory(dir='/tmp') as directory:
            root = Path(directory)
            root.chmod(0o755)
            control = root / 'control'
            control.mkdir(mode=0o755)
            probe = control / 'readable'
            probe.write_text('probe\n')
            probe.chmod(0o644)
            child_options = dict(
                user=account.pw_uid & 0xFFFFFFFF, group=account.pw_gid & 0xFFFFFFFF,
                extra_groups=(), cwd=root, env={'LC_ALL': 'C'},
                capture_output=True, check=False, timeout=5,
            )
            identity = subprocess.run(
                ['/bin/sh', '-c', 'read value < "$1" && [ "$value" = probe ] && /usr/bin/id -u',
                 'permission-probe', str(probe)], **child_options,
            )
            self.assertEqual(identity.returncode, 0, identity.stderr.decode())
            self.assertEqual(int(identity.stdout) & 0xFFFFFFFF, account.pw_uid & 0xFFFFFFFF)

            for name, mode, operation in (
                ('manifest.json', 0o644, ': >> "$1"'),
                ('checkpoint.json', 0o644, ': >> "$1"'),
                ('master.key', 0o600, ': < "$1"'),
            ):
                with self.subTest(name=name):
                    fixture = control / name
                    fixture.write_bytes(b'fixture')
                    fixture.chmod(mode)
                    result = subprocess.run(
                        ['/bin/sh', '-c', operation, 'permission-probe', str(fixture)],
                        **child_options,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b'Permission denied', result.stderr)
                    self.assertIn(os.fsencode(fixture), result.stderr)
                    self.assertEqual(fixture.read_bytes(), b'fixture')
