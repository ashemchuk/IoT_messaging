import asyncio
import hashlib
import json
from pathlib import Path
import secrets
import ssl
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from cs_proto.client import client_context
from cs_proto.limits import Admission
from cs_proto.session import proof
from cs_proto.store import IntegrityError, Store
from cs_proto.verifier import examine
from cs_proto.wire import Error, FrameError, Kind, encode, receive

from tls_fixture import TLSFixture


class DatabaseTests(unittest.TestCase):
    # Подготавливает временную SQLite и тестовые ключи для проверок хранилища.
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / 'database'
        self.integrity = secrets.token_bytes(32)
        self.store = Store(self.path, secrets.token_bytes(32), self.integrity)
        self.addCleanup(self.store.db.close)

    # Проверяет срок и одноразовость токена, шифрование ключей и восстановление устройства.
    def test_AT5_AT6_TR6_TR15_CT2_CT3(self):
        with patch('cs_proto.store.milliseconds', return_value=1000):
            expired = self.store.issue()
        with patch('cs_proto.store.milliseconds', return_value=601000):
            self.assertIsNone(self.store.register(expired))
        token = self.store.issue()
        identifier, old = self.store.register(token)
        self.assertIsNone(self.store.register(token))
        self.assertNotEqual(self.store.db.execute('SELECT ciphertext FROM devices').fetchone()[0], old)
        self.assertIsNotNone(self.store.db.execute(
            'SELECT 1 FROM tokens WHERE digest=?', (hashlib.sha256(token).digest(),)
        ).fetchone())
        self.assertNotIn(token, self.path.read_bytes() + Path(f'{self.path}-wal').read_bytes())
        self.store.change_status(identifier, 'REVOKED')
        one, two = self.store.issue(identifier), self.store.issue(identifier)
        recovered, new = self.store.register(one)
        self.assertEqual(recovered, identifier)
        self.assertNotEqual(old, new)
        self.assertEqual(self.store.key_for(identifier), new)
        self.assertIsNone(self.store.register(two))

    # Проверяет обнаружение изменения статуса устройства и записи аудита.
    def test_IT4_IT9(self):
        self.store.register(self.store.issue())
        checkpoint = examine(self.path, self.integrity, None)
        self.store.db.execute("UPDATE security_events SET event='altered' WHERE id=1")
        with self.assertRaises(IntegrityError):
            examine(self.path, self.integrity, checkpoint)
        self.store.db.execute("UPDATE devices SET status='BLOCKED'")
        with self.assertRaises(IntegrityError):
            self.store.key_for(1)

    # Проверяет квоты метрик и отклонение записи от прежней сессии.
    def test_DT8_DT10_TR14(self):
        device, _ = self.store.register(self.store.issue())
        old = self.store.open_session(device)
        self.store.save_telemetry(old, 0, [(f'n{i}', '1') for i in range(64)], 64)
        self.store.change_status(device, 'BLOCKED')
        self.store.change_status(device, 'ACTIVE')
        new = self.store.open_session(device)
        for sid, name, quota, code in [
            (old, 'n0', 65, Error.ACCESS_REVOKED),
            (new, 'new', 65, Error.RESOURCE_LIMIT_EXCEEDED),
            (new, 'n0', 64, Error.RESOURCE_LIMIT_EXCEEDED),
        ]:
            with self.assertRaises(FrameError) as error:
                self.store.save_telemetry(sid, 0, [(name, '1')], quota)
            self.assertEqual(error.exception.code, code)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0], 64)

    # Проверяет сохранение запоздалых результатов и игнорирование повторов в БД.
    def test_PT23_PT24(self):
        device, _ = self.store.register(self.store.issue())
        sid = self.store.open_session(device)
        self.store.add_command(sid, 1, 1, ['5'])
        self.store.expire_command(sid, 1)
        self.store.add_command(sid, 2, 2, ['sleep'])
        self.store.save_result(sid, 1, 0, ['first'], False)
        self.store.save_result(sid, 1, 0, ['repeated'], False)
        self.store.save_result(sid, 2, 0, [], True)
        self.store.save_result(sid, 2, 2, ['repeated'], False)
        rows = self.store.db.execute(
            'SELECT id, outcome, result, late FROM commands ORDER BY id'
        ).fetchall()
        self.assertEqual(rows, [(1, 'unknown', None, b'[0,["first"]]'),
                                (2, 'reported', b'[0,[]]', None)])

    # Проверяет обнаружение отката БД и удаления подтверждённого события.
    def test_IT8_IT10(self):
        import sqlite3

        old = self.path.with_name('old')
        with sqlite3.connect(old) as backup:
            self.store.db.backup(backup)
        self.store.register(self.store.issue())
        checkpoint = examine(self.path, self.integrity, None)
        with self.assertRaisesRegex(IntegrityError, 'rollback'):
            examine(old, self.integrity, checkpoint)
        self.store.db.execute('DELETE FROM security_events WHERE id=(SELECT max(id) FROM security_events)')
        with self.assertRaisesRegex(IntegrityError, 'prefix missing'):
            examine(self.path, self.integrity, checkpoint)


class AdmissionTests(unittest.TestCase):
    # Проверяет пороги попыток регистрации и входа с управляемыми часами.
    def test_DT1_DT2(self):
        for registration, limit in [(True, 5), (False, 10)]:
            clock = [0]
            admission = Admission(lambda *_: None, lambda: clock[0])
            for _ in range(limit):
                admission.record('one', registration=registration)
            with self.assertRaises(FrameError) as error:
                admission.record('one', registration=registration)
            self.assertEqual(error.exception.code, Error.RATE_LIMIT_EXCEEDED)
            clock[0] = 59
            self.assertTrue(admission.blocked('one'))
            self.assertFalse(admission.blocked('two'))
            clock[0] = 60
            admission.record('one', registration=registration)


class TLSTests(TLSFixture):
    # Проверяет запуск CLI, аудит выдачи токена и реакцию на изменение манифеста.
    async def test_IT1_IT3_CT6_server_entrypoint(self):
        runtime = self.path / 'runtime'
        runtime.mkdir()
        for name in ('master', 'integrity'):
            path = runtime / name
            path.write_bytes(secrets.token_bytes(32))
            path.chmod(0o600)
        database = runtime / 'iot.sqlite'
        control = runtime / 'manifest.json'
        checkpoint = runtime / 'checkpoint.json'
        config = runtime / 'config.json'
        source = runtime / 'protected.py'
        source.write_text('enabled = True\n')
        config.write_text(json.dumps(dict(
            port=0, cert=str(self.cert), tls_key=str(self.key), database=str(database),
            master_key=str(runtime / 'master'), integrity_key=str(runtime / 'integrity'),
            manifest=str(control), checkpoint=str(checkpoint),
        )))

        # Запускает модуль в отдельном процессе и возвращает его вывод и код завершения.
        async def run(module, *args, stdin=None):
            proc = await asyncio.create_subprocess_exec(
                sys.executable, '-m', module, *args, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            try:
                out, err = await asyncio.wait_for(proc.communicate(stdin), 5)
                return proc.returncode, out, err
            finally:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()

        status, _, err = await run('cs_proto.server', config, '--init')
        self.assertEqual(status, 0, err)
        status, _, err = await run('cs_proto.verifier', 'manifest', control, config, source)
        self.assertEqual(status, 0, err)
        status, _, err = await run('cs_proto.verifier', 'verify', control, checkpoint, database,
                                   runtime / 'integrity')
        self.assertEqual(status, 0, err)
        status, out, err = await run('cs_proto.server', config, stdin=b'issue\naudit\nquit\n')
        self.assertEqual(status, 0, err)
        self.assertIn(b'token_issued', out)
        source.write_text('enabled = False\n')
        status, out, err = await run('cs_proto.server', config)
        self.assertNotEqual(status, 0)
        self.assertNotIn(b'Listening', out)
        self.assertIn(b'protected file mismatch', err)
        source.write_text('enabled = True\n')
        config.write_text('{}')
        status, _, _ = await run('cs_proto.verifier', 'verify', control, checkpoint, database,
                                  runtime / 'integrity')
        self.assertNotEqual(status, 0)
        self.assertTrue(checkpoint.with_suffix('.failed').exists())

    # Проверяет отказ клиента при недоверенном сертификате или чужом имени сервера.
    async def test_AT1_AT2(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            await self.device(context=ssl.create_default_context())
        with self.assertRaises(ssl.SSLCertVerificationError):
            await self.device(name='other.example')

    # Проверяет обмен после регистрации, отказ дубликату, BUSY и блокировку устройства.
    async def test_AT3_AT8_AT12_PT22_PT25_TR1(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        self.assertEqual(device.credentials.stat().st_mode & 0o777, 0o600)
        duplicate = await self.device()
        with self.assertRaises(FrameError):
            await duplicate.authenticate()
        await device.report()
        self.assertEqual(await self.app.admin(f'mode {identifier} sleep'.split()), '1')
        self.assertEqual(await self.app.admin(f'mode {identifier} normal'.split()), 'BUSY')
        _, command = await device.next({Kind.COMMAND})
        await device.execute(*command)
        await device.report()
        self.assertEqual(device.mode, 'sleep')
        await asyncio.sleep(0.05)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0], 6)
        self.assertEqual(self.store.db.execute('SELECT outcome FROM commands').fetchone()[0], 'reported')
        self.assertEqual(await self.app.admin(['block', str(identifier)]), 'BLOCKED')
        self.assertEqual(await receive(device.reader), (Kind.ERROR, bytes([Error.ACCESS_REVOKED])))
        self.assertEqual(await device.reader.read(), b'')
        await self.app.admin(['unblock', str(identifier)])
        again = await self.device()
        self.assertEqual(await again.authenticate(), identifier)

    # Проверяет отказ по неизвестному токену и по неизвестному идентификатору.
    async def test_AT4_unknown_device(self):
        device = await self.device()
        await device.send(Kind.REGISTER, secrets.token_bytes(16))
        await self.assert_error_and_eof(device, Error.REGISTRATION_FAILED)
        device = await self.device()
        await device.send(Kind.HELLO, b'\x00\x00\x00\x01')
        _, nonce = await receive(device.reader)
        await device.send(Kind.AUTH, proof(secrets.token_bytes(32), 1, nonce))
        self.assertEqual(await receive(device.reader), (Kind.ERROR, bytes([Error.AUTHENTICATION_FAILED])))

    # Проверяет конкурентную регистрацию, несовпадение ID и отказ с неверным ключом.
    async def test_AT7_AT9_AT13(self):
        token = self.store.issue()
        devices = await asyncio.gather(self.device(), self.device())
        await asyncio.gather(*(device.send(Kind.REGISTER, token) for device in devices))
        outcomes = await asyncio.gather(*(receive(device.reader) for device in devices))
        self.assertCountEqual([kind for kind, _ in outcomes], [Kind.REGISTER_OK, Kind.ERROR])
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM devices').fetchone()[0], 1)
        for device, (kind, payload) in zip(devices, outcomes):
            if kind == Kind.REGISTER_OK:
                await device.send(Kind.HELLO, (2).to_bytes(4, 'big'))
                await self.assert_error_and_eof(device, Error.AUTHENTICATION_FAILED)
            else:
                self.assertEqual(payload, bytes([Error.REGISTRATION_FAILED]))
        device = await self.device()
        await device.send(Kind.HELLO, (1).to_bytes(4, 'big'))
        _, nonce = await receive(device.reader)
        await device.send(Kind.AUTH, proof(secrets.token_bytes(32), 1, nonce))
        await self.assert_error_and_eof(device, Error.AUTHENTICATION_FAILED)

    # Проверяет отказ для недопустимой телеметрии без разрыва сессии.
    async def test_PT20(self):
        device = await self.device(filename='metrics.bin')
        await device.authenticate(self.store.issue())
        payload = struct.pack('!QBBB', 0, 1, 8, 3) + b'humidity101'
        await device.send(Kind.TELEMETRY, payload)
        self.assertEqual(await device.next({Kind.ERROR}),
                         (Kind.ERROR, Error.INVALID_TELEMETRY))
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0], 0)
        await device.report()
        await asyncio.sleep(0.05)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0], 3)

    # Проверяет нарушение состояния до входа и закрытие после фатального ERROR.
    async def test_PT1_PT18_PT26(self):
        device = await self.device()
        device.writer.write(encode(Kind.TELEMETRY))
        self.assertEqual(await receive(device.reader), (Kind.ERROR, bytes([Error.INVALID_STATE])))
        device = await self.device()
        await device.send(Kind.ERROR, bytes([Error.INVALID_STATE]))
        self.assertEqual(await device.reader.read(), b'')
