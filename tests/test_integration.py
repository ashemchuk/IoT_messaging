import asyncio
import hashlib
import json
from pathlib import Path
import secrets
import ssl
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cs_proto.application import Application
from cs_proto.client import Device, client_context
from cs_proto.limits import Admission
from cs_proto.session import proof
from cs_proto.store import IntegrityError, Store
from cs_proto.transport import Transport, server_context
from cs_proto.verifier import examine
from cs_proto.wire import Error, FrameError, Kind, encode, pack_command, receive


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / 'database'
        self.integrity = secrets.token_bytes(32)
        self.store = Store(self.path, secrets.token_bytes(32), self.integrity)
        self.addCleanup(self.store.db.close)

    def test_AT5_AT6_TR6_TR15_CT2_CT3(self):
        from unittest.mock import patch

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

    def test_IT4_IT9(self):
        self.store.register(self.store.issue())
        checkpoint = examine(self.path, self.integrity, None)
        self.store.db.execute("UPDATE security_events SET event='altered' WHERE id=1")
        with self.assertRaises(IntegrityError):
            examine(self.path, self.integrity, checkpoint)
        self.store.db.execute("UPDATE devices SET status='BLOCKED'")
        with self.assertRaises(IntegrityError):
            self.store.key_for(1)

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


class TLSTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.path = Path(directory.name)
        cls.cert = cls.path / 'certificate.pem'
        cls.key = cls.path / 'key.pem'
        subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
             '-subj', '/CN=localhost', '-keyout', cls.key, '-out', cls.cert],
            check=True, capture_output=True,
        )

    async def asyncSetUp(self):
        self.store = Store(':memory:', secrets.token_bytes(32), secrets.token_bytes(32))
        self.app = Application(self.store)
        self.transport = Transport(server_context(self.cert, self.key), self.app.handle,
                                   blocked=self.app.admission.blocked, audit=self.store.audit)
        self.listener = await self.transport.start('127.0.0.1', 0)
        self.port = self.listener.sockets[0].getsockname()[1]
        self.worker = asyncio.create_task(self.app.work())
        self.writers = []

    async def asyncTearDown(self):
        self.listener.close()
        for writer in self.writers:
            writer.close()
        tasks = [self.worker, *self.transport.tasks]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await self.listener.wait_closed()
        self.store.db.close()

    async def device(self, *, context=None, name='localhost', filename='device.bin'):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(
            '127.0.0.1', self.port, ssl=context or client_context(self.cert), server_hostname=name,
        ), 3)
        self.writers.append(writer)
        return Device(reader, writer, self.path / filename)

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

    async def test_AT1_AT2(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            await self.device(context=ssl.create_default_context())
        with self.assertRaises(ssl.SSLCertVerificationError):
            await self.device(name='other.example')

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

    async def test_AT4_unknown_device(self):
        device = await self.device()
        await device.send(Kind.REGISTER, secrets.token_bytes(16))
        await self.assert_error_and_eof(device, Error.REGISTRATION_FAILED)
        device = await self.device()
        await device.send(Kind.HELLO, b'\x00\x00\x00\x01')
        _, nonce = await receive(device.reader)
        await device.send(Kind.AUTH, proof(secrets.token_bytes(32), 1, nonce))
        self.assertEqual(await receive(device.reader), (Kind.ERROR, bytes([Error.AUTHENTICATION_FAILED])))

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

    async def test_PT1_PT18_PT26(self):
        device = await self.device()
        device.writer.write(encode(Kind.TELEMETRY))
        self.assertEqual(await receive(device.reader), (Kind.ERROR, bytes([Error.INVALID_STATE])))
        device = await self.device()
        await device.send(Kind.ERROR, bytes([Error.INVALID_STATE]))
        self.assertEqual(await device.reader.read(), b'')

    async def assert_error_and_eof(self, device, code):
        async with asyncio.timeout(2):
            self.assertEqual(await receive(device.reader), (Kind.ERROR, bytes([code])))
            self.assertEqual(await device.reader.read(), b'')

    async def test_AT3_AT5_AT6_registration_state(self):
        with patch('cs_proto.store.milliseconds', return_value=1000):
            expired = self.store.issue()
        device = await self.device()
        with patch('cs_proto.store.milliseconds', return_value=601000):
            await device.send(Kind.REGISTER, expired)
            await self.assert_error_and_eof(device, Error.REGISTRATION_FAILED)
        token = self.store.issue()
        device = await self.device()
        identifier = await device.authenticate(token)
        key = device.credentials.read_bytes()[4:]
        self.assertEqual(self.store.device(identifier)[0], 'ACTIVE')
        self.assertEqual(self.store.key_for(identifier), key)
        self.assertEqual(self.store.db.execute(
            'SELECT used, device FROM tokens WHERE digest=?', (hashlib.sha256(token).digest(),)
        ).fetchone(), (1, identifier))
        another = await self.device()
        await another.send(Kind.REGISTER, token)
        await self.assert_error_and_eof(another, Error.REGISTRATION_FAILED)
        self.assertEqual(self.store.key_for(identifier), key)

    async def test_AT11_challenge_deadline(self):
        identifier, _ = self.store.register(self.store.issue())
        device = await self.device()
        await device.send(Kind.HELLO, identifier.to_bytes(4, 'big'))
        self.assertEqual((await receive(device.reader))[0], Kind.CHALLENGE)
        async with asyncio.timeout(12):
            self.assertEqual(await receive(device.reader), (Kind.ERROR, bytes([Error.TIMEOUT])))
            self.assertEqual(await device.reader.read(), b'')
        self.assertFalse(self.app.active)

    async def test_AT12_duplicate_preserves_session_and_logs(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        duplicate = await self.device()
        await duplicate.send(Kind.HELLO, identifier.to_bytes(4, 'big'))
        _, nonce = await receive(duplicate.reader)
        await duplicate.send(Kind.AUTH, proof(self.store.key_for(identifier), identifier, nonce))
        await self.assert_error_and_eof(duplicate, Error.AUTHENTICATION_FAILED)
        await device.report()
        self.assertEqual(await self.app.admin(['mode', str(identifier), 'sleep']), '1')
        self.assertEqual((await receive(device.reader))[0], Kind.COMMAND)
        self.assertIsNotNone(self.store.db.execute(
            "SELECT 1 FROM security_events WHERE event='duplicate_session' AND device=?",
            (identifier,),
        ).fetchone())

    async def test_AT10_proof_is_bound_to_session(self):
        identifier, key = self.store.register(self.store.issue())
        identifier_bytes = identifier.to_bytes(4, 'big')
        first = await self.device()
        await first.send(Kind.HELLO, identifier_bytes)
        _, nonce = await receive(first.reader)
        previous = proof(key, identifier, nonce)
        await first.send(Kind.AUTH, previous)
        self.assertEqual(await receive(first.reader), (Kind.AUTH_OK, b''))
        first.writer.close()
        await first.writer.wait_closed()
        second = await self.device()
        await second.send(Kind.HELLO, identifier_bytes)
        self.assertNotEqual((await receive(second.reader))[1], nonce)
        await second.send(Kind.AUTH, previous)
        await self.assert_error_and_eof(second, Error.AUTHENTICATION_FAILED)

    async def test_PT1_PT2_PT4_PT6_PT17_PT18_invalid_first_frame(self):
        for kind, payload, code in [
            (Kind.TELEMETRY, struct.pack('!QBBB', 0, 1, 1, 1) + b'x1', Error.INVALID_STATE),
            (Kind.COMMAND, struct.pack('!IBB', 1, 1, 0), Error.INVALID_DIRECTION),
            (Kind.AUTH, bytes(32), Error.INVALID_STATE),
            (0xFF, b'', Error.UNKNOWN_TYPE),
            (Kind.HELLO, b'', Error.INVALID_LENGTH),
            (Kind.COMMAND, b'', Error.INVALID_DIRECTION),
            (Kind.TELEMETRY, b'', Error.INVALID_STATE),
        ]:
            with self.subTest(kind=kind, payload=payload):
                device = await self.device()
                await device.send(kind, payload)
                await self.assert_error_and_eof(device, code)

    async def test_PT5_PT7_PT11_silent_close(self):
        for frame in (bytes.fromhex('02200000'), bytes.fromhex('01300401'),
                      encode(Kind.ERROR, b'\x10'), encode(Kind.ERROR)):
            with self.subTest(frame=frame):
                device = await self.device()
                device.writer.write(frame)
                async with asyncio.timeout(2):
                    self.assertEqual(await device.reader.read(), b'')

    async def test_PT3_PT8_PT9_PT10_PT12_PT13_PT21_active_validation(self):
        metric = struct.pack('!QB', 0, 1)
        result = struct.pack('!I', 1)
        cases = [
            (Kind.REGISTER, bytes(16), Error.INVALID_STATE),
            (Kind.TELEMETRY, metric + b'\x02\x02x1', Error.INVALID_PAYLOAD),
            (Kind.TELEMETRY, struct.pack('!QB', 0, 33) + b'\x01\x01x1', Error.INVALID_PAYLOAD),
            (Kind.TELEMETRY, metric + b'\x01\x01x1X', Error.INVALID_PAYLOAD),
            (Kind.PONG, b'', Error.INVALID_STATE),
            (Kind.COMMAND_RESULT, struct.pack('!IBB', 2, 0, 0), Error.INVALID_STATE),
            (Kind.TELEMETRY, metric + b'\x01\x01!1', Error.INVALID_PAYLOAD),
            (Kind.TELEMETRY, metric + b'\x01\x01x\xff', Error.INVALID_PAYLOAD),
            (Kind.COMMAND_RESULT, result + b'\x00\x11', Error.INVALID_PAYLOAD),
            (Kind.COMMAND_RESULT, result + b'\x00\x01\x01\xff', Error.INVALID_PAYLOAD),
            (Kind.COMMAND_RESULT, result + b'\xff\x01\x01\xff', Error.INVALID_PAYLOAD),
            (Kind.COMMAND_RESULT, result + bytes([255, 1, 130]) + 'я'.encode() * 65,
             Error.INVALID_PAYLOAD),
        ]
        identifier, key = self.store.register(self.store.issue())
        for kind, payload, code in cases:
            with self.subTest(kind=kind, payload=payload):
                device = await self.device()
                device.credentials.write_bytes(identifier.to_bytes(4, 'big') + key)
                device.credentials.chmod(0o600)
                await device.authenticate()
                if kind == Kind.COMMAND_RESULT:
                    await self.app.admin(['mode', str(identifier), 'sleep'])
                    self.assertEqual((await receive(device.reader))[0], Kind.COMMAND)
                await device.send(kind, payload)
                await self.assert_error_and_eof(device, code)

    async def test_PT16_arbitrary_bytes_do_not_stop_listener(self):
        from random import Random

        source = Random(16)
        for size in (0, 1, 4, 16, 64):
            device = await self.device()
            device.writer.write(source.randbytes(size))
            device.writer.close()
            await device.writer.wait_closed()
        device = await self.device()
        self.assertGreater(await device.authenticate(self.store.issue()), 0)

    async def test_PT22_PT23_PT24_command_lifecycle(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        app = self.app
        self.assertEqual(await app.admin(['mode', str(identifier), 'sleep']), '1')
        self.assertEqual(await app.admin(['mode', str(identifier), 'normal']), 'BUSY')
        self.assertEqual((await device.next({Kind.COMMAND}))[1][0], 1)
        self.assertEqual(app.active[identifier].issued, 1)
        await asyncio.sleep(10.05)
        self.assertEqual(await app.admin(['mode', str(identifier), 'normal']), '2')
        self.assertEqual((await device.next({Kind.COMMAND}))[1][0], 2)
        await device.send(Kind.COMMAND_RESULT, pack_command(1, 0, ['late']))
        await device.send(Kind.COMMAND_RESULT, pack_command(1, 0, ['duplicate']))
        await device.report()
        await asyncio.sleep(0.05)
        self.assertEqual(app.active[identifier].pending[0], 2)
        await device.send(Kind.COMMAND_RESULT, pack_command(2, 0))
        await device.send(Kind.COMMAND_RESULT, pack_command(2, 3))
        await device.report()
        await asyncio.sleep(0.05)
        self.assertEqual(self.store.db.execute(
            'SELECT id, outcome, result, late FROM commands ORDER BY id'
        ).fetchall(), [(1, 'unknown', None, b'[0,["late"]]'),
                       (2, 'reported', b'[0,[]]', None)])
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0], 6)

    async def test_PT25_client_order_and_heartbeat(self):
        async def endpoint(reader, writer, token):
            try:
                kind, payload = await receive(reader)
                if token is not None:
                    self.assertEqual((kind, payload), (Kind.REGISTER, token))
                    writer.write(encode(Kind.REGISTER_OK, credentials))
                    kind, payload = await receive(reader)
                    self.assertEqual(path.read_bytes(), credentials)
                self.assertEqual((kind, payload), (Kind.HELLO, credentials[:4]))
                writer.write(encode(Kind.CHALLENGE, nonce))
                self.assertEqual(await receive(reader), (Kind.AUTH, proof(credentials[4:], 1, nonce)))
                self.assertFalse(reader._buffer)
                writer.write(encode(Kind.AUTH_OK))
                self.assertEqual((await receive(reader))[0], Kind.TELEMETRY)
                writer.write(encode(Kind.COMMAND, pack_command(1, 2, ['sleep'])))
                self.assertEqual(await receive(reader), (Kind.COMMAND_RESULT, pack_command(1, 0)))
                writer.write(encode(Kind.PING))
                self.assertEqual(await receive(reader), (Kind.PONG, b''))
            finally:
                writer.close()

        path = self.path / 'ordering.bin'
        credentials = (1).to_bytes(4, 'big') + secrets.token_bytes(32)
        nonce = secrets.token_bytes(16)
        for token in (secrets.token_bytes(16), None):
            handlers = []

            def accept(reader, writer):
                handlers.append(asyncio.create_task(endpoint(reader, writer, token)))

            listener = await asyncio.start_server(accept, '127.0.0.1', 0)
            async with listener:
                reader, writer = await asyncio.open_connection(
                    '127.0.0.1', listener.sockets[0].getsockname()[1])
                self.writers.append(writer)
                device = Device(reader, writer, path)
                async with asyncio.timeout(3):
                    await device.authenticate(token)
                    with self.assertRaises(asyncio.IncompleteReadError):
                        await device.run()
                    await handlers[0]
                writer.close()

    async def test_DT1_DT2_ip_gate_preserves_live_session(self):
        live = await self.device()
        identifier = await live.authenticate(self.store.issue())
        now = [self.app.admission.clock() + 61]
        with patch.object(self.app.admission, 'clock', lambda: now[0]):
            for registration, limit in [(True, 5), (False, 10)]:
                waiting = await self.device()
                for attempt in range(limit + 1):
                    device = await self.device()
                    if registration:
                        await device.send(Kind.REGISTER, bytes(16))
                        code = Error.REGISTRATION_FAILED
                    else:
                        await device.send(Kind.HELLO, identifier.to_bytes(4, 'big'))
                        self.assertEqual((await receive(device.reader))[0], Kind.CHALLENGE)
                        await device.send(Kind.AUTH, bytes(32))
                        code = Error.AUTHENTICATION_FAILED
                    await self.assert_error_and_eof(
                        device, code if attempt < limit else Error.RATE_LIMIT_EXCEEDED)
                await waiting.send(Kind.HELLO, identifier.to_bytes(4, 'big'))
                await self.assert_error_and_eof(waiting, Error.RATE_LIMIT_EXCEEDED)
                now[0] += 59
                with self.assertRaises(OSError):
                    await self.device()
                await live.report()
                now[0] += 1
                unblocked = await self.device()
                unblocked.writer.close()
        self.assertIn(identifier, self.app.active)

    async def test_DT4_token_bucket_and_refill(self):
        loop = asyncio.get_running_loop()
        actual = loop.time
        fixed = [actual()]
        with patch.object(loop, 'time', lambda: fixed[0]), patch.object(loop, 'slow_callback_duration', 1):
            # The network remains local. Freeze only the clock read by the bucket.
            device = await self.device()
            await device.authenticate(self.store.issue())
            payload = struct.pack('!QBBB', 0, 1, 8, 3) + b'humidity101'
            for _ in range(20):
                await device.send(Kind.TELEMETRY, payload)
                self.assertEqual(await receive(device.reader),
                                 (Kind.ERROR, bytes([Error.INVALID_TELEMETRY])))
            fixed[0] += 0.101
            await device.send(Kind.TELEMETRY, payload)
            self.assertEqual(await receive(device.reader),
                             (Kind.ERROR, bytes([Error.INVALID_TELEMETRY])))
            await device.send(Kind.TELEMETRY, payload)
            await self.assert_error_and_eof(device, Error.RATE_LIMIT_EXCEEDED)

    async def test_DT5_DT6_DT7_admission_boundaries(self):
        from unittest.mock import AsyncMock, MagicMock

        cases = [
            ('ip', 4, 5),
            ('total', 99, 100),
            ('handshakes', 9, 10),
        ]
        for field, below, at_limit in cases:
            for count in (below, at_limit):
                with self.subTest(field=field, count=count):
                    gate = Transport(None, None)
                    gate._serve = AsyncMock()
                    if field == 'ip':
                        gate.connections['local'] = count
                    elif field == 'total':
                        gate.tasks.update(object() for _ in range(count))
                    else:
                        gate.handshakes = count
                    writer = MagicMock()
                    writer.get_extra_info.return_value = ('local', 1)
                    gate.accept(None, writer)
                    await asyncio.sleep(0)
                    self.assertEqual(writer.close.called, count == at_limit)
                    self.assertEqual(gate._serve.await_count, int(count == below))

    async def test_DT8_DT10_telemetry_limits_over_tls(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        self.app.quota = 64

        async def send(device, names):
            fields = b''.join(bytes([len(name), 1]) + name + b'1' for name in names)
            await device.send(Kind.TELEMETRY, struct.pack('!QB', 0, len(names)) + fields)

        for offset in (0, 32):
            await send(device, [f'm{i}'.encode() for i in range(offset, offset + 32)])
        await send(device, [b'm0'])
        await self.assert_error_and_eof(device, Error.RESOURCE_LIMIT_EXCEEDED)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0], 64)
        self.assertIsNotNone(self.store.db.execute(
            "SELECT 1 FROM security_events WHERE event='RESOURCE_LIMIT_EXCEEDED'").fetchone())
        self.app.quota = 100
        device = await self.device()
        self.assertEqual(await device.authenticate(), identifier)
        await send(device, [b'm0', b'new_name'])
        await self.assert_error_and_eof(device, Error.RESOURCE_LIMIT_EXCEEDED)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0], 64)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM metric_names').fetchone()[0], 64)

    async def test_DT9_queue_accepts_final_slot(self):
        from types import SimpleNamespace

        app = Application(self.store, queue_size=1)
        identifier, _ = self.store.register(self.store.issue())
        sid = self.store.open_session(identifier)
        session = SimpleNamespace(loop=asyncio.get_running_loop(), sid=sid)
        value = (0, [('x', '1')])
        first = asyncio.create_task(app.telemetry(session, value))
        await asyncio.sleep(0)
        try:
            self.assertEqual(app.queue.qsize(), 1)
            with self.assertRaises(FrameError) as error:
                await app.telemetry(session, value)
            self.assertEqual(error.exception.code, Error.RESOURCE_LIMIT_EXCEEDED)
            worker = asyncio.create_task(app.work())
            try:
                self.assertTrue(await asyncio.wait_for(first, 2))
            finally:
                worker.cancel()
                await asyncio.gather(worker, return_exceptions=True)
        finally:
            first.cancel()
            await asyncio.gather(first, return_exceptions=True)

    async def test_DT3_DT11_DT12_DT13_DT14_deadlines(self):
        loop = asyncio.get_running_loop()
        monotonic = loop.time
        offset = [0]

        async def advance(seconds):
            await asyncio.sleep(0.02)
            offset[0] += seconds
            await asyncio.sleep(0.02)

        async def silent(device):
            async with asyncio.timeout(2):
                self.assertEqual(await device.reader.read(), b'')

        with (patch.object(loop, 'time', lambda: monotonic() + offset[0]),
              patch.object(loop, 'slow_callback_duration', 60)):
            device = await self.device()
            await advance(10.1)
            await self.assert_error_and_eof(device, Error.TIMEOUT)

            device = await self.device()
            await device.send(Kind.REGISTER, self.store.issue())
            self.assertEqual((await receive(device.reader))[0], Kind.REGISTER_OK)
            await advance(10.1)
            await self.assert_error_and_eof(device, Error.TIMEOUT)

            device = await self.device()
            device.writer.write(b'\x01')
            await advance(5)
            device.writer.write(b'\x20')
            await advance(5.1)
            await silent(device)

            device = await self.device()
            await device.authenticate(self.store.issue())
            device.writer.write(b'\x01')
            await advance(5)
            device.writer.write(b'\x30')
            await advance(5.1)
            await silent(device)

            device = await self.device()
            await device.authenticate(self.store.issue())
            await advance(30.1)
            self.assertEqual(await receive(device.reader), (Kind.PING, b''))
            await device.report()
            await advance(10.1)
            await silent(device)

            reader, writer = await asyncio.open_connection('127.0.0.1', self.port)
            try:
                await advance(10.1)
                async with asyncio.timeout(2):
                    self.assertEqual(await reader.read(), b'')
            finally:
                writer.close()

    async def test_TR2_TR4_TR5_TR6_TR7_TR8_TR11_TR15_recovery_lifecycle(self):
        original = await self.device()
        identifier = await original.authenticate(self.store.issue())
        old = original.credentials.read_bytes()
        await self.app.admin(['block', str(identifier)])
        await self.assert_error_and_eof(original, Error.ACCESS_REVOKED)
        blocked = await self.device()
        with self.assertRaises(FrameError):
            await blocked.authenticate()
        await self.app.admin(['unblock', str(identifier)])
        active = await self.device()
        self.assertEqual(await active.authenticate(), identifier)
        await self.app.admin(['revoke', str(identifier)])
        await self.assert_error_and_eof(active, Error.ACCESS_REVOKED)
        self.assertEqual(self.store.device(identifier)[0], 'REVOKED')
        self.assertIsNone(self.store.key_for(identifier))
        revoked = await self.device()
        with self.assertRaises(FrameError):
            await revoked.authenticate()

        token, other = self.store.issue(identifier), self.store.issue(identifier)
        self.assertEqual(self.store.device(identifier)[0], 'REVOKED')
        count = self.store.db.execute('SELECT count(*) FROM devices').fetchone()[0]
        self.store.issue()
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM devices').fetchone()[0], count)
        restored = await self.device(filename='restored.bin')
        await restored.send(Kind.REGISTER, token)
        kind, updated = await receive(restored.reader)
        self.assertEqual(kind, Kind.REGISTER_OK)
        self.assertEqual(updated[:4], old[:4])
        self.assertNotEqual(updated[4:], old[4:])
        self.assertEqual(self.store.device(identifier)[0], 'ACTIVE')
        self.assertEqual(self.store.key_for(identifier), updated[4:])
        for used in (token, other):
            self.assertEqual(self.store.db.execute(
                'SELECT used, device FROM tokens WHERE digest=?', (hashlib.sha256(used).digest(),)
            ).fetchone(), (1, identifier))
        restored.writer.close()
        await restored.writer.wait_closed()
        old_client = await self.device()
        with self.assertRaises(FrameError):
            await old_client.authenticate()
        invalid = await self.device()
        await invalid.send(Kind.REGISTER, other)
        await self.assert_error_and_eof(invalid, Error.REGISTRATION_FAILED)
        fresh = await self.device(filename='restored.bin')
        fresh.credentials.write_bytes(updated)
        fresh.credentials.chmod(0o600)
        self.assertEqual(await fresh.authenticate(), identifier)

    async def test_TR9_TR10_failed_logins_and_disconnect_preserve_status(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        for _ in range(3):
            failed = await self.device()
            await failed.send(Kind.HELLO, identifier.to_bytes(4, 'big'))
            self.assertEqual((await receive(failed.reader))[0], Kind.CHALLENGE)
            await failed.send(Kind.AUTH, bytes(32))
            await self.assert_error_and_eof(failed, Error.AUTHENTICATION_FAILED)
        self.assertEqual(self.store.device(identifier)[0], 'ACTIVE')
        device.writer.close()
        await device.writer.wait_closed()
        self.assertEqual(self.store.device(identifier)[0], 'ACTIVE')

    async def test_TR12_undelivered_registration_is_recoverable(self):
        token = self.store.issue()
        device = await self.device()
        await device.send(Kind.REGISTER, token)
        async with asyncio.timeout(2):
            while self.store.db.execute('SELECT count(*) FROM devices').fetchone()[0] == 0:
                await asyncio.sleep(0)
        device.writer.transport.abort()
        await device.writer.wait_closed()
        device = await self.device()
        await device.send(Kind.REGISTER, token)
        await self.assert_error_and_eof(device, Error.REGISTRATION_FAILED)
        identifier = self.store.db.execute(
            'SELECT device FROM tokens WHERE digest=?', (hashlib.sha256(token).digest(),)
        ).fetchone()[0]
        await self.app.admin(['revoke', str(identifier)])
        recovery = bytes.fromhex(await self.app.admin(['issue', str(identifier)]))
        device = await self.device()
        self.assertEqual(await device.authenticate(recovery), identifier)

    async def test_TR13_queued_write_cannot_survive_revocation(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        await device.report()
        async with asyncio.timeout(2):
            while self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0] != 3:
                await asyncio.sleep(0)
        self.worker.cancel()
        await asyncio.gather(self.worker, return_exceptions=True)
        await device.report()
        async with asyncio.timeout(2):
            while self.app.queue.empty():
                await asyncio.sleep(0)
        await self.app.admin(['revoke', str(identifier)])
        self.worker = asyncio.create_task(self.app.work())
        await asyncio.wait_for(self.app.queue.join(), 2)
        await self.assert_error_and_eof(device, Error.ACCESS_REVOKED)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0], 3)

    async def test_IT2_runtime_verifier_stops_service(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from types import SimpleNamespace

        from cs_proto import verifier
        from cs_proto.server import monitor

        directory = self.path / 'watch'
        directory.mkdir()
        database = directory / 'iot.sqlite'
        integrity = directory / 'integrity'
        key = secrets.token_bytes(32)
        integrity.write_bytes(key)
        integrity.chmod(0o600)
        store = Store(database, secrets.token_bytes(32), key)
        self.addCleanup(store.db.close)
        config = directory / 'protected.json'
        config.write_text('{}')
        manifest = directory / 'manifest.json'
        checkpoint = directory / 'checkpoint.json'
        verifier.write_json(manifest, verifier.manifest([config]))
        sleeps = []

        def tick(seconds):
            sleeps.append(seconds)
            config.write_text('{"changed": true}')

        args = ['verifier', 'verify', str(manifest), str(checkpoint), str(database),
                str(integrity), '--watch']
        with patch.object(sys, 'argv', args), patch.object(verifier, 'time', SimpleNamespace(sleep=tick)):
            with self.assertRaisesRegex(SystemExit, 'protected file mismatch'):
                verifier.main()
        self.assertEqual(sleeps, [60])
        self.assertTrue(checkpoint.with_suffix('.failed').exists())
        stop = asyncio.Event()
        stderr = StringIO()
        with redirect_stderr(stderr):
            await asyncio.wait_for(monitor(Application(store), {'checkpoint': str(checkpoint)}, stop), 2)
        self.assertTrue(stop.is_set())
        self.assertIn('Integrity check failed', stderr.getvalue())
        self.assertEqual(store.db.execute(
            'SELECT event FROM security_events ORDER BY id DESC LIMIT 1'
        ).fetchone(), ('verifier_failure',))

    async def test_CT1_tls_transport_hides_application_payload(self):
        captured = bytearray()
        pumps = []

        async def relay(source, destination):
            try:
                while chunk := await source.read(4096):
                    captured.extend(chunk)
                    destination.write(chunk)
                    await destination.drain()
            except OSError:
                pass
            finally:
                destination.close()

        async def proxy(reader, writer):
            upstream, backend = await asyncio.open_connection('127.0.0.1', self.port)
            await asyncio.gather(relay(reader, backend), relay(upstream, writer))

        def accept(reader, writer):
            pumps.append(asyncio.create_task(proxy(reader, writer)))

        listener = await asyncio.start_server(accept, '127.0.0.1', 0)
        async with listener:
            reader, writer = await asyncio.open_connection('127.0.0.1', listener.sockets[0].getsockname()[1],
                                                          ssl=client_context(self.cert), server_hostname='localhost')
            try:
                device = Device(reader, writer, self.path / 'capture.bin')
                token = self.store.issue()
                identifier = await device.authenticate(token)
                marker = b'CONFIDENTIAL_MEASUREMENT'
                payload = struct.pack('!QBBB', 0, 1, 1, len(marker)) + b'x' + marker
                await device.send(Kind.TELEMETRY, payload)
                async with asyncio.timeout(2):
                    while self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0] == 0:
                        await asyncio.sleep(0)
                self.assertEqual(writer.get_extra_info('ssl_object').version(), 'TLSv1.3')
                self.assertGreater(len(captured), 100)
                for sensitive in (token, self.store.key_for(identifier), marker):
                    self.assertNotIn(sensitive, captured)
            finally:
                writer.close()
                await asyncio.gather(*pumps)

    async def test_CT4_CT7_CT8_audit_and_access(self):
        token = self.store.issue()
        identifier, key = self.store.register(token)
        device = await self.device()
        await device.send(Kind.HELLO, identifier.to_bytes(4, 'big'))
        self.assertEqual((await receive(device.reader))[0], Kind.CHALLENGE)
        await device.send(Kind.AUTH, bytes(32))
        await self.assert_error_and_eof(device, Error.AUTHENTICATION_FAILED)
        self.assertIsNotNone(self.store.db.execute(
            "SELECT 1 FROM security_events WHERE event='auth_failure'").fetchone())
        self.store.db.execute("UPDATE devices SET status='BLOCKED' WHERE id=?", (identifier,))
        device = await self.device()
        await device.send(Kind.HELLO, identifier.to_bytes(4, 'big'))
        _, nonce = await receive(device.reader)
        await device.send(Kind.AUTH, proof(key, identifier, nonce))
        await self.assert_error_and_eof(device, Error.INTERNAL_ERROR)
        self.assertNotIn(identifier, self.app.active)
        rows = self.store.db.execute('SELECT * FROM security_events ORDER BY id').fetchall()
        self.assertIn('integrity_violation', [row[2] for row in rows])
        journal = repr(rows).encode()
        for secret in (token, key):
            self.assertNotIn(repr(secret)[2:-1].encode(), journal)
            self.assertNotIn(secret.hex().encode(), journal)

    async def test_DT5_fifth_live_connection_is_admitted(self):
        devices = [await self.device() for _ in range(5)]
        with self.assertRaises(OSError):
            await self.device()
        await devices[-1].send(Kind.REGISTER, bytes(16))
        await self.assert_error_and_eof(devices[-1], Error.REGISTRATION_FAILED)

    async def test_DT9_queue_overflow_errors_and_closes_connection(self):
        first = await self.device(filename='first.bin')
        second = await self.device(filename='second.bin')
        identifier = await first.authenticate(self.store.issue())
        await second.authenticate(self.store.issue())
        self.worker.cancel()
        await asyncio.gather(self.worker, return_exceptions=True)
        self.app.queue = asyncio.Queue(maxsize=1)
        await first.report()
        async with asyncio.timeout(2):
            while not self.app.queue.full():
                await asyncio.sleep(0)
        await second.report()
        await self.assert_error_and_eof(second, Error.RESOURCE_LIMIT_EXCEEDED)
        self.worker = asyncio.create_task(self.app.work())
        await asyncio.wait_for(self.app.queue.join(), 2)
        self.assertEqual(self.store.db.execute(
            'SELECT DISTINCT device FROM sensor_data'
        ).fetchall(), [(identifier,)])
