import asyncio
import secrets
import struct

from cs_proto.client import Device
from cs_proto.session import proof
from cs_proto.wire import Error, Kind, encode, pack_command, receive

from tls_fixture import TLSFixture


class ProtocolTests(TLSFixture):
    # Проверяет коды и закрытие при недопустимом первом кадре.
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

    # Проверяет закрытие без ответа при неподдерживаемой версии, размере или неверном ERROR.
    async def test_PT5_PT7_PT11_silent_close(self):
        for frame in (bytes.fromhex('02200000'), bytes.fromhex('01300401'),
                      encode(Kind.ERROR, b'\x10'), encode(Kind.ERROR)):
            with self.subTest(frame=frame):
                device = await self.device()
                device.writer.write(frame)
                async with asyncio.timeout(2):
                    self.assertEqual(await device.reader.read(), b'')

    # Проверяет структуру и допустимость сообщений в активной сессии.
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

    # Проверяет доступность сервера и отсутствие необработанных ошибок после случайных данных.
    async def test_PT16_arbitrary_bytes_do_not_stop_listener(self):
        from random import Random

        loop = asyncio.get_running_loop()
        prior = loop.get_exception_handler()
        unhandled = []
        loop.set_exception_handler(lambda _, context: unhandled.append(context))
        try:
            source = Random(16)
            for size in (0, 1, 4, 16, 64):
                device = await self.device()
                device.writer.write(source.randbytes(size))
                await device.writer.drain()
                device.writer.close()
                await device.writer.wait_closed()
            device = await self.device()
            self.assertGreater(await device.authenticate(self.store.issue()), 0)
            await asyncio.sleep(0)
            self.assertFalse(unhandled)
        finally:
            loop.set_exception_handler(prior)

    # Проверяет, что результат ровно в момент дедлайна считается запоздалым.
    async def test_PT23_result_at_exact_deadline_is_late(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        self.assertEqual(await self.app.admin(['mode', str(identifier), 'sleep']), '1')
        self.assertEqual((await receive(device.reader))[0], Kind.COMMAND)
        session = self.app.active[identifier]
        command_id, deadline, _ = session.pending
        from types import SimpleNamespace
        from unittest.mock import patch

        loop = asyncio.get_running_loop()
        clock = SimpleNamespace(time=lambda: deadline, create_future=loop.create_future)
        with patch.object(session, 'loop', clock):
            async with asyncio.timeout(2):
                await device.send(Kind.COMMAND_RESULT, pack_command(command_id, 0, ['boundary']))
                while session.pending is not None:
                    await asyncio.sleep(0)
        self.assertEqual(self.store.db.execute(
            'SELECT outcome, result, late FROM commands'
        ).fetchone(), ('unknown', None, b'[0,["boundary"]]'))
        self.assertEqual(await self.app.admin(['mode', str(identifier), 'normal']), '2')
        self.assertEqual((await device.next({Kind.COMMAND}))[1][0], 2)

    # Проверяет BUSY, тайм-аут, запоздалые ответы и повторы команд по TLS.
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

    # Проверяет порядок регистрации и входа клиента и его ответы на COMMAND и PING.
    async def test_PT25_client_order_and_heartbeat(self):
        # Имитирует сервер и сверяет порядок обмена со стороны клиента.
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
                with self.assertRaises(TimeoutError):
                    await asyncio.wait_for(reader.readexactly(1), 0.02)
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

            # Запускает тестовый обработчик для нового соединения.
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

    # Проверяет приём текста ошибки длиной ровно 128 байт UTF-8.
    async def test_PT21_custom_error_allows_128_utf8_bytes(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        self.assertEqual(await self.app.admin(['mode', str(identifier), 'sleep']), '1')
        self.assertEqual((await receive(device.reader))[0], Kind.COMMAND)
        message = 'я' * 64
        encoded = message.encode('utf-8')
        payload = struct.pack('!IBBB', 1, 255, 1, len(encoded)) + encoded
        await device.send(Kind.COMMAND_RESULT, payload)
        async with asyncio.timeout(2):
            while self.app.active[identifier].pending is not None:
                await asyncio.sleep(0)
        self.assertEqual(self.store.db.execute('SELECT outcome FROM commands').fetchone(), ('reported',))
