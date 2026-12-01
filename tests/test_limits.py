import asyncio
import socket
import struct
from unittest.mock import patch

from cs_proto.application import Application
from cs_proto.transport import Transport
from cs_proto.wire import Error, FrameError, Kind, receive

from tls_fixture import TLSFixture


class LimitsTests(TLSFixture):
    # Проверяет ограничения по IP и сохранение действующей сессии после их срабатывания.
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

    # Проверяет расход и пополнение бюджета входящих сообщений.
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

    # Проверяет отказ ровно на 21-м сообщении при остановленном пополнении.
    async def test_DT4_message_21_is_rejected_without_refill(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        session = self.app.active[identifier]
        from types import SimpleNamespace

        # Keep the real event-loop deadlines while freezing the session's bucket clock.
        loop = asyncio.get_running_loop()
        fixed = loop.time()
        session.loop = SimpleNamespace(time=lambda: fixed, create_future=loop.create_future)
        async with asyncio.timeout(3):
            for _ in range(21):
                await device.report()
            await self.assert_error_and_eof(device, Error.RATE_LIMIT_EXCEEDED)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone(), (60,))

    # Проверяет общие лимиты соединений и TLS-рукопожатий с разных loopback-адресов.
    async def test_DT6_DT7_admission_with_real_loopback_connections(self):
        from cs_proto.client import client_context
        from cs_proto.transport import server_context

        # Удерживает принятое соединение открытым до завершения чтения.
        async def handler(reader, *_):
            await reader.read()

        sources = [f'127.0.0.{index}' for index in range(2, 103)]
        with socket.socket() as probe:
            try:
                probe.bind((sources[-1], 0))
            except OSError as exc:
                self.skipTest(f'distinct loopback source IPs unavailable: {exc}')

        context = client_context(self.cert)
        for maximum, tls in ((10, False), (100, True)):
            with self.subTest(maximum=maximum):
                transport = Transport(server_context(self.cert, self.key), handler)
                listener = await transport.start('127.0.0.1', 0)
                port = listener.sockets[0].getsockname()[1]
                writers = []
                try:
                    async with asyncio.timeout(5):
                        for source in sources[:maximum]:
                            options = dict(ssl=context, server_hostname='localhost') if tls else {}
                            _, writer = await asyncio.open_connection(
                                '127.0.0.1', port, local_addr=(source, 0), **options)
                            self.assertEqual(writer.get_extra_info('sockname')[0], source)
                            writers.append(writer)
                        while len(transport.tasks) < maximum or (tls and transport.handshakes):
                            await asyncio.sleep(0)
                        self.assertEqual(dict(transport.connections),
                                         dict.fromkeys(sources[:maximum], 1))
                        self.assertEqual(transport.handshakes, 0 if tls else maximum)
                        reader, writer = await asyncio.open_connection(
                            '127.0.0.1', port, local_addr=(sources[maximum], 0))
                        writers.append(writer)
                        self.assertEqual(await reader.read(), b'')
                        self.assertEqual(len(transport.tasks), maximum)
                finally:
                    listener.close()
                    for writer in writers:
                        writer.close()
                    tasks = list(transport.tasks)
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    await listener.wait_closed()

    # Проверяет квоту строк и сохранение лимита имён метрик при переподключении.
    async def test_DT8_DT10_telemetry_limits_over_tls(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        self.app.quota = 64

        # Формирует пакет с заданными именами метрик и отправляет его по TLS.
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

    # Проверяет, что пакет занимает последнее свободное место в очереди.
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

    # Проверяет дедлайны TLS, чтения кадров и ожидания PONG.
    async def test_DT3_DT11_DT12_DT13_DT14_deadlines(self):
        loop = asyncio.get_running_loop()
        monotonic = loop.time
        offset = [0]

        # Продвигает тестовые часы и даёт таймерам обработать истечение срока.
        async def advance(seconds):
            await asyncio.sleep(0.02)
            offset[0] += seconds
            await asyncio.sleep(0.02)

        # Проверяет закрытие соединения без кадра ERROR.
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

    # Проверяет, что пятое соединение с IP принимается, а шестое отклоняется.
    async def test_DT5_fifth_live_connection_is_admitted(self):
        devices = [await self.device() for _ in range(5)]
        with self.assertRaises(OSError):
            await self.device()
        await devices[-1].send(Kind.REGISTER, bytes(16))
        await self.assert_error_and_eof(devices[-1], Error.REGISTRATION_FAILED)

    # Проверяет код ошибки и разрыв соединения при переполнении очереди.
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
