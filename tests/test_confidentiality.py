import asyncio
import struct

from cs_proto.client import Device, client_context
from cs_proto.session import proof
from cs_proto.wire import Error, Kind, receive

from tls_fixture import TLSFixture


class ConfidentialityTests(TLSFixture):
    # Проверяет отсутствие открытых секретов и показаний в перехвате TLS-потока.
    async def test_CT1_tls_transport_hides_application_payload(self):
        captured = bytearray()
        pumps = []

        # Передаёт байты в одном направлении и добавляет их в тестовый захват.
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

        # Соединяет локального клиента с сервером и запускает передачу в обе стороны.
        async def proxy(reader, writer):
            upstream, backend = await asyncio.open_connection('127.0.0.1', self.port)
            await asyncio.gather(relay(reader, backend), relay(upstream, writer))

        # Запускает задачу прокси для принятого локального подключения.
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

    # Проверяет аудит отказов, реакцию на порчу записи и отсутствие секретов в журнале.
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

    # Захватывает пакеты loopback и при наличии tshark сверяет TLS в обоих направлениях.
    async def test_CT1_loopback_packet_capture(self):
        import shutil
        import signal
        import sys

        tcpdump = shutil.which('tcpdump')
        if tcpdump is None:
            self.skipTest('tcpdump is required for loopback packet capture')
        interface = 'lo0' if sys.platform == 'darwin' else 'lo'
        capture = self.path / 'telemetry.pcap'
        process = await asyncio.create_subprocess_exec(
            tcpdump, '--immediate-mode', '-U', '-n', '-i', interface, '-s', '0', '-w', str(capture),
            'tcp', 'port', str(self.port), stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        async with asyncio.timeout(5):
            try:
                while b'listening on' not in (message := await process.stderr.readline()):
                    if not message:
                        self.fail('tcpdump did not start')
                    if b'permission' in message.lower() or b'not permitted' in message.lower():
                        self.skipTest('OS denied loopback packet capture')
                device = await self.device()
                client_port = device.writer.get_extra_info('sockname')[1]
                token = self.store.issue()
                identifier = await device.authenticate(token)
                marker = b'PRIVATE_CAPTURE_VALUE'
                payload = struct.pack('!QBBB', 0, 1, 1, len(marker)) + b'x' + marker
                await device.send(Kind.TELEMETRY, payload)
                while not self.store.db.execute('SELECT 1 FROM sensor_data LIMIT 1').fetchone():
                    await asyncio.sleep(0)
                device.writer.close()
                await device.writer.wait_closed()
            finally:
                if process.returncode is None:
                    process.send_signal(signal.SIGINT)
                await process.communicate()

        decoder = await asyncio.create_subprocess_exec(
            tcpdump, '-nn', '-r', str(capture),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        packets, error = await asyncio.wait_for(decoder.communicate(), 3)
        self.assertEqual(decoder.returncode, 0, error.decode())
        self.assertIn(f'.{self.port}'.encode(), packets)
        raw = capture.read_bytes()
        for secret in (token, self.store.key_for(identifier), marker):
            self.assertNotIn(secret, raw)

        tshark = shutil.which('tshark')
        if tshark:
            analyzer = await asyncio.create_subprocess_exec(
                tshark, '-r', str(capture), '-d', f'tcp.port=={self.port},tls',
                '-Y', 'tls.record.opaque_type == 23 || tls.record.content_type == 23',
                '-T', 'fields', '-e', 'tcp.srcport',
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            records, error = await asyncio.wait_for(analyzer.communicate(), 5)
            self.assertEqual(analyzer.returncode, 0, error.decode())
            self.assertEqual(
                {int(port) for port in records.splitlines()},
                {self.port, client_port},
                'Wireshark must find TLS application records in both directions',
            )
