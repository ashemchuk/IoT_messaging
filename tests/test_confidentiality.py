import asyncio
import struct

from cs_proto.client import Device, client_context
from cs_proto.session import proof
from cs_proto.wire import Error, Kind, receive

from tls_fixture import TLSFixture


class ConfidentialityTests(TLSFixture):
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
