import asyncio

from cs_proto.wire import Kind, receive, validate

from tls_fixture import TLSFixture


class ConsoleLoggingTests(TLSFixture):
    async def test_server_traces_exchange_without_logging_secrets(self):
        device = await self.device()
        token = self.store.issue()
        with self.assertLogs('cs_proto', level='INFO') as captured:
            identifier = await device.authenticate(token)
            await device.report()
            await self.app.admin(['mode', str(identifier), 'sleep'])
            kind, payload = await receive(device.reader)
            self.assertEqual(kind, Kind.COMMAND)
            await device.execute(*validate(kind, payload, {Kind.COMMAND}, from_client=False))
            async with asyncio.timeout(2):
                while self.store.db.execute('SELECT outcome FROM commands').fetchone()[0] != 'reported':
                    await asyncio.sleep(0)
            await self.app.admin(['revoke', str(identifier)])
            await device.reader.read()

        output = '\n'.join(captured.output)
        for event in ('RX REGISTER', 'TX REGISTER_OK', 'RX HELLO', 'TX CHALLENGE', 'RX AUTH',
                      'TX AUTH_OK', 'RX TELEMETRY saved', 'TX COMMAND', 'RX COMMAND_RESULT',
                      'TX ERROR code=ACCESS_REVOKED'):
            self.assertIn(event, output)
        self.assertIn('peer=127.0.0.1', output)
        self.assertIn(f'device_id={identifier}', output)
        self.assertNotIn(token.hex(), output)
        self.assertNotIn(device.credentials.read_bytes()[4:].hex(), output)
