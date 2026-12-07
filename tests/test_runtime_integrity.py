import asyncio
import secrets
import sqlite3
import sys
from unittest.mock import patch

from cs_proto.client import Device, client_context
from cs_proto.store import Store
from cs_proto.transport import Transport

from tls_fixture import TLSFixture


class RuntimeIntegrityTests(TLSFixture):
    # Проверяет уведомление и остановку работающего сервера после изменения защищённого файла.
    async def test_IT2_runtime_verifier_stops_service(self):
        from types import SimpleNamespace

        from cs_proto import verifier
        from cs_proto.server import serve

        directory = self.path / 'watch'
        directory.mkdir()
        database = directory / 'iot.sqlite'
        integrity = directory / 'integrity'
        key = secrets.token_bytes(32)
        integrity.write_bytes(key)
        integrity.chmod(0o600)
        store = Store(database, secrets.token_bytes(32), key, check_same_thread=False)
        self.addCleanup(store.db.close)
        config = directory / 'protected.json'
        config.write_text('{}')
        manifest = directory / 'manifest.json'
        checkpoint = directory / 'checkpoint.json'
        verifier.write_json(manifest, verifier.manifest([config]))
        sleeps = []

        # Продвигает цикл проверки и имитирует изменение защищённой конфигурации.
        def tick(seconds):
            sleeps.append(seconds)
            config.write_text('{"changed": true}')

        args = ['verifier', 'verify', str(manifest), str(checkpoint), str(database),
                str(integrity), '--watch']
        verifier.check(manifest, checkpoint, database, key)
        started = asyncio.get_running_loop().create_future()
        original_start = Transport.start

        # Запускает реальный слушатель и передаёт тесту назначенный порт.
        async def start(transport, host, port):
            listener = await original_start(transport, host, port)
            started.set_result(listener.sockets[0].getsockname()[1])
            return listener

        # Удерживает фоновую задачу консоли без чтения стандартного ввода.
        async def console(*_):
            await asyncio.Event().wait()

        with (self.assertLogs('cs_proto.server', level='INFO') as server_logs,
              patch.object(Transport, 'start', start),
              patch('cs_proto.server.console', console)):
            server = asyncio.create_task(serve(store, {
                'port': 0, 'cert': self.cert, 'tls_key': self.key, 'checkpoint': str(checkpoint),
            }))
            try:
                async with asyncio.timeout(5):
                    port = await started
                    reader, writer = await asyncio.open_connection(
                        '127.0.0.1', port, ssl=client_context(self.cert), server_hostname='localhost')
                    self.writers.append(writer)
                    device = Device(reader, writer, directory / 'device.bin')
                    await device.authenticate(store.issue())
                    await device.report()
                    observer = sqlite3.connect(database)
                    self.addCleanup(observer.close)
                    while not observer.execute('SELECT 1 FROM sensor_data LIMIT 1').fetchone():
                        await asyncio.sleep(0)
                    with (patch.object(sys, 'argv', args),
                          patch.object(verifier, 'time', SimpleNamespace(sleep=tick)),
                          self.assertLogs('cs_proto.verifier', level='INFO') as logs):
                        with self.assertRaises(SystemExit) as failure:
                            verifier.main()
                        self.assertEqual(failure.exception.code, 1)
                    self.assertIn('checkpoint updated', '\n'.join(logs.output))
                    self.assertIn('protected file mismatch', '\n'.join(logs.output))
                    self.assertEqual(sleeps, [60])
                    self.assertTrue(checkpoint.with_suffix('.failed').exists())
                    self.assertEqual(await reader.read(), b'')
                    await server
                    with self.assertRaises(ConnectionRefusedError):
                        await asyncio.open_connection('127.0.0.1', port)
            finally:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)
        self.assertIn('Integrity check failed', '\n'.join(server_logs.output))
        self.assertEqual(store.db.execute(
            'SELECT event FROM security_events ORDER BY id DESC LIMIT 1'
        ).fetchone(), ('verifier_failure',))
