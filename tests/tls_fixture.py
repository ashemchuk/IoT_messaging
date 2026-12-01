import asyncio
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest

from cs_proto.application import Application
from cs_proto.client import Device, client_context
from cs_proto.store import Store
from cs_proto.transport import Transport, server_context
from cs_proto.wire import Kind, receive


class TLSFixture(unittest.IsolatedAsyncioTestCase):
    # Создаёт временный сертификат и ключ TLS для класса тестов.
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

    # Поднимает локальный сервер, хранилище и обработчик очереди телеметрии.
    async def asyncSetUp(self):
        self.store = Store(':memory:', secrets.token_bytes(32), secrets.token_bytes(32))
        self.app = Application(self.store)
        self.transport = Transport(server_context(self.cert, self.key), self.app.handle,
                                   blocked=self.app.admission.blocked, audit=self.store.audit)
        self.listener = await self.transport.start('127.0.0.1', 0)
        self.port = self.listener.sockets[0].getsockname()[1]
        self.worker = asyncio.create_task(self.app.work())
        self.writers = []

    # Закрывает соединения, отменяет задачи и освобождает хранилище.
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

    # Подключает тестовое устройство с выбранным TLS-контекстом и именем сервера.
    async def device(self, *, context=None, name='localhost', filename='device.bin'):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(
            '127.0.0.1', self.port, ssl=context or client_context(self.cert), server_hostname=name,
        ), 3)
        self.writers.append(writer)
        return Device(reader, writer, self.path / filename)

    # Проверяет ожидаемый код ошибки и последующее закрытие соединения.
    async def assert_error_and_eof(self, device, code):
        async with asyncio.timeout(2):
            self.assertEqual(await receive(device.reader), (Kind.ERROR, bytes([code])))
            self.assertEqual(await device.reader.read(), b'')
