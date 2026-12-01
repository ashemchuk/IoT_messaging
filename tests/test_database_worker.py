import asyncio
from concurrent.futures import ThreadPoolExecutor
import threading
import unittest
from unittest.mock import Mock

from cs_proto.application import Application


class DatabaseWorkerTests(unittest.IsolatedAsyncioTestCase):
    # Проверяет, что цикл событий отвечает, пока рабочий поток ждёт SQLite.
    async def test_sqlite_wait_does_not_block_network_event_loop(self):
        loop = asyncio.get_running_loop()
        started = asyncio.Event()
        release = threading.Event()
        store = Mock()

        # Уведомляет цикл о начале запроса и блокирует поток до сигнала теста.
        def slow_query():
            loop.call_soon_threadsafe(started.set)
            if not release.wait(2):
                raise AssertionError('event loop did not run while SQLite was busy')
            return 'device list'

        store.device_listing.side_effect = slow_query
        with ThreadPoolExecutor(max_workers=1) as executor:
            app = Application(store, executor=executor)
            query = asyncio.create_task(app.admin(['devices']))
            try:
                async with asyncio.timeout(3):
                    await started.wait()
                    self.assertFalse(query.done())
                    release.set()
                    self.assertEqual(await query, 'device list')
            finally:
                release.set()
                if not query.done():
                    query.cancel()
                await asyncio.gather(query, return_exceptions=True)
