import asyncio
import unittest

from cs_proto.wire import Error, FrameError, Kind, encode, receive, validate


class WireTests(unittest.IsolatedAsyncioTestCase):
    # Сверяет байты HELLO и проверяет сборку фрагментов и разделение кадров.
    async def test_PT14_PT15_PT19(self):
        hello = encode(Kind.HELLO, bytes.fromhex('01020304'))
        self.assertEqual(hello.hex(), '0120000401020304')
        reader = asyncio.StreamReader()
        task = asyncio.create_task(receive(reader))
        reader.feed_data(hello[:2])
        await asyncio.sleep(0)
        reader.feed_data(hello[2:] + encode(Kind.PONG))
        self.assertEqual(await task, (Kind.HELLO, hello[4:]))
        self.assertEqual(await receive(reader), (Kind.PONG, b''))

    # Проверяет отказ по превышенной длине до чтения полезной нагрузки.
    async def test_PT7(self):
        reader = asyncio.StreamReader()
        reader.feed_data(bytes.fromhex('01300401'))
        with self.assertRaises(FrameError) as error:
            await receive(reader)
        self.assertIsNone(error.exception.code)

    # Проверяет приоритет направления и состояния над проверкой длины.
    def test_PT18(self):
        for kind, code in [(Kind.COMMAND, Error.INVALID_DIRECTION),
                           (Kind.TELEMETRY, Error.INVALID_STATE)]:
            with self.assertRaises(FrameError) as error:
                validate(kind, b'', {Kind.HELLO, Kind.REGISTER})
            self.assertEqual(error.exception.code, code)
