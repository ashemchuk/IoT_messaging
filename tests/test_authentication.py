import asyncio
import hashlib
from unittest.mock import patch

from cs_proto.session import proof
from cs_proto.wire import Error, Kind, receive

from tls_fixture import TLSFixture


class AuthenticationTests(TLSFixture):
    # Проверяет срок действия и погашение токена и сохранение действующего ключа.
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

    # Проверяет закрытие соединения по дедлайну ожидания AUTH.
    async def test_AT11_challenge_deadline(self):
        identifier, _ = self.store.register(self.store.issue())
        device = await self.device()
        await device.send(Kind.HELLO, identifier.to_bytes(4, 'big'))
        self.assertEqual((await receive(device.reader))[0], Kind.CHALLENGE)
        async with asyncio.timeout(12):
            self.assertEqual(await receive(device.reader), (Kind.ERROR, bytes([Error.TIMEOUT])))
            self.assertEqual(await device.reader.read(), b'')
        self.assertFalse(self.app.active)

    # Проверяет отказ дублирующей сессии, уведомление и сохранение прежней сессии.
    async def test_AT12_duplicate_preserves_session_and_logs(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        notices = []
        self.app.notify = notices.append
        duplicate = await self.device()
        await duplicate.send(Kind.HELLO, identifier.to_bytes(4, 'big'))
        _, nonce = await receive(duplicate.reader)
        await duplicate.send(Kind.AUTH, proof(self.store.key_for(identifier), identifier, nonce))
        await self.assert_error_and_eof(duplicate, Error.AUTHENTICATION_FAILED)
        self.assertEqual(notices, [f'AD9: duplicate authenticated session rejected for device {identifier}'])
        await device.report()
        self.assertEqual(await self.app.admin(['mode', str(identifier), 'sleep']), '1')
        self.assertEqual((await receive(device.reader))[0], Kind.COMMAND)
        self.assertIsNotNone(self.store.db.execute(
            "SELECT 1 FROM security_events WHERE event='duplicate_session' AND device=?",
            (identifier,),
        ).fetchone())

    # Проверяет отказ при использовании доказательства из предыдущей сессии.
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
