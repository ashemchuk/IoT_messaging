import asyncio
import hashlib

from cs_proto.wire import Error, FrameError, Kind, receive

from tls_fixture import TLSFixture


class TrustTests(TLSFixture):
    # Проверяет блокировку, отзыв и восстановление доступа с тем же идентификатором.
    async def test_TR2_TR3_TR4_TR5_TR6_TR7_TR8_TR11_TR15_recovery_lifecycle(self):
        original = await self.device()
        identifier = await original.authenticate(self.store.issue())
        old = original.credentials.read_bytes()
        await self.app.admin(['block', str(identifier)])
        await self.assert_error_and_eof(original, Error.ACCESS_REVOKED)
        blocked = await self.device()
        with self.assertRaises(FrameError):
            await blocked.authenticate()
        await self.app.admin(['unblock', str(identifier)])
        active = await self.device()
        self.assertEqual(await active.authenticate(), identifier)
        await self.app.admin(['revoke', str(identifier)])
        await self.assert_error_and_eof(active, Error.ACCESS_REVOKED)
        self.assertEqual(self.store.device(identifier)[0], 'REVOKED')
        self.assertIsNone(self.store.key_for(identifier))
        revoked = await self.device()
        with self.assertRaises(FrameError):
            await revoked.authenticate()

        token, other = self.store.issue(identifier), self.store.issue(identifier)
        self.assertEqual(self.store.device(identifier)[0], 'REVOKED')
        count = self.store.db.execute('SELECT count(*) FROM devices').fetchone()[0]
        self.store.issue()
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM devices').fetchone()[0], count)
        restored = await self.device(filename='restored.bin')
        await restored.send(Kind.REGISTER, token)
        kind, updated = await receive(restored.reader)
        self.assertEqual(kind, Kind.REGISTER_OK)
        self.assertEqual(updated[:4], old[:4])
        self.assertNotEqual(updated[4:], old[4:])
        self.assertEqual(self.store.device(identifier)[0], 'ACTIVE')
        self.assertEqual(self.store.key_for(identifier), updated[4:])
        for used in (token, other):
            self.assertEqual(self.store.db.execute(
                'SELECT used, device FROM tokens WHERE digest=?', (hashlib.sha256(used).digest(),)
            ).fetchone(), (1, identifier))
        restored.writer.close()
        await restored.writer.wait_closed()
        old_client = await self.device()
        with self.assertRaises(FrameError):
            await old_client.authenticate()
        invalid = await self.device()
        await invalid.send(Kind.REGISTER, other)
        await self.assert_error_and_eof(invalid, Error.REGISTRATION_FAILED)
        fresh = await self.device(filename='restored.bin')
        fresh.credentials.write_bytes(updated)
        fresh.credentials.chmod(0o600)
        self.assertEqual(await fresh.authenticate(), identifier)

    # Проверяет, что отказы аутентификации и разрыв связи не меняют статус доверия.
    async def test_TR9_TR10_failed_logins_and_disconnect_preserve_status(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        for _ in range(3):
            failed = await self.device()
            await failed.send(Kind.HELLO, identifier.to_bytes(4, 'big'))
            self.assertEqual((await receive(failed.reader))[0], Kind.CHALLENGE)
            await failed.send(Kind.AUTH, bytes(32))
            await self.assert_error_and_eof(failed, Error.AUTHENTICATION_FAILED)
        self.assertEqual(self.store.device(identifier)[0], 'ACTIVE')
        device.writer.close()
        await device.writer.wait_closed()
        self.assertEqual(self.store.device(identifier)[0], 'ACTIVE')

    # Проверяет восстановление после потери ответа на уже зафиксированную регистрацию.
    async def test_TR12_undelivered_registration_is_recoverable(self):
        token = self.store.issue()
        device = await self.device()
        await device.send(Kind.REGISTER, token)
        async with asyncio.timeout(2):
            while self.store.db.execute('SELECT count(*) FROM devices').fetchone()[0] == 0:
                await asyncio.sleep(0)
        device.writer.transport.abort()
        await device.writer.wait_closed()
        device = await self.device()
        await device.send(Kind.REGISTER, token)
        await self.assert_error_and_eof(device, Error.REGISTRATION_FAILED)
        identifier = self.store.db.execute(
            'SELECT device FROM tokens WHERE digest=?', (hashlib.sha256(token).digest(),)
        ).fetchone()[0]
        await self.app.admin(['revoke', str(identifier)])
        recovery = bytes.fromhex(await self.app.admin(['issue', str(identifier)]))
        device = await self.device()
        self.assertEqual(await device.authenticate(recovery), identifier)

    # Проверяет, что отзыв отменяет отложенную запись, сохраняя прежние показания.
    async def test_TR13_queued_write_cannot_survive_revocation(self):
        device = await self.device()
        identifier = await device.authenticate(self.store.issue())
        await device.report()
        async with asyncio.timeout(2):
            while self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0] != 3:
                await asyncio.sleep(0)
        self.worker.cancel()
        await asyncio.gather(self.worker, return_exceptions=True)
        await device.report()
        async with asyncio.timeout(2):
            while self.app.queue.empty():
                await asyncio.sleep(0)
        await self.app.admin(['revoke', str(identifier)])
        self.worker = asyncio.create_task(self.app.work())
        await asyncio.wait_for(self.app.queue.join(), 2)
        await self.assert_error_and_eof(device, Error.ACCESS_REVOKED)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0], 3)
