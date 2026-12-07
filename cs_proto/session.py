"""Server authentication and connection state machine."""

import asyncio
import hmac
import logging
import secrets
import sqlite3

from cs_proto.store import IntegrityError
from cs_proto.wire import Error, FrameError, Kind, encode, receive, validate


logger = logging.getLogger(__name__)


# Вычисляет HMAC по идентификатору устройства и одноразовому вызову.
def proof(key, identifier, nonce):
    return hmac.digest(key, b'IOT-AUTH-V1' + identifier.to_bytes(4, 'big') + nonce, 'sha256')


class Session:
    # Создаёт состояние соединения, команд, активности и лимита сообщений.
    def __init__(self, app, reader, writer, ip):
        self.app = app
        self.reader = reader
        self.writer = writer
        self.ip = ip
        self.loop = asyncio.get_running_loop()
        self.device = None
        self.sid = None
        self.issued = 0
        self.pending = None
        self.pong = None
        self.tokens = 20

    def log(self, event, *, detail=''):
        source = f'peer={self.ip}'
        if self.device is not None:
            source += f' device_id={self.device} session_id={self.sid}'
        logger.info('server %s%s %s', event, f' {detail}' if detail else '', source)

    # Отправляет бинарный кадр с ограничением времени записи.
    async def send(self, kind, payload=b'', *, detail=''):
        self.writer.write(encode(kind, payload))
        async with asyncio.timeout(10):
            await self.writer.drain()
        self.log(f'TX {kind.name}', detail=detail)

    # Передаёт однобайтовый код ошибки протокола.
    async def error(self, code):
        await self.send(Kind.ERROR, bytes([code]), detail=f'code={code.name}')

    # Читает и проверяет кадр на этапе регистрации или аутентификации.
    async def expect(self, *allowed):
        kind, payload = await receive(self.reader, self.loop.time() + 10, stage_timeout=True)
        value = validate(kind, payload, allowed)
        detail = f'claimed_device_id={value}' if kind == Kind.HELLO else ''
        self.log(f'RX {kind.name}', detail=detail)
        return kind, value

    # Обрабатывает регистрацию и проверяет HMAC перед открытием активной сессии.
    async def authenticate(self):
        kind, value = await self.expect(Kind.REGISTER, Kind.HELLO)
        self.app.check_login(self.ip)
        if kind == Kind.REGISTER:
            await self.app.record_attempt(self.ip, registration=True)
            credentials = await self.app.database(self.app.store.register, value)
            if credentials is None:
                raise FrameError(Error.REGISTRATION_FAILED)
            identifier, key = credentials
            await self.send(Kind.REGISTER_OK, identifier.to_bytes(4, 'big') + key,
                            detail=f'issued_device_id={identifier}')
            _, value = await self.expect(Kind.HELLO)
            self.app.check_login(self.ip)
            if value != identifier:
                await self.app.auth_failure(self.ip)
                raise FrameError(Error.AUTHENTICATION_FAILED)
        identifier = value
        nonce = secrets.token_bytes(16)
        await self.send(Kind.CHALLENGE, nonce)
        _, value = await self.expect(Kind.AUTH)
        async with self.app.state_lock:
            self.app.check_login(self.ip)
            key = await self.app.database(self.app.store.key_for, identifier)
            valid = hmac.compare_digest(value, proof(key or self.app.dummy_key, identifier, nonce))
            if not valid or key is None or identifier in self.app.active:
                if valid and key is not None:
                    await self.app.audit('duplicate_session', self.ip, identifier)
                    self.app.notify(f'AD9: duplicate authenticated session rejected for device {identifier}')
                await self.app.auth_failure(self.ip)
                raise FrameError(Error.AUTHENTICATION_FAILED)
            self.sid = await self.app.database(self.app.store.open_session, identifier)
            self.device = identifier
            self.app.active[identifier] = self
            await self.app.audit('auth_success', self.ip, identifier)
            await self.send(Kind.AUTH_OK)

    # Принимает рабочие сообщения и следит за дедлайном ответа на PING.
    async def exchange(self):
        activity = self.loop.time()
        self.refill = activity
        while True:
            deadline = self.pong if self.pong is not None else activity + 30
            try:
                async with asyncio.timeout_at(deadline):
                    first = await self.reader.readexactly(1)
                    if self.loop.time() >= deadline:
                        raise FrameError(None)
            except TimeoutError:
                if self.pong is not None:
                    raise FrameError(None) from None
                await self.send(Kind.PING)
                self.pong = self.loop.time() + 10
                continue
            kind, payload = await receive(self.reader, self.pong, first=first)
            now = self.loop.time()
            allowed = {Kind.TELEMETRY, Kind.COMMAND_RESULT}
            if self.pong is not None:
                allowed.add(Kind.PONG)
            value = validate(kind, payload, allowed, issued=self.issued)
            if kind == Kind.COMMAND_RESULT:
                # Reserve ordering against the command timer before waiting for SQLite.
                async with self.app.state_lock:
                    await self.authorize_message(now)
                    await self.app.result_locked(self, value, now)
                    identifier, status, _ = value
                    self.log('RX COMMAND_RESULT', detail=f'command_id={identifier} status=0x{status:02x}')
            else:
                await self.authorize_message(now)
                if kind == Kind.PONG:
                    self.pong = None
                    self.log('RX PONG')
                else:
                    _, metrics = value
                    if not await self.app.telemetry(self, value):
                        self.log('RX TELEMETRY rejected', detail=f'metrics={len(metrics)}')
                        await self.error(Error.INVALID_TELEMETRY)
                        continue
                    preview = {name: reading for name, reading in metrics
                               if name in ('temperature', 'humidity', 'mode')}
                    self.log('RX TELEMETRY saved', detail=f'metrics={len(metrics)} readings={preview!r}')
            activity = now

    # Проверяет полномочия сессии и списывает токен из бюджета сообщений.
    async def authorize_message(self, now):
        await self.app.database(self.app.store.check_session, self.sid)
        self.tokens = min(20, self.tokens + (now - self.refill) * 10)
        self.refill = now
        if self.tokens < 1:
            raise FrameError(Error.RATE_LIMIT_EXCEEDED)
        self.tokens -= 1

    # Сообщает об отзыве доступа и закрывает соединение.
    async def revoke(self):
        try:
            await self.error(Error.ACCESS_REVOKED)
        except (OSError, TimeoutError):
            pass
        finally:
            self.writer.close()

    # Управляет жизненным циклом сессии и обрабатывает ошибки обмена.
    async def run(self):
        self.log('TLS connection established')
        try:
            await self.authenticate()
            await self.exchange()
        except FrameError as exc:
            event = exc.code.name if exc.code is not None else 'protocol_closed'
            self.log('protocol rejected exchange', detail=f'reason={event}')
            await self.app.audit(event, self.ip, self.device)
            if exc.code is not None and not self.writer.is_closing():
                try:
                    await self.error(exc.code)
                except (OSError, TimeoutError):
                    pass
        except (IntegrityError, sqlite3.DatabaseError) as exc:
            try:
                await self.app.audit('integrity_violation' if isinstance(exc, IntegrityError)
                                     else 'database_failure', self.ip, self.device)
            except sqlite3.DatabaseError:
                self.loop.call_exception_handler({'message': 'Could not write the security audit'})
            if not self.writer.is_closing():
                try:
                    await self.error(Error.INTERNAL_ERROR)
                except (OSError, TimeoutError):
                    pass
            if isinstance(exc, IntegrityError):
                self.app.notify('AD9: protected database data failed integrity verification')
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            if self.sid is not None:
                await self.app.end_session(self)
            self.log('connection closed')
