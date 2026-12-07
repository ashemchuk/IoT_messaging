"""IoT application and in-process administration."""

import asyncio
from decimal import Decimal, InvalidOperation
from functools import partial
import logging
import secrets

from cs_proto.limits import Admission
from cs_proto.session import Session
from cs_proto.wire import Error, FrameError, Kind, command, encode, pack_command


logger = logging.getLogger(__name__)


# Проверяет диапазоны и допустимые значения известных метрик.
def valid_metrics(metrics):
    for name, value in metrics:
        if name == 'mode' and value not in ('normal', 'sleep'):
            return False
        if name in ('temperature', 'humidity'):
            lower, upper = (-100, 150) if name == 'temperature' else (0, 100)
            try:
                number = Decimal(value)
                if not number.is_finite() or not lower <= number <= upper:
                    return False
            except InvalidOperation:
                return False
    return True


class Application:
    # Настраивает очереди, лимиты и состояние активных сессий.
    def __init__(self, store, *, queue_size=32, quota=100_000, executor=None, notify=print):
        if queue_size < 1 or quota < 1:
            raise ValueError('queue capacity and quota must be positive')
        self.store = store
        self.executor = executor
        self.notify = notify
        self.admission = Admission(lambda *_: None)
        self.state_lock = asyncio.Lock()
        self.audit_queue = asyncio.Queue(128)
        self.audit_overflow = 0
        self.command_tasks = set()
        self.active = {}
        self.dummy_key = secrets.token_bytes(32)
        self.queue = asyncio.Queue(queue_size)
        self.quota = quota

    # Создаёт сессию для принятого соединения и запускает её обработку.
    async def handle(self, reader, writer, ip):
        await Session(self, reader, writer, ip).run()

    # Проверяет, разрешены ли новые попытки входа с этого IP.
    def check_login(self, ip):
        self.admission.check(ip)

    # Выполняет операцию SQLite в настроенном рабочем потоке.
    async def database(self, operation, *args):
        if self.executor is None:
            return operation(*args)
        return await asyncio.get_running_loop().run_in_executor(self.executor, partial(operation, *args))

    # Сохраняет событие безопасности через слой доступа к БД.
    async def audit(self, event, actor, device=None):
        await self.database(self.store.audit, event, actor, device)

    # Ставит транспортное событие в очередь или учитывает его в счётчике переполнения.
    def queue_audit(self, event, ip):
        try:
            self.audit_queue.put_nowait((event, ip))
        except asyncio.QueueFull:
            self.audit_overflow += 1

    # Записывает транспортные события и суммарный счётчик переполнения.
    async def work_audit(self):
        while True:
            event, ip = await self.audit_queue.get()
            try:
                await self.audit(event, ip)
                logger.info('server transport %s peer=%s', event, ip)
                if self.audit_overflow:
                    missed = self.audit_overflow
                    self.audit_overflow = 0
                    await self.audit('transport_audit_coalesced', str(missed))
                    logger.warning('server transport events coalesced count=%s', missed)
            finally:
                self.audit_queue.task_done()

    # Учитывает попытку входа или регистрации и журналирует срабатывание ограничения.
    async def record_attempt(self, ip, *, registration=False):
        self.admission.check(ip)
        try:
            self.admission.record(ip, registration=registration)
        except FrameError:
            await self.audit('ip_restricted', ip)
            raise

    # Регистрирует неудачную аутентификацию и обновляет лимит попыток.
    async def auth_failure(self, ip):
        await self.audit('auth_failure', ip)
        await self.record_attempt(ip)

    # Сохраняет телеметрию из очереди и возвращает результат ожидающей сессии.
    async def work(self):
        while True:
            sid, value, completion = await self.queue.get()
            try:
                if not completion.cancelled():
                    await self.database(self.store.save_telemetry, sid, *value, self.quota)
                    if not completion.done():
                        completion.set_result(True)
            except Exception as error:
                if not completion.done():
                    completion.set_exception(error)
            finally:
                self.queue.task_done()

    # Проверяет значения и принимает пакет телеметрии в очередь записи.
    async def telemetry(self, session, value):
        if not valid_metrics(value[1]):
            return False
        completion = session.loop.create_future()
        try:
            self.queue.put_nowait((session.sid, value, completion))
        except asyncio.QueueFull:
            raise FrameError(Error.RESOURCE_LIMIT_EXCEEDED) from None
        return await completion

    # Запускает задачу обработки истёкшего срока команды из колбэка таймера.
    def schedule_expiry(self, session, identifier):
        task = asyncio.create_task(self.expire(session, identifier))
        self.command_tasks.add(task)
        task.add_done_callback(self.command_tasks.discard)

    # Сериализует обработку тайм-аута команды с изменениями состояния сессии.
    async def expire(self, session, identifier):
        async with self.state_lock:
            await self.expire_locked(session, identifier)

    # Под блокировкой переводит ожидающую команду с истёкшим сроком в неизвестный исход.
    async def expire_locked(self, session, identifier):
        if session.pending is not None and session.pending[0] == identifier:
            await self.database(self.store.expire_command, session.sid, identifier)
            session.log('command timed out', detail=f'command_id={identifier}')
            session.pending = None

    # Защищает отправку команды от одновременного изменения состояния сессии.
    async def send_command(self, device, opcode, args):
        async with self.state_lock:
            return await self.send_command_locked(device, opcode, args)

    # Проверяет доступность устройства, сохраняет команду и запускает таймер ответа.
    async def send_command_locked(self, device, opcode, args):
        session = self.active.get(device)
        if session is None or session.writer.is_closing():
            return 'OFFLINE'
        now = session.loop.time()
        if session.pending is not None:
            identifier, deadline, timer = session.pending
            if now < deadline:
                return 'BUSY'
            timer.cancel()
            await self.expire_locked(session, identifier)
        identifier = session.issued + 1
        if identifier > 0xFFFFFFFF:
            return 'ID_EXHAUSTED'
        payload = pack_command(identifier, opcode, args)
        command(payload)
        await self.database(self.store.add_command, session.sid, identifier, opcode, args)
        session.issued = identifier
        session.writer.write(encode(Kind.COMMAND, payload))
        detail = f'command_id={identifier} opcode=0x{opcode:02x}'
        if len(args) == 1:
            if opcode == 1 and args[0].isdigit() and 1 <= int(args[0]) <= 3600:
                detail += f' interval_seconds={int(args[0])}'
            if opcode == 2 and args[0] in ('normal', 'sleep'):
                detail += f' mode={args[0]}'
        session.log('TX COMMAND queued', detail=detail)
        deadline = session.loop.time() + 10
        timer = session.loop.call_at(deadline, self.schedule_expiry, session, identifier)
        session.pending = identifier, deadline, timer
        return str(identifier)

    # Под блокировкой сохраняет своевременный или первый запоздалый результат.
    async def result_locked(self, session, value, now):
        identifier, status, fields = value
        pending = session.pending
        current = pending is not None and identifier == pending[0]
        await self.database(self.store.save_result, session.sid, identifier, status, fields,
                            current and now < pending[1])
        if current:
            pending[2].cancel()
            session.pending = None

    # Отменяет таймер, завершает сессию в БД и удаляет её из списка активных.
    async def end_session(self, session):
        async with self.state_lock:
            if session.pending is not None:
                session.pending[2].cancel()
                session.pending = None
            try:
                await self.database(self.store.end_session, session.sid)
            finally:
                if self.active.get(session.device) is session:
                    del self.active[session.device]

    # Разбирает команду локальной консоли и возвращает результат администратору.
    async def admin(self, words):
        action, *args = words
        if action == 'issue' and len(args) <= 1:
            device = int(args[0]) if args else 0
            token = await self.database(self.store.issue, device)
            if device:
                logger.info('server admin issued recovery token device_id=%s', device)
            else:
                logger.info('server admin issued registration token')
            return token.hex()
        if action in ('block', 'unblock', 'revoke') and len(args) == 1:
            device = int(args[0])
            status = {'block': 'BLOCKED', 'unblock': 'ACTIVE', 'revoke': 'REVOKED'}[action]
            async with self.state_lock:
                await self.database(self.store.change_status, device, status)
                logger.info('server admin changed device status device_id=%s status=%s', device, status)
                if status != 'ACTIVE' and device in self.active:
                    await self.active[device].revoke()
            return status
        if action == 'interval' and len(args) == 2 and 1 <= int(args[1]) <= 3600:
            return await self.send_command(int(args[0]), 1, [str(int(args[1]))])
        if action == 'mode' and len(args) == 2 and args[1] in ('normal', 'sleep'):
            return await self.send_command(int(args[0]), 2, args[1:])
        if action == 'audit' and not args:
            return await self.database(self.store.audit_listing)
        if action == 'devices' and not args:
            return await self.database(self.store.device_listing)
        raise ValueError('commands: issue [id], block id, unblock id, revoke id, '
                         'interval id seconds, mode id normal|sleep, audit, devices, quit')
