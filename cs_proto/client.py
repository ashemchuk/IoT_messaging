"""Virtual IoT device with local credentials and TLS certificate validation."""

import argparse
import asyncio
import os
from pathlib import Path
import ssl
import struct
import tempfile
import time

from cs_proto.session import proof
from cs_proto.wire import FrameError, Kind, encode, pack_command, receive, validate


# Создаёт TLS-контекст клиента с указанным сертификатом доверия.
def client_context(ca):
    context = ssl.create_default_context(cafile=ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


# Атомарно заменяет локальный файл учётных данных.
def save_credentials(path, payload):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        stream.write(payload)
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


class Device:
    # Хранит параметры подключения и начальные настройки виртуального устройства.
    def __init__(self, reader, writer, credentials):
        self.reader = reader
        self.writer = writer
        self.credentials = credentials
        self.interval = 5
        self.mode = 'normal'

    # Записывает кадр в соединение и ждёт освобождения буфера отправки.
    async def send(self, kind, payload=b''):
        self.writer.write(encode(kind, payload))
        await self.writer.drain()

    # Принимает и проверяет кадр, при ошибке соблюдая правила ответа протокола.
    async def next(self, allowed, deadline=None):
        try:
            kind, payload = await receive(self.reader, deadline)
            value = validate(kind, payload, allowed, from_client=False)
        except FrameError as exc:
            if exc.code is not None:
                await self.send(Kind.ERROR, bytes([exc.code]))
            raise
        return kind, value

    # Ожидает сообщение указанного типа в пределах тайм-аута.
    async def expect(self, kind):
        _, value = await self.next({kind}, asyncio.get_running_loop().time() + 10)
        return value

    # Регистрируется при наличии токена и подтверждает владение ключом.
    async def authenticate(self, token=None):
        if token is not None:
            await self.send(Kind.REGISTER, token)
            kind, payload = await receive(self.reader, asyncio.get_running_loop().time() + 10)
            validate(kind, payload, {Kind.REGISTER_OK}, from_client=False)
            save_credentials(self.credentials, payload)
        else:
            if self.credentials.stat().st_mode & 0o077:
                raise ValueError('credential file must have owner-only permissions')
            payload = self.credentials.read_bytes()
        identifier = validate(Kind.REGISTER_OK, payload, {Kind.REGISTER_OK}, from_client=False)
        await self.send(Kind.HELLO, payload[:4])
        nonce = await self.expect(Kind.CHALLENGE)
        await self.send(Kind.AUTH, proof(payload[4:], identifier, nonce))
        await self.expect(Kind.AUTH_OK)
        return identifier

    # Применяет настройки виртуального устройства и отправляет результат команды.
    async def execute(self, identifier, opcode, args):
        status = 0
        if opcode == 1:
            if len(args) == 1 and args[0].isdigit() and 1 <= int(args[0]) <= 3600:
                self.interval = int(args[0])
            else:
                status = 2
        elif opcode == 2:
            if len(args) == 1 and args[0] in ('normal', 'sleep'):
                self.mode = args[0]
            else:
                status = 2
        else:
            status = 1
        await self.send(Kind.COMMAND_RESULT, pack_command(identifier, status))

    # Формирует и отправляет пакет с виртуальными показаниями и текущим режимом.
    async def report(self):
        metrics = [(b'temperature', b'23.5'), (b'humidity', b'40'), (b'mode', self.mode.encode())]
        payload = struct.pack('!QB', time.time_ns() // 1_000_000, len(metrics))
        for name, value in metrics:
            payload += bytes([len(name), len(value)]) + name + value
        await self.send(Kind.TELEMETRY, payload)

    # Отправляет телеметрию по расписанию и обрабатывает команды и проверки активности.
    async def run(self):
        loop = asyncio.get_running_loop()
        incoming = asyncio.create_task(self.next({Kind.PING, Kind.COMMAND, Kind.ERROR}))
        try:
            await self.report()
            last_report = loop.time()
            while True:
                remaining = max(0, last_report + self.interval - loop.time())
                done, _ = await asyncio.wait([incoming], timeout=remaining)
                if not done:
                    await self.report()
                    last_report = loop.time()
                    continue
                kind, value = incoming.result()
                if kind == Kind.PING:
                    await self.send(Kind.PONG)
                elif kind == Kind.COMMAND:
                    await self.execute(*value)
                else:
                    print(value.name)
                incoming = asyncio.create_task(self.next({Kind.PING, Kind.COMMAND, Kind.ERROR}))
        finally:
            incoming.cancel()
            await asyncio.gather(incoming, return_exceptions=True)


# Устанавливает TLS-соединение и запускает рабочий обмен после аутентификации.
async def connect(args, token):
    reader, writer = await asyncio.open_connection(
        args.host, args.port, ssl=client_context(args.ca), server_hostname=args.name,
        ssl_handshake_timeout=10, limit=2048,
    )
    try:
        device = Device(reader, writer, args.credentials)
        identifier = await device.authenticate(token)
        print(f'Authenticated device {identifier}', flush=True)
        await device.run()
    finally:
        writer.close()


# Разбирает параметры запуска и при регистрации запрашивает токен без эха.
def main():
    import getpass

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host')
    parser.add_argument('port', type=int)
    parser.add_argument('name', help='certificate hostname')
    parser.add_argument('ca')
    parser.add_argument('credentials', type=Path)
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    token = bytes.fromhex(getpass.getpass('Registration token: ')) if args.register else None
    if token is not None and len(token) != 16:
        parser.error('registration token must be 16 bytes')
    try:
        asyncio.run(connect(args, token))
    except (KeyboardInterrupt, asyncio.IncompleteReadError):
        return
    except (OSError, FrameError, ValueError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()
