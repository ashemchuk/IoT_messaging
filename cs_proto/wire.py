"""Binary frames and structural validation shared by both endpoints."""

import asyncio
from enum import IntEnum
import re
import struct
import unicodedata


class Kind(IntEnum):
    REGISTER = 0x10
    REGISTER_OK = 0x11
    HELLO = 0x20
    CHALLENGE = 0x21
    AUTH = 0x22
    AUTH_OK = 0x23
    TELEMETRY = 0x30
    COMMAND = 0x40
    COMMAND_RESULT = 0x41
    PING = 0x50
    PONG = 0x51
    ERROR = 0x60


class Error(IntEnum):
    UNKNOWN_TYPE = 0x11
    INVALID_LENGTH = 0x12
    INVALID_PAYLOAD = 0x13
    INVALID_STATE = 0x14
    INVALID_DIRECTION = 0x15
    REGISTRATION_FAILED = 0x20
    AUTHENTICATION_FAILED = 0x21
    ACCESS_REVOKED = 0x22
    INVALID_TELEMETRY = 0x30
    RATE_LIMIT_EXCEEDED = 0x40
    RESOURCE_LIMIT_EXCEEDED = 0x41
    TIMEOUT = 0x50
    INTERNAL_ERROR = 0x51


class FrameError(Exception):
    # Хранит код ошибки или признак закрытия без ответа.
    def __init__(self, code):
        self.code = code
        super().__init__(code.name if code is not None else 'silent close')


HEADER = struct.Struct('!BBH')
LIMITS = {
    Kind.REGISTER: (16, 16), Kind.REGISTER_OK: (36, 36),
    Kind.HELLO: (4, 4), Kind.CHALLENGE: (16, 16), Kind.AUTH: (32, 32),
    Kind.AUTH_OK: (0, 0), Kind.TELEMETRY: (13, 1024),
    Kind.COMMAND: (6, 534), Kind.COMMAND_RESULT: (6, 534),
    Kind.PING: (0, 0), Kind.PONG: (0, 0), Kind.ERROR: (1, 1),
}
CLIENT = {Kind.REGISTER, Kind.HELLO, Kind.AUTH, Kind.TELEMETRY,
          Kind.COMMAND_RESULT, Kind.PONG, Kind.ERROR}
SERVER = set(Kind) - CLIENT | {Kind.ERROR}


# Собирает заголовок и полезную нагрузку в один бинарный кадр.
def encode(kind, payload=b''):
    if len(payload) > 1024:
        raise ValueError('payload exceeds frame limit')
    return HEADER.pack(1, kind, len(payload)) + payload


# Читает кадр до дедлайна и проверяет версию, размер и тип.
async def receive(reader, deadline=None, *, first=None, stage_timeout=False):
    loop = asyncio.get_running_loop()
    if first is None:
        try:
            async with asyncio.timeout_at(deadline):
                first = await reader.readexactly(1)
                if deadline is not None and loop.time() >= deadline:
                    raise FrameError(None)
        except TimeoutError:
            raise FrameError(Error.TIMEOUT if stage_timeout else None) from None
    frame_deadline = loop.time() + 10
    if deadline is not None:
        frame_deadline = min(deadline, frame_deadline)
    try:
        async with asyncio.timeout_at(frame_deadline):
            header = first + await reader.readexactly(3)
            version, kind, length = HEADER.unpack(header)
            if version != 1 or length > 1024:
                raise FrameError(None)
            payload = await reader.readexactly(length)
            if loop.time() >= frame_deadline:
                raise FrameError(None)
    except TimeoutError:
        raise FrameError(None) from None
    try:
        return Kind(kind), payload
    except ValueError:
        raise FrameError(Error.UNKNOWN_TYPE) from None


# Завершает структурную проверку ошибкой при нарушении условия.
def _require(condition):
    if not condition:
        raise FrameError(Error.INVALID_PAYLOAD)


# Проверяет и декодирует поле с печатными символами ASCII.
def _ascii(field):
    _require(all(32 <= byte <= 126 for byte in field))
    return field.decode('ascii')


# Разбирает поля с префиксом длины и проверяет допустимую кодировку.
def _fields(payload, offset, count, *, custom=False):
    values = []
    for _ in range(count):
        _require(offset < len(payload))
        size = payload[offset]
        offset += 1
        _require(1 <= size <= (128 if custom else 32) and offset + size <= len(payload))
        field = payload[offset:offset + size]
        if custom:
            try:
                value = field.decode('utf-8')
            except UnicodeDecodeError:
                raise FrameError(Error.INVALID_PAYLOAD) from None
            _require(all(unicodedata.category(char) != 'Cc' for char in value))
        else:
            value = _ascii(field)
        values.append(value)
        offset += size
    _require(offset == len(payload))
    return values


# Извлекает время измерения и список метрик из пакета телеметрии.
def telemetry(payload):
    timestamp, count = struct.unpack_from('!QB', payload)
    _require(1 <= count <= 32)
    metrics = []
    offset = 9
    for _ in range(count):
        _require(offset + 2 <= len(payload))
        name_size, value_size = payload[offset:offset + 2]
        offset += 2
        end = offset + name_size + value_size
        _require(1 <= name_size <= 64 and 1 <= value_size <= 32 and end <= len(payload))
        name = payload[offset:offset + name_size]
        _require(re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*', name))
        metrics.append((name.decode('ascii'), _ascii(payload[offset + name_size:end])))
        offset = end
    _require(offset == len(payload))
    return timestamp, metrics


# Разбирает идентификатор, код и поля команды или результата.
def command(payload, *, result=False):
    identifier, opcode, count = struct.unpack_from('!IBB', payload)
    _require(identifier != 0 and count <= 16)
    if result:
        _require(opcode in (0, 1, 2, 3, 4, 255))
    custom = result and opcode == 255
    _require(not custom or count == 1)
    return identifier, opcode, _fields(payload, 6, count, custom=custom)


# Кодирует идентификатор, код и ASCII-поля команды или результата.
def pack_command(identifier, opcode, fields=()):
    encoded = [field.encode('ascii') for field in fields]
    return struct.pack('!IBB', identifier, opcode, len(encoded)) + b''.join(
        bytes([len(field)]) + field for field in encoded
    )


# Проверяет направление, состояние сессии, размер и структуру сообщения.
def validate(kind, payload, allowed, *, from_client=True, issued=0):
    if kind == Kind.ERROR:
        if not from_client and kind in allowed and payload == bytes([Error.INVALID_TELEMETRY]):
            return Error.INVALID_TELEMETRY
        raise FrameError(None)
    if kind not in (CLIENT if from_client else SERVER):
        raise FrameError(Error.INVALID_DIRECTION)
    if kind not in allowed:
        raise FrameError(Error.INVALID_STATE)
    if kind == Kind.COMMAND_RESULT and len(payload) >= 4:
        identifier = int.from_bytes(payload[:4], 'big')
        if identifier > issued:
            raise FrameError(Error.INVALID_STATE)
    low, high = LIMITS[kind]
    if not low <= len(payload) <= high:
        raise FrameError(Error.INVALID_LENGTH)
    if kind in (Kind.HELLO, Kind.REGISTER_OK):
        identifier = int.from_bytes(payload[:4], 'big')
        _require(identifier != 0)
        return identifier
    if kind == Kind.TELEMETRY:
        return telemetry(payload)
    if kind in (Kind.COMMAND, Kind.COMMAND_RESULT):
        return command(payload, result=kind == Kind.COMMAND_RESULT)
    return payload
