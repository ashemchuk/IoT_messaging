"""SQLite transactions, protected credentials, and the security event chain."""

from contextlib import contextmanager
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import stat
import struct
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cs_proto.audit_archive import save_segment
from cs_proto.wire import Error, FrameError


SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY CHECK(id BETWEEN 1 AND 4294967295),
    status TEXT NOT NULL CHECK(status IN ('ACTIVE','BLOCKED','REVOKED')),
    nonce BLOB, ciphertext BLOB, mac BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS nonces (nonce BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS tokens (
    digest BLOB PRIMARY KEY, purpose INTEGER NOT NULL, expires INTEGER NOT NULL,
    used INTEGER NOT NULL, device INTEGER NOT NULL, mac BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY, device INTEGER NOT NULL REFERENCES devices(id), ended INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS one_session ON sessions(device) WHERE ended IS NULL;
CREATE TABLE IF NOT EXISTS sensor_data (
    session INTEGER NOT NULL REFERENCES sessions(id), device INTEGER NOT NULL REFERENCES devices(id),
    measured TEXT NOT NULL, received INTEGER NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS metric_names (
    device INTEGER NOT NULL REFERENCES devices(id), name TEXT NOT NULL, PRIMARY KEY(device, name)
);
CREATE TABLE IF NOT EXISTS commands (
    session INTEGER NOT NULL REFERENCES sessions(id), id INTEGER NOT NULL, opcode INTEGER NOT NULL,
    args TEXT NOT NULL, outcome TEXT NOT NULL, result TEXT, late TEXT, PRIMARY KEY(session, id)
);
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, event TEXT NOT NULL,
    actor TEXT NOT NULL, device INTEGER, digest BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_base (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    number INTEGER NOT NULL, digest BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS critical (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    revision INTEGER NOT NULL, digest BLOB NOT NULL, mac BLOB NOT NULL
);
"""


class IntegrityError(Exception):
    pass


# Возвращает текущее время Unix в миллисекундах.
def milliseconds():
    return time.time_ns() // 1_000_000


# Читает 32-байтовый ключ из файла с правами только для владельца.
def read_secret(filename):
    path = Path(filename)
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError('secret file must have owner-only permissions')
    key = path.read_bytes()
    if len(key) != 32:
        raise ValueError('secret file must contain exactly 32 bytes')
    return key


# Кодирует значения в однозначное байтовое представление для хеширования.
def canonical(*values):
    return json.dumps(values, separators=(',', ':'), ensure_ascii=True).encode('ascii')


class Store:
    # Подключает SQLite, создаёт таблицы и настраивает шифрование и архив.
    def __init__(self, path, master, integrity, *, check_same_thread=True,
                 audit_archive=None, audit_keep_rows=10_000):
        if not isinstance(audit_keep_rows, int) or audit_keep_rows < 2:
            raise ValueError('audit_keep_rows must be an integer >= 2')
        self.audit_archive = Path(audit_archive) if audit_archive is not None else None
        self.audit_keep_rows = audit_keep_rows
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=check_same_thread)
        self.db.execute('PRAGMA foreign_keys = ON')
        self.db.execute('PRAGMA journal_mode = WAL')
        self.db.executescript(SCHEMA)
        self.cipher = AESGCM(master)
        self.integrity = integrity
        with self.transaction():
            if self.db.execute('SELECT 1 FROM critical').fetchone() is None:
                if self.db.execute('SELECT 1 FROM devices UNION SELECT 1 FROM tokens').fetchone():
                    raise IntegrityError('missing critical revision')
                self.seal(0)

    # Открывает транзакцию и откатывает изменения, если операция завершилась ошибкой.
    @contextmanager
    def transaction(self, *, write=True):
        self.db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    # Вычисляет HMAC для заданного назначения и данных.
    def mac(self, domain, payload):
        return hmac.digest(self.integrity, domain + payload, 'sha256')

    # Сравнивает контрольное значение с ожидаемым за постоянное время.
    def check_mac(self, received, expected):
        if not isinstance(received, bytes) or not hmac.compare_digest(received, expected):
            raise IntegrityError('record authentication failed')

    # Подписывает запись токена в порядке полей, заданном спецификацией.
    def token_mac(self, digest, purpose, expires, used, device):
        try:
            return self.mac(b'token\0', digest + struct.pack('!BQBI', purpose, expires, used, device))
        except (TypeError, struct.error):
            raise IntegrityError('invalid token record') from None

    # Вычисляет HMAC статуса и зашифрованного ключа устройства.
    def device_mac(self, identifier, status, nonce, ciphertext):
        if any(value is not None and not isinstance(value, bytes) for value in (nonce, ciphertext)):
            raise IntegrityError('invalid device record')
        return self.mac(b'device\0', canonical(identifier, status, (nonce or b'').hex(),
                                                (ciphertext or b'').hex()))

    # Читает запись устройства и проверяет её HMAC.
    def device(self, identifier):
        row = self.db.execute('SELECT status, nonce, ciphertext, mac FROM devices WHERE id=?',
                              (identifier,)).fetchone()
        if row is not None:
            status, nonce, ciphertext, mac = row
            self.check_mac(mac, self.device_mac(identifier, status, nonce, ciphertext))
            return status, nonce, ciphertext

    # Расшифровывает ключ активного устройства с привязкой к его идентификатору.
    def key_for(self, identifier):
        record = self.device(identifier)
        if record is None or record[0] != 'ACTIVE':
            return None
        try:
            return self.cipher.decrypt(record[1], record[2], struct.pack('!I', identifier))
        except (InvalidTag, TypeError, ValueError):
            raise IntegrityError('device credential failed authentication') from None

    # Вычисляет контрольный хеш критических таблиц в стабильном порядке.
    def snapshot(self):
        digest = hashlib.sha256()
        for table, order in [('devices', 'id'), ('tokens', 'digest'), ('nonces', 'nonce')]:
            digest.update(table.encode('ascii') + b'\0')
            for row in self.db.execute(f'SELECT * FROM {table} ORDER BY {order}'):
                digest.update(canonical(*(value.hex() if isinstance(value, bytes) else value
                                          for value in row)) + b'\n')
        return digest.digest()

    # Сохраняет аутентифицированную ревизию и хеш критического состояния.
    def seal(self, revision):
        digest = self.snapshot()
        signature = self.mac(b'critical\0', struct.pack('!Q', revision) + digest)
        self.db.execute('INSERT OR REPLACE INTO critical VALUES (1, ?, ?, ?)',
                        (revision, digest, signature))

    # Проверяет подпись ревизии и совпадение снимка с содержимым БД.
    def verify_critical(self):
        row = self.db.execute('SELECT revision, digest, mac FROM critical').fetchone()
        if row is None:
            raise IntegrityError('missing critical revision')
        revision, digest, signature = row
        self.check_mac(signature, self.mac(b'critical\0', struct.pack('!Q', revision) + digest))
        self.check_mac(digest, self.snapshot())
        return revision, digest

    # Создаёт одноразовый токен регистрации или восстановления.
    def issue(self, device=0):
        with self.transaction():
            revision, _ = self.verify_critical()
            if device:
                record = self.device(device)
                if record is None or record[0] != 'REVOKED':
                    raise ValueError('recovery requires a revoked device')
            token = secrets.token_bytes(16)
            digest = hashlib.sha256(token).digest()
            values = (digest, int(bool(device)), milliseconds() + 600_000, 0, device)
            self.db.execute('INSERT INTO tokens VALUES (?, ?, ?, ?, ?, ?)',
                            (*values, self.token_mac(*values)))
            self.seal(revision + 1)
            self._audit('token_issued', 'admin', device or None)
        return token

    # Помечает токен погашенным и пересчитывает его HMAC.
    def _consume(self, digest, purpose, expires, device):
        self.db.execute('UPDATE tokens SET used=1, device=?, mac=? WHERE digest=?',
                        (device, self.token_mac(digest, purpose, expires, 1, device), digest))

    # Атомарно регистрирует или восстанавливает устройство и погашает токен.
    def register(self, token):
        with self.transaction():
            revision, _ = self.verify_critical()
            digest = hashlib.sha256(token).digest()
            row = self.db.execute('SELECT purpose, expires, used, device, mac FROM tokens WHERE digest=?',
                                  (digest,)).fetchone()
            if row is None:
                return None
            purpose, expires, used, device, signature = row
            self.check_mac(signature, self.token_mac(digest, purpose, expires, used, device))
            if used or milliseconds() >= expires:
                return None
            if purpose:
                record = self.device(device)
                if record is None or record[0] != 'REVOKED':
                    return None
            else:
                device = self.db.execute('SELECT coalesce(max(id), 0) + 1 FROM devices').fetchone()[0]
                if device > 0xFFFFFFFF:
                    raise FrameError(Error.RESOURCE_LIMIT_EXCEEDED)
            key = secrets.token_bytes(32)
            nonce = secrets.token_bytes(12)
            self.db.execute('INSERT INTO nonces VALUES (?)', (nonce,))
            ciphertext = self.cipher.encrypt(nonce, key, struct.pack('!I', device))
            mac = self.device_mac(device, 'ACTIVE', nonce, ciphertext)
            self.db.execute("""INSERT INTO devices VALUES (?, 'ACTIVE', ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET status='ACTIVE', nonce=excluded.nonce,
                ciphertext=excluded.ciphertext, mac=excluded.mac""", (device, nonce, ciphertext, mac))
            self._consume(digest, purpose, expires, device)
            if purpose:
                for other, end in self.db.execute(
                    'SELECT digest, expires FROM tokens WHERE purpose=1 AND device=? AND used=0',
                    (device,),
                ).fetchall():
                    self._consume(other, 1, end, device)
            self.seal(revision + 1)
            self._audit('recovered' if purpose else 'registered', 'device', device)
        return device, key

    # Меняет статус доверия и завершает сессии при блокировке или отзыве.
    def change_status(self, device, status):
        with self.transaction():
            revision, _ = self.verify_critical()
            record = self.device(device)
            transitions = {'ACTIVE': {'BLOCKED', 'REVOKED'}, 'BLOCKED': {'ACTIVE', 'REVOKED'}}
            if record is None or status not in transitions.get(record[0], set()):
                raise ValueError('invalid trust transition')
            _, nonce, ciphertext = record
            if status == 'REVOKED':
                nonce = ciphertext = None
            self.db.execute('UPDATE devices SET status=?, nonce=?, ciphertext=?, mac=? WHERE id=?',
                            (status, nonce, ciphertext,
                             self.device_mac(device, status, nonce, ciphertext), device))
            if status != 'ACTIVE':
                for (sid,) in self.db.execute(
                    'SELECT id FROM sessions WHERE device=? AND ended IS NULL', (device,)
                ).fetchall():
                    self._end(sid)
            self.seal(revision + 1)
            self._audit(status.lower(), 'admin', device)

    # Открывает запись сессии для активного устройства.
    def open_session(self, device):
        with self.transaction():
            if self.key_for(device) is None:
                raise FrameError(Error.AUTHENTICATION_FAILED)
            return self.db.execute('INSERT INTO sessions(device) VALUES (?)', (device,)).lastrowid

    # Проверяет действительность сессии и возвращает идентификатор устройства.
    def check_session(self, sid):
        row = self.db.execute('SELECT device FROM sessions WHERE id=? AND ended IS NULL',
                              (sid,)).fetchone()
        if row is None:
            raise FrameError(Error.ACCESS_REVOKED)
        record = self.device(row[0])
        if record is None or record[0] != 'ACTIVE':
            raise FrameError(Error.ACCESS_REVOKED)
        return row[0]

    # Отмечает сессию завершённой, а ожидающие команды — с неизвестным исходом.
    def _end(self, sid):
        self.db.execute('UPDATE sessions SET ended=? WHERE id=? AND ended IS NULL', (milliseconds(), sid))
        self.db.execute("UPDATE commands SET outcome='unknown' WHERE session=? AND outcome='pending'",
                        (sid,))

    # Завершает сессию и обновляет связанные команды в одной транзакции.
    def end_session(self, sid):
        with self.transaction():
            self._end(sid)

    # Закрывает записи сессий, оставшиеся после предыдущего запуска.
    def reset_sessions(self):
        with self.transaction():
            for (sid,) in self.db.execute('SELECT id FROM sessions WHERE ended IS NULL').fetchall():
                self._end(sid)

    # Читает номер и хеш последнего события, перенесённого в архив.
    def audit_base(self):
        # Databases created before audit rotation have an implicit zero boundary.
        exists = self.db.execute("SELECT 1 FROM sqlite_master WHERE name='audit_base'").fetchone()
        if exists:
            row = self.db.execute('SELECT number, digest FROM audit_base WHERE singleton=1').fetchone()
            if row is not None:
                return row
        return 0, bytes(32)

    # Сохраняет старые события в архиве перед удалением их из рабочей таблицы.
    def rotate_audit(self, identifier, base):
        if self.audit_archive is None:
            return
        batch = self.audit_keep_rows // 2
        while identifier - base > self.audit_keep_rows:
            rows = self.db.execute(
                'SELECT * FROM security_events ORDER BY id LIMIT ?', (batch,)
            ).fetchall()
            if len(rows) != batch or any(row[0] != base + i for i, row in enumerate(rows, 1)):
                raise IntegrityError('audit gap before rotation')
            try:
                save_segment(self.audit_archive, rows)
            except OSError as exc:
                raise sqlite3.OperationalError('cannot persist audit archive') from exc
            base, *_, digest = rows[-1]
            self.db.execute('INSERT OR REPLACE INTO audit_base VALUES (1, ?, ?)', (base, digest))
            self.db.execute('DELETE FROM security_events WHERE id <= ?', (base,))

    # Добавляет событие в хеш-цепочку и при необходимости запускает ротацию.
    def _audit(self, event, actor, device):
        last = self.db.execute('SELECT id, digest FROM security_events ORDER BY id DESC LIMIT 1').fetchone()
        base = self.audit_base()
        identifier, previous = last or base
        timestamp = milliseconds()
        fields = (identifier + 1, timestamp, event, actor, device)
        digest = hashlib.sha256(previous + canonical(*fields)).digest()
        self.db.execute('INSERT INTO security_events VALUES (?, ?, ?, ?, ?, ?)', (*fields, digest))
        self.rotate_audit(identifier + 1, base[0])

    # Записывает событие безопасности в отдельной транзакции.
    def audit(self, event, actor, device=None):
        with self.transaction():
            self._audit(event, actor, device)

    # Проверяет сессию, квоту и кардинальность перед записью всего пакета.
    def save_telemetry(self, sid, timestamp, metrics, quota):
        with self.transaction():
            device = self.check_session(sid)
            known = {row[0] for row in self.db.execute(
                'SELECT name FROM metric_names WHERE device=?', (device,)
            )}
            names = {name for name, _ in metrics}
            count = self.db.execute('SELECT count(*) FROM sensor_data').fetchone()[0]
            if len(known | names) > 64 or count + len(metrics) > quota:
                raise FrameError(Error.RESOURCE_LIMIT_EXCEEDED)
            self.db.executemany('INSERT INTO metric_names VALUES (?, ?)',
                                [(device, name) for name in names - known])
            received = milliseconds()
            self.db.executemany('INSERT INTO sensor_data VALUES (?, ?, ?, ?, ?, ?)',
                                [(sid, device, str(timestamp), received, name, value)
                                 for name, value in metrics])

    # Фиксирует команду в БД после проверки полномочий сессии.
    def add_command(self, sid, identifier, opcode, args):
        with self.transaction():
            self.check_session(sid)
            self.db.execute("INSERT INTO commands VALUES (?, ?, ?, ?, 'pending', NULL, NULL)",
                            (sid, identifier, opcode, canonical(*args)))

    # Помечает ожидающую команду как завершённую с неизвестным исходом.
    def expire_command(self, sid, identifier):
        self.db.execute("""UPDATE commands SET outcome='unknown'
                           WHERE session=? AND id=? AND outcome='pending'""", (sid, identifier))

    # Сохраняет обычный или первый запоздалый результат команды.
    def save_result(self, sid, identifier, status, fields, timely):
        with self.transaction():
            self.check_session(sid)
            result = canonical(status, fields)
            if timely:
                self.db.execute("""UPDATE commands SET outcome='reported', result=?
                                   WHERE session=? AND id=? AND outcome='pending'""",
                                (result, sid, identifier))
            else:
                self.expire_command(sid, identifier)
                self.db.execute("""UPDATE commands SET late=?
                                   WHERE session=? AND id=? AND outcome='unknown' AND late IS NULL""",
                                (result, sid, identifier))


    # Формирует список последних событий аудита для консоли.
    def audit_listing(self):
        return '\n'.join(str(row) for row in self.db.execute(
            'SELECT id, timestamp, event, actor, device FROM security_events ORDER BY id DESC LIMIT 100'
        ))

    # Формирует список устройств и их статусов для консоли.
    def device_listing(self):
        return '\n'.join(str(row) for row in self.db.execute('SELECT id, status FROM devices'))
