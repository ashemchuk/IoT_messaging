import hashlib
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cs_proto.audit_archive import archive_directory
from cs_proto.store import IntegrityError, Store
from cs_proto.verifier import examine


class AuditRetentionTests(unittest.TestCase):
    # Создаёт временную БД с небольшим порогом ротации аудита.
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.database = Path(temporary.name) / 'iot.sqlite'
        self.archive = archive_directory(self.database)
        self.key = secrets.token_bytes(32)
        self.store = Store(self.database, secrets.token_bytes(32), self.key,
                           audit_archive=self.archive, audit_keep_rows=4)
        self.addCleanup(self.store.db.close)

    # Проверяет размер рабочей таблицы, сохранность контрольной точки и обнаружение порчи архива.
    def test_rotation_keeps_live_rows_bounded_and_preserves_checkpoint(self):
        for _ in range(3):
            self.store.audit('prior_event', 'test')
        previous = examine(self.database, self.key, None)
        for number in range(4, 14):
            self.store.audit('later_event', 'test')
            self.assertLessEqual(self.store.db.execute(
                'SELECT count(*) FROM security_events'
            ).fetchone()[0], 4)
            self.assertEqual(examine(self.database, self.key, previous)['number'], number)
        segment = min(self.archive.glob('*.jsonl'))
        segment.write_bytes(segment.read_bytes().replace(b'prior_event', b'edited_event'))
        with self.assertRaises(IntegrityError):
            examine(self.database, self.key, previous)

    # Проверяет откат регистрации и сохранность токена при сбое записи архива.
    def test_archive_failure_rolls_back_registration(self):
        token = self.store.issue()
        for _ in range(3):
            self.store.audit('previous_event', 'test')
        previous = examine(self.database, self.key, None)
        with patch('cs_proto.store.save_segment', side_effect=OSError('disk full')):
            with self.assertRaisesRegex(sqlite3.OperationalError, 'cannot persist audit archive'):
                self.store.register(token)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM devices').fetchone(), (0,))
        self.assertEqual(self.store.db.execute('SELECT used FROM tokens WHERE digest=?',
                                               (hashlib.sha256(token).digest(),)).fetchone(), (0,))
        self.assertEqual(examine(self.database, self.key, previous), previous)
        self.assertIsNotNone(self.store.register(token))

    # Проверяет повтор ротации после сбоя между записью файла и фиксацией БД.
    def test_retry_reuses_already_written_segment(self):
        for _ in range(4):
            self.store.audit('prior_event', 'test')
        from cs_proto.audit_archive import save_segment

        # Сохраняет сегмент и имитирует сбой до фиксации транзакции.
        def write_then_fail(directory, rows):
            save_segment(directory, rows)
            raise OSError('simulated interruption')

        with patch('cs_proto.store.save_segment', side_effect=write_then_fail):
            with self.assertRaises(sqlite3.OperationalError):
                self.store.audit('interrupted_event', 'test')
        self.assertEqual(examine(self.database, self.key, None)['number'], 4)
        self.store.audit('retry_event', 'test')
        self.assertEqual(examine(self.database, self.key, None)['number'], 5)
        self.assertEqual(len(list(self.archive.glob('*.jsonl'))), 1)


    # Проверяет, что первая запись с новым порогом сокращает прежний большой журнал.
    def test_existing_large_audit_converges_on_first_append(self):
        self.store.audit_keep_rows = 50
        for _ in range(20):
            self.store.audit('existing_event', 'test')
        previous = examine(self.database, self.key, None)
        self.store.audit_keep_rows = 4
        self.store.audit('new_event', 'test')
        self.assertLessEqual(self.store.db.execute(
            'SELECT count(*) FROM security_events'
        ).fetchone()[0], 4)
        self.assertEqual(examine(self.database, self.key, previous)['number'], 21)
