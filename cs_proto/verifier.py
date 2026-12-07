"""Independent verifier for protected files and SQLite checkpoints."""

import argparse
import hashlib
from itertools import chain
import json
import logging
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import time

from cs_proto.audit_archive import archive_directory, read_segments
from cs_proto.store import IntegrityError, Store, canonical, read_secret


logger = logging.getLogger('cs_proto.verifier')


# Составляет эталонный список абсолютных путей и SHA-256 файлов.
def manifest(paths):
    result = {}
    for path in paths:
        with path.open('rb') as stream:
            result[str(path.resolve())] = hashlib.file_digest(stream, 'sha256').hexdigest()
    return result


# Атомарно заменяет JSON-файл контрольных данных.
def write_json(path, value):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, sort_keys=True)
        stream.flush()
    temporary.chmod(0o644)
    temporary.replace(path)


# Проверяет критическое состояние и целостность архива и рабочей части аудита.
def examine(database, integrity, previous, archive=None):
    store = Store.__new__(Store)
    store.integrity = integrity
    store.db = sqlite3.connect(Path(database).resolve().as_uri() + '?mode=ro', uri=True)
    try:
        with store.transaction(write=False):
            revision, digest = store.verify_critical()
            if previous and (revision < previous['revision'] or
                             (revision == previous['revision'] and digest.hex() != previous['state'])):
                raise IntegrityError('critical state rollback')
            audit = bytes(32)
            number = 0
            confirmed = previous['number'] if previous else 0
            boundary, anchor = store.audit_base()
            directory = Path(archive) if archive is not None else archive_directory(database)
            archived = read_segments(directory, boundary)
            live = store.db.execute('SELECT * FROM security_events ORDER BY id')
            for row in chain(archived, live):
                number += 1
                if row[0] != number:
                    raise IntegrityError('audit sequence gap')
                audit = hashlib.sha256(audit + canonical(*row[:-1])).digest()
                store.check_mac(row[-1], audit)
                if number == boundary:
                    store.check_mac(anchor, audit)
                if number == confirmed and audit.hex() != previous['audit']:
                    raise IntegrityError('confirmed audit prefix changed')
            if number < boundary:
                raise IntegrityError('archive prefix missing')
            if number < confirmed:
                raise IntegrityError('confirmed audit prefix missing')
            return dict(revision=revision, state=digest.hex(), number=number, audit=audit.hex())
    finally:
        store.db.close()


# Сверяет защищённые файлы и обновляет контрольную точку после успешной проверки.
def check(manifest_path, checkpoint_path, database, integrity, archive=None):
    expected = json.loads(manifest_path.read_text())
    if not expected or manifest(Path(path) for path in expected) != expected:
        raise IntegrityError('protected file mismatch')
    previous = json.loads(checkpoint_path.read_text()) if checkpoint_path.exists() else None
    result = examine(database, integrity, previous, archive)
    write_json(checkpoint_path, result)
    return result


# Запускает создание манифеста или проверку с выбранной периодичностью.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    create = sub.add_parser('manifest')
    create.add_argument('output', type=Path)
    create.add_argument('files', nargs='+', type=Path)
    verify = sub.add_parser('verify')
    verify.add_argument('manifest', type=Path)
    verify.add_argument('checkpoint', type=Path)
    verify.add_argument('database', type=Path)
    verify.add_argument('integrity', type=read_secret)
    verify.add_argument('--archive-dir', type=Path)
    verify.add_argument('--watch', action='store_true')
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO,
        format='[LOG] [%(asctime)s] [%(message)s]',
        datefmt='%H:%M:%S',
    )
    if args.operation == 'manifest':
        entries = manifest(args.files)
        write_json(args.output, entries)
        logger.info('verifier manifest written files=%s', len(entries))
        return
    failure = args.checkpoint.with_suffix('.failed')
    while True:
        logger.info('verifier checking protected files, database and audit')
        try:
            result = check(args.manifest, args.checkpoint, args.database, args.integrity, args.archive_dir)
        except (OSError, ValueError, TypeError, KeyError, IntegrityError, sqlite3.DatabaseError,
                struct.error) as exc:
            write_json(failure, {'error': str(exc)})
            logger.error('verifier Integrity check failed: %r', exc)
            sys.exit(1)
        logger.info('verifier checkpoint updated revision=%s audit_events=%s',
                    result['revision'], result['number'])
        if not args.watch:
            return
        time.sleep(60)


if __name__ == '__main__':
    main()
