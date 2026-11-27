"""Durable audit segments. SQLite records the committed boundary."""

import json
import os
from pathlib import Path
import tempfile


def archive_directory(database):
    return Path(str(database) + '.audit')


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save_segment(directory, rows):
    directory.mkdir(mode=0o750, exist_ok=True)
    sync_directory(directory.parent)
    first, last = rows[0][0], rows[-1][0]
    destination = directory / f'{first:020d}-{last:020d}.jsonl'
    content = ''.join(
        json.dumps([*row[:-1], row[-1].hex()], separators=(',', ':')) + '\n'
        for row in rows
    ).encode('ascii')
    with tempfile.NamedTemporaryFile(dir=directory) as temporary:
        os.fchmod(temporary.fileno(), 0o640)
        temporary.write(content)
        temporary.flush()
        os.fsync(temporary.fileno())
        try:
            os.link(temporary.name, destination)
        except FileExistsError:
            if destination.read_bytes() != content:
                raise OSError('existing audit archive segment differs from database') from None
        sync_directory(directory)


def read_segments(directory, boundary):
    if not boundary:
        return
    for path in sorted(directory.glob('*.jsonl')):
        start, _, _ = path.stem.partition('-')
        if int(start) > boundary:
            break
        with path.open() as stream:
            for line in stream:
                *row, digest = json.loads(line)
                if row[0] > boundary:
                    break
                yield (*row, bytes.fromhex(digest))
