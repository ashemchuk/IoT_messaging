"""Run the TLS server and its local operator console."""

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import fcntl
import json
import logging
import os
from pathlib import Path
import shlex
import sys
import threading
import time

from cs_proto.application import Application
from cs_proto.audit_archive import archive_directory
from cs_proto.store import IntegrityError, Store, read_secret
from cs_proto.transport import Transport, server_context
from cs_proto.verifier import examine, manifest
from cs_proto.wire import FrameError


logger = logging.getLogger('cs_proto.server')


# Проверяет свежесть контрольной точки и отсутствие маркера сбоя.
def require_checkpoint(config):
    checkpoint = Path(config['checkpoint'])
    if checkpoint.with_suffix('.failed').exists() or time.time() - checkpoint.stat().st_mtime > 65:
        raise IntegrityError('verifier reported failure or checkpoint expired')
    return json.loads(checkpoint.read_text())


# Принимает команды администратора из стандартного ввода.
async def console(app, stop):
    lines = asyncio.Queue()
    loop = asyncio.get_running_loop()

    # Читает строки в отдельном потоке и передаёт их сетевому циклу.
    def read():
        pending = b''
        while data := os.read(sys.stdin.fileno(), 4096):
            pending += data
            while b'\n' in pending:
                line, pending = pending.split(b'\n', 1)
                loop.call_soon_threadsafe(lines.put_nowait, line.decode(errors='replace'))
        if pending:
            loop.call_soon_threadsafe(lines.put_nowait, pending.decode(errors='replace'))
        loop.call_soon_threadsafe(lines.put_nowait, None)

    threading.Thread(target=read, daemon=True).start()
    while (line := await lines.get()) is not None:
        try:
            words = shlex.split(line)
            if words == ['quit']:
                stop.set()
                return
            if words:
                result = await app.admin(words)
                if result in ('BUSY', 'OFFLINE', 'ID_EXHAUSTED'):
                    logger.info('server command request declined reason=%s', result)
                print(result, flush=True)
        except (ValueError, FrameError, IntegrityError) as exc:
            print(str(exc), file=sys.stderr, flush=True)


# Останавливает сервер и уведомляет администратора при сбое проверки целостности.
async def monitor(app, config, stop):
    while True:
        await asyncio.sleep(1)
        try:
            require_checkpoint(config)
        except (OSError, ValueError, IntegrityError) as exc:
            logger.error('server Integrity check failed: %r', exc)
            try:
                await app.audit('verifier_failure', 'system')
            finally:
                stop.set()
            return


# Выделяет один поток для операций SQLite и дожидается его завершения.
async def serve(store, config):
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix='sqlite') as executor:
        try:
            await serve_with_executor(store, config, executor)
        finally:
            await asyncio.get_running_loop().run_in_executor(executor, lambda: None)


# Запускает TCP-сервер, фоновые задачи и управляет их остановкой.
async def serve_with_executor(store, config, executor):
    # Печатает уведомление в потоке ошибок локальной консоли.
    def notify(message):
        logger.warning('server %s', message)

    app = Application(store, queue_size=config.get('queue_size', 32),
                      quota=config.get('telemetry_quota', 100_000),
                      executor=executor, notify=notify)
    transport = Transport(server_context(config['cert'], config['tls_key']), app.handle,
                          blocked=app.admission.blocked, audit=app.queue_audit)
    listener = await transport.start(config.get('host', '127.0.0.1'), config.get('port', 8443))
    stop = asyncio.Event()
    tasks = [asyncio.create_task(app.work()), asyncio.create_task(console(app, stop)),
             asyncio.create_task(monitor(app, config, stop))]
    # Обрабатывает очередь аудита и инициирует остановку при ошибке записи.
    async def audit_worker():
        try:
            await app.work_audit()
        except Exception:
            notify('AD9: transport audit could not be persisted')
            stop.set()
            raise

    audit_task = asyncio.create_task(audit_worker())
    async with listener:
        host, port, *_ = listener.sockets[0].getsockname()
        logger.info('server Listening on host=%s port=%s', host, port)
        try:
            await stop.wait()
        finally:
            listener.close()
            logger.info('server listener stopped')
            tasks.extend(transport.tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            pending_commands = list(app.command_tasks)
            for task in pending_commands:
                task.cancel()
            await asyncio.gather(*pending_commands, return_exceptions=True)
            if not audit_task.done():
                try:
                    async with asyncio.timeout(2):
                        await app.audit_queue.join()
                except TimeoutError:
                    notify('AD9: transport audit did not drain before shutdown')
                finally:
                    audit_task.cancel()
            await asyncio.gather(audit_task, return_exceptions=True)


# Проверяет конфигурацию и запускает сервер либо инициализирует БД.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('--init', action='store_true', help='initialize the database before verification')
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO,
        format='[LOG] [%(asctime)s] [%(message)s]',
        datefmt='%H:%M:%S',
    )
    os.umask(0o027)
    config = json.loads(args.config.read_text())
    integrity = read_secret(config['integrity_key'])
    master = read_secret(config['master_key'])
    if master == integrity:
        parser.error('master and integrity keys must differ')
    with open(config['database'] + '.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        archive = config.get('audit_archive_dir', archive_directory(config['database']))
        if not args.init:
            expected = json.loads(Path(config['manifest']).read_text())
            if str(args.config.resolve()) not in expected or manifest(Path(path) for path in expected) != expected:
                raise IntegrityError('protected file mismatch')
            examine(config['database'], integrity, require_checkpoint(config), archive)
        store = Store(config['database'], master, integrity, check_same_thread=False,
                      audit_archive=archive, audit_keep_rows=config.get('audit_keep_rows', 10_000))
        try:
            if not args.init:
                store.reset_sessions()
                with suppress(KeyboardInterrupt):
                    asyncio.run(serve(store, config))
        finally:
            store.db.close()


if __name__ == '__main__':
    main()
