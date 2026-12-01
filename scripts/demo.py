#!/usr/bin/env python3
import ast
from contextlib import closing
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import time


# Читает строку готовности или ответа с ограничением времени.
def read_line(process, stage):
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        if selector.select(10):
            line = process.stdout.readline()
            if line:
                return line.strip()
    raise RuntimeError(f'{stage}: процесс не вернул ожидаемый ответ')


# Дожидается результата работы сервиса или раннего завершения процесса.
def wait_for(process, ready, stage):
    deadline = time.monotonic() + 10
    while not ready():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(f'{stage}: результат не получен')
        time.sleep(0.05)


# Печатает команду в форме, пригодной для запуска в оболочке.
def show_command(command):
    print('$ ' + shlex.join(str(argument) for argument in command), flush=True)


# Готовит изолированное окружение, тестовые ключи, базу и манифест.
def prepare(project, demo, run):
    if sys.version_info < (3, 11):
        raise RuntimeError('требуется Python 3.11 или новее')

    project_python = project / '.venv/bin/python'
    for candidate in (project_python, Path(sys.executable)):
        if candidate.is_file() and subprocess.run(
            [candidate, '-c', 'import sys; '
             'from cryptography.hazmat.primitives.ciphers.aead import AESGCM; '
             'sys.exit(sys.version_info < (3, 11))'],
            cwd=demo, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10,
        ).returncode == 0:
            python = candidate
            print(f'Используется Python с установленными зависимостями — {python}.', flush=True)
            break
    else:
        print('Создаём временное виртуальное окружение и устанавливаем зависимости.', flush=True)
        run(sys.executable, '-m', 'venv', '.venv', timeout=60)
        python = demo / '.venv/bin/python'
        run(python, '-m', 'pip', 'install', '-r', 'requirements.txt', timeout=180)

    runtime = demo / 'runtime'
    (runtime / 'control').mkdir(mode=0o700, parents=True)
    (runtime / 'master.key').write_bytes(secrets.token_bytes(32))
    (runtime / 'integrity.key').write_bytes(secrets.token_bytes(32))
    print('Созданы два отдельных тестовых ключа длиной 32 байта.', flush=True)
    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
        '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
        '-keyout', 'runtime/tls.key', '-out', 'runtime/tls.crt', timeout=30)
    print('Создан тестовый TLS-сертификат для localhost.', flush=True)

    config = {
        'host': '127.0.0.1',
        'port': 0,
        'database': 'runtime/iot.sqlite',
        'cert': 'runtime/tls.crt',
        'tls_key': 'runtime/tls.key',
        'master_key': 'runtime/master.key',
        'integrity_key': 'runtime/integrity.key',
        'manifest': 'runtime/control/manifest.json',
        'checkpoint': 'runtime/control/checkpoint.json',
        'queue_size': 32,
        'telemetry_quota': 100000,
    }
    config_path = 'runtime/server.json'
    (demo / config_path).write_text(json.dumps(config, indent=2) + '\n')
    print(f'Записана конфигурация {config_path}. Порт назначит ОС.', flush=True)
    run(python, '-m', 'cs_proto.server', config_path, '--init')
    print(f"Созданы таблицы в {config['database']}.", flush=True)
    sources = sorted(str(path.relative_to(demo)) for path in (demo / 'cs_proto').glob('*.py'))
    run(python, '-m', 'cs_proto.verifier', 'manifest', config['manifest'],
        config_path, *sources, 'requirements.txt')
    print(f"Записан манифест SHA-256 для {len(sources) + 2} файлов.", flush=True)
    return python, config


# Запускает демонстрацию в изолированном временном каталоге.
def main():
    project = Path(__file__).resolve().parents[1]
    environment = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    with tempfile.TemporaryDirectory(prefix='cs-proto-demo-') as directory:
        demo = Path(directory)
        for name in ('cs_proto', 'requirements.txt'):
            (demo / name).symlink_to(project / name)
        os.umask(0o077)
        print(f'Временный рабочий каталог — {demo}', flush=True)
        processes = []
        with tempfile.TemporaryFile() as logs:
            # Выполняет команду подготовки, сохраняя технический вывод на случай ошибки.
            def run(*command, timeout=15):
                show_command(command)
                subprocess.run(command, cwd=demo, env=environment,
                               stdout=logs, stderr=logs, check=True, timeout=timeout)

            # Запускает команду в отдельном сеансе с общим журналом ошибок.
            def start(*command, interactive=False):
                show_command(command)
                process = subprocess.Popen(
                    command, cwd=demo, env=environment, start_new_session=True,
                    stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,
                    stdout=subprocess.PIPE if interactive else logs, stderr=logs,
                    text=True,
                )
                processes.append(process)
                return process

            try:
                print('1. Подготовка сертификата, SQLite и манифеста.', flush=True)
                python, config = prepare(project, demo, run)

                print('2. Проверка целостности и запуск сервера.', flush=True)
                verifier = start(
                    python, '-m', 'cs_proto.verifier', 'verify', config['manifest'],
                    config['checkpoint'], config['database'], config['integrity_key'], '--watch',
                )
                wait_for(verifier, (demo / config['checkpoint']).is_file, 'контрольная точка')
                print(f"Верификатор записал контрольную точку {config['checkpoint']}.", flush=True)
                server = start(python, '-m', 'cs_proto.server', 'runtime/server.json', interactive=True)
                address = read_line(server, 'запуск сервера').removeprefix('Listening on ')
                host, port = ast.literal_eval(address)
                print(f'   TCP/TLS слушает {host}:{port}.', flush=True)
                print('CLI сервера > issue', flush=True)
                server.stdin.write('issue\n')
                server.stdin.flush()
                token = read_line(server, 'выдача токена')
                if not re.fullmatch(r'[0-9a-f]{32}', token):
                    raise RuntimeError('сервер не выдал токен регистрации')

                print('3. Регистрация виртуального устройства и отправка телеметрии.', flush=True)
                client = start(
                    python, '-m', 'cs_proto.client', host, str(port), 'localhost',
                    config['cert'], 'runtime/device.bin', '--register', interactive=True,
                )
                print('Одноразовый токен передаётся по stdin внутри демонстрации.', flush=True)
                client.stdin.write(token + '\n')
                client.stdin.flush()
                authenticated = read_line(client, 'аутентификация устройства')
                if not re.fullmatch(r'Authenticated device [1-9][0-9]*', authenticated):
                    raise RuntimeError('клиент не подтвердил аутентификацию')
                device_id = int(authenticated.rsplit(' ', 1)[1])
                print(f'   Устройство {device_id} аутентифицировано.', flush=True)

                query = ('SELECT device, name, value FROM sensor_data '
                         'WHERE device=? ORDER BY rowid LIMIT 3')
                print(f"4. Чтение из {config['database']}.", flush=True)
                print(f'SQL > {query}  [device={device_id}]', flush=True)
                with closing(sqlite3.connect(demo / config['database'])) as db:
                    rows = []

                    # Читает сохранённые показания непосредственно из SQLite.
                    def telemetry_ready():
                        rows[:] = db.execute(query, (device_id,)).fetchall()
                        return len(rows) == 3

                    wait_for(client, telemetry_ready, 'запись телеметрии в SQLite')
                if {name for _, name, _ in rows} != {'temperature', 'humidity', 'mode'}:
                    raise RuntimeError('в SQLite отсутствуют ожидаемые метрики')

                print('\nТелеметрия записана в SQLite')
                print(f'{"Device ID":>9}  {"Метрика":<14}  Значение')
                for identifier, name, value in rows:
                    print(f'{identifier:>9}  {name:<14}  {value}')
                print('\n5. Остановка демонстрации.', flush=True)
                print('CLI сервера > quit', flush=True)
                server.stdin.write('quit\n')
                server.stdin.flush()
                if server.wait(timeout=10) != 0:
                    raise RuntimeError('сервер завершился с ошибкой')
            except (OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError,
                    ValueError, SyntaxError) as error:
                print(f'Демонстрация прервана: {error}', file=sys.stderr)
                logs.seek(0)
                print(logs.read().decode(errors='replace'), file=sys.stderr, end='')
                raise SystemExit(1) from None
            finally:
                for process in reversed(processes):
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
                    for stream in (process.stdin, process.stdout):
                        if stream is not None:
                            stream.close()

    print('Процессы остановлены, временные файлы удалены.', flush=True)


if __name__ == "__main__":
    main()
