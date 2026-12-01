#!/usr/bin/env python3
import ast
from contextlib import closing
import json
import os
from pathlib import Path
import re
import selectors
import shutil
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


# Запускает демонстрацию в изолированном временном каталоге.
def main():
    project = Path(__file__).resolve().parents[1]
    environment = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    with tempfile.TemporaryDirectory(prefix='cs-proto-demo-') as directory:
        demo = Path(directory)
        (demo / 'scripts').mkdir()
        for name in ('setup.sh', 'verifier.sh', 'server.sh'):
            shutil.copy2(project / 'scripts' / name, demo / 'scripts' / name)
        for name in ('cs_proto', 'requirements.txt', '.venv'):
            source = project / name
            if source.exists():
                (demo / name).symlink_to(source)
        processes = []
        with tempfile.TemporaryFile() as logs:
            # Запускает команду в отдельном сеансе с общим журналом ошибок.
            def start(*command, interactive=False):
                process = subprocess.Popen(
                    command, cwd=demo, env=environment, start_new_session=True,
                    stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,
                    stdout=subprocess.PIPE if interactive else logs, stderr=logs,
                    text=True,
                )
                processes.append(process)
                return process

            try:
                print('1. Подготовка отдельной SQLite и тестовых ключей.', flush=True)
                subprocess.run(['./scripts/setup.sh'], cwd=demo, env=environment,
                               stdout=logs, stderr=logs, check=True, timeout=180)
                config_path = demo / 'runtime/server.json'
                config = json.loads(config_path.read_text())
                config['port'] = 0
                config_path.write_text(json.dumps(config))
                python = './.venv/bin/python'
                sources = sorted(str(path.relative_to(demo)) for path in (demo / 'cs_proto').glob('*.py'))
                subprocess.run(
                    [python, '-m', 'cs_proto.verifier', 'manifest', config['manifest'],
                     'runtime/server.json', *sources, 'requirements.txt'],
                    cwd=demo, env=environment, stdout=logs, stderr=logs, check=True, timeout=10,
                )

                print('2. Запуск верификатора и сервера.', flush=True)
                verifier = start('./scripts/verifier.sh')
                wait_for(verifier, (demo / config['checkpoint']).is_file, 'контрольная точка')
                server = start('./scripts/server.sh', interactive=True)
                address = read_line(server, 'запуск сервера').removeprefix('Listening on ')
                host, port = ast.literal_eval(address)
                print(f'   TCP/TLS слушает {host}:{port}.', flush=True)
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
                client.stdin.write(token + '\n')
                client.stdin.flush()
                authenticated = read_line(client, 'аутентификация устройства')
                if not re.fullmatch(r'Authenticated device [1-9][0-9]*', authenticated):
                    raise RuntimeError('клиент не подтвердил аутентификацию')
                device_id = int(authenticated.rsplit(' ', 1)[1])
                print(f'   Устройство {device_id} аутентифицировано.', flush=True)

                with closing(sqlite3.connect(demo / config['database'])) as db:
                    rows = []

                    # Читает сохранённые показания непосредственно из SQLite.
                    def telemetry_ready():
                        rows[:] = db.execute(
                            'SELECT device, name, value FROM sensor_data '
                            'WHERE device=? ORDER BY rowid LIMIT 3', (device_id,),
                        ).fetchall()
                        return len(rows) == 3

                    wait_for(client, telemetry_ready, 'запись телеметрии в SQLite')
                if {name for _, name, _ in rows} != {'temperature', 'humidity', 'mode'}:
                    raise RuntimeError('в SQLite отсутствуют ожидаемые метрики')

                print('\nТелеметрия записана в SQLite')
                print(f'{"Device ID":>9}  {"Метрика":<14}  Значение')
                for identifier, name, value in rows:
                    print(f'{identifier:>9}  {name:<14}  {value}')
                server.stdin.write('quit\n')
                server.stdin.flush()
                if server.wait(timeout=10) != 0:
                    raise RuntimeError('сервер завершился с ошибкой')
            except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, SyntaxError) as error:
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


if __name__ == "__main__":
    main()
