#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

if [[ ! -x .venv/bin/python ]]; then
    python3 -m venv .venv
fi
python=.venv/bin/python
"$python" -c 'import sys; sys.exit("Требуется Python 3.11 или новее") if sys.version_info < (3, 11) else None'
if ! "$python" -c 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM' 2>/dev/null; then
    "$python" -m pip install -r requirements.txt
fi

if [[ -e runtime || -L runtime ]]; then
    for file in runtime/server.json runtime/master.key runtime/integrity.key \
        runtime/tls.key runtime/tls.crt runtime/iot.sqlite runtime/control/manifest.json; do
        if [[ ! -f "$file" ]]; then
            printf 'В существующем runtime отсутствует %s. Проверьте этот каталог перед подготовкой.\n' "$file" >&2
            exit 1
        fi
    done
    printf '%s\n' 'Существующий runtime готов к запуску.'
    exit 0
fi

command -v openssl >/dev/null
umask 077
mkdir -- runtime
mkdir -- runtime/control

openssl rand -out runtime/master.key 32
openssl rand -out runtime/integrity.key 32
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext 'subjectAltName=DNS:localhost' \
    -keyout runtime/tls.key -out runtime/tls.crt

cat > runtime/server.json <<'JSON'
{
    "host": "127.0.0.1",
    "port": 8443,
    "database": "runtime/iot.sqlite",
    "cert": "runtime/tls.crt",
    "tls_key": "runtime/tls.key",
    "master_key": "runtime/master.key",
    "integrity_key": "runtime/integrity.key",
    "manifest": "runtime/control/manifest.json",
    "checkpoint": "runtime/control/checkpoint.json",
    "queue_size": 32,
    "telemetry_quota": 100000
}
JSON

"$python" -m cs_proto.server runtime/server.json --init
"$python" -m cs_proto.verifier manifest runtime/control/manifest.json \
    runtime/server.json cs_proto/*.py requirements.txt

printf '%s\n' 'Подготовка завершена. Запустите verifier.sh, затем server.sh.'
