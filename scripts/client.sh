#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ ! -f runtime/tls.crt || ! -x .venv/bin/python ]]; then
    printf '%s\n' 'Сначала выполните scripts/setup.sh.' >&2
    exit 1
fi
if [[ $# -eq 0 && ! -f runtime/device.bin ]]; then
    printf '%s\n' 'Для первой регистрации выполните scripts/client.sh --register.' >&2
    exit 1
fi

exec .venv/bin/python -m cs_proto.client 127.0.0.1 8443 localhost runtime/tls.crt \
    runtime/device.bin "$@"
