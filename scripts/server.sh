#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ ! -f runtime/control/checkpoint.json || ! -x .venv/bin/python ]]; then
    printf '%s\n' 'Сначала выполните scripts/setup.sh и запустите scripts/verifier.sh.' >&2
    exit 1
fi

exec .venv/bin/python -m cs_proto.server runtime/server.json
