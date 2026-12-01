#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ ! -f runtime/control/manifest.json || ! -x .venv/bin/python ]]; then
    printf '%s\n' 'Сначала выполните scripts/setup.sh.' >&2
    exit 1
fi

exec .venv/bin/python -m cs_proto.verifier verify runtime/control/manifest.json \
    runtime/control/checkpoint.json runtime/iot.sqlite runtime/integrity.key --watch
