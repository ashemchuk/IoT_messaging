#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ ! -x .venv/bin/python ]]; then
    printf '%s\n' 'Сначала выполните scripts/setup.sh.' >&2
    exit 1
fi

exec .venv/bin/python -m unittest discover -s tests -v "$@"
