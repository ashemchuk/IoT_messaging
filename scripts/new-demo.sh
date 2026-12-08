#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    printf 'Использование: %s [НОВАЯ_ПАПКА]\n' "${0##*/}"
    printf 'Без аргументов создаёт чистый стенд в /tmp/cs-android-demo.XXXXXX.\n'
    exit 0
fi
if (( $# > 1 )); then
    printf 'Укажите одну новую папку или запустите скрипт без аргументов.\n' >&2
    exit 2
fi

if (( $# == 1 )); then
    if ! mkdir -- "$1"; then
        printf 'Для стенда нужна новая папка.\n' >&2
        exit 1
    fi
    demo=$(cd -- "$1" && pwd -P)
else
    demo=$(mktemp -d /tmp/cs-android-demo.XXXXXX)
fi

printf 'Подготовка стенда в %s\n' "$demo"
mkdir -- "$demo/cs_proto" "$demo/scripts"
cp -- "$root"/cs_proto/*.py "$demo/cs_proto/"
cp -- "$root"/scripts/{setup,verifier,server}.sh "$demo/scripts/"
cp -- "$root/requirements.txt" "$demo/"
"$demo/scripts/setup.sh"

adb_command=adb
if [[ -x "$HOME/Library/Android/sdk/platform-tools/adb" ]]; then
    adb_command="$HOME/Library/Android/sdk/platform-tools/adb"
fi
certificate="cs-proto-${demo##*/}.crt"

printf '\nСтенд готов: %s\n' "$demo"
printf 'Терминал 1 (дождитесь checkpoint updated):\n  cd %q && ./scripts/verifier.sh\n' "$demo"
printf 'Терминал 2 (консоль команд сервера):\n  cd %q && ./scripts/server.sh 2> server.log\n' "$demo"
printf 'Терминал 3 (после запуска сервера, просмотр логов):\n  cd %q && tail -f server.log\n' "$demo"
printf 'Скопируйте публичный сертификат на запущенный эмулятор:\n  %q push %q %q\n' \
    "$adb_command" "$demo/runtime/tls.crt" "/sdcard/Download/$certificate"
printf 'В консоли сервера выполните issue. В Android укажите 10.0.2.2, порт 8443, имя localhost и выберите %s.\n' "$certificate"
