# Правила перехода между состояниями

## Общая организация FSM


```mermaid
flowchart TD
    A[TCP + TLS] --> B[Optional registration and authentication]
    B --> C

    subgraph C[AUTHENTICATED]
        direction TB

        T[Telemetry handler]

        subgraph CMD[Command context]
            direction LR
            CI[IDLE] -->|COMMAND| CP[PENDING]
            CP -->|RESULT or timeout| CI
        end

        subgraph HB[Heartbeat context]
            direction LR
            HI[IDLE] -->|PING| HP[PENDING]
            HP -->|PONG| HI
        end
    end

    C -->|Fatal error| D[CLOSING]
    C -->|Access revoked| D
    C -->|Disconnect| D
    D --> E[CLOSED]
```

## FSM сервера

Сервер принимает `REGISTER` в `WAIT_IDENTIFICATION`. После успешной регистрации или восстановления он принимает `HELLO` с только что выданным `Device ID`. Для зарегистрированного устройства обычный вход начинается с `HELLO` в `WAIT_IDENTIFICATION`. Реакции на ошибки и дедлайны задаёт [спецификация протокола](proto_spec.md).

```mermaid
stateDiagram-v2
    direction TB

    [*] --> TLS_HANDSHAKE: TCP connection accepted

    TLS_HANDSHAKE --> WAIT_IDENTIFICATION: TLS established
    TLS_HANDSHAKE --> CLOSING: TLS failure or timeout

    WAIT_IDENTIFICATION --> WAIT_HELLO: REGISTER committed / send REGISTER_OK
    WAIT_IDENTIFICATION --> WAIT_AUTH: HELLO valid / CHALLENGE

    WAIT_HELLO --> WAIT_AUTH: HELLO matches issued Device ID / send CHALLENGE

    WAIT_AUTH --> AUTHENTICATED: AUTH valid / AUTH_OK

    AUTHENTICATED --> AUTHENTICATED: TELEMETRY received
    AUTHENTICATED --> AUTHENTICATED: COMMAND sent
    AUTHENTICATED --> AUTHENTICATED: COMMAND_RESULT received
    AUTHENTICATED --> AUTHENTICATED: PING sent
    AUTHENTICATED --> AUTHENTICATED: PONG received
    AUTHENTICATED --> AUTHENTICATED: INVALID_TELEMETRY sent

    WAIT_IDENTIFICATION --> CLOSING: Registration failure
    WAIT_IDENTIFICATION --> CLOSING: Authentication failure
    WAIT_HELLO --> CLOSING: Invalid HELLO
    WAIT_AUTH --> CLOSING: Authentication failure

    WAIT_IDENTIFICATION --> CLOSING: Fatal error or timeout
    WAIT_HELLO --> CLOSING: Fatal error or timeout
    WAIT_AUTH --> CLOSING: Fatal error or timeout

    AUTHENTICATED --> CLOSING: Device blocked or key revoked
    AUTHENTICATED --> CLOSING: PONG timeout
    AUTHENTICATED --> CLOSING: Fatal error or disconnect

    CLOSING --> CLOSED: Resources released
    CLOSED --> [*]
```

## FSM клиента

Клиент отправляет прикладные сообщения только после проверки TLS-сертификата сервера. После `REGISTER_OK` он сначала сохраняет учётные данные, затем отправляет `HELLO` с полученным `Device ID`. Для обычного входа он отправляет `HELLO` с сохранённым ID сразу после TLS.

```mermaid
stateDiagram-v2
    direction TB

    [*] --> TLS_HANDSHAKE: TCP connection opened

    TLS_HANDSHAKE --> WAIT_REGISTER_OK: TLS verified / send REGISTER with issued token
    TLS_HANDSHAKE --> WAIT_CHALLENGE: TLS verified / send HELLO with saved Device ID
    TLS_HANDSHAKE --> CLOSING: TLS failure or timeout

    WAIT_REGISTER_OK --> WAIT_CHALLENGE: REGISTER_OK received / save credentials and send HELLO
    WAIT_CHALLENGE --> WAIT_AUTH_OK: CHALLENGE received / send AUTH
    WAIT_AUTH_OK --> AUTHENTICATED: AUTH_OK received

    AUTHENTICATED --> AUTHENTICATED: TELEMETRY sent
    AUTHENTICATED --> AUTHENTICATED: COMMAND received / send COMMAND_RESULT when ready
    AUTHENTICATED --> AUTHENTICATED: PING received / send PONG
    AUTHENTICATED --> AUTHENTICATED: INVALID_TELEMETRY received

    WAIT_REGISTER_OK --> CLOSING: Fatal error or disconnect
    WAIT_CHALLENGE --> CLOSING: Fatal error or disconnect
    WAIT_AUTH_OK --> CLOSING: Fatal error or disconnect

    AUTHENTICATED --> CLOSING: ACCESS_REVOKED received
    AUTHENTICATED --> CLOSING: Fatal error or disconnect

    CLOSING --> CLOSED: Resources released
    CLOSED --> [*]
```

## FSM контекста управляющих команд

Сервер выдаёт `Command ID` последовательно от 1 в пределах сессии. ID выданной команды не используется повторно. После исчерпания диапазона новые команды возможны только в новой сессии. Допускается одна ожидающая команда. Если поступает запрос на новую команду, пока предыдущая ожидает результат, администратор получает `BUSY` в CLI, а новый ID не выдаётся.

Дедлайн результата — 10 секунд после отправки команды. До дедлайна совпадающий корректный `COMMAND_RESULT` фиксирует исход. После дедлайна при отсутствии результата сервер фиксирует неизвестный исход и автоматически команду не повторяет. При закрытии сессии ожидающая команда без зафиксированного результата также получает неизвестный исход.

Сервер сохраняет записи выданных команд доступными для классификации до закрытия сессии. Первый корректный запоздалый результат записывается отдельно, сохраняя отметку о тайм-ауте и исход, зафиксированный по дедлайну. Повтор корректного результата по уже завершённой команде игнорируется. Результат по ID, который не выдавался в этой сессии, приводит к `INVALID_STATE` и закрытию соединения. Запоздалый или повторный результат по предыдущей команде не завершает текущую.

```mermaid
stateDiagram-v2
    direction TB

    [*] --> IDLE

    IDLE --> PENDING: Send COMMAND / store ID and 10-second deadline

    PENDING --> IDLE: Matching COMMAND_RESULT / Save result
    PENDING --> IDLE: Timeout / Mark outcome unknown

    PENDING --> PENDING: New command requested / BUSY in CLI

    IDLE --> IDLE: Late result / Record
    PENDING --> PENDING: Late result / Record

    IDLE --> IDLE: Duplicate result / Ignore
    PENDING --> PENDING: Duplicate result / Ignore

    IDLE --> TERMINATED: Unknown Command ID / INVALID_STATE
    PENDING --> TERMINATED: Unknown Command ID / INVALID_STATE

    IDLE --> TERMINATED: Session closing
    PENDING --> TERMINATED: Session closing / Mark outcome unknown

    TERMINATED --> [*]
```

## FSM контекста проверки активности

Контекст проверки активности начинается после отправки `AUTH_OK`. Корректно обработанное входящее рабочее сообщение обновляет активность. При ожидающем `PING` только корректный `PONG` снимает дедлайн ответа.

```mermaid
stateDiagram-v2
    direction TB

    [*] --> IDLE

    IDLE --> IDLE: Valid incoming message / Update activity

    IDLE --> PENDING: Idle timeout 30s / Send PING

    PENDING --> IDLE: Valid PONG / Clear deadline

    PENDING --> PENDING: TELEMETRY received
    PENDING --> PENDING: COMMAND_RESULT received

    PENDING --> TERMINATED: PONG timeout 10s / Close session

    IDLE --> TERMINATED: Unexpected PONG / INVALID_STATE

    IDLE --> TERMINATED: Session closing
    PENDING --> TERMINATED: Session closing

    TERMINATED --> [*]
```
