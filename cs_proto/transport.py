"""Bounded TCP acceptance with TLS 1.3 established before application I/O."""

import asyncio
from collections import Counter
import ssl


# Загружает сертификат и ключ сервера для TLS 1.3.
def server_context(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    context.num_tickets = 0
    return context


class Transport:
    # Настраивает обработчики и счётчики соединений и рукопожатий.
    def __init__(self, context, handler, *, blocked=lambda ip: False, audit=lambda event, ip: None):
        self.context = context
        self.handler = handler
        self.blocked = blocked
        self.audit = audit
        self.connections = Counter()
        self.handshakes = 0
        self.tasks = set()

    # Создаёт TCP-слушатель с ограниченным буфером чтения.
    async def start(self, host, port):
        return await asyncio.start_server(self.accept, host, port, limit=2048)

    # Проверяет лимиты приёма и запускает обработку допустимого подключения.
    def accept(self, reader, writer):
        ip = writer.get_extra_info('peername')[0]
        if (self.blocked(ip) or len(self.tasks) >= 100
                or self.connections[ip] >= 5 or self.handshakes >= 10):
            writer.close()
            self.audit('connection_rejected', ip)
            return
        writer.transport.pause_reading()
        self.connections[ip] += 1
        self.handshakes += 1
        deadline = asyncio.get_running_loop().time() + 10
        task = asyncio.create_task(self._serve(reader, writer, ip, deadline))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    # Устанавливает TLS в заданный срок и освобождает ресурсы при закрытии.
    async def _serve(self, reader, writer, ip, deadline):
        try:
            try:
                async with asyncio.timeout_at(deadline):
                    await writer.start_tls(self.context, ssl_handshake_timeout=10)
            except (OSError, TimeoutError):
                self.audit('tls_failure', ip)
                return
            finally:
                self.handshakes -= 1
            await self.handler(reader, writer, ip)
        finally:
            writer.close()
            self.connections[ip] -= 1
            if not self.connections[ip]:
                del self.connections[ip]
