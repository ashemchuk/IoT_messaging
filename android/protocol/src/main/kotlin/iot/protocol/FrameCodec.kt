package iot.protocol

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer

internal data class Command(val id: UInt, val opcode: Int, val arguments: List<String>)

data class Frame(val type: Int, val payload: ByteArray)

class InvalidFrameException(message: String) : IOException(message)

internal object FrameCodec {
    private const val VERSION = 1
    private const val MAX_PAYLOAD = 1024
    private const val HELLO = 0x20
    private const val COMMAND = 0x40
    private const val COMMAND_RESULT = 0x41

    fun encodeHello(deviceId: UInt): ByteArray {
        require(deviceId != 0u)
        return encode(HELLO, ByteBuffer.allocate(4).putInt(deviceId.toInt()).array())
    }

    fun readFrame(input: InputStream, onFrameStarted: () -> Unit = {}): Frame {
        val version = input.read()
        if (version == -1) throw EOFException("Stream closed before frame")
        onFrameStarted()
        if (version != VERSION) throw InvalidFrameException("Unsupported frame version")

        val header = readExactly(input, 3)
        val type = header[0].toInt() and 0xff
        val length = ((header[1].toInt() and 0xff) shl 8) or (header[2].toInt() and 0xff)
        if (length > MAX_PAYLOAD) throw InvalidFrameException("Payload exceeds 1024 bytes")
        return Frame(type, readExactly(input, length))
    }

    fun readCommand(input: InputStream): Command = decodeCommand(readFrame(input))

    fun decodeCommand(frame: Frame): Command {
        if (frame.type != COMMAND || frame.payload.size !in 6..534) {
            throw InvalidFrameException("Invalid COMMAND type or length")
        }
        val payload = ByteBuffer.wrap(frame.payload)
        val id = payload.int.toUInt()
        val opcode = payload.get().toInt() and 0xff
        val count = payload.get().toInt() and 0xff
        if (id == 0u || count > 16) throw InvalidFrameException("Invalid COMMAND fields")

        val arguments = List(count) {
            if (!payload.hasRemaining()) throw InvalidFrameException("Missing argument length")
            val length = payload.get().toInt() and 0xff
            if (length !in 1..32 || length > payload.remaining()) {
                throw InvalidFrameException("Invalid argument length")
            }
            val value = ByteArray(length)
            payload.get(value)
            if (value.any { it.toInt() !in 0x20..0x7e }) {
                throw InvalidFrameException("Argument is not printable ASCII")
            }
            String(value, Charsets.US_ASCII)
        }
        if (payload.hasRemaining()) throw InvalidFrameException("Trailing COMMAND bytes")
        return Command(id, opcode, arguments)
    }

    fun encodeCommandResult(commandId: UInt, status: Int): ByteArray =
        encode(COMMAND_RESULT, commandResultPayload(commandId, status))

    fun commandResultPayload(commandId: UInt, status: Int): ByteArray {
        require(commandId != 0u)
        require(status in 0..2) // Statuses used by the current application profile.
        return ByteBuffer.allocate(6).putInt(commandId.toInt()).put(status.toByte()).put(0).array()
    }

    fun encode(type: Int, payload: ByteArray = byteArrayOf()): ByteArray {
        require(type in 0..0xff)
        require(payload.size <= MAX_PAYLOAD)
        return ByteBuffer.allocate(4 + payload.size)
            .put(VERSION.toByte()).put(type.toByte()).putShort(payload.size.toShort())
            .put(payload).array()
    }

    private fun readExactly(input: InputStream, length: Int): ByteArray {
        val bytes = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val count = input.read(bytes, offset, length - offset)
            if (count < 0) throw EOFException("Stream closed during frame")
            offset += count
        }
        return bytes
    }
}
