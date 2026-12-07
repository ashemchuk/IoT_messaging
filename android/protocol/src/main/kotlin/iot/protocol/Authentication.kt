package iot.protocol

import java.io.Closeable
import java.io.IOException
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

interface AuthChannel : Closeable {
    fun send(type: Int, payload: ByteArray)
    fun readResponse(): Frame
}

class Credentials(val id: UInt, val key: ByteArray) {
    init {
        require(id != 0u && key.size == 32)
    }

    fun encode(): ByteArray = ByteBuffer.allocate(36).putInt(id.toInt()).put(key).array()

    companion object {
        fun decode(bytes: ByteArray): Credentials {
            if (bytes.size != 36) throw InvalidFrameException("Invalid credentials length")
            val input = ByteBuffer.wrap(bytes)
            val id = input.int.toUInt()
            if (id == 0u) throw InvalidFrameException("Invalid device ID")
            val key = ByteArray(32).also { input.get(it) }
            return Credentials(id, key)
        }
    }
}

class ServerRejection(val code: Int) : IOException("Server rejected the operation") {
    companion object {
        private val known = setOf(0x11, 0x12, 0x13, 0x14, 0x15, 0x20, 0x21, 0x22, 0x30, 0x40, 0x41, 0x50, 0x51)

        fun decode(frame: Frame): ServerRejection {
            val code = frame.payload.singleOrNull()?.toInt()?.and(0xff)
            if (frame.type != 0x60 || code == null || code !in known) {
                throw InvalidFrameException("Invalid ERROR frame")
            }
            return ServerRejection(code)
        }
    }
}

object Authentication {
    fun proof(credentials: Credentials, nonce: ByteArray): ByteArray {
        require(nonce.size == 16)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(credentials.key, "HmacSHA256"))
        mac.update("IOT-AUTH-V1".toByteArray(Charsets.US_ASCII))
        mac.update(ByteBuffer.allocate(4).putInt(credentials.id.toInt()).array())
        return mac.doFinal(nonce)
    }

    fun open(channel: AuthChannel, saved: Credentials?, token: String?, save: (Credentials) -> Unit): UInt {
        try {
            val credentials = if (token != null) {
                val tokenBytes = parseToken(token)
                try {
                    channel.send(0x10, tokenBytes)
                } finally {
                    tokenBytes.fill(0)
                }
                val received = expect(channel, 0x11, 36)
                val issued = try {
                    try {
                        Credentials.decode(received)
                    } catch (failure: InvalidFrameException) {
                        channel.send(0x60, byteArrayOf(0x13))
                        throw failure
                    }
                } finally {
                    received.fill(0)
                }
                try {
                    save(issued)
                } catch (failure: Exception) {
                    issued.key.fill(0)
                    throw failure
                }
                issued
            } else {
                requireNotNull(saved) { "Saved credentials are required" }
            }

            try {
                channel.send(0x20, ByteBuffer.allocate(4).putInt(credentials.id.toInt()).array())
                val nonce = expect(channel, 0x21, 16)
                val response = proof(credentials, nonce)
                try {
                    channel.send(0x22, response)
                } finally {
                    response.fill(0)
                }
                expect(channel, 0x23, 0)
                return credentials.id
            } finally {
                if (token != null) credentials.key.fill(0)
            }
        } catch (failure: Exception) {
            try {
                channel.close()
            } catch (closeFailure: IOException) {
                failure.addSuppressed(closeFailure)
            }
            throw failure
        }
    }

    fun parseToken(token: String): ByteArray {
        require(token.length == 32 && token.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            "Expected 32 hexadecimal characters"
        }
        return ByteArray(16) { i -> token.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
    }

    private fun expect(channel: AuthChannel, type: Int, length: Int): ByteArray {
        val frame = channel.readResponse()
        if (frame.type == 0x60) throw ServerRejection.decode(frame)
        val error = when {
            frame.type in setOf(0x10, 0x20, 0x22, 0x30, 0x41, 0x51) -> 0x15
            frame.type !in setOf(0x11, 0x21, 0x23, 0x40, 0x50) -> 0x11
            frame.type != type -> 0x14
            frame.payload.size != length -> 0x12
            else -> return frame.payload
        }
        channel.send(0x60, byteArrayOf(error.toByte()))
        throw InvalidFrameException("Unexpected authentication frame")
    }
}
