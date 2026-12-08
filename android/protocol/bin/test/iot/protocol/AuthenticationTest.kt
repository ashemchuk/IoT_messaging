package iot.protocol

import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class AuthenticationTest {
    private val key = ByteArray(32) { it.toByte() }
    private val nonce = ByteArray(16) { it.toByte() }
    private val id = 0x01020304u
    private val token = "000102030405060708090a0b0c0d0e0f"
    private val issued = byteArrayOf(1, 2, 3, 4) + key

    @Test
    fun `HMAC matches the AT8 vector`() {
        val expected = "afb517de0d9b59faf0e491b279866ee994f3bf4675e7606ed691f8683e13aed1"
        assertArrayEquals(expected.chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
            Authentication.proof(Credentials(id, key), nonce))
    }

    @Test
    fun `register saves credentials before HELLO and waits for AUTH_OK`() {
        val channel = Channel(Frame(0x11, issued), Frame(0x21, nonce), Frame(0x23, byteArrayOf()))
        val result = Authentication.open(channel, null, token) { credentials ->
            assertEquals(id, credentials.id)
            assertArrayEquals(key, credentials.key)
            channel.events.add("save")
        }
        assertEquals(id, result)
        assertEquals(listOf("send:16", "read:17", "save", "send:32", "read:33", "send:34", "read:35"), channel.events)
        assertArrayEquals(nonce, channel.sent.first().payload)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), channel.sent[1].payload)
    }

    @Test
    fun `repeat login uses saved credentials and handles rejection`() {
        val channel = Channel(Frame(0x21, nonce), Frame(0x60, byteArrayOf(0x21)))
        val failure = assertThrows(ServerRejection::class.java) {
            Authentication.open(channel, Credentials(id, key), null) { fail("Unexpected save") }
        }
        assertEquals(0x21, failure.code)
        assertEquals(listOf(0x20, 0x22), channel.sent.map { it.type })
        assertTrue(channel.closed)
    }

    @Test
    fun `unsaved credentials never reach HELLO`() {
        val channel = Channel(Frame(0x11, issued))
        assertThrows(IOException::class.java) {
            Authentication.open(channel, null, token) { throw IOException("Storage unavailable") }
        }
        assertEquals(listOf(0x10), channel.sent.map { it.type })
        assertTrue(channel.closed)
    }

    @Test
    fun `malformed REGISTER_OK is rejected before storing credentials`() {
        for (payload in listOf(ByteArray(36), issued.copyOf(35))) {
            val channel = Channel(Frame(0x11, payload))
            assertThrows(InvalidFrameException::class.java) {
                Authentication.open(channel, null, token) { fail("Credentials are invalid") }
            }
            assertTrue(channel.closed)
        }
    }

    @Test
    fun `failed recovery preserves credentials and sends no ERROR response`() {
        val channel = Channel(Frame(0x60, byteArrayOf(0x20)))
        val failure = assertThrows(ServerRejection::class.java) {
            Authentication.open(channel, Credentials(id, key), token) { fail("Unexpected save") }
        }
        assertEquals(0x20, failure.code)
        assertEquals(listOf(0x10), channel.sent.map { it.type })
        assertTrue(channel.closed)
    }

    @Test
    fun `bad challenge and nonempty AUTH_OK both close the session`() {
        for (replies in listOf(
            arrayOf(Frame(0x21, ByteArray(15))),
            arrayOf(Frame(0x21, nonce), Frame(0x23, byteArrayOf(1))),
        )) {
            val channel = Channel(*replies)
            assertThrows(InvalidFrameException::class.java) {
                Authentication.open(channel, Credentials(id, key), null) { fail("Unexpected save") }
            }
            assertTrue(channel.closed)
        }
    }

    private class Channel(vararg replies: Frame) : AuthChannel {
        private val incoming = ArrayDeque(replies.toList())
        val sent = mutableListOf<Frame>()
        val events = mutableListOf<String>()
        var closed = false

        override fun send(type: Int, payload: ByteArray) {
            sent.add(Frame(type, payload.copyOf()))
            events.add("send:$type")
        }

        override fun readResponse(): Frame = incoming.removeFirst().also { events.add("read:${it.type}") }
        override fun close() { closed = true }
    }
}
