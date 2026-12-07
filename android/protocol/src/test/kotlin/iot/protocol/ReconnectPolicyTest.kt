package iot.protocol

import java.io.EOFException
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLHandshakeException
import org.junit.Assert.*
import org.junit.Test

class ReconnectPolicyTest {
    @Test
    fun `transient failures use a bounded increasing delay`() {
        val failures = listOf(EOFException(), ConnectException(), SocketTimeoutException(), UnknownHostException())
        failures.forEach { failure ->
            assertEquals(
                listOf(1, 2, 4, 8, 16, 30, null),
                (0..6).map { ReconnectPolicy.delayAfter(failure, false, it) },
            )
        }
    }

    @Test
    fun `one time registration tokens are never retried automatically`() {
        assertNull(ReconnectPolicy.delayAfter(EOFException(), true, 0))
    }

    @Test
    fun `security and local failures never trigger reconnect`() {
        val failures = listOf(
            SSLHandshakeException("Untrusted"),
            ServerRejection(0x20),
            ServerRejection(0x21),
            ServerRejection(0x22),
            InvalidFrameException("Invalid"),
            IOException("Local storage failure"),
            InterruptedException(),
        )
        failures.forEach { assertNull(ReconnectPolicy.delayAfter(it, false, 0)) }
    }
}
