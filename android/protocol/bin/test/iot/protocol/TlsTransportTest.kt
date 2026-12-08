package iot.protocol

import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class TlsTransportTest {
    @Test
    fun `trusted server receives HELLO and returns a frame over TLS 1_3`() {
        withServer(
            serve = { peer ->
                assertEquals("TLSv1.3", peer.session.protocol)
                val received = ByteArray(8)
                DataInputStream(peer.inputStream).readFully(received)
                assertArrayEquals(byteArrayOf(1, 0x20, 0, 4, 1, 2, 3, 4), received)
                peer.outputStream.write(byteArrayOf(1, 0x50, 0, 0))
            },
            client = { port ->
                connect(port).use { client ->
                    client.send(0x20, byteArrayOf(1, 2, 3, 4))
                    val frame = client.readFrame()
                    assertEquals(0x50, frame.type)
                    assertArrayEquals(byteArrayOf(), frame.payload)
                }
            },
        )
    }

    @Test
    fun `untrusted certificate prevents application bytes from reaching server`() {
        assertRejected("iot.test", otherIdentity.certificate)
    }

    @Test
    fun `wrong TLS name prevents application bytes from reaching server`() {
        assertRejected("different.test", identity.certificate)
    }

    @Test
    fun `expired directly trusted certificate prevents application bytes from reaching server`() {
        assertRejected("iot.test", expiredIdentity.certificate, expiredIdentity)
    }

    @Test
    fun `a fragment does not extend the frame assembly deadline`() {
        withServer(
            serve = { peer ->
                peer.startHandshake()
                peer.outputStream.write(1)
                Thread.sleep(300)
                peer.outputStream.write(0x50)
                Thread.sleep(300)
                // A sliding 500 ms read timeout would accept this completed frame.
                try {
                    peer.outputStream.write(byteArrayOf(0, 0))
                } catch (_: IOException) {
                    // The client may have already closed the connection.
                }
            },
            client = { port ->
                connect(port).use { client ->
                    assertThrows(SocketTimeoutException::class.java) {
                        client.readFrame(frameTimeoutMillis = 500)
                    }
                }
            },
        )
    }

    private fun assertRejected(name: String, anchor: X509Certificate, server: Identity = identity) {
        withServer(
            server = server,
            serve = { peer ->
                try {
                    assertEquals(-1, peer.inputStream.read())
                } catch (_: SSLException) {
                    // The client may send a TLS alert instead of closing quietly.
                } catch (_: SocketException) {
                    // Closing a rejected handshake can also reset the TCP connection.
                }
            },
            client = { port ->
                assertThrows(SSLException::class.java) {
                    connect(port, name, anchor).use { it.send(0x20, byteArrayOf(1, 2, 3, 4)) }
                }
            },
        )
    }

    private fun connect(
        port: Int,
        name: String = "iot.test",
        anchor: X509Certificate = identity.certificate,
    ): TlsTransport = TlsTransport.connect("127.0.0.1", port, name, anchor, 3_000, 3_000)

    private fun withServer(
        server: Identity = identity,
        serve: (SSLSocket) -> Unit,
        client: (Int) -> Unit,
    ) {
        val executor = Executors.newSingleThreadExecutor()
        try {
            server.context.serverSocketFactory
                .createServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { listener ->
                    listener.soTimeout = 5_000
                    val result = executor.submit {
                        (listener.accept() as SSLSocket).use { peer ->
                            peer.soTimeout = 5_000
                            serve(peer)
                        }
                    }
                    client(listener.localPort)
                    result.get(6, TimeUnit.SECONDS)
                }
        } finally {
            executor.shutdownNow()
        }
    }

    private data class Identity(val context: SSLContext, val certificate: X509Certificate)

    private companion object {
        val identity by lazy { createIdentity("iot.test") }
        val otherIdentity by lazy { createIdentity("other.test") }
        val expiredIdentity by lazy { createIdentity("iot.test", "-3d") }

        fun createIdentity(name: String, start: String = "+0d"): Identity {
            val password = "test-only"
            val storeFile = Files.createTempFile("iot-test-", ".p12")
            Files.delete(storeFile)
            try {
                val keytool = Path.of(System.getProperty("java.home"), "bin", "keytool")
                val process = ProcessBuilder(
                    keytool.toString(), "-genkeypair", "-noprompt", "-alias", "server",
                    "-keyalg", "EC", "-dname", "CN=$name", "-ext", "SAN=dns:$name",
                    "-startdate", start, "-validity", "2", "-storetype", "PKCS12", "-keystore", storeFile.toString(),
                    "-storepass", password,
                ).redirectErrorStream(true).start()
                if (!process.waitFor(20, TimeUnit.SECONDS)) {
                    process.destroyForcibly()
                    error("keytool timed out")
                }
                check(process.exitValue() == 0) { process.inputStream.reader().readText() }
                val store = KeyStore.getInstance("PKCS12").apply {
                    Files.newInputStream(storeFile).use { load(it, password.toCharArray()) }
                }
                val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
                keys.init(store, password.toCharArray())
                val context = SSLContext.getInstance("TLS").apply { init(keys.keyManagers, null, null) }
                return Identity(context, store.getCertificate("server") as X509Certificate)
            } finally {
                Files.deleteIfExists(storeFile)
            }
        }
    }
}
