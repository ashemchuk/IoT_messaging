package iot.protocol

import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

/** One reader per connection. Calls to send are serialized so frames cannot interleave. */
class TlsTransport private constructor(
    private val socket: SSLSocket,
    private val tcp: Socket,
) : AuthChannel, WorkingChannel {
    private val input = socket.inputStream
    private val output = socket.outputStream

    @Synchronized
    override fun send(type: Int, payload: ByteArray) {
        val frame = FrameCodec.encode(type, payload)
        output.write(frame)
        output.flush()
    }

    override fun readResponse(): Frame = readFrame(responseTimeoutMillis = 10_000)

    override fun readWorkingFrame(): Frame = readFrame()

    fun readFrame(frameTimeoutMillis: Int = 10_000, responseTimeoutMillis: Int? = null): Frame {
        require(frameTimeoutMillis > 0)
        require(responseTimeoutMillis == null || responseTimeoutMillis > 0)
        var deadline = responseTimeoutMillis?.let(::deadlineAfter)
        var timeout = responseTimeoutMillis?.let { scheduleClose(tcp, it) }
        try {
            val frame = FrameCodec.readFrame(input) {
                if (responseTimeoutMillis == null) {
                    deadline = deadlineAfter(frameTimeoutMillis)
                    timeout = scheduleClose(tcp, frameTimeoutMillis)
                }
            }
            if (expired(checkNotNull(deadline)) || !checkNotNull(timeout).cancel(false)) {
                throw SocketTimeoutException("Frame assembly deadline exceeded")
            }
            return frame
        } catch (failure: IOException) {
            val reported = if (deadline?.let(::expired) == true && failure !is SocketTimeoutException) {
                SocketTimeoutException("Frame assembly deadline exceeded").apply { initCause(failure) }
            } else {
                failure
            }
            closeAfterFailure(tcp, reported)
            throw reported
        } finally {
            timeout?.cancel(false)
        }
    }

    override fun close() = tcp.close()

    companion object {
        private val deadlineTimer = ScheduledThreadPoolExecutor(1) { task ->
            Thread(task, "iot-tls-deadline").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }

        fun connect(
            address: String,
            port: Int,
            serverName: String,
            trustAnchor: X509Certificate,
            connectTimeoutMillis: Int = 10_000,
            handshakeTimeoutMillis: Int = 10_000,
        ): TlsTransport {
            require(serverName.isNotBlank())
            require(connectTimeoutMillis > 0 && handshakeTimeoutMillis > 0)

            val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setCertificateEntry("server-trust-anchor", trustAnchor)
            }
            val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            trust.init(trustStore)
            val context = SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }
            val tcp = Socket()
            try {
                tcp.keepAlive = true
                tcp.connect(InetSocketAddress(address, port), connectTimeoutMillis)
                val tls = context.socketFactory.createSocket(tcp, serverName, port, true) as SSLSocket
                tls.enabledProtocols = arrayOf("TLSv1.3")
                tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                tls.soTimeout = handshakeTimeoutMillis

                val deadline = deadlineAfter(handshakeTimeoutMillis)
                val timeout = scheduleClose(tcp, handshakeTimeoutMillis)
                try {
                    tls.startHandshake()
                    // A certificate installed as its own trust anchor may bypass PKIX date checks.
                    try {
                        (tls.session.peerCertificates.first() as X509Certificate).checkValidity()
                    } catch (failure: CertificateException) {
                        throw SSLHandshakeException("Server certificate is outside its validity period").apply {
                            initCause(failure)
                        }
                    }
                    if (expired(deadline) || !timeout.cancel(false)) {
                        throw SocketTimeoutException("TLS handshake deadline exceeded")
                    }
                } finally {
                    timeout.cancel(false)
                }
                tls.soTimeout = 0
                return TlsTransport(tls, tcp)
            } catch (failure: Exception) {
                closeAfterFailure(tcp, failure)
                throw failure
            }
        }

        private fun deadlineAfter(timeoutMillis: Int): Long =
            System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis.toLong())

        private fun expired(deadline: Long): Boolean = System.nanoTime() - deadline >= 0

        private fun scheduleClose(socket: Socket, timeoutMillis: Int): ScheduledFuture<*> =
            deadlineTimer.schedule(
                { runCatching { socket.close() } },
                timeoutMillis.toLong(),
                TimeUnit.MILLISECONDS,
            )

        private fun closeAfterFailure(socket: Socket, failure: Exception) {
            try {
                socket.close()
            } catch (closeFailure: IOException) {
                failure.addSuppressed(closeFailure)
            }
        }
    }
}
