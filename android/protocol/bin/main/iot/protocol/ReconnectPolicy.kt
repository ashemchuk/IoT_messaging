package iot.protocol

import java.io.EOFException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException

object ReconnectPolicy {
    private val delaySeconds = listOf(1, 2, 4, 8, 16, 30)
    const val stableSessionSeconds = 30L

    fun delayAfter(failure: Exception, registrationInProgress: Boolean, retriesUsed: Int): Int? {
        if (registrationInProgress) return null
        return when (failure) {
            is EOFException, is SocketException, is SocketTimeoutException, is UnknownHostException ->
                delaySeconds.getOrNull(retriesUsed)
            else -> null
        }
    }

    fun isTemporary(failure: Exception): Boolean = delayAfter(failure, false, 0) != null
}
