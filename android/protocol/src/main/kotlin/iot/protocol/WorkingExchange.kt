package iot.protocol

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataOutputStream
import java.io.IOException
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

interface WorkingChannel : Closeable {
    fun send(type: Int, payload: ByteArray)
    fun readWorkingFrame(): Frame
}

class DeviceSettings {
    var intervalSeconds: Int = 5
        private set
    var mode: String = "normal"
        private set

    internal fun apply(command: Command): Int = when (command.opcode) {
        0x01 -> {
            val value = command.arguments.singleOrNull()
            val seconds = value?.takeIf { it.isNotEmpty() && it.all { c -> c in '0'..'9' } }
                ?.trimStart('0')?.toIntOrNull()
            if (seconds == null || seconds !in 1..3600) {
                2
            } else {
                intervalSeconds = seconds
                0
            }
        }
        0x02 -> {
            val value = command.arguments.singleOrNull()
            if (value == "normal" || value == "sleep") {
                mode = value
                0
            } else {
                2
            }
        }
        else -> 1
    }
}

sealed interface ExchangeEvent {
    data class TelemetrySent(val timestampMillis: Long, val mode: String, val readings: SensorReadings) : ExchangeEvent
    data class CommandHandled(
        val id: UInt,
        val opcode: Int,
        val status: Int,
        val mode: String,
        val intervalSeconds: Int,
    ) : ExchangeEvent
    data object TelemetryRejected : ExchangeEvent
}

/** Runs after AUTH_OK. One reader handles commands while a timer sends telemetry. */
class WorkingExchange(
    private val channel: WorkingChannel,
    private val settings: DeviceSettings,
    private val wallTimeMillis: () -> Long = System::currentTimeMillis,
    private val readings: () -> SensorReadings = { SensorReadings.DEFAULT },
) {
    fun run(notify: (ExchangeEvent) -> Unit) = channel.use {
        val timer = ScheduledThreadPoolExecutor(1) { task ->
            Thread(task, "iot-telemetry").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }
        val state = TimedTelemetry(timer, notify)

        try {
            state.start()
            while (true) {
                val frame = channel.readWorkingFrame()
                when (frame.type) {
                    0x40 -> state.command(decodeCommand(frame))
                    0x50 -> {
                        if (frame.payload.isNotEmpty()) reject(0x12, "Invalid PING length")
                        channel.send(0x51, byteArrayOf())
                    }
                    0x60 -> {
                        val error = ServerRejection.decode(frame)
                        if (error.code != 0x30) throw error
                        notify(ExchangeEvent.TelemetryRejected)
                    }
                    0x10, 0x20, 0x22, 0x30, 0x41, 0x51 -> reject(0x15, "Invalid frame direction")
                    0x11, 0x21, 0x23 -> reject(0x14, "Unexpected authentication frame")
                    else -> reject(0x11, "Unknown frame type")
                }
            }
        } catch (failure: IOException) {
            throw state.writeFailure.get() ?: failure
        } finally {
            state.stop()
        }
    }

    private fun decodeCommand(frame: Frame): Command {
        if (frame.payload.size !in 6..534) reject(0x12, "Invalid COMMAND length")
        return try {
            FrameCodec.decodeCommand(frame)
        } catch (failure: InvalidFrameException) {
            channel.send(0x60, byteArrayOf(0x13))
            throw failure
        }
    }

    private fun reject(code: Int, message: String): Nothing {
        channel.send(0x60, byteArrayOf(code.toByte()))
        throw InvalidFrameException(message)
    }

    private inner class TimedTelemetry(
        private val timer: ScheduledThreadPoolExecutor,
        private val notify: (ExchangeEvent) -> Unit,
    ) {
        private val lock = Any()
        private var next: ScheduledFuture<*>? = null
        private var scheduleVersion = 0L
        private var lastSentAt = 0L
        @Volatile private var running = true
        val writeFailure = AtomicReference<IOException?>()

        fun start() = synchronized(lock) {
            if (settings.mode == "normal") {
                report()
                schedule()
            }
        }

        fun command(command: Command) = synchronized(lock) {
            val oldInterval = settings.intervalSeconds
            val oldMode = settings.mode
            val status = settings.apply(command)
            channel.send(0x41, FrameCodec.commandResultPayload(command.id, status))
            if (running) {
                notify(ExchangeEvent.CommandHandled(command.id, command.opcode, status, settings.mode, settings.intervalSeconds))
                if (oldMode != settings.mode && settings.mode == "normal") report()
                if (oldMode != settings.mode || oldInterval != settings.intervalSeconds) schedule()
            }
        }

        fun stop() {
            running = false
            timer.shutdownNow()
        }

        private fun report() {
            val timestamp = wallTimeMillis()
            val mode = settings.mode
            val sample = readings()
            channel.send(0x30, telemetryPayload(timestamp, mode, sample))
            lastSentAt = System.nanoTime()
            if (running) notify(ExchangeEvent.TelemetrySent(timestamp, mode, sample))
        }

        // All changes to the schedule occur under the same lock as command application.
        private fun schedule() {
            next?.cancel(false)
            val version = ++scheduleVersion
            next = null
            if (settings.mode == "sleep") return
            val interval = TimeUnit.SECONDS.toNanos(settings.intervalSeconds.toLong())
            val remaining = (interval - (System.nanoTime() - lastSentAt)).coerceAtLeast(0)
            next = timer.schedule({
                synchronized(lock) {
                    if (running && version == scheduleVersion) {
                        try {
                            report()
                            if (running) schedule()
                        } catch (failure: IOException) {
                            writeFailure.set(failure)
                            runCatching { channel.close() }
                        }
                    }
                }
            }, remaining, TimeUnit.NANOSECONDS)
        }
    }

    private fun telemetryPayload(timestamp: Long, mode: String, sample: SensorReadings): ByteArray {
        val metrics = listOf("temperature" to sample.temperature, "humidity" to sample.humidity, "mode" to mode)
        val buffer = ByteArrayOutputStream()
        DataOutputStream(buffer).use { output ->
            output.writeLong(timestamp)
            output.writeByte(metrics.size)
            for ((name, value) in metrics) {
                val nameBytes = name.toByteArray(Charsets.US_ASCII)
                val valueBytes = value.toByteArray(Charsets.US_ASCII)
                output.writeByte(nameBytes.size)
                output.writeByte(valueBytes.size)
                output.write(nameBytes)
                output.write(valueBytes)
            }
        }
        return buffer.toByteArray()
    }
}
