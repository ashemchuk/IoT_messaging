package iot.protocol

import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.*
import org.junit.Test

class WorkingExchangeTest {
    @Test
    fun `edited readings are encoded and reported in the sent event`() {
        val channel = Channel(Frame(0x60, byteArrayOf(0x22)))
        val readings = SensorReadings.parse("-7,25", "82.5")
        val events = mutableListOf<ExchangeEvent>()

        assertThrows(ServerRejection::class.java) {
            WorkingExchange(channel, DeviceSettings(), wallTimeMillis = { 1L }, readings = { readings })
                .run(events::add)
        }

        assertArrayEquals(
            hex("0000000000000001030b0574656d70657261747572652d372e3235080468756d696469747938322e3504066d6f64656e6f726d616c"),
            channel.sent.single().payload,
        )
        val event = events.single() as ExchangeEvent.TelemetrySent
        assertEquals("-7.25", event.readings.temperature)
        assertEquals("82.5", event.readings.humidity)
    }

    @Test
    fun `editing during a working session changes the next scheduled packet`() {
        val readings = AtomicReference(SensorReadings.DEFAULT)
        val edited = SensorReadings.parse("32,5", "78,25")
        val sent = CopyOnWriteArrayList<ByteArray>()
        val secondPacket = CountDownLatch(1)
        val channel = object : WorkingChannel {
            private var received = 0

            override fun readWorkingFrame(): Frame {
                if (received++ == 0) {
                    readings.set(edited)
                    return command("0000000101010131")
                }
                check(secondPacket.await(5, TimeUnit.SECONDS)) { "No second telemetry packet" }
                return Frame(0x60, byteArrayOf(0x22))
            }

            override fun send(type: Int, payload: ByteArray) {
                if (type == 0x30) {
                    sent.add(payload)
                    if (sent.size == 2) secondPacket.countDown()
                }
            }

            override fun close() {}
        }
        assertThrows(ServerRejection::class.java) {
            WorkingExchange(channel, DeviceSettings(), readings = readings::get).run {}
        }
        assertArrayEquals(
            hex("030b0474656d706572617475726532332e35080268756d6964697479343004066d6f64656e6f726d616c"),
            sent[0].copyOfRange(8, sent[0].size),
        )
        assertArrayEquals(
            hex("030b0474656d706572617475726533322e35080568756d696469747937382e323504066d6f64656e6f726d616c"),
            sent[1].copyOfRange(8, sent[1].size),
        )
    }

    @Test
    fun `first telemetry precedes server messages and uses the profile encoding`() {
        val channel = Channel(Frame(0x60, byteArrayOf(0x22)))
        assertThrows(ServerRejection::class.java) {
            WorkingExchange(channel, DeviceSettings(), wallTimeMillis = { 1L }).run {}
        }
        assertEquals(0x30, channel.sent.single().type)
        assertArrayEquals(
            hex("0000000000000001030b0474656d706572617475726532332e35080268756d6964697479343004066d6f64656e6f726d616c"),
            channel.sent.single().payload,
        )
        assertTrue(channel.closed)
    }

    @Test
    fun `PING responds with PONG and commands preserve IDs and update only valid settings`() {
        val settings = DeviceSettings()
        val channel = Channel(
            Frame(0x50, byteArrayOf()),
            command("0000000101010132"),
            command("00000002020105736c656570"),
            command("0000000301010130"),
            command("000000047f00"),
            Frame(0x60, byteArrayOf(0x30)),
            Frame(0x60, byteArrayOf(0x22)),
        )
        val events = mutableListOf<ExchangeEvent>()
        val revoked = assertThrows(ServerRejection::class.java) {
            WorkingExchange(channel, settings).run(events::add)
        }
        assertEquals(0x22, revoked.code)
        assertEquals(listOf(0x30, 0x51, 0x41, 0x41, 0x41, 0x41), channel.sent.map { it.type })
        assertTrue(channel.sent[1].payload.isEmpty())
        val receipts = listOf("000000010000", "000000020000", "000000030200", "000000040100")
        receipts.zip(channel.sent.drop(2)).forEach { (expected, actual) ->
            assertArrayEquals(hex(expected), actual.payload)
        }
        assertEquals(2, settings.intervalSeconds)
        assertEquals("sleep", settings.mode)
        assertTrue(events.last() is ExchangeEvent.TelemetryRejected)
    }

    @Test
    fun `sleep cancels scheduled telemetry but permits heartbeat and wake command`() {
        val unexpectedPacket = CountDownLatch(1)
        val sent = CopyOnWriteArrayList<Int>()
        val channel = object : WorkingChannel {
            @Volatile private var received = 0

            override fun readWorkingFrame(): Frame = when (received++) {
                0 -> command("0000000101010131")
                1 -> command("00000002020105736c656570")
                2 -> {
                    assertFalse("Telemetry sent during sleep", unexpectedPacket.await(1500, TimeUnit.MILLISECONDS))
                    Frame(0x50, byteArrayOf())
                }
                3 -> command("000000030201066e6f726d616c")
                else -> Frame(0x60, byteArrayOf(0x22))
            }

            override fun send(type: Int, payload: ByteArray) {
                if (type == 0x30 && received in 2..3) unexpectedPacket.countDown()
                sent.add(type)
            }

            override fun close() {}
        }

        assertThrows(ServerRejection::class.java) {
            WorkingExchange(channel, DeviceSettings()).run {}
        }
        assertEquals(listOf(0x30, 0x41, 0x41, 0x51, 0x41, 0x30), sent)
    }

    @Test
    fun `reopening a session in sleep does not send initial telemetry`() {
        val settings = DeviceSettings()
        settings.apply(Command(1u, 2, listOf("sleep")))
        val channel = Channel(Frame(0x50, byteArrayOf()), Frame(0x60, byteArrayOf(0x22)))

        assertThrows(ServerRejection::class.java) {
            WorkingExchange(channel, settings).run {}
        }
        assertEquals(listOf(0x51), channel.sent.map { it.type })
    }

    @Test
    fun `interval validation accepts both limits and rejects malformed values`() {
        val settings = DeviceSettings()
        for ((value, seconds) in listOf("1" to 1, "3600" to 3600, "0002" to 2)) {
            assertEquals(0, settings.apply(Command(1u, 1, listOf(value))))
            assertEquals(seconds, settings.intervalSeconds)
        }
        for (invalid in listOf("", "0", "3601", "99999999999999999999", "-1", "+1", "2 ", "٢")) {
            assertEquals(2, settings.apply(Command(1u, 1, listOf(invalid))))
            assertEquals(2, settings.intervalSeconds)
        }
        assertEquals(2, settings.apply(Command(1u, 1, listOf("1", "2"))))
        assertEquals(2, settings.apply(Command(1u, 2, listOf("Sleep"))))
        assertEquals("normal", settings.mode)
    }

    @Test
    fun `invalid COMMAND structure is fatal and receives a protocol error`() {
        val channel = Channel(command("00000001020105736c"))
        assertThrows(InvalidFrameException::class.java) {
            WorkingExchange(channel, DeviceSettings()).run {}
        }
        assertEquals(listOf(0x30, 0x60), channel.sent.map { it.type })
        assertArrayEquals(byteArrayOf(0x13), channel.sent.last().payload)
        assertTrue(channel.closed)
    }

    private fun command(payload: String) = Frame(0x40, hex(payload))
    private fun hex(value: String) = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private class Channel(vararg frames: Frame) : WorkingChannel {
        private val incoming = ArrayDeque(frames.toList())
        val sent = mutableListOf<Frame>()
        var closed = false
        override fun readWorkingFrame(): Frame = incoming.removeFirst()
        override fun send(type: Int, payload: ByteArray) { sent.add(Frame(type, payload.copyOf())) }
        override fun close() { closed = true }
    }
}
