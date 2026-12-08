package iot.protocol

import java.io.ByteArrayInputStream
import java.io.EOFException
import java.io.InputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class FrameCodecTest {
    @Test
    fun `HELLO matches the specification vector PT19`() {
        assertArrayEquals(
            hex("01 20 00 04 01 02 03 04"),
            FrameCodec.encodeHello(0x01020304u),
        )
    }

    @Test
    fun `COMMAND decodes the application profile vector`() {
        val command = FrameCodec.readCommand(intervalCommand.inputStream())

        assertEquals(Command(1u, 0x01, listOf("2")), command)
    }

    @Test
    fun `successful COMMAND_RESULT matches the application profile vector`() {
        assertArrayEquals(
            hex("01 41 00 06 00 00 00 01 00 00"),
            FrameCodec.encodeCommandResult(commandId = 1u, status = 0),
        )
    }

    @Test
    fun `COMMAND can arrive one byte at a time PT14`() {
        val input = object : ByteArrayInputStream(intervalCommand) {
            override fun read(buffer: ByteArray, offset: Int, length: Int): Int =
                super.read(buffer, offset, minOf(length, 1))
        }

        assertEquals(Command(1u, 0x01, listOf("2")), FrameCodec.readCommand(input))
    }

    @Test
    fun `reading one COMMAND leaves the next frame in the stream PT15`() {
        val modeCommand = hex("01 40 00 0c 00 00 00 02 02 01 05 73 6c 65 65 70")
        val input = (intervalCommand + modeCommand).inputStream()

        assertEquals(Command(1u, 0x01, listOf("2")), FrameCodec.readCommand(input))
        assertEquals(Command(2u, 0x02, listOf("sleep")), FrameCodec.readCommand(input))
        assertEquals(-1, input.read())
    }

    @Test
    fun `payload greater than 1024 is rejected before reading the body PT7`() {
        val input = headerOnly(hex("01 40 04 01"))

        assertThrows(InvalidFrameException::class.java) { FrameCodec.readCommand(input) }
    }

    @Test
    fun `unsupported version is rejected before reading the body PT5`() {
        val input = headerOnly(hex("02 40 00 08"))

        assertThrows(InvalidFrameException::class.java) { FrameCodec.readCommand(input) }
    }

    @Test
    fun `EOF in a COMMAND payload fails instead of producing a partial command`() {
        val input = intervalCommand.copyOf(intervalCommand.size - 1).inputStream()

        assertThrows(EOFException::class.java) { FrameCodec.readCommand(input) }
    }

    private fun headerOnly(bytes: ByteArray): InputStream = object : InputStream() {
        private val header = bytes.inputStream()

        override fun read(): Int {
            check(header.available() > 0) { "Decoder tried to read a rejected frame's body" }
            return header.read()
        }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            check(length <= header.available()) { "Decoder tried to read a rejected frame's body" }
            return header.read(buffer, offset, length)
        }
    }

    private val intervalCommand = hex("01 40 00 08 00 00 00 01 01 01 01 32")

    private fun hex(bytes: String): ByteArray =
        bytes.split(' ').map { it.toInt(16).toByte() }.toByteArray()
}
