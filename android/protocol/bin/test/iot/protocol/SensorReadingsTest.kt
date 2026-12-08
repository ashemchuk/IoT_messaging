package iot.protocol

import org.junit.Assert.*
import org.junit.Test

class SensorReadingsTest {
    @Test
    fun `local decimal input is normalized to ASCII values for the server`() {
        val readings = SensorReadings.parse(" -12,50 ", "075.250")
        assertEquals("-12.5", readings.temperature)
        assertEquals("75.25", readings.humidity)
    }

    @Test
    fun `boundary readings are accepted`() {
        assertEquals("-100", SensorReadings.parse("-100", "0").temperature)
        val upper = SensorReadings.parse("150", "100")
        assertEquals("150", upper.temperature)
        assertEquals("100", upper.humidity)
    }

    @Test
    fun `out of range and malformed readings are rejected`() {
        for (invalid in listOf("-100.01", "150.01", "Infinity", "NaN", "1.2.3", "1e2", "")) {
            assertThrows(IllegalArgumentException::class.java) { SensorReadings.parse(invalid, "40") }
        }
        for (invalid in listOf("-0.01", "100.01", "NaN", "1,2.3", "0." + "1".repeat(32))) {
            assertThrows(IllegalArgumentException::class.java) { SensorReadings.parse("23.5", invalid) }
        }
    }
}
