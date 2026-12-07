package iot.protocol

import java.math.BigDecimal

/** A validated pair of virtual sensor values, ready to encode as ASCII. */
class SensorReadings private constructor(val temperature: String, val humidity: String) {
    companion object {
        val DEFAULT = SensorReadings("23.5", "40")
        private val decimal = Regex("[+-]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+)")

        fun parse(temperature: String, humidity: String): SensorReadings = SensorReadings(
            metric(temperature, -100, 150),
            metric(humidity, 0, 100),
        )

        private fun metric(input: String, min: Int, max: Int): String {
            val text = input.trim().replace(',', '.')
            require(text.length <= 32 && decimal.matches(text))
            val number = BigDecimal(text)
            require(number >= BigDecimal.valueOf(min.toLong()) && number <= BigDecimal.valueOf(max.toLong()))
            return number.stripTrailingZeros().toPlainString().also { require(it.length <= 32) }
        }
    }
}
