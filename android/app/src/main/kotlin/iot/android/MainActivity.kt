package iot.android

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.text.InputFilter
import android.text.InputType
import android.text.method.DigitsKeyListener
import android.util.AtomicFile
import android.util.Base64
import android.view.View
import android.view.WindowInsets
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import iot.protocol.Authentication
import iot.protocol.DeviceSettings
import iot.protocol.ExchangeEvent
import iot.protocol.InvalidFrameException
import iot.protocol.ReconnectPolicy
import iot.protocol.SensorReadings
import iot.protocol.ServerRejection
import iot.protocol.TlsTransport
import iot.protocol.WorkingExchange
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLException

class MainActivity : Activity() {
    private lateinit var address: EditText
    private lateinit var port: EditText
    private lateinit var name: EditText
    private lateinit var token: EditText
    private lateinit var title: TextView
    private lateinit var status: TextView
    private lateinit var scroll: ScrollView
    private lateinit var registrationPanel: LinearLayout
    private lateinit var devicePanel: LinearLayout
    private lateinit var deviceId: TextView
    private lateinit var register: Button
    private lateinit var cancelRegistration: Button
    private lateinit var backToDevice: Button
    private lateinit var login: Button
    private lateinit var trustLabel: TextView
    private lateinit var deviceState: TextView
    private lateinit var telemetry: TextView
    private lateinit var lastCommand: TextView
    private lateinit var history: TextView
    private val historyLines = ArrayDeque<String>()
    private val readings = AtomicReference(SensorReadings.DEFAULT)
    private var deviceSettings = DeviceSettings()
    private var sessionDevice: Pair<String, UInt>? = null
    private var selectedCertificate: X509Certificate? = null
    private var screen = Screen.REGISTRATION
    private var busy = false
    private lateinit var configuration: List<View>
    private lateinit var disconnect: Button
    private lateinit var connectionSettings: Button
    private val worker = Executors.newSingleThreadExecutor()
    private val connection = AtomicReference<TlsTransport?>()
    private var connectionJob: Future<*>? = null
    @Volatile private var generation = 0

    private val prefs by lazy { getSharedPreferences("connection", MODE_PRIVATE) }
    private val legacyTrustFile by lazy { AtomicFile(File(noBackupFilesDir, "server-certificate.der")) }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.setFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE)
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val gutter = (20 * resources.displayMetrics.density).toInt()
            setPadding(gutter, gutter, gutter, gutter)
        }
        scroll = ScrollView(this).apply {
            isFillViewport = true
            addView(panel)
        }
        if (Build.VERSION.SDK_INT >= 30) {
            scroll.setOnApplyWindowInsetsListener { view, insets ->
                val padding = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
                view.setPadding(padding.left, padding.top, padding.right, padding.bottom)
                insets
            }
        }
        setContentView(scroll)

        title = TextView(this).apply { textSize = 26f }
        panel.addView(title)
        status = TextView(this).apply {
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            textSize = 17f
        }
        panel.addView(status)
        registrationPanel = panel.section()
        devicePanel = panel.section()
        buildRegistrationScreen()
        buildDeviceScreen()
        if (savedDeviceProfile() != null) {
            openDeviceScreen()
        } else {
            openRegistrationScreen()
        }
    }

    private fun buildRegistrationScreen() = with(registrationPanel) {
        address = field("Адрес сервера", prefs.getString("address", "10.0.2.2").orEmpty())
        port = field("Порт", prefs.getString("port", "8443").orEmpty(), InputType.TYPE_CLASS_NUMBER)
        name = field("Имя в сертификате", prefs.getString("name", "localhost").orEmpty())
        trustLabel = label("Сертификат сервера не выбран")
        val chooseCertificate = button("Выбрать сертификат сервера") {
            val picker = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
            }
            startActivityForResult(picker, SELECT_CERTIFICATE)
        }
        token = field(
            "Одноразовый токен из консоли сервера",
            "",
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS,
        ).apply {
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        register = button("Зарегистрировать устройство") { startConnection(register = true) }
        cancelRegistration = button("Отменить подключение") {
            stopConnection()
            showStatus("Подключение отменено", busy = false, log = true)
        }
        backToDevice = button("Назад к устройству") { openDeviceScreen() }
        configuration = listOf(address, port, name, token, chooseCertificate, register)
    }

    private fun buildDeviceScreen() = with(devicePanel) {
        deviceId = label("")
        deviceState = label(deviceStateText("normal", 5))
        telemetry = label("Телеметрия ещё не отправлена")
        lastCommand = label("Команд ещё не было")
        buildReadingsEditor()
        login = button("Подключиться") { startConnection(register = false) }
        disconnect = button("Отключиться") {
            stopConnection()
            showStatus("Отключено", busy = false, log = true)
        }
        val serverSettings = button("Сервер и восстановление доступа") { openRegistrationScreen() }
        connectionSettings = serverSettings

        history = TextView(this@MainActivity).apply {
            text = "Событий пока нет"
            visibility = View.GONE
        }
        lateinit var toggleHistory: Button
        toggleHistory = button("Показать историю событий") {
            val show = history.visibility != View.VISIBLE
            history.visibility = if (show) View.VISIBLE else View.GONE
            if (show) renderHistory()
            toggleHistory.text = if (show) "Скрыть историю событий" else "Показать историю событий"
        }
        addView(history)
    }

    private fun LinearLayout.buildReadingsEditor() {
        lateinit var editor: LinearLayout
        lateinit var toggle: Button
        toggle = button("Изменить показания") {
            val show = editor.visibility != View.VISIBLE
            editor.visibility = if (show) View.VISIBLE else View.GONE
            toggle.text = if (show) "Скрыть редактирование" else "Изменить показания"
        }
        editor = section().apply { visibility = View.GONE }
        val temperature = editor.readingField("Температура, °C", readings.get().temperature, signed = true)
        val humidity = editor.readingField("Влажность, %", readings.get().humidity, signed = false)
        val feedback = editor.label("").apply {
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
        }
        editor.button("Применить показания") {
            val next = try {
                SensorReadings.parse(temperature.text.toString(), humidity.text.toString())
            } catch (_: IllegalArgumentException) {
                feedback.text = "Допустимая температура от −100 до 150 °C, влажность от 0 до 100 %."
                feedback.visibility = View.VISIBLE
                return@button
            }
            readings.set(next)
            temperature.setText(localDecimal(next.temperature))
            humidity.setText(localDecimal(next.humidity))
            getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(temperature.windowToken, 0)
            feedback.text = "Показания применены. Будут отправлены в следующем пакете."
            feedback.visibility = View.VISIBLE
        }
    }

    private fun LinearLayout.readingField(label: String, value: String, signed: Boolean): EditText =
        field(label, localDecimal(value)).apply {
            keyListener = DigitsKeyListener.getInstance(if (signed) "0123456789.,-+" else "0123456789.,")
            setRawInputType(InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL or
                if (signed) InputType.TYPE_NUMBER_FLAG_SIGNED else 0)
            filters = arrayOf(InputFilter.LengthFilter(32))
        }

    private fun localDecimal(value: String): String = value.replace('.', ',')

    private fun openRegistrationScreen() {
        screen = Screen.REGISTRATION
        title.text = "Регистрация устройства"
        address.setText(prefs.getString("address", "10.0.2.2"))
        port.setText(prefs.getString("port", "8443"))
        name.setText(prefs.getString("name", "localhost"))
        token.text.clear()
        selectedCertificate = savedCertificate()
        refreshTrustLabel()
        showStatus("", busy = false)
        scroll.scrollTo(0, 0)
    }

    private fun openDeviceScreen(id: UInt? = prefs.getString("deviceId", null)?.toUIntOrNull()) {
        screen = Screen.DEVICE
        title.text = "Моё IoT-устройство"
        deviceId.text = if (id == null) "Устройство зарегистрировано" else "ID устройства: $id"
        token.text.clear()
        showStatus("Отключено", busy = false)
        scroll.scrollTo(0, 0)
    }

    private fun savedCertificate(): X509Certificate? = runCatching {
        val encoded = prefs.getString("certificate", null)
        if (encoded == null) {
            legacyTrustFile.openRead().use { parseCertificate(readCertificateBytes(it)) }
        } else {
            parseCertificate(Base64.decode(encoded, Base64.NO_WRAP))
        }
    }.getOrNull()

    private fun savedDeviceProfile(): Profile? {
        val certificate = savedCertificate() ?: return null
        val host = prefs.getString("address", null) ?: return null
        val serverName = prefs.getString("name", null) ?: return null
        val serverPort = prefs.getString("port", null)?.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        val profile = Profile(host, serverPort, serverName, certificate)
        return profile.takeIf { CredentialStore(this, it.key).exists() }
    }

    private fun rememberProfile(profile: Profile, id: UInt) {
        val certificate = Base64.encodeToString(profile.certificate.encoded, Base64.NO_WRAP)
        if (prefs.getString("address", null) == profile.host &&
            prefs.getString("port", null) == profile.port.toString() &&
            prefs.getString("name", null) == profile.serverName &&
            prefs.getString("certificate", null) == certificate &&
            prefs.getString("deviceId", null) == id.toString()
        ) return
        val saved = prefs.edit().putString("address", profile.host).putString("port", profile.port.toString())
            .putString("name", profile.serverName).putString("certificate", certificate)
            .putString("deviceId", id.toString()).commit()
        if (!saved) throw CredentialStorageException(IOException("Cannot save the server profile"))
    }

    @Deprecated("Activity result used with the platform document picker")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != SELECT_CERTIFICATE || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        try {
            val bytes = contentResolver.openInputStream(uri)?.use { readCertificateBytes(it) }
                ?: throw IOException("Certificate is unavailable")
            selectedCertificate = parseCertificate(bytes)
            refreshTrustLabel()
        } catch (_: Exception) {
            showStatus("Не удалось импортировать сертификат X.509", busy = false)
        }
    }

    private fun startConnection(register: Boolean) {
        if (busy) return
        val profile: Profile
        val registrationToken: String?
        if (register) {
            val host = address.text.toString().trim()
            val serverName = name.text.toString().trim()
            val serverPort = port.text.toString().toIntOrNull()
            if (host.isBlank() || serverName.isBlank() || serverPort == null || serverPort !in 1..65535) {
                showStatus("Проверь адрес, порт и имя сервера", busy = false)
                return
            }
            val certificate = selectedCertificate
            if (certificate == null) {
                showStatus("Выбери доверенный сертификат сервера", busy = false)
                return
            }
            profile = Profile(host, serverPort, serverName, certificate)
            registrationToken = token.text.toString().trim()
            try {
                Authentication.parseToken(registrationToken).fill(0)
            } catch (_: IllegalArgumentException) {
                showStatus("Токен должен содержать 32 шестнадцатеричные цифры", busy = false)
                return
            }
        } else {
            profile = savedDeviceProfile() ?: run {
                openRegistrationScreen()
                showStatus("Сначала зарегистрируй устройство", busy = false)
                return
            }
            registrationToken = null
        }
        token.text.clear()
        getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(token.windowToken, 0)
        val attempt = ++generation
        showStatus("Подключение и проверка сервера…", busy = true, log = true)

        connectionJob = worker.submit {
            val store = CredentialStore(this, profile.key)
            var pendingToken = registrationToken
            var retriesUsed = 0

            while (generation == attempt && !Thread.currentThread().isInterrupted) {
                var transport: TlsTransport? = null
                var authenticatedAt: Long? = null
                val failure = try {
                    val saved = if (pendingToken == null) store.load() else null
                    if (pendingToken == null && saved == null) {
                        update(attempt, "Сначала зарегистрируй устройство", busy = false)
                        return@submit
                    }
                    val id = try {
                        val connected = TlsTransport.connect(profile.host, profile.port, profile.serverName, profile.certificate)
                        transport = connected
                        connection.set(connected)
                        if (generation != attempt) return@submit
                        Authentication.open(connected, saved, pendingToken) { issued ->
                            store.save(issued)
                            rememberProfile(profile, issued.id)
                        }
                    } finally {
                        saved?.key?.fill(0)
                    }
                    pendingToken = null
                    authenticatedAt = System.nanoTime()
                    rememberProfile(profile, id)
                    val currentDevice = profile.key to id
                    val changedDevice = sessionDevice != currentDevice
                    if (changedDevice) {
                        sessionDevice = currentDevice
                        deviceSettings = DeviceSettings()
                    }
                    showConnectedDevice(attempt, id, changedDevice)
                    WorkingExchange(checkNotNull(transport), deviceSettings, readings = readings::get).run { event ->
                        updateExchange(attempt, event)
                    }
                    return@submit
                } catch (failure: Exception) {
                    failure
                } finally {
                    transport?.let {
                        connection.compareAndSet(it, null)
                        runCatching { it.close() }
                    }
                }
                if (generation != attempt || Thread.currentThread().isInterrupted) return@submit
                val connectedAt = authenticatedAt
                if (connectedAt != null &&
                    System.nanoTime() - connectedAt >= TimeUnit.SECONDS.toNanos(ReconnectPolicy.stableSessionSeconds)
                ) {
                    retriesUsed = 0
                }
                val delay = ReconnectPolicy.delayAfter(failure, pendingToken != null, retriesUsed)
                if (delay == null) {
                    val message = if (pendingToken != null && ReconnectPolicy.isTemporary(failure)) {
                        "Регистрация прервана · если токен погашен, запроси восстановление"
                    } else {
                        explain(failure)
                    }
                    update(attempt, message, busy = false)
                    return@submit
                }
                retriesUsed++
                update(attempt, "Связь прервана · повтор через $delay с (попытка $retriesUsed)", busy = true)
                try {
                    Thread.sleep(TimeUnit.SECONDS.toMillis(delay.toLong()))
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return@submit
                }
                update(attempt, "Переподключение…", busy = true)
            }
        }
    }

    private fun explain(failure: Exception): String = when (failure) {
        is ServerRejection -> when (failure.code) {
            0x20 -> "Регистрация отклонена · проверь токен"
            0x21 -> "Вход отклонён сервером"
            0x22 -> "Доступ прекращён сервером"
            else -> "Сервер завершил обмен · код ${failure.code.toString(16)}"
        }
        is CredentialStorageException -> "Ошибка защищённого хранилища · проверь учётные данные или используй токен восстановления"
        is SSLException -> "Ошибка TLS · проверь сертификат и имя сервера"
        is InvalidFrameException -> "Сервер прислал некорректное сообщение"
        is IOException -> "Соединение прервано или истекло время ожидания"
        else -> "Не удалось подключиться"
    }

    private fun update(attempt: Int, message: String, busy: Boolean) = runOnUiThread {
        if (generation == attempt && !isDestroyed) showStatus(message, busy, log = true)
    }

    private fun showConnectedDevice(attempt: Int, id: UInt, changedDevice: Boolean) = runOnUiThread {
        if (generation != attempt || isDestroyed) return@runOnUiThread
        if (changedDevice) {
            deviceState.text = deviceStateText("normal", 5)
            telemetry.text = "Телеметрия ещё не отправлена"
            lastCommand.text = "Команд ещё не было"
        }
        if (screen != Screen.DEVICE) openDeviceScreen(id) else deviceId.text = "ID устройства: $id"
        showStatus("Подключено · сервер проверен", busy = true, log = true)
    }

    private fun updateExchange(attempt: Int, event: ExchangeEvent) = runOnUiThread {
        if (generation != attempt || isDestroyed) return@runOnUiThread
        when (event) {
            is ExchangeEvent.TelemetrySent -> {
                val time = DateFormat.getTimeInstance().format(Date(event.timestampMillis))
                val temperature = localDecimal(event.readings.temperature)
                val humidity = localDecimal(event.readings.humidity)
                telemetry.text = "$time · Отправлено $temperature °C · $humidity % · ${event.mode}"
                recordEvent("Телеметрия отправлена · ${event.mode}", event.timestampMillis)
            }
            is ExchangeEvent.CommandHandled -> {
                deviceState.text = deviceStateText(event.mode, event.intervalSeconds)
                val action = when (event.opcode) {
                    1 -> "смена интервала"
                    2 -> "смена режима"
                    else -> "операция ${event.opcode}"
                }
                val result = when (event.status) {
                    0 -> "применена"
                    1 -> "неизвестная операция"
                    else -> "неверный аргумент"
                }
                val message = "Команда №${event.id} · $action · $result"
                lastCommand.text = message
                recordEvent(message)
            }
            ExchangeEvent.TelemetryRejected -> {
                val message = "Сервер отклонил пакет телеметрии"
                telemetry.text = message
                recordEvent(message)
            }
        }
    }

    private fun deviceStateText(mode: String, interval: Int): String =
        if (mode == "sleep") "Режим: sleep · Телеметрия на паузе · Интервал: $interval с"
        else "Режим: $mode · Интервал: $interval с"

    private fun recordEvent(message: String, timestamp: Long = System.currentTimeMillis()) {
        val time = DateFormat.getTimeInstance().format(Date(timestamp))
        if (historyLines.size == 20) historyLines.removeLast()
        historyLines.addFirst("$time · $message")
        if (history.visibility == View.VISIBLE) renderHistory()
    }

    private fun renderHistory() {
        history.text = if (historyLines.isEmpty()) "Событий пока нет" else historyLines.joinToString("\n")
    }

    private fun showStatus(message: String, busy: Boolean, log: Boolean = false) {
        this.busy = busy
        status.text = message
        status.visibility = if (message.isEmpty()) View.GONE else View.VISIBLE
        val registration = screen == Screen.REGISTRATION
        registrationPanel.visibility = if (registration) View.VISIBLE else View.GONE
        devicePanel.visibility = if (registration) View.GONE else View.VISIBLE
        configuration.forEach { it.isEnabled = !busy }
        cancelRegistration.visibility = if (registration && busy) View.VISIBLE else View.GONE
        if (registration && !busy) {
            val hasDevice = savedDeviceProfile() != null
            backToDevice.visibility = if (hasDevice) View.VISIBLE else View.GONE
            register.text = if (hasDevice) "Зарегистрировать или восстановить" else "Зарегистрировать устройство"
        } else {
            backToDevice.visibility = View.GONE
        }
        login.visibility = if (busy) View.GONE else View.VISIBLE
        disconnect.visibility = if (busy) View.VISIBLE else View.GONE
        connectionSettings.isEnabled = !busy
        if (log) recordEvent(message)
    }

    private fun stopConnection() {
        generation++
        connectionJob?.cancel(true)
        connectionJob = null
        connection.getAndSet(null)?.let { runCatching { it.close() } }
    }

    override fun onStop() {
        if (busy) {
            stopConnection()
            showStatus("Отключено · приложение свёрнуто", busy = false, log = true)
        }
        super.onStop()
    }

    override fun onDestroy() {
        stopConnection()
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun refreshTrustLabel() {
        val certificate = selectedCertificate
        trustLabel.text = if (certificate == null) {
            "Сертификат сервера не выбран"
        } else {
            val fingerprint = hex(MessageDigest.getInstance("SHA-256").digest(certificate.encoded))
            "Сертификат выбран · SHA-256\n$fingerprint"
        }
    }

    private fun LinearLayout.section(): LinearLayout {
        val section = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.VERTICAL }
        addView(section)
        return section
    }

    private fun LinearLayout.label(value: String): TextView = TextView(this@MainActivity).apply {
        text = value
        addView(this)
    }

    private enum class Screen { REGISTRATION, DEVICE }

    private data class Profile(val host: String, val port: Int, val serverName: String, val certificate: X509Certificate) {
        val key: String by lazy {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update("$host\n$port\n$serverName\n".toByteArray(Charsets.UTF_8))
            hex(digest.digest(certificate.encoded))
        }
    }

    private fun LinearLayout.field(label: String, value: String, kind: Int = InputType.TYPE_CLASS_TEXT): EditText {
        val view = EditText(this@MainActivity).apply {
            isSingleLine = true
            hint = label
            inputType = kind
            setText(value)
        }
        addView(TextView(this@MainActivity).apply {
            text = label
            view.id = View.generateViewId()
            labelFor = view.id
        })
        addView(view)
        return view
    }

    private fun LinearLayout.button(title: String, action: () -> Unit): Button =
        Button(this@MainActivity).apply {
            text = title
            setOnClickListener { action() }
            addView(this)
        }

    private companion object {
        const val SELECT_CERTIFICATE = 100
        const val MAX_CERTIFICATE = 16_384

        fun readCertificateBytes(stream: java.io.InputStream): ByteArray =
            stream.readBounded(MAX_CERTIFICATE)

        fun parseCertificate(bytes: ByteArray): X509Certificate =
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate

        fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }
}
