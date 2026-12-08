package bies.dyndns.idknet.com

import android.Manifest
import android.app.AlertDialog
import android.content.Intent
import android.content.ClipData
import android.content.ClipboardManager
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.util.Base64
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.common.InputImage
import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

class MainActivity : AppCompatActivity() {
    private lateinit var status: TextView
    private lateinit var preview: PreviewView
    private lateinit var codeInput: EditText
    private lateinit var pairButton: Button
    private lateinit var approveButton: Button
    private var pendingApprovalId: String? = null
    private var pendingDeviceName: String = ""
    private var payload: PairingPayload? = null
    private var scanning = true
    private val cameraExecutor = Executors.newSingleThreadExecutor()
    private val worker = Executors.newSingleThreadExecutor()
    private val scanner by lazy { BarcodeScanning.getClient() }

    private val cameraPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) startCamera() else status.text = "Для сканирования QR разреши доступ к камере. Можно ввести код вручную."
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "PhoneKey"
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(20, 16, 20, 16)
            setBackgroundColor(android.graphics.Color.rgb(16, 19, 27))
        }
        val heading = TextView(this).apply {
            text = "PhoneKey"
            textSize = 28f
            setTextColor(android.graphics.Color.WHITE)
        }
        status = TextView(this).apply {
            text = "Сканируй QR-код, показанный PulseUnlock на Debian. Для локального сопряжения оба устройства должны быть в одной сети Wi-Fi."
            textSize = 15f
            setTextColor(android.graphics.Color.LTGRAY)
            setPadding(0, 10, 0, 12)
        }
        preview = PreviewView(this).apply {
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, (240 * resources.displayMetrics.density).toInt())
        }
        codeInput = EditText(this).apply {
            hint = "Или вставь код сопряжения"
            setSingleLine(true)
            setTextColor(android.graphics.Color.WHITE)
            setHintTextColor(android.graphics.Color.GRAY)
        }
        pairButton = Button(this).apply {
            text = "Сопрячь с Debian"
            isEnabled = false
            setOnClickListener {
                val p = payload ?: parsePayload(codeInput.text.toString())
                if (p == null) {
                    status.text = "Код не распознан. Вставь код сопряжения или отсканируй QR."
                } else {
                    payload = p
                    pair(p)
                }
            }
        }
        val decodeButton = Button(this).apply {
            text = "Проверить введённый код"
            setOnClickListener {
                val p = parsePayload(codeInput.text.toString())
                if (p == null) status.text = "Неверный QR или код сопряжения."
                else {
                    payload = p
                    pairButton.isEnabled = true
                    status.text = "Код распознан: метод ${p.method}. Нажми «Сопрячь с Debian»."
                }
            }
        }
        root.addView(heading)
        root.addView(status)
        approveButton = Button(this).apply {
            text = "Запросить / подтвердить разблокировку"
            visibility = android.view.View.VISIBLE
            setOnClickListener {
                val requestId = pendingApprovalId
                if (requestId != null) {
                    authenticateApproval(requestId, pendingDeviceName)
                } else {
                    val saved = SecureStore(this@MainActivity).load()
                    if (saved == null) {
                        status.text = "Нет сохранённого сопряжения. Сначала сопряги PhoneKey с Debian."
                    } else {
                        val host = saved.optString("host")
                        val port = saved.optInt("unlockServerPort", 0)
                        if (host.isBlank() || port !in 1..65535) {
                            status.text = "В сохранённом сопряжении нет адреса или TCP-порта PulseUnlock."
                        } else {
                            status.text = "Порты: телефон UDP 39772; Debian TCP " + port + ". Отправляю запрос к " + host + ":" + port
                            val manual = Intent(this@MainActivity, UnlockForegroundService::class.java)
                            manual.action = UnlockForegroundService.ACTION_MANUAL_UNLOCK
                            manual.putExtra(UnlockForegroundService.EXTRA_MANUAL_HOST, host)
                            manual.putExtra(UnlockForegroundService.EXTRA_MANUAL_PORT, port)
                            try {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(manual) else startService(manual)
                            } catch (e: Exception) {
                                status.text = "Не удалось отправить запрос: " + (e.message ?: "ошибка")
                            }
                        }
                    }
                }
            }
        }
        root.addView(approveButton)
        root.addView(preview)
        root.addView(codeInput)
        root.addView(decodeButton)
        root.addView(pairButton)
        val restartButton = Button(this).apply {
            text = "Перезапустить подключение"
            setOnClickListener {
                val saved = SecureStore(this@MainActivity).load()
                if (saved == null) {
                    status.text = "Сопряжение не сохранено. Сначала отсканируй новый QR-код."
                } else {
                    val stop = Intent(this@MainActivity, UnlockForegroundService::class.java).apply {
                        action = UnlockForegroundService.ACTION_STOP
                    }
                    startService(stop)
                    status.text = "Перезапускаю службу PhoneKey…"
                    window.decorView.postDelayed({
                        if (!isFinishing) activateUnlockServer(saved)
                    }, 700)
                }
            }
        }
        root.addView(restartButton)
        val deleteButton = Button(this).apply {
            text = "Удалить сохранённое сопряжение"
            setOnClickListener {
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Удалить сопряжение?")
                    .setMessage("PhoneKey удалит сохранённые ключи с этого телефона и остановит фоновое подключение. Чтобы полностью очистить старую пару, также удали телефон в списке устройств PulseUnlock на Debian.")
                    .setNegativeButton("Отмена", null)
                    .setPositiveButton("Удалить") { _, _ ->
                        val stop = Intent(this@MainActivity, UnlockForegroundService::class.java).apply {
                            action = UnlockForegroundService.ACTION_STOP
                        }
                        try { startService(stop) } catch (_: Exception) {}
                        SecureStore(this@MainActivity).clear()
                        payload = null
                        codeInput.setText("")
                        pairButton.isEnabled = false
                        scanning = true
                        status.text = "Сопряжение удалено с телефона. Удали старое устройство в PulseUnlock на Debian и создай новое сопряжение."
                    }
                    .show()
            }
        }
        root.addView(deleteButton)

        val diagnosticsButton = Button(this).apply {
            text = "Диагностика подключения"
            setOnClickListener {
                val report = PhoneKeyDiagnostics.read(this@MainActivity).ifBlank { "Записей пока нет. Запусти службу или попробуй подключиться." }
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Диагностика PhoneKey")
                    .setMessage(report)
                    .setPositiveButton("Копировать") { _, _ ->
                        val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                        clipboard.setPrimaryClip(ClipData.newPlainText("PhoneKey diagnostics", report))
                        status.text = "Диагностика скопирована. Можно вставить её в чат."
                    }
                    .setNeutralButton("Очистить") { _, _ ->
                        getSharedPreferences("phonekey-diagnostics", MODE_PRIVATE).edit().clear().apply()
                        status.text = "Журнал диагностики очищен."
                    }
                    .setNegativeButton("Закрыть", null)
                    .show()
            }
        }
        root.addView(diagnosticsButton)
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            addView(root, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        setContentView(scroll)

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 402)
        }

        // Restore the encrypted pairing after an app/process restart.
        SecureStore(this).load()?.let { saved ->
            if (saved.optString("passwordKey").isNotBlank() && saved.optString("deviceId").isNotBlank()) {
                activateUnlockServer(saved)
            }
        }
        handleApprovalIntent(intent)

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            startCamera()
        } else cameraPermission.launch(Manifest.permission.CAMERA)
    }

    private fun activateUnlockServer(response: JSONObject) {
        val key = response.optString("passwordKey")
        val encryptionKey = response.optString("encKey").ifBlank { SecureStore(this).load()?.optString("encKey").orEmpty() }
        val deviceId = response.optString("deviceId")
        if (key.isBlank() || encryptionKey.isBlank() || deviceId.isBlank()) {
            status.text = "Нет сохранённых данных сопряжения."
            return
        }
        val serviceIntent = Intent(this, UnlockForegroundService::class.java).apply {
            putExtra(UnlockForegroundService.EXTRA_KEY, encryptionKey)
            putExtra(UnlockForegroundService.EXTRA_PASSWORD_KEY, key)
            putExtra(UnlockForegroundService.EXTRA_DEVICE_ID, deviceId)
            putExtra(UnlockForegroundService.EXTRA_DEVICE_NAME, response.optString("deviceName"))
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(serviceIntent)
            else startService(serviceIntent)
            status.text = "Сопряжение сохранено. Служба PhoneKey активна в фоне; запрос подтверждается через уведомление."
        } catch (e: Exception) {
            status.text = "Не удалось запустить фоновую службу: " + (e.message ?: "ошибка")
        }
    }

    override fun onResume() {
        super.onResume()
        isVisible = true
    }

    override fun onPause() {
        isVisible = false
        super.onPause()
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleApprovalIntent(intent)
    }

    private fun handleApprovalIntent(intent: android.content.Intent?) {
        if (intent?.action != UnlockForegroundService.ACTION_APPROVE) return
        val requestId = intent.getStringExtra(UnlockForegroundService.EXTRA_REQUEST_ID) ?: return
        pendingApprovalId = requestId
        pendingDeviceName = intent.getStringExtra(UnlockForegroundService.EXTRA_DEVICE_NAME).orEmpty()
        approveButton.visibility = android.view.View.VISIBLE
        approveButton.isEnabled = true
        approveButton.text = "Подтвердить разблокировку"
        status.text = "Запрос от ${pendingDeviceName.ifBlank { "сопряжённого компьютера" }}. Подтверди личность, чтобы разблокировать."
        PhoneKeyDiagnostics.log(this, "Approval notification opened; launching biometric confirmation")
        // Tapping the notification is an explicit user action. Open the system
        // biometric/device-credential prompt directly instead of requiring a
        // second tap on the in-app button.
        approveButton.post {
            if (!isFinishing && pendingApprovalId == requestId) {
                authenticateApproval(requestId, pendingDeviceName)
            }
        }
    }

    private fun authenticateApproval(requestId: String, deviceName: String) {
        approveButton.isEnabled = false
        approveButton.text = "Ожидание подтверждения…"
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        if (BiometricManager.from(this).canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
            sendApprovalResult(requestId, false)
            pendingApprovalId = null
            approveButton.visibility = android.view.View.GONE
            approveButton.isEnabled = true
            status.text = "На телефоне не настроена биометрия или блокировка экрана."
            return
        }
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                sendApprovalResult(requestId, true)
                pendingApprovalId = null
                approveButton.visibility = android.view.View.GONE
                status.text = "Запрос PhoneKey подтверждён."
            }
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                sendApprovalResult(requestId, false)
                pendingApprovalId = null
                approveButton.visibility = android.view.View.GONE
                approveButton.isEnabled = true
                status.text = "Запрос PhoneKey отклонён или отменён."
            }
        })
        prompt.authenticate(BiometricPrompt.PromptInfo.Builder()
            .setTitle("Разблокировка PhoneKey")
            .setSubtitle("Подтверди запрос от " + deviceName.ifBlank { "сопряжённого компьютера" })
            .setAllowedAuthenticators(authenticators).build())
    }

    private fun sendApprovalResult(requestId: String, accepted: Boolean) {
        val result = Intent(this, UnlockForegroundService::class.java).apply {
            action = UnlockForegroundService.ACTION_RESULT
            putExtra(UnlockForegroundService.EXTRA_REQUEST_ID, requestId)
            putExtra(UnlockForegroundService.EXTRA_ACCEPTED, accepted)
        }
        startService(result)
    }

    private fun startCamera() {
        val providerFuture = ProcessCameraProvider.getInstance(this)
        providerFuture.addListener({
            val provider = providerFuture.get()
            val previewUseCase = Preview.Builder().build().also { it.setSurfaceProvider(preview.surfaceProvider) }
            val analysis = ImageAnalysis.Builder()
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
            analysis.setAnalyzer(cameraExecutor) { image ->
                if (!scanning) { image.close(); return@setAnalyzer }
                scanFrame(image)
            }
            try {
                provider.unbindAll()
                provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, previewUseCase, analysis)
            } catch (e: Exception) {
                runOnUiThread { status.text = "Не удалось запустить камеру: ${e.message}" }
            }
        }, ContextCompat.getMainExecutor(this))
    }

    private fun scanFrame(proxy: ImageProxy) {
        val media = proxy.image
        if (media == null) { proxy.close(); return }
        val input = InputImage.fromMediaImage(media, proxy.imageInfo.rotationDegrees)
        scanner.process(input)
            .addOnSuccessListener { codes ->
                val raw = codes.firstOrNull()?.rawValue ?: return@addOnSuccessListener
                val parsed = parsePayload(raw) ?: return@addOnSuccessListener
                scanning = false
                payload = parsed
                runOnUiThread {
                    codeInput.setText(raw)
                    pairButton.isEnabled = true
                    status.text = "QR распознан: метод ${parsed.method}. Проверь, что это твой компьютер, затем нажми сопряжение."
                }
            }
            .addOnCompleteListener { proxy.close() }
    }

    private fun parsePayload(input: String): PairingPayload? {
        val cleaned = input.trim().replace("-", "").replace(" ", "")
        val jsonText = if (cleaned.startsWith("{")) cleaned else try { Base32.decode(cleaned).toString(Charsets.UTF_8) } catch (_: Exception) { return null }
        return try {
            val j = JSONObject(jsonText)
            val key = j.optString("encKey")
            val method = j.optString("method").uppercase()
            if (key.length < 32 || method !in setOf("TCP", "UDP", "MANUAL_UDP", "BLUETOOTH", "CLOUD")) return null
            PairingPayload(
                serverId = j.optString("serverId"),
                ip = j.optString("ip"),
                port = j.optInt("port", 0),
                method = method,
                encKey = key
            ).takeIf { it.serverId.isNotBlank() || it.ip.isNotBlank() }
        } catch (_: Exception) { null }
    }

    private fun pair(p: PairingPayload) {
        pairButton.isEnabled = false
        status.text = "Поиск компьютера и защищённое сопряжение…"
        worker.execute {
            try {
                val endpoint = if (p.ip.isNotBlank()) Endpoint(p.ip, p.port) else discover(p)
                val response = performPairing(endpoint, p)
                SecureStore(this).save(JSONObject().apply {
                    put("deviceId", response.optString("deviceId"))
                    put("deviceName", response.optString("deviceName"))
                    put("deviceOS", response.optString("deviceOS"))
                    put("pairingMethod", response.optString("pairingMethod"))
                    put("unlockServerPort", response.optInt("unlockServerPort"))
                    put("userName", response.optString("userName"))
                    put("passwordKey", response.optString("passwordKey"))
                    put("encKey", p.encKey)
                    put("host", endpoint.host)
                    put("pairedAt", System.currentTimeMillis())
                }.toString())
                runOnUiThread {
                    activateUnlockServer(response)
                    pairButton.isEnabled = true
                }
            } catch (e: Exception) {
                runOnUiThread {
                    status.text = "Сопряжение не удалось: ${e.message ?: "ошибка протокола"}. Проверь Wi-Fi и что окно сопряжения открыто в PulseUnlock."
                    pairButton.isEnabled = true
                    scanning = true
                }
            }
        }
    }

    private fun discover(p: PairingPayload): Endpoint {
        if (p.method == "CLOUD" || p.method == "BLUETOOTH") {
            throw IllegalStateException("Для CLOUD/Bluetooth требуется отдельный транспорт; сейчас поддерживается локальное Wi-Fi сопряжение.")
        }
        val socket = DatagramSocket(null)
        socket.reuseAddress = true
        socket.broadcast = true
        socket.bind(InetSocketAddress(p.port))
        socket.soTimeout = 15_000
        try {
            val buffer = ByteArray(4096)
            val deadline = System.currentTimeMillis() + 15_000
            while (System.currentTimeMillis() < deadline) {
                val packet = DatagramPacket(buffer, buffer.size)
                socket.receive(packet)
                val plain = try { Crypto.decryptPacket(packet.data.copyOf(packet.length), p.encKey) } catch (_: Exception) { continue }
                val beacon = try { JSONObject(String(plain, Charsets.UTF_8)) } catch (_: Exception) { continue }
                if (beacon.optString("serverId") == p.serverId && beacon.optString("ip").isNotBlank()) {
                    return Endpoint(beacon.getString("ip"), beacon.getInt("port"))
                }
            }
        } finally { socket.close() }
        throw IllegalStateException("Компьютер не найден в локальной сети (тайм-аут 15 секунд).")
    }

    private fun performPairing(endpoint: Endpoint, p: PairingPayload): JSONObject {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(endpoint.host, endpoint.port), 8_000)
            socket.soTimeout = 8_000
            val localIp = socket.localAddress.hostAddress ?: ""
            val init = JSONObject().apply {
                put("protoVersion", "4.0.0")
                put("deviceUUID", UUID.randomUUID().toString())
                put("deviceName", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
                put("ipAddress", localIp)
                put("tcpPort", 39771)
                put("udpPort", 39772)
                put("udpManualPort", 39773)
                put("cloudToken", "")
            }.toString().toByteArray(Charsets.UTF_8)
            val encrypted = Crypto.encryptPacket(init, p.encKey)
            val out = DataOutputStream(socket.getOutputStream())
            out.writeLong(PACKET_HEADER)
            out.writeShort(PACKET_PAIR_INIT)
            out.writeShort(encrypted.size)
            out.write(encrypted)
            out.flush()

            val input = DataInputStream(socket.getInputStream())
            val header = input.readLong()
            if (header != PACKET_HEADER) throw IllegalStateException("Неверный заголовок пакета")
            val packetId = input.readUnsignedShort()
            val size = input.readUnsignedShort()
            if (size !in 1..4096) throw IllegalStateException("Некорректный размер ответа")
            val body = ByteArray(size)
            input.readFully(body)
            if (packetId != PACKET_PAIR_RESPONSE) throw IllegalStateException("Неожиданный пакет: $packetId")
            val decoded = JSONObject(String(Crypto.decryptPacket(body, p.encKey), Charsets.UTF_8))
            if (decoded.optString("errMsg").isNotBlank()) throw IllegalStateException(decoded.getString("errMsg"))
            val data = decoded.optJSONObject("data") ?: throw IllegalStateException("Ответ не содержит данные")
            if (data.optString("passwordKey").isBlank() || data.optString("deviceId").isBlank()) {
                throw IllegalStateException("В ответе отсутствуют обязательные ключи")
            }
            return data
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        cameraExecutor.shutdown()
        worker.shutdown()
        scanner.close()
    }

    data class PairingPayload(val serverId: String, val ip: String, val port: Int, val method: String, val encKey: String)
    data class Endpoint(val host: String, val port: Int)

    companion object {
        @Volatile var isVisible: Boolean = false
        private val PACKET_HEADER = java.lang.Long.parseUnsignedLong("DB065AC7AFDFA4CC", 16)
        private const val PACKET_PAIR_INIT = 0x50
        private const val PACKET_PAIR_RESPONSE = 0x51
    }
}

internal object Crypto {
    private const val IV_SIZE = 16
    private const val SALT_SIZE = 16
    private const val TAG_SIZE = 16
    private const val TIMEOUT_MS = 30_000L

    private fun derive(password: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, 65535, 256)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }

    private fun encrypt(data: ByteArray, password: String): ByteArray {
        val iv = ByteArray(IV_SIZE).also { SecureRandom().nextBytes(it) }
        val salt = ByteArray(SALT_SIZE).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(derive(password, salt), "AES"), GCMParameterSpec(128, iv))
        return iv + salt + cipher.doFinal(data)
    }

    private fun decrypt(data: ByteArray, password: String): ByteArray {
        require(data.size >= IV_SIZE + SALT_SIZE + TAG_SIZE) { "Зашифрованный пакет слишком короткий" }
        val iv = data.copyOfRange(0, IV_SIZE)
        val salt = data.copyOfRange(IV_SIZE, IV_SIZE + SALT_SIZE)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(derive(password, salt), "AES"), GCMParameterSpec(128, iv))
        return cipher.doFinal(data, IV_SIZE + SALT_SIZE, data.size - IV_SIZE - SALT_SIZE)
    }

    fun encryptPacket(data: ByteArray, password: String): ByteArray {
        require(data.size <= 2048)
        val timestamp = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(System.currentTimeMillis()).array()
        return encrypt(timestamp + data, password)
    }

    fun decryptPacket(data: ByteArray, password: String): ByteArray {
        val decoded = decrypt(data, password)
        require(decoded.size > 8)
        val time = ByteBuffer.wrap(decoded, 0, 8).order(ByteOrder.BIG_ENDIAN).long
        require(kotlin.math.abs(System.currentTimeMillis() - time) <= TIMEOUT_MS) { "Время устройства не совпадает" }
        return decoded.copyOfRange(8, decoded.size)
    }
}

internal class SecureStore(private val activity: android.content.Context) {
    fun load(): JSONObject? {
        return try {
            val encoded = activity.getSharedPreferences("phonekey-secure", android.content.Context.MODE_PRIVATE)
                .getString("paired_device", null) ?: return null
            val packed = Base64.decode(encoded, Base64.NO_WRAP)
            require(packed.size > 12)
            val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val key = ks.getKey("phonekey-pulseunlock-storage-v1", null) as? java.security.Key ?: return null
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, javax.crypto.spec.GCMParameterSpec(128, packed.copyOfRange(0, 12)))
            JSONObject(String(cipher.doFinal(packed.copyOfRange(12, packed.size)), Charsets.UTF_8))
        } catch (_: Exception) { null }
    }

    fun clear() {
        activity.getSharedPreferences("phonekey-secure", android.content.Context.MODE_PRIVATE)
            .edit().remove("paired_device").apply()
        try {
            val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias("phonekey-pulseunlock-storage-v1")) {
                ks.deleteEntry("phonekey-pulseunlock-storage-v1")
            }
        } catch (_: Exception) {}
    }

    fun save(plain: String) {
        val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val alias = "phonekey-pulseunlock-storage-v1"
        val key = if (ks.containsAlias(alias)) ks.getKey(alias, null) as java.security.Key else {
            val generator = javax.crypto.KeyGenerator.getInstance("AES", "AndroidKeyStore")
            val spec = android.security.keystore.KeyGenParameterSpec.Builder(
                alias,
                android.security.keystore.KeyProperties.PURPOSE_ENCRYPT or android.security.keystore.KeyProperties.PURPOSE_DECRYPT
            ).setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
            generator.init(spec)
            generator.generateKey()
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val encrypted = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val packed = cipher.iv + encrypted
        activity.getSharedPreferences("phonekey-secure", android.content.Context.MODE_PRIVATE).edit()
            .putString("paired_device", Base64.encodeToString(packed, Base64.NO_WRAP))
            .apply()
    }
}

private object Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    fun decode(value: String): ByteArray {
        val input = value.uppercase().trimEnd('=')
        val output = java.io.ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        for (ch in input) {
            val v = ALPHABET.indexOf(ch)
            require(v >= 0) { "Недопустимый символ Base32" }
            buffer = (buffer shl 5) or v
            bits += 5
            if (bits >= 8) {
                bits -= 8
                output.write((buffer shr bits) and 0xff)
            }
        }
        return output.toByteArray()
    }
}
