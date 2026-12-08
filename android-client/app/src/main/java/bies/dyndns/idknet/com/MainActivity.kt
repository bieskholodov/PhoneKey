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
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.view.View
import android.widget.FrameLayout
import android.view.Menu
import android.view.MenuItem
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
    private lateinit var deletePairingButton: Button
    private lateinit var diagnosticsButton: Button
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
        val density = resources.displayMetrics.density
        fun dp(value: Int) = (value * density).toInt()
        val bg = android.graphics.Color.rgb(5, 12, 27)
        val panel = android.graphics.Color.rgb(17, 29, 50)
        val blue = android.graphics.Color.rgb(0, 153, 255)
        val cyan = android.graphics.Color.rgb(40, 211, 255)
        val white = android.graphics.Color.rgb(239, 246, 255)
        val muted = android.graphics.Color.rgb(157, 183, 216)
        fun rounded(fill: Int, stroke: Int = android.graphics.Color.TRANSPARENT, radius: Int = 22): android.graphics.drawable.GradientDrawable =
            android.graphics.drawable.GradientDrawable().apply {
                setColor(fill)
                cornerRadius = dp(radius).toFloat()
                if (stroke != android.graphics.Color.TRANSPARENT) setStroke(dp(1), stroke)
            }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(22))
            setBackgroundColor(bg)
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(0, dp(4), 0, dp(18))
        }
        val brandMark = TextView(this).apply {
            text = "⬡"
            textSize = 39f
            gravity = android.view.Gravity.CENTER
            setTextColor(cyan)
            setShadowLayer(dp(12).toFloat(), 0f, 0f, blue)
            layoutParams = LinearLayout.LayoutParams(dp(48), dp(52))
        }
        val heading = TextView(this).apply {
            text = "PhoneKey"
            textSize = 25f
            typeface = android.graphics.Typeface.create("sans-serif-medium", android.graphics.Typeface.NORMAL)
            setTextColor(white)
            setPadding(dp(8), 0, 0, 0)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val overflow = TextView(this).apply {
            text = "⋮"
            textSize = 30f
            gravity = android.view.Gravity.CENTER
            setTextColor(white)
            background = rounded(panel, android.graphics.Color.rgb(43, 68, 105), 18)
            contentDescription = "Меню"
            isClickable = true
            isFocusable = true
            layoutParams = LinearLayout.LayoutParams(dp(44), dp(44))
            setOnClickListener { anchor ->
                val popup = android.widget.PopupMenu(this@MainActivity, anchor)
                popup.menu.add("Диагностика подключения").setOnMenuItemClickListener {
                    diagnosticsButton.performClick(); true
                }
                popup.menu.add("Выбрать компьютер").setOnMenuItemClickListener {
                    val devices = SecureStore(this@MainActivity).loadAll()
                    if (devices.isEmpty()) {
                        AlertDialog.Builder(this@MainActivity).setMessage("Нет сопряжённых компьютеров. Добавь компьютер через QR-код.").setPositiveButton("ОК", null).show()
                    } else {
                        val labels = devices.map { it.optString("deviceName", "Компьютер").ifBlank { "Компьютер" } +
                            " — " + it.optString("host", "адрес неизвестен") }.toTypedArray()
                        AlertDialog.Builder(this@MainActivity).setTitle("Активный компьютер")
                            .setItems(labels) { _, which ->
                                val selected = devices[which]
                                SecureStore(this@MainActivity).save(selected.toString())
                                status.text = "Активный компьютер: " + selected.optString("deviceName", "Компьютер") +
                                    ". Перезапускаю защищённое подключение…"
                                val stop = Intent(this@MainActivity, UnlockForegroundService::class.java).apply {
                                    action = UnlockForegroundService.ACTION_STOP
                                }
                                try { startService(stop) } catch (_: Exception) {}
                                val start = Intent(this@MainActivity, UnlockForegroundService::class.java).apply {
                                    putExtra(UnlockForegroundService.EXTRA_KEY, selected.optString("encKey"))
                                    putExtra(UnlockForegroundService.EXTRA_PASSWORD_KEY, selected.optString("passwordKey"))
                                    putExtra(UnlockForegroundService.EXTRA_DEVICE_ID, selected.optString("deviceId"))
                                    putExtra(UnlockForegroundService.EXTRA_DEVICE_NAME, selected.optString("deviceName"))
                                }
                                try {
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(start) else startService(start)
                                } catch (_: Exception) {}
                            }.show()
                    }
                    true
                }
                popup.menu.add("Настройки").setOnMenuItemClickListener {
                    AlertDialog.Builder(this@MainActivity).setTitle("Настройки PhoneKey")
                        .setMessage("Запрос разблокировки подтверждается биометрией или кодом блокировки телефона. Сопряжение хранится в защищённом хранилище Android.")
                        .setPositiveButton("ОК", null).show()
                    true
                }
                popup.menu.add("Удалить сопряжение").setOnMenuItemClickListener {
                    deletePairingButton.performClick(); true
                }
                popup.menu.add("О приложении").setOnMenuItemClickListener {
                    AlertDialog.Builder(this@MainActivity).setTitle("PhoneKey")
                        .setMessage("Защищённое подтверждение разблокировки компьютера Debian с помощью телефона.")
                        .setPositiveButton("ОК", null).show()
                    true
                }
                popup.show()
            }
        }
        header.addView(brandMark)
        header.addView(heading)
        header.addView(overflow)

        status = TextView(this).apply {
            text = "●  Подготавливаю защищённое подключение…"
            textSize = 14f
            setTextColor(muted)
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(15), dp(16), dp(15))
            background = rounded(panel, android.graphics.Color.rgb(42, 66, 103), 20)
        }
        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = android.view.Gravity.CENTER
            setPadding(dp(12), dp(22), dp(12), dp(18))
        }
        val heroIcon = TextView(this).apply {
            text = "▱"
            textSize = 78f
            gravity = android.view.Gravity.CENTER
            setTextColor(cyan)
            setShadowLayer(dp(18).toFloat(), 0f, 0f, blue)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(150))
        }
        val heroTitle = TextView(this).apply {
            text = "Ваш компьютер.\nПод вашим контролем."
            textSize = 20f
            gravity = android.view.Gravity.CENTER
            typeface = android.graphics.Typeface.create("sans-serif-medium", android.graphics.Typeface.NORMAL)
            setTextColor(white)
        }
        val heroSubtitle = TextView(this).apply {
            text = "Подтверждайте вход безопасно с телефона"
            textSize = 13f
            gravity = android.view.Gravity.CENTER
            setTextColor(muted)
            setPadding(0, dp(7), 0, 0)
        }
        hero.addView(heroIcon)
        hero.addView(heroTitle)
        hero.addView(heroSubtitle)

        preview = PreviewView(this).apply {
            layoutParams = FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
            scaleType = PreviewView.ScaleType.FILL_CENTER
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
        }
        val scannerFrame = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(190)).apply {
                bottomMargin = dp(12)
            }
            background = rounded(android.graphics.Color.rgb(8, 17, 34), cyan, 24)
            clipToOutline = true
            addView(preview)
            addView(object : View(this@MainActivity) {
                private val density = resources.displayMetrics.density
                private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = android.graphics.Color.rgb(45, 205, 255)
                    style = Paint.Style.STROKE
                    strokeWidth = 4 * density
                    strokeCap = Paint.Cap.ROUND
                }
                override fun onDraw(canvas: Canvas) {
                    super.onDraw(canvas)
                    val w = width.toFloat()
                    val h = height.toFloat()
                    val size = minOf(w * 0.62f, h * 0.72f)
                    val left = (w - size) / 2
                    val top = (h - size) / 2
                    val corner = size * 0.18f
                    val len = size * 0.22f
                    for (x in listOf(left, left + size)) {
                        for (y in listOf(top, top + size)) {
                            val sx = if (x == left) 1f else -1f
                            val sy = if (y == top) 1f else -1f
                            canvas.drawLine(x, y + sy * corner, x, y + sy * (corner + len), paint)
                            canvas.drawLine(x + sx * corner, y, x + sx * (corner + len), y, paint)
                        }
                    }
                }
            })
            addView(TextView(this@MainActivity).apply {
                text = "НАВЕДИТЕ КАМЕРУ НА QR-КОД"
                textSize = 10f
                letterSpacing = 0.08f
                gravity = android.view.Gravity.CENTER
                setTextColor(white)
                setShadowLayer(8f, 0f, 1f, android.graphics.Color.BLACK)
                setPadding(dp(12), dp(7), dp(12), dp(7))
                layoutParams = FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, android.view.Gravity.BOTTOM)
            })
        }
        codeInput = EditText(this).apply {
            hint = "Код сопряжения (если не используешь QR)"
            setSingleLine(true)
            setTextColor(white)
            setHintTextColor(muted)
            setPadding(dp(14), dp(10), dp(14), dp(10))
            background = rounded(panel, android.graphics.Color.rgb(43, 68, 105), 16)
        }
        pairButton = Button(this).apply {
            text = "Добавить компьютер"
            isEnabled = true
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
        root.addView(header)
        root.addView(status)
        approveButton = Button(this).apply {
            text = "Разблокировать компьютер"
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
        approveButton.background = rounded(blue, cyan, 26)
        approveButton.setTextColor(android.graphics.Color.WHITE)
        approveButton.textSize = 16f
        approveButton.isAllCaps = false
        approveButton.minimumHeight = dp(58)
        approveButton.setPadding(dp(12), dp(10), dp(12), dp(10))
        root.addView(approveButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(60)).apply { bottomMargin = dp(12) })
        val addComputerLabel = TextView(this).apply {
            text = "НАВЕДИТЕ КАМЕРУ НА QR-КОД"
            textSize = 11f
            letterSpacing = 0.07f
            setTextColor(muted)
            setPadding(dp(2), dp(10), 0, dp(8))
            visibility = View.GONE
        }
        val scanToggle = Button(this).apply {
            text = "＋   Добавить компьютер"
            textSize = 15f
            isAllCaps = false
            setTextColor(white)
            background = rounded(panel, android.graphics.Color.rgb(43, 68, 105), 22)
            minimumHeight = dp(54)
            setOnClickListener {
                val opening = scannerFrame.visibility != View.VISIBLE
                scannerFrame.visibility = if (opening) View.VISIBLE else View.GONE
                addComputerLabel.visibility = if (opening) View.VISIBLE else View.GONE
                codeInput.visibility = if (opening) View.VISIBLE else View.GONE
                pairButton.visibility = if (opening) View.VISIBLE else View.GONE
                text = if (opening) "Закрыть сканер" else "＋   Добавить компьютер"
                status.text = if (opening) "Наведи камеру на QR-код сопряжения Debian." else "Готов к безопасному подтверждению входа."
            }
        }
        scannerFrame.visibility = View.GONE
        codeInput.visibility = View.GONE
        pairButton.visibility = View.GONE
        root.addView(scanToggle, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(54)).apply { bottomMargin = dp(10) })
        root.addView(addComputerLabel)
        root.addView(scannerFrame)
        root.addView(codeInput)
        pairButton.background = rounded(panel, android.graphics.Color.rgb(43, 68, 105), 20)
        pairButton.setTextColor(white)
        pairButton.isAllCaps = false
        root.addView(pairButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(8) })

        // Keep the scanner controls at the top, directly under the app header.
        // The promotional hero/banner is intentionally removed to make the
        // pairing flow immediately accessible.
        root.removeView(scanToggle)
        root.removeView(addComputerLabel)
        root.removeView(scannerFrame)
        root.removeView(codeInput)
        root.removeView(pairButton)
        root.addView(scanToggle, 1)
        root.addView(addComputerLabel, 2)
        root.addView(scannerFrame, 3)
        root.addView(codeInput, 4)
        root.addView(pairButton, 5)
        deletePairingButton = Button(this).apply {
            text = "Удалить сохранённое сопряжение"
            setOnClickListener {
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Удалить сопряжение?")
                    .setMessage("Будет удалено только активное сопряжение. Остальные сохранённые компьютеры останутся в списке.")
                    .setNegativeButton("Отмена", null)
                    .setPositiveButton("Удалить") { _, _ ->
                        val stop = Intent(this@MainActivity, UnlockForegroundService::class.java).apply {
                            action = UnlockForegroundService.ACTION_STOP
                        }
                        try { startService(stop) } catch (_: Exception) {}
                        val hasOthers = SecureStore(this@MainActivity).removeActive()
                        payload = null
                        codeInput.setText("")
                        pairButton.isEnabled = true
                        scanning = true
                        status.text = if (hasOthers) "Активное сопряжение удалено. Выбери другой компьютер в меню ⋮." else "Сопряжение удалено. Добавь компьютер через QR-код."
                    }
                    .show()
            }
        }

        diagnosticsButton = Button(this).apply {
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

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menu.add(Menu.NONE, 9001, Menu.NONE, "Дополнительно")
            .setShowAsAction(MenuItem.SHOW_AS_ACTION_NEVER)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == 9001) {
            AlertDialog.Builder(this)
                .setTitle("Дополнительно")
                .setItems(arrayOf("Диагностика подключения", "Удалить сохранённое сопряжение")) { _, which ->
                    when (which) {
                        0 -> diagnosticsButton.performClick()
                        1 -> deletePairingButton.performClick()
                    }
                }
                .setNegativeButton("Закрыть", null)
                .show()
            return true
        }
        return super.onOptionsItemSelected(item)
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
                SecureStore(this).addAndActivate(JSONObject().apply {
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
                })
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
    private val prefs get() = activity.getSharedPreferences("phonekey-secure", android.content.Context.MODE_PRIVATE)
    private val alias = "phonekey-pulseunlock-storage-v1"

    private fun storageKey(): java.security.Key {
        val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(alias)) return ks.getKey(alias, null) as java.security.Key
        val generator = javax.crypto.KeyGenerator.getInstance("AES", "AndroidKeyStore")
        val spec = android.security.keystore.KeyGenParameterSpec.Builder(
            alias, android.security.keystore.KeyProperties.PURPOSE_ENCRYPT or android.security.keystore.KeyProperties.PURPOSE_DECRYPT
        ).setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true).build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun encrypt(text: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, storageKey())
        val packed = cipher.iv + cipher.doFinal(text.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(packed, Base64.NO_WRAP)
    }

    private fun decrypt(encoded: String): String {
        val packed = Base64.decode(encoded, Base64.NO_WRAP)
        require(packed.size > 12)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, storageKey(), javax.crypto.spec.GCMParameterSpec(128, packed.copyOfRange(0, 12)))
        return String(cipher.doFinal(packed.copyOfRange(12, packed.size)), Charsets.UTF_8)
    }

    fun load(): JSONObject? {
        return try {
            val encoded = prefs.getString("paired_device", null) ?: return null
            JSONObject(decrypt(encoded))
        } catch (_: Exception) { null }
    }

    /** Loads the device collection and migrates the legacy single-device record without deleting it. */
    fun loadAll(): MutableList<JSONObject> {
        try {
            val encoded = prefs.getString("paired_devices", null)
            if (encoded != null) {
                val array = org.json.JSONArray(decrypt(encoded))
                return MutableList(array.length()) { array.getJSONObject(it) }
            }
        } catch (_: Exception) {}
        val legacy = load() ?: return mutableListOf()
        return mutableListOf(legacy)
    }

    private fun saveAll(devices: List<JSONObject>) {
        prefs.edit().putString("paired_devices", encrypt(org.json.JSONArray(devices).toString())).apply()
    }

    @Synchronized fun addAndActivate(device: JSONObject) {
        val devices = loadAll()
        val id = device.optString("deviceId")
        val index = devices.indexOfFirst { it.optString("deviceId") == id && id.isNotBlank() }
        if (index >= 0) devices[index] = device else devices.add(device)
        saveAll(devices)
        save(device.toString())
    }

    @Synchronized fun removeActive(): Boolean {
        val active = load() ?: return false
        val id = active.optString("deviceId")
        val devices = loadAll().filterNot { it.optString("deviceId") == id }.toMutableList()
        saveAll(devices)
        prefs.edit().remove("paired_device").apply()
        if (devices.isNotEmpty()) save(devices.first().toString())
        return devices.isNotEmpty()
    }

    fun clear() {
        prefs.edit().remove("paired_device").remove("paired_devices").apply()
        try {
            val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        } catch (_: Exception) {}
    }

    fun save(plain: String) {
        prefs.edit().putString("paired_device", encrypt(plain)).apply()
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
