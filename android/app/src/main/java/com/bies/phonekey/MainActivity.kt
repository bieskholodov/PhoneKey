package com.bies.phonekey

import androidx.fragment.app.FragmentActivity
import android.content.Intent
import com.google.zxing.integration.android.IntentIntegrator
import com.google.zxing.integration.android.IntentResult
import android.os.Bundle
import android.graphics.Bitmap
import android.view.View
import android.widget.ImageView
import java.util.UUID
import org.json.JSONObject
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import java.security.Signature

class MainActivity : FragmentActivity() {
    private lateinit var details: TextView
    private lateinit var pairingQr: ImageView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(28, 36, 28, 28)
        }
        root.addView(TextView(this).apply { text = "PhoneKey"; textSize = 28f })
        root.addView(TextView(this).apply {
            text = "Закрытый ключ хранится в Android Keystore и требует подтверждения владельца при каждой подписи."
            textSize = 16f
            setPadding(0, 16, 0, 20)
        })
        root.addView(Button(this).apply {
            text = "Показать QR для привязки к Debian"
            setOnClickListener { showPairingQr() }
        })
        pairingQr = ImageView(this).apply {
            contentDescription = "QR-код открытого ключа PhoneKey"
            adjustViewBounds = true
            visibility = View.GONE
            setPadding(8, 8, 8, 8)
        }
        root.addView(pairingQr, LinearLayout.LayoutParams(-1, 420))
        root.addView(Button(this).apply {
            text = "Сканировать QR-код"
            setOnClickListener { startQrScan() }
        })
        root.addView(Button(this).apply {
            text = "Проверить ключ"
            setOnClickListener { showIdentity() }
        })
        root.addView(Button(this).apply {
            text = "Проверить защиту подписи"
            setOnClickListener { authenticateAndSignLocalTest() }
        })
        details = TextView(this).apply {
            textSize = 13f
            setTextIsSelectable(true)
            setPadding(0, 18, 0, 18)
        }
        root.addView(ScrollView(this).apply { addView(details) },
            LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
        showIdentity()
    }

    private fun showPairingQr() {
        try {
            val prefs = getSharedPreferences("phonekey", MODE_PRIVATE)
            val deviceId = prefs.getString("device_id", null) ?: UUID.randomUUID().toString().also {
                prefs.edit().putString("device_id", it).apply()
            }
            val payload = JSONObject().apply {
                put("type", "phonekey-enroll-v1")
                put("device_id", deviceId)
                put("algorithm", "ECDSA-P256-SHA256")
                put("public_key_der_base64", PhoneKeyIdentity.publicKeyBase64())
                put("fingerprint_sha256", PhoneKeyIdentity.fingerprint())
            }.toString()
            val matrix = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, 720, 720)
            val bitmap = Bitmap.createBitmap(720, 720, Bitmap.Config.ARGB_8888)
            for (y in 0 until 720) for (x in 0 until 720) {
                bitmap.setPixel(x, y, if (matrix[x, y]) android.graphics.Color.BLACK else android.graphics.Color.WHITE)
            }
            pairingQr.setImageBitmap(bitmap)
            pairingQr.visibility = View.VISIBLE
            details.text = "QR-код для регистрации устройства на Debian.\n" +
                "ID устройства: " + deviceId + "\n" +
                "Отпечаток ключа: " + PhoneKeyIdentity.fingerprint() + "\n\n" +
                "Покажите QR локальной команде PhoneKey на Debian и проверьте отпечаток. " +
                "Сам по себе QR не выполняет вход и не раскрывает закрытый ключ."
        } catch (e: Exception) {
            details.text = "Не удалось создать QR: " + e.javaClass.simpleName + ": " + e.message
        }
    }

    private fun startQrScan() {
        IntentIntegrator(this)
            .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
            .setPrompt("Наведите камеру на QR-код PhoneKey")
            .setBeepEnabled(false)
            .setOrientationLocked(false)
            .initiateScan()
    }

    @Deprecated("Deprecated by Android; retained for ZXing IntentIntegrator compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val result: IntentResult? = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
        if (result != null) {
            if (result.contents == null) {
                details.text = "Сканирование QR-кода отменено."
            } else {
                details.text = "QR-код прочитан. Содержимое:\n\n" + result.contents +
                    "\n\nПока это только чтение QR: сопряжение с Debian ещё не реализовано."
            }
        }
    }

    private fun showIdentity() {
        try {
            details.text = "Статус: ключ в Android Keystore готов\n" +
                "Алгоритм: ECDSA P-256 / SHA-256\n" +
                "Отпечаток SHA-256:\n" + PhoneKeyIdentity.fingerprint() + "\n\n" +
                "Открытый ключ (Base64, DER):\n" + PhoneKeyIdentity.publicKeyBase64() +
                "\n\nВход в Debian ещё не включён."
        } catch (e: Exception) {
            details.text = "Ошибка ключа: " + e.javaClass.simpleName + ": " + e.message
        }
    }

    private fun authenticateAndSignLocalTest() {
        val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        val availability = BiometricManager.from(this).canAuthenticate(allowed)
        if (availability != BiometricManager.BIOMETRIC_SUCCESS) {
            details.text = "Подтверждение владельца недоступно. Настройте отпечаток/системный PIN в Android. Код: " + availability
            return
        }
        try {
            val testMessage = "PhoneKey local key-protection test v1".toByteArray(Charsets.UTF_8)
            val signer = PhoneKeyIdentity.prepareSignature(testMessage)
            val executor = ContextCompat.getMainExecutor(this)
            val prompt = BiometricPrompt(this, executor, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    try {
                        val authenticatedSigner: Signature? = result.cryptoObject?.signature
                        if (authenticatedSigner == null) {
                            details.text = "Ошибка: Android не вернул подтверждённый объект подписи."
                            return
                        }
                        val signature = PhoneKeyIdentity.finishSignature(authenticatedSigner)
                        details.text = "Успех: Android подтвердил владельца, подпись создана.\n" +
                            "Локальная проверка завершена; это не вход в Debian.\n\nПодпись (Base64):\n" + signature
                    } catch (e: Exception) {
                        details.text = "Подпись не создана: " + e.javaClass.simpleName + ": " + e.message
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    details.text = "Подтверждение отменено/не удалось: " + errString
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    details.text = "Владелец не подтверждён. Повторите попытку."
                }
            })
            prompt.authenticate(
                BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Подтвердите действие PhoneKey")
                    .setSubtitle("Разрешить подпись тестового сообщения")
                    .setAllowedAuthenticators(allowed)
                    .build(),
                BiometricPrompt.CryptoObject(signer)
            )
        } catch (e: Exception) {
            details.text = "Не удалось подготовить подпись: " + e.javaClass.simpleName + ": " + e.message
        }
    }
}
