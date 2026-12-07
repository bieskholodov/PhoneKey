package com.bies.phonekey

import androidx.fragment.app.FragmentActivity
import android.content.Intent
import android.app.AlertDialog
import android.widget.Toast
import java.net.URL
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import java.util.concurrent.Executors
import java.security.MessageDigest
import android.util.Base64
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
import android.widget.EditText
import android.text.InputType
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
    private lateinit var keyringPasswordInput: EditText
    private lateinit var vaultStatus: TextView
    private val networkExecutor = Executors.newSingleThreadExecutor()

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
        keyringPasswordInput = EditText(this).apply {
            hint = "Пароль Login Keyring (только для первичного сохранения)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setSingleLine(true)
        }
        root.addView(keyringPasswordInput)
        root.addView(Button(this).apply {
            text = "Сохранить пароль Login Keyring защищённо"
            setOnClickListener { saveKeyringPassword() }
        })
        vaultStatus = TextView(this).apply {
            text = if (KeyringVault.hasSecret(this@MainActivity)) "Пароль keyring сохранён в Android Keystore" else "Пароль keyring ещё не сохранён"
            textSize = 13f
        }
        root.addView(vaultStatus)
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
            .setPrompt("Наведите камеру на QR-код PhoneKey. Автоповорот включён.")
            .setBeepEnabled(false)
            // Let the scanner follow the device's sensor orientation instead of locking portrait.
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
                handleDesktopPairingQr(result.contents)
            }
        }
    }

    private fun handleDesktopPairingQr(contents: String) {
        try {
            val qr = JSONObject(contents)
            if (qr.optString("type") == "phonekey-auth-v1") {
                handleAuthTestQr(qr)
                return
            }
            if (qr.optString("type") != "phonekey-pair-v1") {
                details.text = "Этот QR не является запросом подключения PhoneKey от Debian."
                return
            }
            val host = qr.getString("host")
            val port = qr.getInt("port")
            val token = qr.getString("token")
            val linuxUser = qr.getString("linux_user")
            val certBytes = Base64.decode(qr.getString("server_certificate_der_base64"), Base64.DEFAULT)
            val certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(certBytes.inputStream()) as X509Certificate
            val fingerprintBytes = MessageDigest.getInstance("SHA-256").digest(certBytes)
            val fingerprintHex = fingerprintBytes.joinToString("") { "%02X".format(it) }
            val digest = fingerprintBytes.joinToString(":") { "%02X".format(it) }
            val expectedFingerprint = qr.getString("server_certificate_sha256")
                .replace(":", "").replace(" ", "").uppercase()
            if (fingerprintHex != expectedFingerprint) {
                details.text = "Отклонено: отпечаток TLS-сертификата не совпадает."
                return
            }
            if (port !in 1024..65535 || host.isBlank() || token.length < 32) {
                details.text = "Отклонено: некорректный запрос подключения."
                return
            }
            AlertDialog.Builder(this)
                .setTitle("Подключить PhoneKey?")
                .setMessage("Компьютер пользователя: $linuxUser\nАдрес: $host:$port\n\nSHA-256 сертификата:\n$digest\n\nПродолжайте только если этот QR показан вашей программой PhoneKey на Debian.")
                .setNegativeButton("Отмена") { _, _ -> details.text = "Подключение отменено." }
                .setPositiveButton("Подключить") { _, _ ->
                    details.text = "Подключение к Debian…"
                    networkExecutor.execute {
                        val resultText = try {
                            postEnrollment(host, port, token, certificate)
                            "Устройство зарегистрировано на Debian для пользователя $linuxUser.\nОтпечаток TLS:\n$digest"
                        } catch (e: Exception) {
                            "Не удалось подключиться: ${e.javaClass.simpleName}: ${e.message}"
                        }
                        runOnUiThread { details.text = resultText }
                    }
                }
                .show()
        } catch (e: Exception) {
            details.text = "Некорректный QR подключения: ${e.javaClass.simpleName}: ${e.message}"
        }
    }


    private fun handleAuthTestQr(qr: JSONObject) {
        try {
            val purpose = qr.optString("purpose", "signature-test")
            if (purpose !in setOf("signature-test", "keyring-unlock")) {
                details.text = "Отклонено: неизвестная операция PhoneKey."
                return
            }
            val host = qr.getString("host")
            val port = qr.getInt("port")
            val token = qr.getString("token")
            val linuxUser = qr.getString("linux_user")
            val deviceId = qr.getString("device_id")
            val challengeId = qr.getString("challenge_id")
            val nonce = qr.getString("nonce")
            val issuedAt = qr.getLong("issued_at")
            val expiresAt = qr.getLong("expires_at")
            val now = System.currentTimeMillis() / 1000
            val localDeviceId = getSharedPreferences("phonekey", MODE_PRIVATE).getString("device_id", null)
            if (localDeviceId.isNullOrBlank() || localDeviceId != deviceId) {
                details.text = "Отклонено: запрос предназначен для другого устройства. Проверьте регистрацию телефона на этом Debian."
                return
            }
            if (port !in 1024..65535 || host.isBlank() || token.length < 32 ||
                challengeId.isBlank() || nonce.length < 32 || issuedAt > now + 5 ||
                expiresAt <= now || expiresAt - issuedAt !in 1..60) {
                details.text = "Отклонено: запрос подписи некорректен или просрочен."
                return
            }
            val certBytes = Base64.decode(qr.getString("server_certificate_der_base64"), Base64.DEFAULT)
            val certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(certBytes.inputStream()) as X509Certificate
            val fingerprintBytes = MessageDigest.getInstance("SHA-256").digest(certBytes)
            val fingerprintHex = fingerprintBytes.joinToString("") { "%02X".format(it) }
            val expectedFingerprint = qr.getString("server_certificate_sha256")
                .replace(":", "").replace(" ", "").uppercase()
            if (fingerprintHex != expectedFingerprint) {
                details.text = "Отклонено: отпечаток TLS-сертификата не совпадает."
                return
            }
            AlertDialog.Builder(this)
                .setTitle(if (purpose == "keyring-unlock") "Разблокировать GNOME Keyring?" else "Подтвердить PhoneKey?")
                .setMessage("Компьютер: " + linuxUser + "\nУстройство: " + deviceId + "\nЗапрос действует до " + expiresAt + ".\nSHA-256 TLS:\n" +
                    fingerprintBytes.joinToString(":") { "%02X".format(it) } +
                    "\n\nПодтверждайте только если запрос создан вами в PhoneKey на Debian.")
                .setNegativeButton("Отмена") { _, _ -> details.text = "Подтверждение отменено." }
                .setPositiveButton("Продолжить") { _, _ ->
                    val message = listOf("phonekey-auth-v1", challengeId, linuxUser, deviceId,
                        nonce, issuedAt.toString(), expiresAt.toString()).joinToString("\n").toByteArray(Charsets.UTF_8)
                    try {
                        val signer = PhoneKeyIdentity.prepareSignature(message)
                        val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL
                        if (BiometricManager.from(this).canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
                            details.text = "Подтверждение недоступно. Настройте системный PIN или сильную биометрию Android."
                            return@setPositiveButton
                        }
                        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
                            object : BiometricPrompt.AuthenticationCallback() {
                                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                    super.onAuthenticationSucceeded(result)
                                    val authenticatedSigner = result.cryptoObject?.signature
                                    if (authenticatedSigner == null) {
                                        details.text = "Android не вернул подтверждённую подпись."
                                        return
                                    }
                                    val signature = try { PhoneKeyIdentity.finishSignature(authenticatedSigner) }
                                    catch (e: Exception) {
                                        details.text = "Не удалось подписать запрос: " + e.javaClass.simpleName
                                        return
                                    }
                                    if (purpose == "keyring-unlock") {
                                        requestKeyringSecretAndSend(host, port, token, certificate, challengeId, linuxUser, deviceId, signature)
                                    } else {
                                        details.text = "Подтверждение получено. Проверяю подпись на Debian…"
                                        networkExecutor.execute {
                                            val resultText = try {
                                                postAuthTest(host, port, token, certificate, challengeId, linuxUser, deviceId, signature)
                                                "Успех: Debian проверил подпись телефона."
                                            } catch (e: Exception) {
                                                "Debian отклонил подпись: " + e.javaClass.simpleName + ": " + e.message
                                            }
                                            runOnUiThread { details.text = resultText }
                                        }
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
                                .setTitle(if (purpose == "keyring-unlock") "Разблокировать GNOME Keyring" else "Подтвердите PhoneKey")
                                .setSubtitle(if (purpose == "keyring-unlock") "Разрешить передачу пароля этому компьютеру" else "Разрешить одноразовую подпись для " + linuxUser)
                                .setAllowedAuthenticators(allowed)
                                .build(),
                            BiometricPrompt.CryptoObject(signer)
                        )
                    } catch (e: Exception) {
                        details.text = "Не удалось подготовить подпись: " + e.javaClass.simpleName + ": " + e.message
                    }
                }
                .show()
        } catch (e: Exception) {
            details.text = "Некорректный запрос PhoneKey: " + e.javaClass.simpleName + ": " + e.message
        }
    }


    private fun saveKeyringPassword() {
        val raw = keyringPasswordInput.text?.toString().orEmpty()
        if (raw.isEmpty()) {
            details.text = "Введите пароль Login Keyring для однократного защищённого сохранения."
            return
        }
        try {
            val cipher = KeyringVault.prepareEncryption()
            val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
            if (BiometricManager.from(this).canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
                details.text = "Сначала настройте системный PIN или сильную биометрию Android."
                return
            }
            val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        var bytes: ByteArray? = null
                        try {
                            val authenticatedCipher = result.cryptoObject?.cipher
                                ?: throw IllegalStateException("Android не подтвердил шифрование")
                            bytes = raw.toByteArray(Charsets.UTF_8)
                            KeyringVault.saveEncrypted(this@MainActivity, authenticatedCipher, bytes)
                            keyringPasswordInput.setText("")
                            vaultStatus.text = "Пароль keyring сохранён в Android Keystore"
                            details.text = "Пароль Login Keyring сохранён только в зашифрованном виде. Ключ AES остаётся в Android Keystore и требует подтверждения владельца."
                        } catch (e: Exception) {
                            details.text = "Не удалось сохранить пароль: " + e.javaClass.simpleName
                        } finally {
                            bytes?.fill(0)
                        }
                    }
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        super.onAuthenticationError(errorCode, errString)
                        details.text = "Сохранение отменено: " + errString
                    }
                })
            prompt.authenticate(
                BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Защитить пароль Login Keyring")
                    .setSubtitle("Зашифровать пароль ключом Android Keystore")
                    .setAllowedAuthenticators(allowed)
                    .build(),
                BiometricPrompt.CryptoObject(cipher)
            )
        } catch (e: Exception) {
            details.text = "Не удалось подготовить защищённое хранилище: " + e.javaClass.simpleName
        }
    }

    private fun requestKeyringSecretAndSend(
        host: String, port: Int, token: String, certificate: X509Certificate,
        challengeId: String, username: String, deviceId: String, signature: String
    ) {
        try {
            val (cipher, ciphertext) = KeyringVault.prepareDecryption(this)
            val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
            if (BiometricManager.from(this).canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
                ciphertext.fill(0)
                details.text = "Разблокирование отменено: настройте PIN или сильную биометрию Android."
                return
            }
            val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        val secret = try {
                            val authenticatedCipher = result.cryptoObject?.cipher
                                ?: throw IllegalStateException("Android не подтвердил расшифрование")
                            authenticatedCipher.doFinal(ciphertext)
                        } catch (e: Exception) {
                            ciphertext.fill(0)
                            details.text = "Не удалось открыть защищённый пароль: " + e.javaClass.simpleName
                            return
                        }
                        ciphertext.fill(0)
                        details.text = "Подтверждение телефона получено. Отправляю секрет по TLS с закреплённым сертификатом…"
                        networkExecutor.execute {
                            val resultText = try {
                                postAuthTest(host, port, token, certificate, challengeId, username, deviceId, signature, secret)
                                "GNOME Keyring разблокирован. Секрет передавался только по закреплённому TLS и не сохранялся на Debian."
                            } catch (e: Exception) {
                                "Debian не разблокировал GNOME Keyring: " + e.javaClass.simpleName + ": " + e.message
                            } finally {
                                secret.fill(0)
                            }
                            runOnUiThread { details.text = resultText }
                        }
                    }
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        super.onAuthenticationError(errorCode, errString)
                        ciphertext.fill(0)
                        details.text = "Разблокирование отменено: " + errString
                    }
                })
            prompt.authenticate(
                BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Разблокировать GNOME Keyring")
                    .setSubtitle("Передать сохранённый пароль только этому компьютеру")
                    .setAllowedAuthenticators(allowed)
                    .build(),
                BiometricPrompt.CryptoObject(cipher)
            )
        } catch (e: Exception) {
            details.text = "Защищённый пароль не настроен или недоступен: " + e.javaClass.simpleName
        }
    }

    private fun postAuthTest(
        host: String, port: Int, token: String, certificate: X509Certificate,
        challengeId: String, username: String, deviceId: String, signature: String,
        keyringSecret: ByteArray? = null
    ) {
        val trustManager = object : X509TrustManager {
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf(certificate)
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (chain.isEmpty() || !chain[0].encoded.contentEquals(certificate.encoded)) {
                    throw java.security.cert.CertificateException("PhoneKey server certificate pin mismatch")
                }
            }
        }
        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(null, arrayOf<TrustManager>(trustManager), java.security.SecureRandom())
        val payload = JSONObject().apply {
            put("type", "phonekey-auth-response-v1")
            put("challenge_id", challengeId)
            put("username", username)
            put("device_id", deviceId)
            put("signature_base64", signature)
            if (keyringSecret != null) put("keyring_secret_base64", Base64.encodeToString(keyringSecret, Base64.NO_WRAP))
        }.toString().toByteArray(Charsets.UTF_8)
        val connection = (URL("https://" + host + ":" + port + "/v1/verify").openConnection() as HttpsURLConnection)
        try {
            connection.sslSocketFactory = sslContext.socketFactory
            connection.connectTimeout = 7000
            connection.readTimeout = 7000
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.setRequestProperty("X-PhoneKey-Token", token)
            connection.setFixedLengthStreamingMode(payload.size)
            connection.outputStream.use { it.write(payload) }
            val code = connection.responseCode
            if (code !in 200..299) throw java.io.IOException("Debian ответил HTTP " + code)
        } finally {
            connection.disconnect()
        }
    }

    private fun postEnrollment(host: String, port: Int, token: String, certificate: X509Certificate) {
        val trustManager = object : X509TrustManager {
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf(certificate)
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (chain.isEmpty() || !chain[0].encoded.contentEquals(certificate.encoded)) {
                    throw java.security.cert.CertificateException("PhoneKey server certificate pin mismatch")
                }
            }
        }
        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(null, arrayOf<TrustManager>(trustManager), java.security.SecureRandom())
        val payload = JSONObject().apply {
            put("type", "phonekey-enroll-v1")
            put("device_id", getSharedPreferences("phonekey", MODE_PRIVATE)
                .getString("device_id", null) ?: UUID.randomUUID().toString().also {
                    getSharedPreferences("phonekey", MODE_PRIVATE).edit().putString("device_id", it).apply()
                })
            put("algorithm", "ECDSA-P256-SHA256")
            put("public_key_der_base64", PhoneKeyIdentity.publicKeyBase64())
            put("fingerprint_sha256", PhoneKeyIdentity.fingerprint())
        }.toString().toByteArray(Charsets.UTF_8)
        val connection = (URL("https://$host:$port/v1/enroll").openConnection() as HttpsURLConnection)
        try {
            connection.sslSocketFactory = sslContext.socketFactory
            connection.connectTimeout = 7000
            connection.readTimeout = 7000
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.setRequestProperty("X-PhoneKey-Token", token)
            connection.setFixedLengthStreamingMode(payload.size)
            connection.outputStream.use { it.write(payload) }
            val code = connection.responseCode
            if (code !in 200..299) throw java.io.IOException("Debian ответил HTTP $code")
        } finally {
            connection.disconnect()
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
