package com.bies.phonekey

import android.app.Activity
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var details: TextView
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(28, 36, 28, 28) }
        val title = TextView(this).apply { text = "PhoneKey"; textSize = 28f }
        val description = TextView(this).apply {
            text = "Ключ устройства хранится в Android Keystore. Закрытый ключ не экспортируется."
            textSize = 16f; setPadding(0, 16, 0, 20)
        }
        val generate = Button(this).apply { text = "Создать / проверить ключ"; setOnClickListener { refreshIdentity() } }
        details = TextView(this).apply { textSize = 13f; setTextIsSelectable(true); setPadding(0, 18, 0, 18) }
        root.addView(title); root.addView(description); root.addView(generate)
        root.addView(ScrollView(this).apply { addView(details) }, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
        refreshIdentity()
    }
    private fun refreshIdentity() {
        try {
            val publicKey = PhoneKeyIdentity.publicKeyBase64()
            details.text = "Статус: локальный ключ готов\n\n" +
                "Алгоритм: ECDSA P-256 / SHA-256\nОтпечаток SHA-256:\n" +
                PhoneKeyIdentity.fingerprint() + "\n\nОткрытый ключ (Base64, DER):\n" + publicKey +
                "\n\nСопряжение с Debian и вход ещё не включены. Не вставляйте этот ключ " +
                "в систему, пока не будет проверена личность компьютера и защищённый канал."
        } catch (e: Exception) {
            details.text = "Не удалось создать ключ: " + e.javaClass.simpleName + ": " + e.message
        }
    }
}
