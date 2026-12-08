package bies.dyndns.idknet.com

import android.content.Context
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

internal object PhoneKeyDiagnostics {
    private const val PREFS = "phonekey-diagnostics"
    private const val KEY = "events"

    @Synchronized
    fun log(context: Context, message: String) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val stamp = SimpleDateFormat("MM-dd HH:mm:ss", Locale.US).format(Date())
        val old = prefs.getString(KEY, "").orEmpty()
        val lines = (old.lines() + "$stamp  $message").filter { it.isNotBlank() }.takeLast(100)
        prefs.edit().putString(KEY, lines.joinToString("\n")).apply()
    }

    fun read(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, "").orEmpty()
}
