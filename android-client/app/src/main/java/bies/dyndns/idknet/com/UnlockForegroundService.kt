package bies.dyndns.idknet.com

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.net.wifi.WifiManager
import androidx.core.app.NotificationCompat
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Keeps the local unlock listener alive while the app is backgrounded.
 * Approval is deliberately user-mediated through a notification and device authentication.
 */
class UnlockForegroundService : Service() {
    private var server: PhoneUnlockServer? = null
    private var udpClient: PhoneUdpUnlockClient? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private val pending = ConcurrentHashMap<String, (Boolean) -> Unit>()

    override fun onCreate() {
        super.onCreate()
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_RESULT -> {
                val id = intent.getStringExtra(EXTRA_REQUEST_ID) ?: return START_NOT_STICKY
                val accepted = intent.getBooleanExtra(EXTRA_ACCEPTED, false)
                pending.remove(id)?.invoke(accepted)
                val manager = getSystemService(NotificationManager::class.java)
                manager.cancel(id.hashCode())
                return START_STICKY
            }
            ACTION_MANUAL_UNLOCK -> {
                val host = intent.getStringExtra(EXTRA_MANUAL_HOST).orEmpty()
                val port = intent.getIntExtra(EXTRA_MANUAL_PORT, 0)
                if (host.isNotBlank() && port in 1..65535) {
                    PhoneKeyDiagnostics.log(this, "Manual unlock requested for " + host + ":" + port)
                    val client = udpClient
                    if (client != null) client.requestUnlock(host, port)
                    else PhoneKeyDiagnostics.log(this, "Manual unlock unavailable: UDP client not initialized")
                } else {
                    PhoneKeyDiagnostics.log(this, "Manual unlock rejected: missing host/port")
                }
                return START_STICKY
            }
            ACTION_STOP -> {
                stopListener()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
        }

        val store = SecureStore(this)
        val saved = store.load()
        val pairings = store.loadAll().sortedBy { if (it.optString("deviceId") == saved?.optString("deviceId")) 0 else 1 }
        val encryptionKey = intent?.getStringExtra(EXTRA_KEY) ?: saved?.optString("encKey").orEmpty()
        val passwordKey = intent?.getStringExtra(EXTRA_PASSWORD_KEY) ?: saved?.optString("passwordKey").orEmpty()
        val deviceId = intent?.getStringExtra(EXTRA_DEVICE_ID) ?: saved?.optString("deviceId").orEmpty()
        val deviceName = intent?.getStringExtra(EXTRA_DEVICE_NAME) ?: saved?.optString("deviceName").orEmpty()
        if (encryptionKey.isBlank() || passwordKey.isBlank() || deviceId.isBlank()) {
            stopSelf()
            return START_NOT_STICKY
        }

        PhoneKeyDiagnostics.log(this, "Starting listener; saved paired computers=" + pairings.size)
        startForeground(NOTIFICATION_ID, serviceNotification())
        acquireNetworkLocks()
        try {
            server?.stop()
            udpClient?.stop()
            val requestApproval: (String, (Boolean) -> Unit) -> Unit = { _, answer ->
                val requestId = UUID.randomUUID().toString()
                pending[requestId] = answer
                PhoneKeyDiagnostics.log(this, "Approval requested; posting notification; activityVisible=" + MainActivity.isVisible)
                // Always post a visible approval notification. Do not depend on
                // starting an Activity from the background or on the app being
                // visible: Android/OEM background-launch restrictions can block it.
                showApprovalNotification(requestId, deviceName)
            }
            server = PhoneUnlockServer(PORT, encryptionKey, passwordKey, deviceId, requestApproval).also { it.start() }
            PhoneKeyDiagnostics.log(this, "Direct TCP listener started on $PORT")
            udpClient = PhoneUdpUnlockClient(UDP_PORT, pairings, requestApproval, applicationContext).also { it.start() }
            val savedPairing = SecureStore(this).load()
            PhoneKeyDiagnostics.log(this, "Port map: phone TCP=$PORT (legacy/direct), phone UDP=$UDP_PORT, phone manual UDP=39773, desktop TCP=" + (savedPairing?.optInt("unlockServerPort", 0) ?: 0) + "; pairingMethod=" + (savedPairing?.optString("pairingMethod").orEmpty()))
            PhoneKeyDiagnostics.log(this, "UDP beacon listener started on $UDP_PORT; desktop must broadcast to this phone UDP port")
        } catch (e: Exception) {
            PhoneKeyDiagnostics.log(this, "Listener start failed: ${e.javaClass.simpleName}: ${e.message ?: "no details"}")
            stopListener()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    private fun acquireNetworkLocks() {
        try {
            val power = getSystemService(PowerManager::class.java)
            if (wakeLock == null) {
                wakeLock = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "PhoneKey:UnlockListener").apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
            val wifi = applicationContext.getSystemService(WifiManager::class.java)
            if (wifiLock == null) {
                wifiLock = wifi.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "PhoneKey:UnlockWifi").apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
        } catch (_: Exception) {
            // Keep service running even if the OEM restricts wake/Wi-Fi locks.
        }
    }

    private fun releaseNetworkLocks() {
        try { if (wakeLock?.isHeld == true) wakeLock?.release() } catch (_: Exception) {}
        try { if (wifiLock?.isHeld == true) wifiLock?.release() } catch (_: Exception) {}
        wakeLock = null
        wifiLock = null
    }

    private fun serviceNotification(): Notification =
        NotificationCompat.Builder(this, SERVICE_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("PhoneKey")
            .setContentText("Защищённая служба работает")
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()

    private fun showApprovalNotification(requestId: String, deviceName: String) {
        val open = Intent(this, MainActivity::class.java).apply {
            action = ACTION_APPROVE
            putExtra(EXTRA_REQUEST_ID, requestId)
            putExtra(EXTRA_DEVICE_NAME, deviceName)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this, requestId.hashCode(), open,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification = NotificationCompat.Builder(this, APPROVAL_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Запрос разблокировки")
            .setContentText("Нажми, чтобы проверить запрос от ${deviceName.ifBlank { "сопряжённого компьютера" }}")
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .build()
        getSystemService(NotificationManager::class.java).notify(requestId.hashCode(), notification)
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            getSystemService(NotificationManager::class.java).apply {
                createNotificationChannel(NotificationChannel(SERVICE_CHANNEL_ID, "PhoneKey — служба", NotificationManager.IMPORTANCE_LOW).apply {
                    description = "Тихий статус фоновой службы PhoneKey"
                })
                createNotificationChannel(NotificationChannel(APPROVAL_CHANNEL_ID, "Подтверждение входа", NotificationManager.IMPORTANCE_HIGH).apply {
                    description = "Запросы разблокировки, требующие подтверждения отпечатком или кодом телефона"
                })
            }
        }
    }

    private fun stopListener() {
        PhoneKeyDiagnostics.log(this, "Stopping listener")
        releaseNetworkLocks()
        server?.stop()
        server = null
        udpClient?.stop()
        udpClient = null
        pending.values.forEach { it(false) }
        pending.clear()
    }

    override fun onDestroy() {
        stopListener()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val ACTION_APPROVE = "bies.dyndns.idknet.com.APPROVE_UNLOCK"
        const val ACTION_RESULT = "bies.dyndns.idknet.com.UNLOCK_RESULT"
        const val ACTION_MANUAL_UNLOCK = "bies.dyndns.idknet.com.MANUAL_UNLOCK"
        const val EXTRA_MANUAL_HOST = "manual_unlock_host"
        const val EXTRA_MANUAL_PORT = "manual_unlock_port"
        const val ACTION_STOP = "bies.dyndns.idknet.com.STOP_UNLOCK"
        const val EXTRA_KEY = "unlock_key"
        const val EXTRA_PASSWORD_KEY = "unlock_password_key"
        const val EXTRA_DEVICE_ID = "unlock_device_id"
        const val EXTRA_DEVICE_NAME = "unlock_device_name"
        const val EXTRA_REQUEST_ID = "unlock_request_id"
        const val EXTRA_ACCEPTED = "unlock_accepted"
        private const val SERVICE_CHANNEL_ID = "phonekey_service_status"
        private const val APPROVAL_CHANNEL_ID = "phonekey_unlock_approval"
        private const val NOTIFICATION_ID = 39771
        private const val PORT = 39771
        private const val UDP_PORT = 39772
    }
}
