package bies.dyndns.idknet.com

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Experimental local TCP endpoint for the PulseUnlock 4.x unlock packet.
 * Successful replies require explicit approval and a request from the paired desktop device.
 */
internal class PhoneUnlockServer(
    private val port: Int,
    private val encryptionKey: String,
    private val passwordKey: String,
    private val pairedDeviceId: String,
    private val approve: (String, (Boolean) -> Unit) -> Unit
) {
    @Volatile private var running = false
    private var server: ServerSocket? = null
    private var thread: Thread? = null

    fun start() {
        if (running) return
        server = ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress("0.0.0.0", port))
            soTimeout = 1000
        }
        running = true
        thread = Thread {
            while (running) {
                try {
                    val client = try { server?.accept() } catch (_: SocketTimeoutException) { continue }
                    if (client != null) Thread { handle(client) }.apply {
                        name = "PhoneKey-unlock-client"
                        isDaemon = true
                        start()
                    }
                } catch (_: Exception) {
                    if (running) running = false
                }
            }
        }.also { it.name = "PhoneKey-unlock-server"; it.isDaemon = true; it.start() }
    }

    fun stop() {
        running = false
        try { server?.close() } catch (_: Exception) {}
        thread?.interrupt()
    }

    private fun handle(socket: Socket) {
        socket.use { s ->
            try {
                s.soTimeout = 120_000
                val input = DataInputStream(s.getInputStream())
                val header = input.readLong()
                val id = input.readUnsignedShort()
                val size = input.readUnsignedShort()
                if (header != PACKET_HEADER || id != PACKET_UNLOCK_REQUEST || size !in 1..8192) return
                val body = ByteArray(size)
                input.readFully(body)
                val request = JSONObject(String(body, Charsets.UTF_8))

                // Do not answer unlock requests for another desktop/device identity.
                if (pairedDeviceId.isBlank() ||
                    request.optString("deviceId") != pairedDeviceId ||
                    request.optString("encData").isBlank()
                ) return

                val decoded = JSONObject(
                    String(Crypto.decryptPacket(hexToBytes(request.getString("encData")), encryptionKey), Charsets.UTF_8)
                )
                val token = decoded.optString("unlockToken")
                if (token.length < 32) return

                val latch = CountDownLatch(1)
                val answered = AtomicBoolean(false)
                val accepted = AtomicBoolean(false)
                approve(token) { result ->
                    if (answered.compareAndSet(false, true)) {
                        accepted.set(result)
                        latch.countDown()
                    }
                }
                if (!latch.await(30, TimeUnit.SECONDS)) return

                val response = if (accepted.get()) {
                    val plain = JSONObject()
                        .put("unlockToken", token)
                        .put("passwordKey", passwordKey)
                        .toString().toByteArray(Charsets.UTF_8)
                    JSONObject()
                        .put("error", "")
                        .put("encData", bytesToHex(Crypto.encryptPacket(plain, encryptionKey)))
                } else {
                    JSONObject().put("error", "CANCEL").put("encData", "")
                }
                val bytes = response.toString().toByteArray(Charsets.UTF_8)
                if (bytes.size > 8192) return
                val output = DataOutputStream(s.getOutputStream())
                output.writeLong(PACKET_HEADER)
                output.writeShort(PACKET_UNLOCK_RESPONSE)
                output.writeShort(bytes.size)
                output.write(bytes)
                output.flush()
            } catch (_: Exception) {
                // Invalid, timed-out, or unauthenticated requests fail closed.
            }
        }
    }

    private fun hexToBytes(value: String): ByteArray {
        require(value.length % 2 == 0 && value.length in 2..8192)
        return ByteArray(value.length / 2) { i ->
            value.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(value: ByteArray): String =
        value.joinToString("") { "%02x".format(it) }

    private companion object {
        val PACKET_HEADER: Long = java.lang.Long.parseUnsignedLong("DB065AC7AFDFA4CC", 16)
        const val PACKET_UNLOCK_REQUEST = 0xB1
        const val PACKET_UNLOCK_RESPONSE = 0xB2
    }
}
