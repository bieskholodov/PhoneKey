package bies.dyndns.idknet.com

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * Local TCP endpoint for the PulseUnlock 4.x protocol.
 * The caller must gate every successful response behind an explicit user approval.
 */
internal class PhoneUnlockServer(
    private val port: Int,
    private val passwordKey: String,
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
                    if (client != null) Thread { handle(client) }.start()
                } catch (_: Exception) {
                    if (running) running = false
                }
            }
        }.also { it.name = "PhoneKey-unlock-server"; it.start() }
    }

    fun stop() {
        running = false
        try { server?.close() } catch (_: Exception) {}
        thread?.interrupt()
    }

    private fun handle(socket: Socket) {
        socket.use { s ->
            try {
                s.soTimeout = 15000
                val input = DataInputStream(s.getInputStream())
                val header = input.readLong()
                val id = input.readUnsignedShort()
                val size = input.readUnsignedShort()
                if (header != java.lang.Long.parseUnsignedLong("DB065AC7AFDFA4CC", 16) || id != 0xB1 || size !in 1..8192) return
                val body = ByteArray(size)
                input.readFully(body)
                val request = JSONObject(String(body, Charsets.UTF_8))
                if (request.optString("deviceId").isBlank() || request.optString("encData").isBlank()) return
                val decoded = JSONObject(String(Crypto.decryptPacket(hexToBytes(request.getString("encData")), passwordKey), Charsets.UTF_8))
                val token = decoded.optString("unlockToken")
                if (token.length < 32) return
                approve(token) { accepted ->
                    try {
                        val response = if (accepted) {
                            val plain = JSONObject().put("unlockToken", token).put("passwordKey", passwordKey).toString().toByteArray(Charsets.UTF_8)
                            JSONObject().put("error", "").put("encData", bytesToHex(Crypto.encryptPacket(plain, passwordKey)))
                        } else JSONObject().put("error", "CANCEL").put("encData", "")
                        val bytes = response.toString().toByteArray(Charsets.UTF_8)
                        val output = DataOutputStream(s.getOutputStream())
                        output.writeLong(java.lang.Long.parseUnsignedLong("DB065AC7AFDFA4CC", 16))
                        output.writeShort(0xB2)
                        output.writeShort(bytes.size)
                        output.write(bytes)
                        output.flush()
                    } catch (_: Exception) {}
                }
                // Wait for the asynchronous biometric callback to write the response.
                Thread.sleep(20000)
            } catch (_: Exception) {}
        }
    }

    private fun hexToBytes(value: String): ByteArray {
        require(value.length % 2 == 0 && value.length in 2..8192)
        return ByteArray(value.length / 2) { i -> value.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    private fun bytesToHex(value: ByteArray): String = value.joinToString("") { "%02x".format(it) }
}
