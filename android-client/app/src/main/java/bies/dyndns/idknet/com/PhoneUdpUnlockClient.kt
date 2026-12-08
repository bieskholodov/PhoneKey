package bies.dyndns.idknet.com

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * PulseUnlock-compatible UDP beacon listener + phone-initiated TCP unlock flow.
 * Beacon format: {"deviceId": "...", "pcbuIP": "...", "pcbuPort": 1234, "isManual": false}
 */
internal class PhoneUdpUnlockClient(
    private val udpPort: Int,
    private val pairings: List<JSONObject>,
    private val approve: (String, (Boolean) -> Unit) -> Unit,
    private val appContext: android.content.Context
) {
    @Volatile private var running = false
    private var socket: DatagramSocket? = null
    private var thread: Thread? = null
    private val lastAttemptAt = ConcurrentHashMap<String, Long>()
    private val devicesInProgress = ConcurrentHashMap.newKeySet<String>()

    fun start() {
        if (running) return
        running = true
        thread = Thread {
            while (running) {
                var activeSocket: DatagramSocket? = null
                try {
                    activeSocket = DatagramSocket(null).apply {
                        reuseAddress = true
                        broadcast = true
                        bind(InetSocketAddress("0.0.0.0", udpPort))
                        soTimeout = 1000
                    }
                    socket = activeSocket
                    PhoneKeyDiagnostics.log(appContext, "UDP listener bound on 0.0.0.0:$udpPort")
                    val buffer = ByteArray(4096)
                    while (running && !activeSocket.isClosed) {
                        try {
                            val packet = DatagramPacket(buffer, buffer.size)
                            activeSocket.receive(packet)
                            val beacon = JSONObject(String(packet.data, packet.offset, packet.length, Charsets.UTF_8))
                            val pairing = pairings.firstOrNull { it.optString("deviceId") == beacon.optString("deviceId") }
                            if (pairing == null) {
                                PhoneKeyDiagnostics.log(appContext, "Ignored UDP beacon: device ID is not in paired computers list")
                                continue
                            }
                            PhoneKeyDiagnostics.log(appContext, "Matching UDP beacon received for " + pairing.optString("deviceName"))
                            val ip = beacon.optString("pcbuIP")
                            val port = beacon.optInt("pcbuPort", -1)
                            PhoneKeyDiagnostics.log(appContext, "Beacon from " + packet.address.hostAddress + ":" + packet.port + "; advertises desktop TCP " + ip + ":" + port + "; manual=" + beacon.optBoolean("isManual", false))
                            if (!ip.matches(Regex("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) || port !in 1..65535) {
                                PhoneKeyDiagnostics.log(appContext, "Ignored beacon with invalid IP/port")
                                continue
                            }
                            val now = System.currentTimeMillis()
                            val deviceId = pairing.optString("deviceId")
                            if (now - (lastAttemptAt[deviceId] ?: 0L) < 1500) continue
                            if (!devicesInProgress.add(deviceId)) continue
                            lastAttemptAt[deviceId] = now
                            Thread {
                                try { connectAndUnlock(ip, port, pairing) }
                                finally { devicesInProgress.remove(deviceId) }
                            }.apply { name = "PhoneKey-unlock-connection-$deviceId"; isDaemon = true; start() }
                        } catch (_: SocketTimeoutException) {
                            // A normal periodic wake-up to check whether stop() was called.
                        }
                    }
                } catch (e: Exception) {
                    if (running) {
                        PhoneKeyDiagnostics.log(appContext, "UDP socket failed; will recreate: ${e.javaClass.simpleName}: ${e.message ?: "no details"}")
                    }
                } finally {
                    try { activeSocket?.close() } catch (_: Exception) {}
                    if (socket === activeSocket) socket = null
                }
                if (running) {
                    try {
                        Thread.sleep(1000)
                    } catch (_: InterruptedException) {
                        if (!running) break
                    }
                }
            }
            PhoneKeyDiagnostics.log(appContext, "UDP listener thread exited")
        }.apply { name = "PhoneKey-udp-beacon"; isDaemon = true; start() }
    }

    fun requestUnlock(ip: String, port: Int) {
        if (ip.isBlank() || port !in 1..65535) {
            PhoneKeyDiagnostics.log(appContext, "Manual unlock rejected: invalid host/port")
            return
        }
        val pairing = pairings.firstOrNull()
        if (pairing == null) {
            PhoneKeyDiagnostics.log(appContext, "Manual unlock rejected: no paired computers")
            return
        }
        val deviceId = pairing.optString("deviceId")
        if (!devicesInProgress.add(deviceId)) {
            PhoneKeyDiagnostics.log(appContext, "Manual unlock ignored: request for this computer already in progress")
            return
        }
        Thread {
            try { connectAndUnlock(ip, port, pairing) }
            finally { devicesInProgress.remove(deviceId) }
        }.apply { name = "PhoneKey-manual-unlock"; isDaemon = true; start() }
    }

    private fun connectAndUnlock(ip: String, port: Int, pairing: JSONObject) {
        val encryptionKey = pairing.optString("encKey")
        val passwordKey = pairing.optString("passwordKey")
        val pairedDeviceId = pairing.optString("deviceId")
        if (encryptionKey.isBlank() || passwordKey.isBlank() || pairedDeviceId.isBlank()) return
        PhoneKeyDiagnostics.log(appContext, "UDP beacon accepted; TCP $ip:$port")
        try {
            Socket().use { s ->
                s.connect(InetSocketAddress(InetAddress.getByName(ip), port), 5000)
                s.soTimeout = 120000
                val input = DataInputStream(s.getInputStream())
                val output = DataOutputStream(s.getOutputStream())
                // UDP/MANUAL_UDP pairing uses the desktop TCPUnlockServer.
                // The phone must identify itself with raw deviceId packet 0xB0 first;
                // the desktop then sends the unlock request packet 0xB1.
                writePacket(output, PACKET_DEVICE_ID, pairedDeviceId.toByteArray(Charsets.UTF_8))
                PhoneKeyDiagnostics.log(appContext, "TCP connected; sent device ID packet 0xB0; waiting for desktop unlock request 0xB1")
                val (id, body) = readPacket(input)
                if (id != PACKET_UNLOCK_REQUEST || body.isEmpty()) { PhoneKeyDiagnostics.log(appContext, "Unexpected TCP packet id=$id or empty request; expected 177 (0xB1)"); return }
                val request = JSONObject(String(body, Charsets.UTF_8))
                if (request.optString("deviceId") != pairedDeviceId) { PhoneKeyDiagnostics.log(appContext, "TCP unlock request device ID does not match saved pairing"); return }
                val enc = request.optString("encData")
                if (enc.length !in 2..8192 || enc.length % 2 != 0) { PhoneKeyDiagnostics.log(appContext, "TCP request encData missing or invalid length=${enc.length}"); return }
                val plain = try { Crypto.decryptPacket(hexToBytes(enc), encryptionKey) } catch (e: Exception) {
                    PhoneKeyDiagnostics.log(appContext, "Cannot decrypt unlock request: ${e.javaClass.simpleName}: ${e.message ?: "no details"}")
                    return
                }
                val decoded = try { JSONObject(String(plain, Charsets.UTF_8)) } catch (e: Exception) {
                    PhoneKeyDiagnostics.log(appContext, "Decrypted request is not valid JSON: ${e.javaClass.simpleName}")
                    return
                }
                val token = decoded.optString("unlockToken")
                if (token.length < 32) { PhoneKeyDiagnostics.log(appContext, "Unlock token missing or too short in decrypted request"); return }
                PhoneKeyDiagnostics.log(appContext, "Unlock request decrypted; user=${decoded.optString("user")} program=${decoded.optString("program")}")

                val latch = CountDownLatch(1)
                val accepted = AtomicBoolean(false)
                val answered = AtomicBoolean(false)
                PhoneKeyDiagnostics.log(appContext, "Unlock request received; waiting for user approval")
                approve(token) { yes ->
                    if (answered.compareAndSet(false, true)) {
                        accepted.set(yes)
                        latch.countDown()
                    }
                }
                if (!latch.await(30, TimeUnit.SECONDS)) { PhoneKeyDiagnostics.log(appContext, "Approval timed out after 30 seconds"); return }

                val response = if (accepted.get()) {
                    val payload = JSONObject().put("unlockToken", token).put("passwordKey", passwordKey)
                        .toString().toByteArray(Charsets.UTF_8)
                    JSONObject().put("error", "").put("encData", bytesToHex(Crypto.encryptPacket(payload, encryptionKey)))
                } else JSONObject().put("error", "CANCEL").put("encData", "")
                writePacket(output, PACKET_UNLOCK_RESPONSE, response.toString().toByteArray(Charsets.UTF_8))
                PhoneKeyDiagnostics.log(appContext, if (accepted.get()) "Unlock response approved and sent" else "Unlock response cancelled and sent")
            }
        } catch (e: Exception) {
            PhoneKeyDiagnostics.log(appContext, "Unlock connection failed: ${e.javaClass.simpleName}: ${e.message ?: "no details"}")
        }
    }

    private fun writePacket(out: DataOutputStream, id: Int, body: ByteArray) {
        require(body.size <= 8192)
        out.writeLong(PACKET_HEADER)
        out.writeShort(id)
        out.writeShort(body.size)
        out.write(body)
        out.flush()
    }

    private fun readPacket(input: DataInputStream): Pair<Int, ByteArray> {
        require(input.readLong() == PACKET_HEADER)
        val id = input.readUnsignedShort()
        val size = input.readUnsignedShort()
        require(size in 1..8192)
        return id to ByteArray(size).also { input.readFully(it) }
    }

    private fun hexToBytes(value: String): ByteArray =
        ByteArray(value.length / 2) { i -> value.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun bytesToHex(value: ByteArray): String =
        value.joinToString("") { "%02x".format(it) }

    fun stop() {
        running = false
        socket?.close()
        thread?.interrupt()
    }

    private companion object {
        val PACKET_HEADER: Long = java.lang.Long.parseUnsignedLong("DB065AC7AFDFA4CC", 16)
        const val PACKET_DEVICE_ID = 0xB0
        const val PACKET_UNLOCK_REQUEST = 0xB1
        const val PACKET_UNLOCK_RESPONSE = 0xB2
    }
}
