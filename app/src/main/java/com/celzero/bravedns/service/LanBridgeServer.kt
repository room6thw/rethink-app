package com.celzero.bravedns.service

import android.content.Context
import android.content.SharedPreferences
import android.net.VpnService
import android.util.Base64
import android.util.Log
import com.celzero.bravedns.database.AppInfo
import com.celzero.bravedns.database.AppInfoRepository
import com.celzero.bravedns.net.go.GoVpnAdapter
import com.celzero.bravedns.util.Logger
import com.celzero.bravedns.util.Logger.LOG_TAG_VPN
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

/**
 * Complete LAN Control Plane, Telemetry Streamer & Persistent Data Quota Enforcer.
 * Exposes REST + RFC 6455 WebSocket on port 8443 without external dependencies.
 */
object LanBridgeServer {

    private const val DEFAULT_PORT = 8443
    private const val WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    private const val PREFS_QUOTAS = "ultralight_quotas"

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var serverJob: Job? = null
    private var quotaFlushJob: Job? = null
    private var serverSocket: ServerSocket? = null

    @Volatile
    var apiToken: String = generateToken()
        private set

    private val telemetryStream = MutableSharedFlow<String>(
        replay = 0,
        extraBufferCapacity = 512,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )

    private val wsClients = CopyOnWriteArrayList<BufferedOutputStream>()

    // Persistent quota limits and cumulative usage counters per UID
    private val sessionUsageBytes = ConcurrentHashMap<Int, AtomicLong>()
    private val appQuotaLimits = ConcurrentHashMap<Int, Long>()
    private val quotaTrippedUids = ConcurrentHashMap.newKeySet<Int>()

    private var quotaPrefs: SharedPreferences? = null

    @Volatile
    private var dirtyUsage = false

    fun generateToken(): String {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    /**
     * Loads saved quota limits and cumulative usage from SharedPreferences on VPN startup,
     * and starts a 10-second background flusher so byte counters survive reboots without flash wear.
     */
    fun initQuotaPersistence(context: Context) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_QUOTAS, Context.MODE_PRIVATE)
        quotaPrefs = prefs

        prefs.all.forEach { (key, value) ->
            when {
                key.startsWith("limit_") && value is Long -> {
                    val uid = key.removePrefix("limit_").toIntOrNull() ?: return@forEach
                    if (value > 0L) appQuotaLimits[uid] = value
                }
                key.startsWith("used_") && value is Long -> {
                    val uid = key.removePrefix("used_").toIntOrNull() ?: return@forEach
                    sessionUsageBytes[uid] = AtomicLong(value)
                }
                key.startsWith("tripped_") && value == true -> {
                    val uid = key.removePrefix("tripped_").toIntOrNull() ?: return@forEach
                    quotaTrippedUids.add(uid)
                }
            }
        }

        quotaFlushJob?.cancel()
        quotaFlushJob = scope.launch {
            while (isActive) {
                delay(10_000L)
                if (dirtyUsage) {
                    dirtyUsage = false
                    flushUsageToDisk()
                }
            }
        }
    }

    private fun saveQuotaRuleToDisk(uid: Int, limitBytes: Long?, resetUsage: Boolean) {
        val editor = quotaPrefs?.edit() ?: return
        if (limitBytes == null || limitBytes <= 0L) {
            editor.remove("limit_$uid")
            editor.remove("tripped_$uid")
        } else {
            editor.putLong("limit_$uid", limitBytes)
            editor.putBoolean("tripped_$uid", quotaTrippedUids.contains(uid))
        }
        if (resetUsage) {
            editor.putLong("used_$uid", 0L)
        }
        editor.apply()
    }

    fun flushUsageToDisk() {
        val editor = quotaPrefs?.edit() ?: return
        sessionUsageBytes.forEach { (uid, counter) ->
            editor.putLong("used_$uid", counter.get())
        }
        appQuotaLimits.keys.forEach { uid ->
            editor.putBoolean("tripped_$uid", quotaTrippedUids.contains(uid))
        }
        editor.apply()
    }

    /**
     * Called from BraveVPNService.onCreate().
     */
    fun start(
        context: Context,
        vpnService: VpnService,
        appInfoRepository: AppInfoRepository,
        getVpnAdapter: () -> GoVpnAdapter?,
        port: Int = DEFAULT_PORT
    ) {
        initQuotaPersistence(context)
        if (serverJob?.isActive == true) return

        serverJob = scope.launch {
            try {
                val bindAddr = getLanIpv4Address() ?: InetAddress.getByName("127.0.0.1")
                val ss = ServerSocket()
                ss.reuseAddress = true
                ss.bind(InetSocketAddress(bindAddr, port))
                serverSocket = ss

                Log.i("LanBridge", "LAN_BRIDGE_READY url=http://${bindAddr.hostAddress}:$port token=$apiToken")
                Logger.i(LOG_TAG_VPN, "LanBridgeServer listening on ${bindAddr.hostAddress}:$port")

                launch {
                    telemetryStream.collect { jsonPayload ->
                        broadcastWsFrame(jsonPayload)
                    }
                }

                while (isActive && !ss.isClosed) {
                    val client = ss.accept()
                    vpnService.protect(client)
                    launch {
                        handleClient(client, appInfoRepository, getVpnAdapter)
                    }
                }
            } catch (e: Exception) {
                if (isActive) {
                    Logger.e(LOG_TAG_VPN, "LanBridgeServer error: ${e.message}", e)
                }
            }
        }
    }

    /**
     * Called from BraveVPNService.onDestroy().
     */
    fun stop() {
        flushUsageToDisk()
        quotaFlushJob?.cancel()
        quotaFlushJob = null
        serverJob?.cancel()
        serverJob = null
        wsClients.forEach { runCatching { it.close() } }
        wsClients.clear()
        runCatching { serverSocket?.close() }
        serverSocket = null
        Logger.i(LOG_TAG_VPN, "LanBridgeServer stopped")
    }

    /**
     * Non-blocking hook called from BraveVPNService.flow() and BraveVPNService.postflow().
     */
    fun emitEvent(event: JSONObject) {
        telemetryStream.tryEmit(event.toString())
    }

    /**
     * Called from BraveVPNService.postflow() with rx/tx byte counts when a flow closes.
     */
    fun recordUsage(
        uid: Int,
        rxBytes: Long,
        txBytes: Long,
        getVpnAdapter: () -> GoVpnAdapter?
    ) {
        if (uid <= 0) return
        val added = rxBytes.coerceAtLeast(0L) + txBytes.coerceAtLeast(0L)
        if (added > 0L) dirtyUsage = true

        val total = sessionUsageBytes
            .computeIfAbsent(uid) { AtomicLong(0L) }
            .addAndGet(added)

        val limitBytes = appQuotaLimits[uid] ?: return
        if (limitBytes > 0L && total >= limitBytes && quotaTrippedUids.add(uid)) {
            FirewallManager.updateFirewallStatus(
                uid,
                FirewallManager.FirewallStatus.BLOCK,
                FirewallManager.ConnectionStatus.BOTH
            )
            getVpnAdapter()?.closeConnections(listOf(uid.toString()), isUid = true, "quota-exceeded")

            saveQuotaRuleToDisk(uid, limitBytes, resetUsage = false)
            flushUsageToDisk()

            emitEvent(JSONObject().apply {
                put("type", "quota_exceeded")
                put("uid", uid)
                put("usedBytes", total)
                put("limitBytes", limitBytes)
            })
        }
    }

    private suspend fun handleClient(
        socket: Socket,
        appInfoRepository: AppInfoRepository,
        getVpnAdapter: () -> GoVpnAdapter?
    ) {
        socket.use { sock ->
            sock.soTimeout = 15_000
            val input = BufferedInputStream(sock.getInputStream())
            val output = BufferedOutputStream(sock.getOutputStream())

            val requestLine = readLineAscii(input) ?: return
            val parts = requestLine.split(" ")
            if (parts.size < 2) return
            val method = parts[0]
            val fullPath = parts[1]
            val path = fullPath.substringBefore("?")

            val headers = mutableMapOf<String, String>()
            while (true) {
                val line = readLineAscii(input) ?: break
                if (line.isEmpty()) break
                val idx = line.indexOf(':')
                if (idx > 0) {
                    headers[line.substring(0, idx).trim().lowercase()] =
                        line.substring(idx + 1).trim()
                }
            }

            if (method == "OPTIONS") {
                writeHttpResponse(output, 204, "text/plain", "")
                return
            }

            val authHeader = headers["authorization"]?.removePrefix("Bearer ")?.trim()
            val queryToken = fullPath.substringAfter("token=", "").substringBefore("&")
            val providedToken = authHeader ?: queryToken

            if (!constantTimeEquals(providedToken, apiToken)) {
                writeHttpResponse(output, 401, "application/json", """{"error":"unauthorized"}""")
                return
            }

            if (path == "/ws/events" && headers["upgrade"]?.equals("websocket", ignoreCase = true) == true) {
                val wsKey = headers["sec-websocket-key"] ?: return
                sock.soTimeout = 0
                performWsHandshake(output, wsKey)
                wsClients.add(output)
                try {
                    while (input.read() != -1) {
                        // Keep persistent server -> client telemetry socket open
                    }
                } finally {
                    wsClients.remove(output)
                }
                return
            }

            val contentLength = headers["content-length"]?.toIntOrNull() ?: 0
            val bodyBytes = if (contentLength in 1..1_048_576) {
                ByteArray(contentLength).also { buf ->
                    var read = 0
                    while (read < contentLength) {
                        val n = input.read(buf, read, contentLength - read)
                        if (n <= 0) break
                        read += n
                    }
                }
            } else {
                ByteArray(0)
            }
            val bodyStr = bodyBytes.toString(StandardCharsets.UTF_8)

            when {
                method == "GET" && path == "/api/v1/status" -> {
                    val netStat = getVpnAdapter()?.getNetStat()
                    val json = JSONObject().apply {
                        put("vpnActive", VpnController.hasTunnel())
                        put("connectedClients", wsClients.size)
                        put("statsAvailable", netStat != null)
                    }
                    writeHttpResponse(output, 200, "application/json", json.toString())
                }

                method == "GET" && path == "/api/v1/apps" -> {
                    val apps: List<AppInfo> = appInfoRepository.getAppInfo()
                    val arr = JSONArray()
                    for (app in apps) {
                        arr.put(JSONObject().apply {
                            put("uid", app.uid)
                            put("packageName", app.packageName)
                            put("appName", app.appName)
                            put("isSystemApp", app.isSystemApp)
                            put("firewallStatus", app.firewallStatus)
                            put("connectionStatus", app.connectionStatus)
                            put("uploadBytes", app.uploadBytes)
                            put("downloadBytes", app.downloadBytes)
                        })
                    }
                    writeHttpResponse(output, 200, "application/json", arr.toString())
                }

                method == "POST" && path == "/api/v1/rules/app" -> {
                    val req = JSONObject(bodyStr)
                    val uid = req.getInt("uid")
                    val firewallStatus = req.getInt("firewallStatus")
                    val connectionStatus = req.getInt("connectionStatus")

                    FirewallManager.updateFirewallStatus(
                        uid,
                        FirewallManager.FirewallStatus.getStatus(firewallStatus),
                        FirewallManager.ConnectionStatus.getStatus(connectionStatus)
                    )

                    if (req.optBoolean("killActiveConnections", true)) {
                        getVpnAdapter()?.closeConnections(listOf(uid.toString()), isUid = true, "lan-rule-update")
                    }

                    writeHttpResponse(output, 200, "application/json", """{"ok":true}""")
                }

                method == "POST" && path == "/api/v1/rules/ip" -> {
                    val req = JSONObject(bodyStr)
                    val uid = req.optInt("uid", IpRulesManager.UID_EVERYBODY)
                    val ip = req.getString("ip")
                    val port = req.optInt("port", 0)
                    val block = req.getBoolean("block")

                    val ruleType = if (block) {
                        IpRulesManager.IpRuleStatus.BLOCK
                    } else {
                        IpRulesManager.IpRuleStatus.TRUST
                    }
                    IpRulesManager.addIpRule(uid, ip, port, ruleType)

                    if (req.optBoolean("killActiveConnections", true)) {
                        getVpnAdapter()?.closeConnections(listOf(uid.toString()), isUid = true, "lan-ip-rule")
                    }

                    writeHttpResponse(output, 200, "application/json", """{"ok":true}""")
                }

                method == "POST" && path == "/api/v1/rules/domain" -> {
                    val req = JSONObject(bodyStr)
                    val uid = req.optInt("uid", DomainRulesManager.UID_EVERYBODY)
                    val domain = req.getString("domain")
                    val block = req.getBoolean("block")

                    val status = if (block) {
                        DomainRulesManager.DomainStatus.BLOCK
                    } else {
                        DomainRulesManager.DomainStatus.TRUST
                    }
                    DomainRulesManager.addDomainRule(domain, status, uid = uid)

                    if (req.optBoolean("killActiveConnections", true)) {
                        getVpnAdapter()?.closeConnections(listOf(uid.toString()), isUid = true, "lan-domain-rule")
                    }

                    writeHttpResponse(output, 200, "application/json", """{"ok":true}""")
                }

                method == "GET" && path == "/api/v1/quotas" -> {
                    val obj = JSONObject()
                    appQuotaLimits.forEach { (uid, limit) ->
                        val used = sessionUsageBytes[uid]?.get() ?: 0L
                        obj.put(uid.toString(), JSONObject().apply {
                            put("limitBytes", limit)
                            put("usedBytes", used)
                            put("tripped", quotaTrippedUids.contains(uid))
                        })
                    }
                    writeHttpResponse(output, 200, "application/json", obj.toString())
                }

                method == "POST" && path == "/api/v1/quotas" -> {
                    val req = JSONObject(bodyStr)
                    val uid = req.getInt("uid")
                    val limitMb = req.getDouble("limitMb")
                    val resetUsage = req.optBoolean("resetUsage", false)

                    if (resetUsage) {
                        sessionUsageBytes[uid]?.set(0L)
                        quotaTrippedUids.remove(uid)
                    }

                    if (limitMb <= 0.0) {
                        appQuotaLimits.remove(uid)
                        quotaTrippedUids.remove(uid)
                        saveQuotaRuleToDisk(uid, null, resetUsage)
                    } else {
                        val limitBytes = (limitMb * 1024.0 * 1024.0).toLong()
                        appQuotaLimits[uid] = limitBytes
                        quotaTrippedUids.remove(uid)
                        saveQuotaRuleToDisk(uid, limitBytes, resetUsage)
                        recordUsage(uid, 0L, 0L, getVpnAdapter)
                    }

                    writeHttpResponse(output, 200, "application/json", """{"ok":true}""")
                }

                method == "POST" && path == "/api/v1/connections/kill" -> {
                    val req = JSONObject(bodyStr)
                    val uid = req.getInt("uid")
                    getVpnAdapter()?.closeConnections(listOf(uid.toString()), isUid = true, "lan-manual-kill")
                    writeHttpResponse(output, 200, "application/json", """{"ok":true}""")
                }

                else -> {
                    writeHttpResponse(output, 404, "application/json", """{"error":"not_found"}""")
                }
            }
        }
    }

    private fun performWsHandshake(output: BufferedOutputStream, wsKey: String) {
        val digest = MessageDigest.getInstance("SHA-1")
            .digest((wsKey + WS_MAGIC_GUID).toByteArray(StandardCharsets.UTF_8))
        val acceptKey = Base64.encodeToString(digest, Base64.NO_WRAP)
        val response = buildString {
            append("HTTP/1.1 101 Switching Protocols\r\n")
            append("Upgrade: websocket\r\n")
            append("Connection: Upgrade\r\n")
            append("Sec-WebSocket-Accept: $acceptKey\r\n\r\n")
        }
        output.write(response.toByteArray(StandardCharsets.UTF_8))
        output.flush()
    }

    private fun broadcastWsFrame(text: String) {
        if (wsClients.isEmpty()) return
        val payload = text.toByteArray(StandardCharsets.UTF_8)
        val frame = ByteArrayOutputStream()
        frame.write(0x81)
        when {
            payload.size <= 125 -> frame.write(payload.size)
            payload.size <= 65535 -> {
                frame.write(126)
                frame.write((payload.size shr 8) and 0xFF)
                frame.write(payload.size and 0xFF)
            }
            else -> return
        }
        frame.write(payload)
        val raw = frame.toByteArray()

        for (client in wsClients) {
            try {
                synchronized(client) {
                    client.write(raw)
                    client.flush()
                }
            } catch (_: Exception) {
                wsClients.remove(client)
            }
        }
    }

    private fun writeHttpResponse(
        output: BufferedOutputStream,
        status: Int,
        contentType: String,
        body: String
    ) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        val header = buildString {
            append("HTTP/1.1 $status OK\r\n")
            append("Content-Type: $contentType; charset=utf-8\r\n")
            append("Content-Length: ${bytes.size}\r\n")
            append("Access-Control-Allow-Origin: *\r\n")
            append("Access-Control-Allow-Headers: Authorization, Content-Type\r\n")
            append("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n")
            append("Connection: close\r\n\r\n")
        }
        output.write(header.toByteArray(StandardCharsets.UTF_8))
        output.write(bytes)
        output.flush()
    }

    private fun readLineAscii(input: BufferedInputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = input.read()
            if (b == -1) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) {
                if (sb.isNotEmpty() && sb.last() == '\r') sb.deleteCharAt(sb.length - 1)
                return sb.toString()
            }
            sb.append(b.toChar())
            if (sb.length > 8192) return null
        }
    }

    private fun constantTimeEquals(a: String, b: String): Boolean {
        if (a.length != b.length) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].code xor b[i].code)
        return diff == 0
    }

    private fun getLanIpv4Address(): InetAddress? {
        val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
        for (intf in interfaces) {
            if (!intf.isUp || intf.isLoopback) continue
            for (addr in intf.inetAddresses) {
                if (!addr.isLoopbackAddress && addr is Inet4Address) {
                    return addr
                }
            }
        }
        return null
    }
}
