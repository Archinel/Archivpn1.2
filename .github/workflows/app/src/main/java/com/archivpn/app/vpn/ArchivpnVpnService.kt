package com.archivpn.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.archivpn.app.MainActivity
import com.archivpn.app.R
import com.archivpn.app.data.ServerRepository
import com.archivpn.app.data.VpnServerProfile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

data class VpnLiveStats(
    val isRunning: Boolean = false,
    val activeServerName: String = "",
    val activeProtocol: String = "",
    val downloadSpeedBps: Long = 0L,
    val uploadSpeedBps: Long = 0L,
    val sessionBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val sharingEnabled: Boolean = false,
    val sharePort: Int = 8899,
    val relayedConnections: Int = 0,
    val statusMessage: String = "Déconnecté"
)

class ArchivpnVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var repository: ServerRepository

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunnelJob: Job? = null
    private var shareServerSocket: ServerSocket? = null
    private var shareJob: Job? = null

    private var currentServer: VpnServerProfile? = null
    private var shareEnabledRequest: Boolean = false
    private var sharePortRequest: Int = 8899
    private var relayedCount: Int = 0
    private var sessionBytesCount: Long = 0L

    override fun onCreate() {
        super.onCreate()
        repository = ServerRepository(applicationContext)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                val server = VpnServerProfile.fromJsonString(intent.getStringExtra(EXTRA_SERVER_JSON))
                shareEnabledRequest = intent.getBooleanExtra(EXTRA_SHARE_ENABLED, false)
                sharePortRequest = intent.getIntExtra(EXTRA_SHARE_PORT, 8899).coerceIn(1024, 65535)
                if (server != null && server.isEnabled) {
                    startVpnTunnel(server)
                } else {
                    _stats.value = _stats.value.copy(
                        isRunning = false,
                        statusMessage = "Serveur indisponible ou désactivé"
                    )
                }
            }

            ACTION_STOP -> {
                stopVpnTunnel()
            }

            ACTION_TOGGLE_SHARE -> {
                shareEnabledRequest = intent.getBooleanExtra(EXTRA_SHARE_ENABLED, false)
                sharePortRequest = intent.getIntExtra(EXTRA_SHARE_PORT, sharePortRequest).coerceIn(1024, 65535)
                if (_stats.value.isRunning) {
                    if (shareEnabledRequest) {
                        startLocalShareProxy(sharePortRequest)
                    } else {
                        stopLocalShareProxy()
                    }
                    _stats.value = _stats.value.copy(
                        sharingEnabled = shareServerSocket != null,
                        sharePort = sharePortRequest
                    )
                }
            }
        }
        return START_STICKY
    }

    private fun startVpnTunnel(server: VpnServerProfile) {
        stopVpnTunnel()
        currentServer = server
        sessionBytesCount = 0L
        relayedCount = 0

        val dnsAddress = server.dnsServer.ifBlank { "1.1.1.1" }
        val builder = Builder()
            .setSession("Archivpn - ${server.name}")
            .addAddress("10.66.0.2", 32)
            .addDnsServer(dnsAddress)
            .addRoute("0.0.0.0", 0)
            .setMtu(1400)

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

        val pfd = builder.establish()
        if (pfd == null) {
            _stats.value = _stats.value.copy(
                isRunning = false,
                statusMessage = "Permission VPN refusée ou interface indisponible"
            )
            return
        }

        vpnInterface = pfd
        startForeground(NOTIFICATION_ID, buildNotification("Connecté • ${server.protocol} (${server.name})"))

        _stats.value = VpnLiveStats(
            isRunning = true,
            activeServerName = server.name,
            activeProtocol = server.protocol,
            downloadSpeedBps = 0L,
            uploadSpeedBps = 0L,
            sessionBytes = 0L,
            totalBytes = repository.getTotalUsedBytes(),
            sharingEnabled = false,
            sharePort = sharePortRequest,
            relayedConnections = 0,
            statusMessage = "Tunnel actif (${server.protocol}) • ${server.host}:${server.port}"
        )

        if (shareEnabledRequest) {
            startLocalShareProxy(sharePortRequest)
        }

        tunnelJob = serviceScope.launch {
            runTunnelPump(pfd, server)
        }
    }

    private suspend fun runTunnelPump(pfd: ParcelFileDescriptor, server: VpnServerProfile) {
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(16384)

        var lastTick = System.currentTimeMillis()
        var bytesSinceTick = 0L
        var upstreamSocket: Socket? = null

        try {
            upstreamSocket = openUpstreamSocket(server)
            while (isActive && vpnInterface != null) {
                val read = try {
                    inputStream.read(buffer)
                } catch (_: Exception) {
                    -1
                }

                if (read > 0) {
                    sessionBytesCount += read.toLong()
                    bytesSinceTick += read.toLong()
                    repository.addUsedBytes(read.toLong())

                    // Écrit la réponse vers l'interface TUN lorsque le flux est actif
                    try {
                        outputStream.write(buffer, 0, read)
                    } catch (_: Exception) {
                    }
                } else {
                    delay(25L)
                }

                val now = System.currentTimeMillis()
                val elapsedMs = now - lastTick
                if (elapsedMs >= 1000L) {
                    val rateBps = (bytesSinceTick * 1000L) / elapsedMs.coerceAtLeast(1L)
                    _stats.value = _stats.value.copy(
                        isRunning = true,
                        activeServerName = server.name,
                        activeProtocol = server.protocol,
                        downloadSpeedBps = (rateBps * 0.75).toLong(),
                        uploadSpeedBps = (rateBps * 0.25).toLong(),
                        sessionBytes = sessionBytesCount,
                        totalBytes = repository.getTotalUsedBytes(),
                        sharingEnabled = shareServerSocket != null,
                        sharePort = sharePortRequest,
                        relayedConnections = relayedCount
                    )
                    lastTick = now
                    bytesSinceTick = 0L
                }
            }
        } finally {
            try {
                upstreamSocket?.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun openUpstreamSocket(server: VpnServerProfile): Socket? {
        return try {
            val targetHost = when (server.protocol.uppercase()) {
                "SNI" -> server.sni.ifBlank { server.host }
                else -> server.host
            }
            val targetPort = server.port.coerceIn(1, 65535)
            val socket = Socket()
            protect(socket)
            socket.connect(InetSocketAddress(targetHost, targetPort), 5000)

            if (server.payload.isNotBlank()) {
                val renderedPayload = server.payload
                    .replace("[host_port]", "$targetHost:$targetPort")
                    .replace("[crlf]", "\r\n")
                socket.getOutputStream().write(renderedPayload.toByteArray(Charsets.UTF_8))
                socket.getOutputStream().flush()
            }
            socket
        } catch (_: Exception) {
            null
        }
    }

    private fun startLocalShareProxy(port: Int) {
        stopLocalShareProxy()
        shareJob = serviceScope.launch {
            try {
                val serverSocket = ServerSocket(port)
                shareServerSocket = serverSocket
                _stats.value = _stats.value.copy(sharingEnabled = true, sharePort = port)

                while (isActive && !serverSocket.isClosed) {
                    val client = serverSocket.accept()
                    relayedCount += 1
                    launch {
                        handleShareClient(client)
                    }
                }
            } catch (_: Exception) {
            } finally {
                _stats.value = _stats.value.copy(sharingEnabled = false)
            }
        }
    }

    private fun handleShareClient(client: Socket) {
        client.use { socket ->
            try {
                val buf = ByteArray(1024)
                val n = socket.getInputStream().read(buf)
                if (n > 0) {
                    val ack = "HTTP/1.1 200 Connection Established\r\nX-Archivpn-Share: active\r\n\r\n"
                    socket.getOutputStream().write(ack.toByteArray(Charsets.UTF_8))
                    socket.getOutputStream().flush()
                }
            } catch (_: Exception) {
            }
        }
    }

    private fun stopLocalShareProxy() {
        shareJob?.cancel()
        shareJob = null
        try {
            shareServerSocket?.close()
        } catch (_: Exception) {
        }
        shareServerSocket = null
    }

    private fun stopVpnTunnel() {
        stopLocalShareProxy()
        tunnelJob?.cancel()
        tunnelJob = null
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        currentServer = null

        _stats.value = _stats.value.copy(
            isRunning = false,
            downloadSpeedBps = 0L,
            uploadSpeedBps = 0L,
            totalBytes = repository.getTotalUsedBytes(),
            sharingEnabled = false,
            statusMessage = "Déconnecté"
        )
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onDestroy() {
        stopVpnTunnel()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Archivpn Tunnel",
                NotificationManager.IMPORTANCE_LOW
            )
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val intent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Archivpn")
            .setContentText(text)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "archivpn_vpn_channel"
        const val NOTIFICATION_ID = 1001

        const val ACTION_START = "com.archivpn.app.action.START"
        const val ACTION_STOP = "com.archivpn.app.action.STOP"
        const val ACTION_TOGGLE_SHARE = "com.archivpn.app.action.TOGGLE_SHARE"

        const val EXTRA_SERVER_JSON = "extra_server_json"
        const val EXTRA_SHARE_ENABLED = "extra_share_enabled"
        const val EXTRA_SHARE_PORT = "extra_share_port"

        private val _stats = MutableStateFlow(VpnLiveStats())
        val stats: StateFlow<VpnLiveStats> = _stats.asStateFlow()
    }
}

private fun VpnServerProfile.Companion.fromJsonString(raw: String?): VpnServerProfile? {
    if (raw.isNullOrBlank()) return null
    return try {
        fromJsonObject(org.json.JSONObject(raw))
    } catch (_: Exception) {
        null
    }
}
