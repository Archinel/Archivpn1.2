package com.archivpn.app.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.archivpn.app.security.ConfigCryptoManager
import com.archivpn.app.security.VpnConfigPayload
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

data class VpnServerProfile(
    val id: String,
    val name: String,
    val country: String,
    val protocol: String, // "TCP", "SNI", "DNS", "V2RAY", "SSH"
    val host: String,
    val port: Int,
    val sni: String = "",
    val payload: String = "",
    val dnsServer: String = "1.1.1.1",
    val v2rayJson: String = "",
    val sshUser: String = "",
    val sshPassword: String = "",
    val isEnabled: Boolean = true,
    val isLocked: Boolean = false,
    val boundAppInstanceId: String? = null
) {
    fun toPayload(): VpnConfigPayload = VpnConfigPayload(
        id = id,
        name = name,
        protocol = protocol,
        host = host,
        port = port,
        sni = sni,
        payload = payload,
        dnsServer = dnsServer,
        v2rayJson = v2rayJson,
        sshUser = sshUser,
        sshPassword = sshPassword,
        isLocked = isLocked,
        boundAppInstanceId = boundAppInstanceId
    )

    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("country", country)
        put("protocol", protocol)
        put("host", host)
        put("port", port)
        put("sni", sni)
        put("payload", payload)
        put("dnsServer", dnsServer)
        put("v2rayJson", v2rayJson)
        put("sshUser", sshUser)
        put("sshPassword", sshPassword)
        put("isEnabled", isEnabled)
        put("isLocked", isLocked)
        put("boundAppInstanceId", boundAppInstanceId ?: JSONObject.NULL)
    }

    companion object {
        fun fromJsonObject(obj: JSONObject): VpnServerProfile = VpnServerProfile(
            id = obj.optString("id", UUID.randomUUID().toString()),
            name = obj.optString("name", "Serveur Archivpn"),
            country = obj.optString("country", "FR"),
            protocol = obj.optString("protocol", "TCP"),
            host = obj.optString("host", ""),
            port = obj.optInt("port", 443),
            sni = obj.optString("sni", ""),
            payload = obj.optString("payload", ""),
            dnsServer = obj.optString("dnsServer", "1.1.1.1"),
            v2rayJson = obj.optString("v2rayJson", ""),
            sshUser = obj.optString("sshUser", ""),
            sshPassword = obj.optString("sshPassword", ""),
            isEnabled = obj.optBoolean("isEnabled", true),
            isLocked = obj.optBoolean("isLocked", false),
            boundAppInstanceId = obj.optString("boundAppInstanceId", "").takeIf {
                it.isNotBlank() && it != "null"
            }
        )

        fun fromPayload(payload: VpnConfigPayload, country: String = "IMPORT"): VpnServerProfile =
            VpnServerProfile(
                id = payload.id.ifBlank { UUID.randomUUID().toString() },
                name = payload.name,
                country = country,
                protocol = payload.protocol,
                host = payload.host,
                port = payload.port,
                sni = payload.sni,
                payload = payload.payload,
                dnsServer = payload.dnsServer.ifBlank { "1.1.1.1" },
                v2rayJson = payload.v2rayJson,
                sshUser = payload.sshUser,
                sshPassword = payload.sshPassword,
                isEnabled = true,
                isLocked = payload.isLocked,
                boundAppInstanceId = payload.boundAppInstanceId
            )
    }
}

class ServerRepository(context: Context) {

    private val prefs: SharedPreferences = createPrefs(context)

    init {
        if (prefs.getString(KEY_ADMIN_PIN_HASH, null) == null) {
            // PIN admin par défaut : "1234" (modifiable depuis l'espace Admin)
            prefs.edit().putString(KEY_ADMIN_PIN_HASH, ConfigCryptoManager.sha256("1234")).apply()
        }
        if (prefs.getString(KEY_SERVERS_JSON, null) == null) {
            saveServers(defaultServers())
        }
    }

    fun getAllServers(): List<VpnServerProfile> {
        val raw = prefs.getString(KEY_SERVERS_JSON, "[]") ?: "[]"
        val array = JSONArray(raw)
        val result = mutableListOf<VpnServerProfile>()
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            result.add(VpnServerProfile.fromJsonObject(obj))
        }
        return result
    }

    fun getEnabledServers(protocol: String? = null): List<VpnServerProfile> {
        return getAllServers().filter { server ->
            server.isEnabled && (protocol == null || server.protocol.equals(protocol, ignoreCase = true))
        }
    }

    fun addOrUpdateServer(server: VpnServerProfile) {
        val current = getAllServers().toMutableList()
        val index = current.indexOfFirst { it.id == server.id }
        if (index >= 0) {
            current[index] = server
        } else {
            current.add(0, server)
        }
        saveServers(current)
    }

    fun deleteServer(serverId: String) {
        val updated = getAllServers().filterNot { it.id == serverId }
        saveServers(updated)
    }

    fun toggleServerEnabled(serverId: String) {
        val updated = getAllServers().map { server ->
            if (server.id == serverId) server.copy(isEnabled = !server.isEnabled) else server
        }
        saveServers(updated)
    }

    fun setServerLocked(serverId: String, locked: Boolean) {
        val updated = getAllServers().map { server ->
            if (server.id == serverId) server.copy(isLocked = locked) else server
        }
        saveServers(updated)
    }

    fun verifyAdminPin(pin: String): Boolean {
        val storedHash = prefs.getString(KEY_ADMIN_PIN_HASH, null) ?: return false
        return ConfigCryptoManager.sha256(pin.trim()) == storedHash
    }

    fun updateAdminPin(newPin: String): Boolean {
        val cleaned = newPin.trim()
        if (cleaned.length < 4) return false
        prefs.edit().putString(KEY_ADMIN_PIN_HASH, ConfigCryptoManager.sha256(cleaned)).apply()
        return true
    }

    fun getTotalUsedBytes(): Long = prefs.getLong(KEY_TOTAL_USED_BYTES, 0L)

    fun addUsedBytes(deltaBytes: Long) {
        if (deltaBytes <= 0L) return
        val next = getTotalUsedBytes() + deltaBytes
        prefs.edit().putLong(KEY_TOTAL_USED_BYTES, next).apply()
    }

    fun resetUsedBytes() {
        prefs.edit().putLong(KEY_TOTAL_USED_BYTES, 0L).apply()
    }

    private fun saveServers(servers: List<VpnServerProfile>) {
        val array = JSONArray()
        servers.forEach { array.put(it.toJsonObject()) }
        prefs.edit().putString(KEY_SERVERS_JSON, array.toString()).apply()
    }

    private fun defaultServers(): List<VpnServerProfile> = listOf(
        VpnServerProfile(
            id = "srv-tcp-1",
            name = "Archivpn TCP Fast",
            country = "FR",
            protocol = "TCP",
            host = "tcp.archivpn.example.com",
            port = 80,
            payload = "GET / HTTP/1.1[crlf]Host: [host_port][crlf]Upgrade: websocket[crlf][crlf]",
            isEnabled = true
        ),
        VpnServerProfile(
            id = "srv-sni-1",
            name = "Archivpn TLS SNI",
            country = "DE",
            protocol = "SNI",
            host = "sni.archivpn.example.com",
            port = 443,
            sni = "www.cloudflare.com",
            isEnabled = true
        ),
        VpnServerProfile(
            id = "srv-dns-1",
            name = "Archivpn DNS Tunnel",
            country = "NL",
            protocol = "DNS",
            host = "dns.archivpn.example.com",
            port = 53,
            dnsServer = "1.1.1.1",
            isEnabled = true
        ),
        VpnServerProfile(
            id = "srv-v2ray-1",
            name = "Archivpn V2Ray Core",
            country = "US",
            protocol = "V2RAY",
            host = "v2ray.archivpn.example.com",
            port = 443,
            sni = "cdn.archivpn.example.com",
            v2rayJson = """{"v":"2","ps":"Archivpn V2Ray","add":"v2ray.archivpn.example.com","port":443,"net":"ws"}""",
            isEnabled = true
        ),
        VpnServerProfile(
            id = "srv-ssh-1",
            name = "Archivpn SSH Payload",
            country = "GB",
            protocol = "SSH",
            host = "ssh.archivpn.example.com",
            port = 22,
            payload = "CONNECT [host_port] HTTP/1.1[crlf][crlf]",
            sshUser = "archive_user",
            sshPassword = "",
            isEnabled = true
        )
    )

    companion object {
        private const val PREFS_NAME = "archivpn_repo_prefs"
        private const val KEY_SERVERS_JSON = "servers_json"
        private const val KEY_ADMIN_PIN_HASH = "admin_pin_hash"
        private const val KEY_TOTAL_USED_BYTES = "total_used_bytes"

        private fun createPrefs(context: Context): SharedPreferences {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            return EncryptedSharedPreferences.create(
                context,
                PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        }
    }
}
