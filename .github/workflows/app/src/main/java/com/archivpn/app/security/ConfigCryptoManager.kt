package com.archivpn.app.security

import android.util.Base64
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class VpnConfigPayload(
    val id: String,
    val name: String,
    val protocol: String,
    val host: String,
    val port: Int,
    val sni: String = "",
    val payload: String = "",
    val dnsServer: String = "",
    val v2rayJson: String = "",
    val sshUser: String = "",
    val sshPassword: String = "",
    val isLocked: Boolean = false,
    val boundAppInstanceId: String? = null
) {
    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("protocol", protocol)
        put("host", host)
        put("port", port)
        put("sni", sni)
        put("payload", payload)
        put("dnsServer", dnsServer)
        put("v2rayJson", v2rayJson)
        put("sshUser", sshUser)
        put("sshPassword", sshPassword)
        put("isLocked", isLocked)
        put("boundAppInstanceId", boundAppInstanceId ?: JSONObject.NULL)
    }

    companion object {
        fun fromJsonObject(obj: JSONObject): VpnConfigPayload = VpnConfigPayload(
            id = obj.optString("id", ""),
            name = obj.optString("name", "Config Archivpn"),
            protocol = obj.optString("protocol", "TCP"),
            host = obj.optString("host", ""),
            port = obj.optInt("port", 443),
            sni = obj.optString("sni", ""),
            payload = obj.optString("payload", ""),
            dnsServer = obj.optString("dnsServer", ""),
            v2rayJson = obj.optString("v2rayJson", ""),
            sshUser = obj.optString("sshUser", ""),
            sshPassword = obj.optString("sshPassword", ""),
            isLocked = obj.optBoolean("isLocked", false),
            boundAppInstanceId = obj.optString("boundAppInstanceId", "").takeIf {
                it.isNotBlank() && it != "null"
            }
        )
    }
}

object ConfigCryptoManager {

    private const val APP_SECRET_PEPPER = "ARCHIVPN_SECRET_KEY_V1_CHANGE_IN_PROD"
    private const val PBKDF2_ITERATIONS = 10_000
    private const val KEY_LENGTH_BITS = 256
    private const val GCM_TAG_LENGTH_BITS = 128
    private const val IV_LENGTH_BYTES = 12
    private const val SALT_LENGTH_BYTES = 16
    private const val PREFIX = "ARCHIVPN1:"

    private fun deriveKey(targetInstanceId: String?, salt: ByteArray): SecretKeySpec {
        val normalizedBinding = targetInstanceId?.trim()?.uppercase().orEmpty()
        val material = "$APP_SECRET_PEPPER|$normalizedBinding"
        val spec = PBEKeySpec(material.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_LENGTH_BITS)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val keyBytes = factory.generateSecret(spec).encoded
        return SecretKeySpec(keyBytes, "AES")
    }

    fun exportEncryptedConfig(
        config: VpnConfigPayload,
        lockConfig: Boolean,
        bindToAppInstanceId: String?
    ): String {
        val cleanBoundId = bindToAppInstanceId?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        val configToExport = config.copy(
            isLocked = lockConfig,
            boundAppInstanceId = cleanBoundId
        )

        val random = SecureRandom()
        val salt = ByteArray(SALT_LENGTH_BYTES).also { random.nextBytes(it) }
        val iv = ByteArray(IV_LENGTH_BYTES).also { random.nextBytes(it) }

        val key = deriveKey(cleanBoundId, salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv))

        val plainBytes = configToExport.toJsonObject().toString().toByteArray(StandardCharsets.UTF_8)
        val cipherBytes = cipher.doFinal(plainBytes)

        val envelope = JSONObject().apply {
            put("boundId", cleanBoundId ?: "")
            put("salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
            put("data", Base64.encodeToString(cipherBytes, Base64.NO_WRAP))
        }

        val encodedEnvelope = Base64.encodeToString(
            envelope.toString().toByteArray(StandardCharsets.UTF_8),
            Base64.NO_WRAP
        )
        return "$PREFIX$encodedEnvelope"
    }

    fun importEncryptedConfig(
        exportedString: String,
        currentAppInstanceId: String
    ): Result<VpnConfigPayload> {
        return try {
            val trimmed = exportedString.trim()
            if (!trimmed.startsWith(PREFIX)) {
                return Result.failure(IllegalArgumentException("Format de configuration Archivpn invalide."))
            }

            val rawJson = String(
                Base64.decode(trimmed.removePrefix(PREFIX), Base64.DEFAULT),
                StandardCharsets.UTF_8
            )
            val envelope = JSONObject(rawJson)
            val boundId = envelope.optString("boundId", "").trim().uppercase()
            val normalizedCurrentId = currentAppInstanceId.trim().uppercase()

            if (boundId.isNotEmpty() && boundId != normalizedCurrentId) {
                return Result.failure(
                    SecurityException("Configuration verrouillée pour l'ID $boundId. Votre ID est $normalizedCurrentId.")
                )
            }

            val salt = Base64.decode(envelope.optString("salt", ""), Base64.DEFAULT)
            val iv = Base64.decode(envelope.optString("iv", ""), Base64.DEFAULT)
            val cipherBytes = Base64.decode(envelope.optString("data", ""), Base64.DEFAULT)

            val key = deriveKey(boundId.takeIf { it.isNotEmpty() }, salt)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv))

            val plainJson = String(cipher.doFinal(cipherBytes), StandardCharsets.UTF_8)
            val payload = VpnConfigPayload.fromJsonObject(JSONObject(plainJson))

            if (payload.boundAppInstanceId != null &&
                payload.boundAppInstanceId.trim().uppercase() != normalizedCurrentId
            ) {
                return Result.failure(SecurityException("ID d'application non autorisé pour cette configuration."))
            }

            Result.success(payload)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun sha256(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(input.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }
}
