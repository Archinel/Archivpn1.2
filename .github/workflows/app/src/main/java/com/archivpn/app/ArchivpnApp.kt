package com.archivpn.app

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.util.UUID

class ArchivpnApp : Application() {

    lateinit var appInstanceId: String
        private set

    override fun onCreate() {
        super.onCreate()
        appInstanceId = getOrCreateAppInstanceId(this)
    }

    companion object {
        private const val PREFS_NAME = "archivpn_secure_prefs"
        private const val KEY_APP_INSTANCE_ID = "app_instance_id"

        private fun getSecurePrefs(context: Context): SharedPreferences {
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

        fun getOrCreateAppInstanceId(context: Context): String {
            val prefs = getSecurePrefs(context)
            val existingId = prefs.getString(KEY_APP_INSTANCE_ID, null)
            if (!existingId.isNullOrBlank()) {
                return existingId
            }

            val generatedId = "ARCHI-${UUID.randomUUID().toString().uppercase()}"
            prefs.edit().putString(KEY_APP_INSTANCE_ID, generatedId).apply()
            return generatedId
        }
    }
}
