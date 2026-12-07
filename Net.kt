package com.kanis.vpn.net

import com.kanis.vpn.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

sealed interface UpdateResult {
    data object NotConfigured : UpdateResult
    data object UpToDate : UpdateResult
    data class Available(val versionName: String, val url: String) : UpdateResult
    data class Failed(val message: String) : UpdateResult
}

object Net {
    private fun get(url: String): String {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 8000; c.readTimeout = 8000
        try {
            if (c.responseCode !in 200..299) throw IllegalStateException("HTTP ${c.responseCode}")
            return c.inputStream.bufferedReader().use { it.readText() }
        } finally { c.disconnect() }
    }

    /** Adresse IP publique vue depuis Internet (null si indisponible). */
    suspend fun publicIp(): String? = withContext(Dispatchers.IO) {
        try { get("https://api.ipify.org").trim().takeIf { it.length in 3..45 } } catch (_: Exception) { null }
    }

    /**
     * Lit version.json : {"versionCode": 2, "versionName": "1.0.1", "downloadUrl": "https://..."}
     * et le compare à la version installée.
     */
    suspend fun checkUpdate(
        url: String = BuildConfig.UPDATE_URL,
        installedCode: Int = BuildConfig.VERSION_CODE,
    ): UpdateResult = withContext(Dispatchers.IO) {
        if (url.isBlank()) return@withContext UpdateResult.NotConfigured
        if (!url.startsWith("https://")) return@withContext UpdateResult.Failed("source non HTTPS")
        try {
            val j = JSONObject(get(url))
            val code = j.getInt("versionCode")
            if (code <= installedCode) UpdateResult.UpToDate
            else {
                val dl = j.getString("downloadUrl")
                if (!dl.startsWith("https://")) UpdateResult.Failed("lien de téléchargement non HTTPS")
                else UpdateResult.Available(j.optString("versionName", code.toString()), dl)
            }
        } catch (e: Exception) {
            UpdateResult.Failed(e.message ?: e.javaClass.simpleName)
        }
    }
}
