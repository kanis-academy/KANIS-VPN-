package com.kanis.vpn.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.kanis.vpn.vpn.ParsedProfile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

object Graph {
    lateinit var profiles: ProfileStore
    lateinit var settings: SettingsStore
    fun init(ctx: Context) {
        profiles = ProfileStore(ctx.applicationContext)
        settings = SettingsStore(ctx.applicationContext)
    }
}

data class Profile(
    val id: String,
    val name: String,
    val protocol: String,
    val server: String,
    val port: Int,
    val outbound: String,
    /** true = configuration fournie par un revendeur/admin : export interdit. */
    val locked: Boolean = false,
)

/** Les configurations (UUID, mots de passe…) sont chiffrées au repos (AES-256, Android Keystore). */
class ProfileStore(ctx: Context) {
    private val prefs: SharedPreferences = EncryptedSharedPreferences.create(
        ctx, "kanis_profiles",
        MasterKey.Builder(ctx).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )
    private val state = MutableStateFlow(load())
    val profiles: StateFlow<List<Profile>> = state

    private fun load(): List<Profile> = try {
        val a = JSONArray(prefs.getString("list", "[]"))
        (0 until a.length()).map {
            val o = a.getJSONObject(it)
            Profile(o.getString("id"), o.getString("name"), o.getString("protocol"), o.getString("server"),
                o.getInt("port"), o.getString("outbound"), o.optBoolean("locked", false))
        }
    } catch (_: Exception) { emptyList() }

    private fun persist(list: List<Profile>) {
        val a = JSONArray()
        list.forEach {
            a.put(JSONObject().put("id", it.id).put("name", it.name).put("protocol", it.protocol)
                .put("server", it.server).put("port", it.port).put("outbound", it.outbound).put("locked", it.locked))
        }
        prefs.edit().putString("list", a.toString()).apply()
        state.value = list
    }

    fun get(id: String?): Profile? = state.value.firstOrNull { it.id == id }

    fun add(parsed: List<ParsedProfile>, locked: Boolean = false): Int {
        val added = parsed.map {
            Profile(UUID.randomUUID().toString(), it.name, it.protocol, it.server, it.port, it.outbound.toString(), locked)
        }
        persist(state.value + added)
        return added.size
    }

    fun update(id: String, name: String, p: ParsedProfile) =
        persist(state.value.map {
            if (it.id == id) it.copy(name = name.ifBlank { p.name }, protocol = p.protocol, server = p.server,
                port = p.port, outbound = p.outbound.toString()) else it
        })

    fun remove(id: String) = persist(state.value.filter { it.id != id })
}

class SettingsStore(ctx: Context) {
    private val p = ctx.getSharedPreferences("kanis_settings", Context.MODE_PRIVATE)
    val theme = MutableStateFlow(p.getInt("theme", 0))
    val selectedId = MutableStateFlow(p.getString("selected", null))

    fun setTheme(i: Int) { p.edit().putInt("theme", i).apply(); theme.value = i }
    fun setSelected(id: String?) { p.edit().putString("selected", id).apply(); selectedId.value = id }
}
