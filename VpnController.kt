package com.kanis.vpn.vpn

import android.content.Context
import android.content.Intent
import com.kanis.vpn.util.Redactor
import kotlinx.coroutines.flow.MutableStateFlow

/** État réel du tunnel, publié par KanisVpnService et lu par l'interface. */
object VpnController {
    sealed interface State {
        data object Disconnected : State
        data object Connecting : State
        data object Connected : State
        data class Error(val message: String) : State
    }

    const val ACTION_START = "com.kanis.vpn.START"
    const val ACTION_STOP = "com.kanis.vpn.STOP"
    const val EXTRA_ID = "profile_id"

    val state = MutableStateFlow<State>(State.Disconnected)
    val connectedAt = MutableStateFlow<Long?>(null)
    val activeProfileId = MutableStateFlow<String?>(null)

    fun start(ctx: Context, profileId: String) {
        activeProfileId.value = profileId
        state.value = State.Connecting
        ctx.startForegroundService(
            Intent(ctx, KanisVpnService::class.java).setAction(ACTION_START).putExtra(EXTRA_ID, profileId)
        )
    }

    fun stop(ctx: Context) {
        ctx.startService(Intent(ctx, KanisVpnService::class.java).setAction(ACTION_STOP))
    }

    fun fail(message: String?) {
        connectedAt.value = null
        state.value = State.Error(Redactor.redact(message).ifBlank { "Erreur inconnue" })
    }
}
