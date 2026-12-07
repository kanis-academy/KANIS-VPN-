package com.kanis.vpn

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import com.kanis.vpn.data.Graph

class KanisApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Graph.init(this)
        val ch = NotificationChannel(CHANNEL_ID, "VPN", NotificationManager.IMPORTANCE_LOW)
        getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
    }

    companion object { const val CHANNEL_ID = "kanis_vpn" }
}
