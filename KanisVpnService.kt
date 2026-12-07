package com.kanis.vpn.vpn

import android.app.Notification
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.system.OsConstants
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.kanis.vpn.KanisApp
import com.kanis.vpn.MainActivity
import com.kanis.vpn.R
import com.kanis.vpn.data.Graph
import com.kanis.vpn.util.Redactor
import io.nekohasekai.libbox.BoxService
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.net.InetSocketAddress
import java.util.concurrent.Executors
import io.nekohasekai.libbox.NetworkInterface as LibboxNetworkInterface

/**
 * Tunnel VPN réel : Android VpnService + moteur sing-box (libbox).
 * Aucun état n'est simulé : l'état « Connecté » n'est publié qu'après le retour de BoxService.start().
 */
class KanisVpnService : VpnService(), PlatformInterface {
    private val worker = Executors.newSingleThreadExecutor()
    private var box: BoxService? = null
    private var monitor: ConnectivityManager.NetworkCallback? = null
    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            VpnController.ACTION_START -> {
                showForeground(null)
                val id = intent.getStringExtra(VpnController.EXTRA_ID)
                worker.execute { connect(id) }
            }
            VpnController.ACTION_STOP -> worker.execute { disconnect() }
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() { worker.execute { disconnect() } }

    override fun onDestroy() {
        worker.execute { closeBox() }
        super.onDestroy()
    }

    // ---------------------------------------------------------------- cycle de vie

    private fun connect(profileId: String?) {
        try {
            if (box != null) closeBox()
            val profile = Graph.profiles.get(profileId) ?: throw IllegalStateException("Configuration introuvable")
            val opts = SetupOptions().apply {
                basePath = filesDir.path
                workingPath = (getExternalFilesDir(null) ?: filesDir).path
                tempPath = cacheDir.path
            }
            Libbox.setup(opts)
            val config = SingBoxConfig.build(profile.outbound)
            Libbox.checkConfig(config)
            val service = Libbox.newService(config, this)
            service.start()
            box = service
            VpnController.connectedAt.value = System.currentTimeMillis()
            VpnController.state.value = VpnController.State.Connected
            showForeground(profile.name)
        } catch (t: Throwable) {
            Log.e(TAG, "Échec de connexion : " + Redactor.redact(t.message))
            closeBox()
            VpnController.fail(t.message ?: t.javaClass.simpleName)
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun disconnect() {
        closeBox()
        VpnController.connectedAt.value = null
        VpnController.state.value = VpnController.State.Disconnected
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun closeBox() {
        try { box?.close() } catch (t: Throwable) { Log.w(TAG, "close: " + Redactor.redact(t.message)) }
        box = null
        stopMonitor()
    }

    private fun showForeground(profileName: String?) {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(
            this, 1, Intent(this, KanisVpnService::class.java).setAction(VpnController.ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        val n = NotificationCompat.Builder(this, KanisApp.CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(profileName?.let { getString(R.string.notif_connected, it) } ?: getString(R.string.state_connecting))
            .setContentIntent(open)
            .addAction(0, getString(R.string.notif_stop), stop)
            .setOngoing(true)
            .build()
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        ServiceCompat.startForeground(this, 1, n, type)
    }

    // ---------------------------------------------------------------- PlatformInterface (sing-box 1.11)

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
    override fun autoDetectInterfaceControl(fd: Int) { protect(fd) }

    override fun openTun(options: TunOptions): Int {
        val b = Builder().setSession("KANIS VPN").setMtu(options.mtu)
        val v4 = options.inet4Address
        while (v4.hasNext()) { val a = v4.next(); b.addAddress(a.address(), a.prefix()) }
        val v6 = options.inet6Address
        while (v6.hasNext()) { val a = v6.next(); b.addAddress(a.address(), a.prefix()) }
        if (options.autoRoute) {
            b.addDnsServer(options.dnsServerAddress.value)
            val r4 = options.inet4RouteAddress
            if (r4.hasNext()) { while (r4.hasNext()) { val a = r4.next(); b.addRoute(a.address(), a.prefix()) } }
            else if (options.inet4Address.hasNext()) b.addRoute("0.0.0.0", 0)
            val r6 = options.inet6RouteAddress
            if (r6.hasNext()) { while (r6.hasNext()) { val a = r6.next(); b.addRoute(a.address(), a.prefix()) } }
            else if (options.inet6Address.hasNext()) b.addRoute("::", 0)
        }
        val pfd = b.establish() ?: throw IllegalStateException("Android a refusé la création de l'interface VPN (permission révoquée ?)")
        return pfd.detachFd()
    }

    override fun useProcFS(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q

    override fun findConnectionOwner(
        ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int,
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        return try {
            cm.getConnectionOwnerUid(ipProtocol, InetSocketAddress(sourceAddress, sourcePort), InetSocketAddress(destinationAddress, destinationPort))
        } catch (_: Exception) { -1 }
    }

    override fun packageNameByUid(uid: Int): String = packageManager.getPackagesForUid(uid)?.firstOrNull().orEmpty()
    override fun uidByPackageName(packageName: String): Int = try { packageManager.getPackageUid(packageName, 0) } catch (_: Exception) { -1 }

    override fun usePlatformDefaultInterfaceMonitor(): Boolean = true

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val name = cm.getLinkProperties(network)?.interfaceName ?: return
                val index = try { java.net.NetworkInterface.getByName(name)?.index ?: return } catch (_: Exception) { return }
                setUnderlyingNetworks(arrayOf(network))
                listener.updateDefaultInterface(name, index, false, false)
            }
            override fun onLost(network: Network) { listener.updateDefaultInterface("", -1, false, false) }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        monitor = cb
        if (Build.VERSION.SDK_INT >= 31) cm.registerBestMatchingNetworkCallback(req, cb, android.os.Handler(mainLooper))
        else cm.requestNetwork(req, cb)
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) { stopMonitor() }

    private fun stopMonitor() {
        monitor?.let { try { cm.unregisterNetworkCallback(it) } catch (_: Exception) { } }
        monitor = null
    }

    override fun usePlatformInterfaceGetter(): Boolean = true

    override fun getInterfaces(): NetworkInterfaceIterator {
        val javaIfs = java.net.NetworkInterface.getNetworkInterfaces().toList()
        val list = mutableListOf<LibboxNetworkInterface>()
        for (network in cm.allNetworks) {
            val lp = cm.getLinkProperties(network) ?: continue
            val caps = cm.getNetworkCapabilities(network) ?: continue
            val j = javaIfs.firstOrNull { it.name == lp.interfaceName } ?: continue
            val i = LibboxNetworkInterface()
            i.name = j.name
            i.index = j.index
            i.mtu = j.mtu
            i.dnsServer = StringArray(lp.dnsServers.mapNotNull { it.hostAddress?.substringBefore('%') }.iterator())
            i.addresses = StringArray(j.interfaceAddresses.map { "${it.address.hostAddress?.substringBefore('%')}/${it.networkPrefixLength}" }.iterator())
            i.type = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                else -> Libbox.InterfaceTypeOther
            }
            var flags = 0
            if (j.isUp) flags = flags or OsConstants.IFF_UP or OsConstants.IFF_RUNNING
            if (j.isLoopback) flags = flags or OsConstants.IFF_LOOPBACK
            if (j.isPointToPoint) flags = flags or OsConstants.IFF_POINTOPOINT
            if (j.supportsMulticast()) flags = flags or OsConstants.IFF_MULTICAST
            i.flags = flags
            i.metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            list += i
        }
        return InterfaceArray(list.iterator())
    }

    override fun underNetworkExtension(): Boolean = false
    override fun includeAllNetworks(): Boolean = false
    override fun clearDNSCache() {}
    override fun readWIFIState(): WIFIState? = null
    override fun systemCertificates(): StringIterator = StringArray(emptyList<String>().iterator())
    override fun writeLog(message: String) { Log.d(TAG, Redactor.redact(message)) }
    override fun sendNotification(notification: io.nekohasekai.libbox.Notification) {}

    private class StringArray(private val it: Iterator<String>) : StringIterator {
        override fun len(): Int = 0
        override fun hasNext(): Boolean = it.hasNext()
        override fun next(): String = it.next()
    }

    private class InterfaceArray(private val it: Iterator<LibboxNetworkInterface>) : NetworkInterfaceIterator {
        override fun hasNext(): Boolean = it.hasNext()
        override fun next(): LibboxNetworkInterface = it.next()
    }

    companion object { private const val TAG = "KanisVPN" }
}
