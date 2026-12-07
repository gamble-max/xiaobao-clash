package org.xiaobaoclash.app.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import org.xiaobaoclash.app.MainActivity
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address

/**
 * Isolated foreground VPN service running in `android:process=":core"`.
 * Keeps `libxiaobao_core.so` alive even if the Flutter UI process is killed.
 */
class XiaoBaoVpnService : VpnService() {

    companion object {
        private const val TAG = "XiaoBaoVpnService"
        private const val CHANNEL_ID = "xiaobao_vpn_core"
        private const val NOTIFICATION_ID = 1001
        private const val TUN_MTU = 1500

        const val IPC_SOCKET_FILE = "xiaobao_core.sock"
        const val ACTIVE_CONFIG_FILE = "active_config.yaml"
        const val SETTINGS_FILE = "settings.json"

        const val ACTION_START = "org.xiaobaoclash.app.ACTION_START"
        const val ACTION_STOP = "org.xiaobaoclash.app.ACTION_STOP"
        const val ACTION_RESTART = "org.xiaobaoclash.app.ACTION_RESTART"
    }

    private var tunPfd: ParcelFileDescriptor? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    /**
     * Invoked from Rust `:core` via JNI (`(I)Z`) to exempt outbound proxy/direct
     * sockets from routing back into the local VPN TUN interface.
     */
    @Suppress("unused")
    fun protectSocket(fd: Int): Boolean {
        if (fd < 0) {
            return false
        }
        return runCatching { protect(fd) }
            .onFailure { Log.w(TAG, "VpnService.protect(fd=$fd) failed: ${it.message}") }
            .getOrDefault(false)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            ACTION_RESTART -> {
                teardownTunnelOnly()
                startTunnel()
                return START_STICKY
            }
            else -> {
                startTunnel()
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission revoked by system")
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    private fun loadSavedConfigYaml(): String? {
        val file = File(filesDir, ACTIVE_CONFIG_FILE)
        if (!file.exists() || !file.isFile) {
            return null
        }
        return runCatching {
            file.readText(Charsets.UTF_8).takeIf { it.isNotBlank() }
        }.onFailure {
            Log.w(TAG, "Failed to read ${file.name}: ${it.message}")
        }.getOrNull()
    }

    private fun loadConfiguredMtu(): Int {
        val file = File(filesDir, SETTINGS_FILE)
        if (!file.exists() || !file.isFile) {
            return TUN_MTU
        }
        return runCatching {
            val raw = file.readText(Charsets.UTF_8)
            val m = Regex("\"mtu\"\\s*:\\s*(\\d+)").find(raw)
            val parsed = m?.groupValues?.getOrNull(1)?.toIntOrNull() ?: TUN_MTU
            parsed.coerceIn(576, 9000)
        }.getOrDefault(TUN_MTU)
    }

    private fun startTunnel() {
        promoteForeground()

        val protectHooked = CoreBridge.registerProtectCallbackSafe(this)
        Log.i(TAG, "CoreBridge protect callback registered=$protectHooked")

        val ipcSocket = File(filesDir, IPC_SOCKET_FILE).absolutePath
        val savedYaml = loadSavedConfigYaml()
        val initRc = CoreBridge.nativeInit(ipcSocket, savedYaml)
        Log.i(
            TAG,
            "CoreBridge.nativeInit rc=$initRc version=${CoreBridge.nativeVersion()} hasConfig=${savedYaml != null}",
        )

        if (tunPfd != null) {
            Log.i(TAG, "TUN already established (fd=${tunPfd?.fd})")
            return
        }

        val activeMtu = loadConfiguredMtu()
        val builder = Builder()
            .setSession("XiaobaoClash")
            .setMtu(activeMtu)
            .addAddress("172.19.0.1", 30)
            .addAddress("fdfe:dcba:9876::1", 126)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("172.19.0.2")

        runCatching { builder.addDisallowedApplication(packageName) }
            .onFailure { Log.w(TAG, "addDisallowedApplication failed: ${it.message}") }

        val pfd = builder.establish()
        if (pfd == null) {
            Log.e(TAG, "VpnService.Builder.establish() returned null")
            stopForegroundCompat()
            stopSelf()
            return
        }
        tunPfd = pfd

        // Pass saved YAML if valid so :core starts with the persisted subscription cleanly;
        // if saved YAML failed validation during nativeInit (-2), still start TUN so user can recover via UI.
        val yamlForStart = if (initRc == 0) savedYaml else null
        val startRc = CoreBridge.nativeStartVpn(pfd.fd, activeMtu, yamlForStart)
        Log.i(TAG, "CoreBridge.nativeStartVpn fd=${pfd.fd} mtu=$activeMtu rc=$startRc")
        if (startRc != 0) {
            Log.e(TAG, "nativeStartVpn returned non-zero rc=$startRc; tearing down TUN")
            stopTunnel()
            return
        }
        registerNetworkObserver()
    }

    private fun teardownTunnelOnly() {
        unregisterNetworkObserver()
        runCatching { CoreBridge.nativeStopVpn() }
        runCatching { tunPfd?.close() }
        tunPfd = null
    }

    private fun stopTunnel() {
        teardownTunnelOnly()
        stopForegroundCompat()
        stopSelf()
    }

    private fun promoteForeground() {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "XiaobaoClash Core",
                NotificationManager.IMPORTANCE_LOW,
            )
            manager?.createNotificationChannel(ch)
        }

        val launchIntent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val notification = builder
            .setContentTitle("XiaobaoClash")
            .setContentText("Core (:core) running in background")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun registerNetworkObserver() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N || networkCallback != null) {
            return
        }
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(
                network: Network,
                caps: NetworkCapabilities,
            ) {
                val lp = cm.getLinkProperties(network)
                notifyRustNetwork(caps, lp)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                val caps = cm.getNetworkCapabilities(network)
                notifyRustNetwork(caps, linkProperties)
            }

            override fun onLost(network: Network) {
                CoreBridge.nativeNotifyNetworkChange(0, hasIpv4 = false, hasIpv6 = false)
            }
        }
        networkCallback = cb
        runCatching {
            cm.activeNetwork?.let { active ->
                notifyRustNetwork(cm.getNetworkCapabilities(active), cm.getLinkProperties(active))
            }
            cm.registerDefaultNetworkCallback(cb)
        }.onFailure { Log.w(TAG, "registerDefaultNetworkCallback failed: ${it.message}") }
    }

    private fun unregisterNetworkObserver() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun notifyRustNetwork(caps: NetworkCapabilities?, lp: LinkProperties?) {
        val kind = when {
            caps == null -> 0
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 1
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 3
            else -> 4
        }
        val addrs = lp?.linkAddresses?.map { it.address }.orEmpty()
        val hasV4 = addrs.any { it is Inet4Address && !it.isLoopbackAddress }
        val hasV6 = addrs.any { it is Inet6Address && !it.isLoopbackAddress && !it.isLinkLocalAddress }
        CoreBridge.nativeNotifyNetworkChange(kind, hasV4, hasV6)
    }
}
