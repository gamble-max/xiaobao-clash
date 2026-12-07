package org.xiaobaoclash.app.core

import android.util.Log

/**
 * JNI bridge loaded exclusively inside the `:core` VpnService process.
 */
object CoreBridge {
    private const val TAG = "CoreBridge"

    init {
        System.loadLibrary("xiaobao_core")
    }

    external fun nativeVersion(): String

    external fun nativeInit(ipcSocketPath: String, configYaml: String?): Int

    external fun nativeStartVpn(tunFd: Int, mtu: Int, configYaml: String?): Int

    external fun nativeStopVpn(): Int

    external fun nativeNotifyNetworkChange(
        networkType: Int,
        hasIpv4: Boolean,
        hasIpv6: Boolean,
    ): Int

    external fun nativeGetStatusJson(): String

    /**
     * Registers a service object implementing `protectSocket(fd: Int): Boolean`
     * so Rust `:core` can invoke Android `VpnService.protect(fd)` natively.
     */
    external fun nativeRegisterProtectCallback(service: Any): Int

    /**
     * Safely attempts to register the socket protection callback without crashing
     * if running against a core build where the JNI hook is not yet exported.
     */
    fun registerProtectCallbackSafe(service: Any): Boolean {
        return try {
            nativeRegisterProtectCallback(service) == 0
        } catch (e: UnsatisfiedLinkError) {
            Log.w(TAG, "nativeRegisterProtectCallback unavailable in current libxiaobao_core.so: ${e.message}")
            false
        } catch (e: Throwable) {
            Log.w(TAG, "nativeRegisterProtectCallback failed: ${e.message}")
            false
        }
    }
}
