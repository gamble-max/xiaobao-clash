package org.xiaobaoclash.app

import android.Manifest
import android.app.Activity
import android.content.ContentValues
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import android.util.Log
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.xiaobaoclash.app.core.XiaoBaoVpnService
import java.io.File

class MainActivity : FlutterActivity() {

    companion object {
        private const val TAG = "MainActivity"
        private const val CHANNEL = "org.xiaobaoclash.app/vpn"
        private const val REQ_VPN_PREPARE = 4001
        private const val REQ_POST_NOTIFICATIONS = 4002
    }

    private var pendingPrepareResult: MethodChannel.Result? = null
    private var notificationPrompted: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        requestNotificationsGracefully()
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "getIpcSocketPath" -> {
                        result.success(File(filesDir, XiaoBaoVpnService.IPC_SOCKET_FILE).absolutePath)
                    }
                    "getActiveConfigPath" -> {
                        result.success(File(filesDir, XiaoBaoVpnService.ACTIVE_CONFIG_FILE).absolutePath)
                    }
                    "saveConfigYaml" -> handleSaveConfigYaml(call.arguments, result)
                    "loadConfigYaml" -> handleLoadConfigYaml(result)
                    "saveProfilesJson" -> handleSaveProfilesJson(call.arguments, result)
                    "loadProfilesJson" -> handleLoadProfilesJson(result)
                    "saveSettingsJson" -> handleSaveSettingsJson(call.arguments, result)
                    "loadSettingsJson" -> handleLoadSettingsJson(result)
                    "collectAndroidLogcat" -> handleCollectAndroidLogcat(result)
                    "exportDiagnosticLog" -> handleExportDiagnosticLog(call.arguments, result)
                    "startVpn" -> handleStartVpn(result)
                    "restartVpn" -> handleRestartVpn(result)
                    "stopVpn" -> {
                        val stopIntent = Intent(this, XiaoBaoVpnService::class.java)
                            .setAction(XiaoBaoVpnService.ACTION_STOP)
                        runCatching { startService(stopIntent) }
                            .onFailure { Log.w(TAG, "stopVpn startService warning: ${it.message}") }
                        result.success(true)
                    }
                    else -> result.notImplemented()
                }
            }
    }

    private fun handleSaveConfigYaml(arguments: Any?, result: MethodChannel.Result) {
        val yaml: String? = when (arguments) {
            is String -> arguments
            is Map<*, *> -> arguments["yaml"] as? String
            else -> null
        }
        if (yaml == null) {
            result.error("INVALID_ARGS", "Expected YAML string", null)
            return
        }
        try {
            val target = File(filesDir, XiaoBaoVpnService.ACTIVE_CONFIG_FILE)
            val tmp = File(filesDir, "${XiaoBaoVpnService.ACTIVE_CONFIG_FILE}.tmp")
            tmp.writeText(yaml, Charsets.UTF_8)
            if (!tmp.renameTo(target)) {
                target.writeText(yaml, Charsets.UTF_8)
                tmp.delete()
            }
            result.success(target.absolutePath)
        } catch (e: Exception) {
            result.error("SAVE_CONFIG_FAILED", e.message, null)
        }
    }

    private fun handleLoadConfigYaml(result: MethodChannel.Result) {
        try {
            val file = File(filesDir, XiaoBaoVpnService.ACTIVE_CONFIG_FILE)
            if (!file.exists() || !file.isFile) {
                result.success(null)
            } else {
                result.success(file.readText(Charsets.UTF_8))
            }
        } catch (e: Exception) {
            result.error("LOAD_CONFIG_FAILED", e.message, null)
        }
    }

    private fun handleSaveProfilesJson(arguments: Any?, result: MethodChannel.Result) {
        val raw = arguments as? String
        if (raw == null) {
            result.error("INVALID_ARGS", "Expected JSON string", null)
            return
        }
        try {
            val target = File(filesDir, "profiles.json")
            val tmp = File(filesDir, "profiles.json.tmp")
            tmp.writeText(raw, Charsets.UTF_8)
            if (!tmp.renameTo(target)) {
                target.writeText(raw, Charsets.UTF_8)
                tmp.delete()
            }
            result.success(target.absolutePath)
        } catch (e: Exception) {
            result.error("SAVE_PROFILES_FAILED", e.message, null)
        }
    }

    private fun handleLoadProfilesJson(result: MethodChannel.Result) {
        try {
            val file = File(filesDir, "profiles.json")
            if (!file.exists() || !file.isFile) {
                result.success(null)
            } else {
                result.success(file.readText(Charsets.UTF_8))
            }
        } catch (e: Exception) {
            result.error("LOAD_PROFILES_FAILED", e.message, null)
        }
    }

    private fun handleSaveSettingsJson(arguments: Any?, result: MethodChannel.Result) {
        val raw = arguments as? String
        if (raw == null) {
            result.error("INVALID_ARGS", "Expected JSON string", null)
            return
        }
        try {
            val target = File(filesDir, XiaoBaoVpnService.SETTINGS_FILE)
            val tmp = File(filesDir, "${XiaoBaoVpnService.SETTINGS_FILE}.tmp")
            tmp.writeText(raw, Charsets.UTF_8)
            if (!tmp.renameTo(target)) {
                target.writeText(raw, Charsets.UTF_8)
                tmp.delete()
            }
            result.success(target.absolutePath)
        } catch (e: Exception) {
            result.error("SAVE_SETTINGS_FAILED", e.message, null)
        }
    }

    private fun handleLoadSettingsJson(result: MethodChannel.Result) {
        try {
            val file = File(filesDir, XiaoBaoVpnService.SETTINGS_FILE)
            if (!file.exists() || !file.isFile) {
                result.success(null)
            } else {
                result.success(file.readText(Charsets.UTF_8))
            }
        } catch (e: Exception) {
            result.error("LOAD_SETTINGS_FAILED", e.message, null)
        }
    }

    private fun handleCollectAndroidLogcat(result: MethodChannel.Result) {
        Thread {
            try {
                val proc = ProcessBuilder("logcat", "-d", "-t", "400", "-v", "time")
                    .redirectErrorStream(true)
                    .start()
                val text = proc.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                proc.waitFor()
                runOnUiThread { result.success(text) }
            } catch (e: Exception) {
                runOnUiThread { result.success("logcat capture unavailable: ${e.message}") }
            }
        }.start()
    }

    private fun handleExportDiagnosticLog(arguments: Any?, result: MethodChannel.Result) {
        val map = arguments as? Map<*, *>
        val content = map?.get("content") as? String
        val rawName = (map?.get("filename") as? String)?.trim().orEmpty()
        val filename = if (rawName.isNotEmpty()) rawName else "xiaobaoclash-diag.txt"
        if (content == null) {
            result.error("INVALID_ARGS", "Expected map with content and filename", null)
            return
        }
        Thread {
            try {
                val savedLocation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    val values = ContentValues().apply {
                        put(MediaStore.MediaColumns.DISPLAY_NAME, filename)
                        put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
                        put(
                            MediaStore.MediaColumns.RELATIVE_PATH,
                            "${Environment.DIRECTORY_DOWNLOADS}/XiaobaoClash",
                        )
                    }
                    val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                        ?: throw IllegalStateException("MediaStore.Downloads insert returned null")
                    contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(content.toByteArray(Charsets.UTF_8))
                        out.flush()
                    } ?: throw IllegalStateException("Failed to open output stream for $uri")
                    "Downloads/XiaobaoClash/$filename"
                } else {
                    val dir = File(
                        getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: filesDir,
                        "XiaobaoClash",
                    )
                    dir.mkdirs()
                    val outFile = File(dir, filename)
                    outFile.writeText(content, Charsets.UTF_8)
                    outFile.absolutePath
                }
                runOnUiThread { result.success(savedLocation) }
            } catch (e: Exception) {
                Log.w(TAG, "exportDiagnosticLog failed: ${e.message}")
                runOnUiThread { result.error("EXPORT_LOG_FAILED", e.message, null) }
            }
        }.start()
    }

    private fun handleRestartVpn(result: MethodChannel.Result) {
        val prep = VpnService.prepare(this)
        if (prep != null) {
            pendingPrepareResult = result
            @Suppress("DEPRECATION")
            startActivityForResult(prep, REQ_VPN_PREPARE)
        } else {
            val restartIntent = Intent(this, XiaoBaoVpnService::class.java)
                .setAction(XiaoBaoVpnService.ACTION_RESTART)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(restartIntent)
            } else {
                startService(restartIntent)
            }
            result.success(true)
        }
    }

    private fun handleStartVpn(result: MethodChannel.Result) {
        val prep = VpnService.prepare(this)
        if (prep != null) {
            pendingPrepareResult = result
            @Suppress("DEPRECATION")
            startActivityForResult(prep, REQ_VPN_PREPARE)
        } else {
            launchVpnService()
            requestNotificationsGracefully()
            result.success(true)
        }
    }

    /**
     * Requests runtime POST_NOTIFICATIONS on Android 13+ gracefully.
     * Denial never blocks VPN activation.
     */
    private fun requestNotificationsGracefully() {
        if (notificationPrompted || Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return
        }
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPrompted = true
            return
        }
        notificationPrompted = true
        runCatching {
            requestPermissions(
                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                REQ_POST_NOTIFICATIONS,
            )
        }.onFailure {
            Log.w(TAG, "POST_NOTIFICATIONS request skipped: ${it.message}")
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_POST_NOTIFICATIONS) {
            val granted = grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED
            Log.i(TAG, "POST_NOTIFICATIONS permission result granted=$granted")
        }
    }

    @Deprecated("Deprecated in Android API, retained for FlutterActivity compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PREPARE) {
            val pending = pendingPrepareResult
            pendingPrepareResult = null
            if (resultCode == Activity.RESULT_OK) {
                launchVpnService()
                requestNotificationsGracefully()
                pending?.success(true)
            } else {
                pending?.success(false)
            }
        }
    }

    private fun launchVpnService() {
        val intent = Intent(this, XiaoBaoVpnService::class.java)
            .setAction(XiaoBaoVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }
}
