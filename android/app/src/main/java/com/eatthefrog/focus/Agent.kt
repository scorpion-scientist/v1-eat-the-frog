package com.eatthefrog.focus

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.IBinder
import android.os.SystemClock
import java.time.Instant
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

fun Context.notification(channel: String, text: String): Notification {
    val manager = getSystemService(NotificationManager::class.java)
    manager.createNotificationChannel(NotificationChannel(channel, channel, NotificationManager.IMPORTANCE_LOW))
    val openApp = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
    )
    return Notification.Builder(this, channel).setSmallIcon(android.R.drawable.ic_lock_idle_alarm)
        .setContentTitle("Eat the Frog").setContentText(text).setContentIntent(openApp).setOngoing(true).build()
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED && Storage(context).secret("enrollment") != null) {
            runCatching { context.startForegroundService(Intent(context, SyncService::class.java)) }
        }
    }
}

class SyncService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private lateinit var storage: Storage
    private lateinit var cache: LocalPolicy

    override fun onCreate() {
        super.onCreate()
        startForeground(10, notification("Device sync", "Listening for focus sessions"))
        storage = Storage(this)
        cache = RuntimeState.policy(this)
        scope.launch { poll() }
        scope.launch {
            // The deadline is independent of HTTP. This also responds promptly to
            // cancellation, permission changes and changes in the active network.
            while (isActive) {
                reconcileVpn(cache.active()?.rules?.any { it.type == "domain" } == true)
                delay(1000)
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int) = START_STICKY

    override fun onDestroy() {
        scope.cancel()
        stopService(Intent(this, DnsVpnService::class.java))
        if (RuntimeState.link.value != "Pair this phone again") RuntimeState.link.value = "Stopped"
        super.onDestroy()
    }

    private fun reconcileVpn(needed: Boolean) {
        val intent = Intent(this, DnsVpnService::class.java)
        if (!needed) {
            if (!DnsVpnService.running) RuntimeState.network.value = "inactive"
            else stopService(intent)
            return
        }
        if (DnsVpnService.running) return
        val manager = getSystemService(ConnectivityManager::class.java)
        val otherVpn = manager.getNetworkCapabilities(manager.activeNetwork)
            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        if (otherVpn || VpnService.prepare(this) != null) {
            RuntimeState.network.value = "unavailable"
            return
        }
        RuntimeState.network.value = "degraded"
        runCatching { startService(intent) }
    }

    private suspend fun poll() {
        val device = runCatching {
            json.decodeFromString<Enrollment>(requireNotNull(storage.secret("enrollment")))
        }.getOrNull()
        val origin = storage.origin
        if (device == null || origin == null) {
            stopSelf()
            return
        }
        val api = Api(origin)
        var delayMs = 1000L
        while (scope.isActive) {
            try {
                val sent = SystemClock.elapsedRealtime()
                val raw = api.request("GET", "/v1/devices/me/policy", device.credential)
                cache.receive(device.device, json.decodeFromString<Policy>(raw), sent)
                RuntimeState.link.value = "Connected"
                report(api, device)
                delayMs = 5000
            } catch (cancel: CancellationException) {
                throw cancel
            } catch (error: Exception) {
                if (error is ApiError && error.status == 401) {
                    cache.clear()
                    storage.secret("enrollment", null)
                    RuntimeState.link.value = "Pair this phone again"
                    stopSelf()
                    return
                }
                RuntimeState.link.value = "Disconnected · local timer still runs"
                delayMs = (delayMs * 2).coerceAtMost(30000)
            }
            delay(delayMs)
        }
    }

    private suspend fun report(api: Api, device: Enrollment) {
        val desired = cache.updates.value?.policy ?: return
        val active = cache.active()
        val appNeeded = active?.rules?.any { it.type == "android_package" } == true
        val dnsNeeded = active?.rules?.any { it.type == "domain" } == true
        val appReady = RuntimeState.app.value
        val network = RuntimeState.network.value
        val networkReady = network == "ready"
        val errors = buildJsonObject {
            if (appNeeded && !appReady) put("app", "Accessibility permission is required")
            if (dnsNeeded && !networkReady) put("network", "VPN permission or system DNS verification is unavailable")
            if (active == null && network != "inactive") put("network", "Waiting for VPN cleanup")
        }
        val someReady = appNeeded && appReady || dnsNeeded && networkReady
        // Never acknowledge an expired ACTIVE snapshot as applied. The backend
        // will publish a new ENDED version after it reconciles expiry.
        if (desired.state != "ACTIVE" || active != null) {
            api.request("POST", "/v1/devices/me/ack", device.credential, buildJsonObject {
                put("policy_version", desired.version)
                put("status", if (errors.isEmpty()) "applied" else if (someReady) "partial" else "failed")
                put("errors", errors)
            })
        }
        api.request("POST", "/v1/devices/me/heartbeat", device.credential, buildJsonObject {
            if (active != null && someReady) put("active_version", active.version)
            put("app", if (!appReady) "unavailable" else if (appNeeded) "ready" else "inactive")
            put("network", network)
            put("observed_at", Instant.now().epochSecond)
        })
    }
}
