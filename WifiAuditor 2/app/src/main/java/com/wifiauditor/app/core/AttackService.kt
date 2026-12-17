package com.wifiauditor.app.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Foreground service that hosts the [AircrackManager] and runs the long
 * operations (scan, capture, crack) on its own scope, so work survives the
 * Activity going to the background and the OS doesn't reap the process while a
 * crack is grinding. A partial wake lock keeps the CPU alive with the screen off.
 */
class AttackService : Service() {

    inner class LocalBinder : Binder() {
        val service: AttackService get() = this@AttackService
    }

    private val binder = LocalBinder()
    private val scope = CoroutineScope(SupervisorJob())
    private var job: Job? = null
    private var wakeLock: PowerManager.WakeLock? = null

    lateinit var manager: AircrackManager
        private set

    override fun onCreate() {
        super.onCreate()
        manager = AircrackManager(applicationContext, Prefs(applicationContext))
        createChannel()
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(NOTIF_ID, buildNotification("Idle"))
        return START_STICKY
    }

    fun updateStatus(text: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    // ---- operations --------------------------------------------------------

    fun runScan() {
        acquireWake()
        job?.cancel()
        job = scope.launch { manager.scan() }
    }

    fun runAutoAttack(target: AccessPoint, clients: List<Station>) {
        acquireWake()
        job?.cancel()
        job = scope.launch { manager.autoAttack(target, clients) }
    }

    fun runPrepareAndMonitor() {
        acquireWake()
        job?.cancel()
        job = scope.launch {
            if (manager.prepare()) manager.enableMonitor()
        }
    }

    fun stopCurrent() {
        job?.cancel()
        manager.stopAll()
        releaseWake()
        updateStatus("Stopped")
    }

    // ---- lifecycle / helpers ----------------------------------------------

    private fun acquireWake() {
        if (wakeLock?.isHeld == true) return
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "WifiAuditor::attack").apply {
            setReferenceCounted(false)
            acquire(30 * 60 * 1000L)
        }
    }

    private fun releaseWake() {
        try {
            if (wakeLock?.isHeld == true) wakeLock?.release()
        } catch (_: Exception) {
        }
    }

    private fun createChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID, "WiFi audit", NotificationManager.IMPORTANCE_LOW
        ).apply { description = "Running WiFi security-audit tasks" }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(status: String): Notification {
        val smallIcon = applicationInfo.icon.takeIf { it != 0 }
            ?: android.R.drawable.stat_sys_warning
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("WifiAuditor")
            .setContentText(status)
            .setSmallIcon(smallIcon)
            .setOngoing(true)
            .setForegroundServiceBehavior(
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
                    NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE else 0
            )
            .build()
    }

    override fun onDestroy() {
        releaseWake()
        manager.stopAll()
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val CHANNEL_ID = "wifi_audit"
        private const val NOTIF_ID = 42
    }
}
