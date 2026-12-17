package com.wifiauditor.app.ui

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.text.InputType
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.LinearLayoutManager
import com.wifiauditor.app.core.AccessPoint
import com.wifiauditor.app.core.AircrackManager
import com.wifiauditor.app.core.AttackService
import com.wifiauditor.app.core.Phase
import com.wifiauditor.app.core.Prefs
import com.wifiauditor.app.databinding.ActivityMainBinding

class MainActivity : AppCompatActivity(), AircrackManager.Listener {

    private lateinit var binding: ActivityMainBinding
    private lateinit var prefs: Prefs
    private lateinit var adapter: NetworkAdapter

    private var service: AttackService? = null
    private var bound = false
    private var scanning = false
    private val logBuffer = StringBuilder()

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val local = binder as AttackService.LocalBinder
            service = local.service
            service?.manager?.listener = this@MainActivity
            bound = true
            appendLog("[*] Service connected. Ready.")
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            bound = false
            service = null
        }
    }

    private val notifPermission = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* notification is best-effort */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        prefs = Prefs(this)

        adapter = NetworkAdapter { ap -> onTargetTapped(ap) }
        binding.listNetworks.layoutManager = LinearLayoutManager(this)
        binding.listNetworks.adapter = adapter

        binding.txtIface.text = prefs.monitorInterface

        binding.btnSettings.setOnClickListener { showSettings() }
        binding.btnMonitor.setOnClickListener { onEnableMonitor() }
        binding.btnScan.setOnClickListener { onScanToggle() }
        binding.btnStop.setOnClickListener { onStop() }
        binding.btnClearLog.setOnClickListener {
            logBuffer.clear(); binding.txtLog.text = ""
        }

        requestNotifPermission()
        startAndBindService()
    }

    private fun startAndBindService() {
        val intent = Intent(this, AttackService::class.java)
        ContextCompat.startForegroundService(this, intent)
        bindService(intent, connection, Context.BIND_AUTO_CREATE)
    }

    private fun requestNotifPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    // ---- actions -----------------------------------------------------------

    private fun onEnableMonitor() {
        service?.runPrepareAndMonitor()
            ?: appendLog("[!] Service not ready yet.")
    }

    private fun onScanToggle() {
        val svc = service ?: return
        if (scanning) {
            svc.stopCurrent()
            scanning = false
            binding.btnScan.text = "Scan"
        } else {
            adapter.submit(emptyList())
            svc.runScan()
            scanning = true
            binding.btnScan.text = "Stop Scan"
        }
    }

    private fun onStop() {
        service?.stopCurrent()
        scanning = false
        binding.btnScan.text = "Scan"
        appendLog("[*] All tasks stopped.")
    }

    private fun onTargetTapped(ap: AccessPoint) {
        if (!ap.isCrackableWpa) {
            Toast.makeText(this, "Automated attack targets WPA/WPA2 only.", Toast.LENGTH_SHORT).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Attack ${ap.essid}?")
            .setMessage(
                "BSSID: ${ap.bssid}\nChannel: ${ap.channel}\nSecurity: ${ap.privacy}\n\n" +
                    "This will deauth clients and capture a handshake, then crack it with your " +
                    "wordlist.\n\nOnly proceed on a network you own or are authorized to test."
            )
            .setPositiveButton("Attack") { _, _ ->
                if (scanning) { service?.stopCurrent(); scanning = false; binding.btnScan.text = "Scan" }
                val clients = service?.manager?.lastStations.orEmpty()
                service?.runAutoAttack(ap, clients)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    // ---- settings ----------------------------------------------------------

    private fun showSettings() {
        val pad = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, 0)
        }

        fun field(label: String, value: String, numeric: Boolean = false): EditText {
            val et = EditText(this).apply {
                hint = label
                setText(value)
                inputType = if (numeric) InputType.TYPE_CLASS_NUMBER else InputType.TYPE_CLASS_TEXT
            }
            root.addView(android.widget.TextView(this).apply {
                text = label; setTextColor(Color.GRAY); textSize = 12f
            })
            root.addView(et)
            return et
        }

        val iface = field("Monitor interface", prefs.monitorInterface)
        val managed = field("Managed interface", prefs.managedInterface)
        val bin = field("Binary dir (optional, e.g. /data/data/com.termux/files/usr/bin)", prefs.binDir)
        val wl = field("Wordlist path", prefs.wordlistPath)
        val timeout = field("Capture timeout (s)", prefs.captureTimeout.toString(), true)
        val deauth = field("Deauth packets per burst", prefs.deauthCount.toString(), true)

        val scroll = android.widget.ScrollView(this).apply { addView(root) }

        AlertDialog.Builder(this)
            .setTitle("Settings")
            .setView(scroll)
            .setPositiveButton("Save") { _, _ ->
                prefs.monitorInterface = iface.text.toString().trim().ifBlank { "wlan1mon" }
                prefs.managedInterface = managed.text.toString().trim().ifBlank { "wlan1" }
                prefs.binDir = bin.text.toString().trim()
                prefs.wordlistPath = wl.text.toString().trim()
                prefs.captureTimeout = timeout.text.toString().toIntOrNull() ?: 90
                prefs.deauthCount = deauth.text.toString().toIntOrNull() ?: 6
                binding.txtIface.text = prefs.monitorInterface
                appendLog("[*] Settings saved.")
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    // ---- AircrackManager.Listener (invoked off the main thread) ------------

    override fun onLog(line: String) = runOnUiThread { appendLog(line) }

    override fun onPhase(phase: Phase) = runOnUiThread {
        binding.txtPhase.text = phase.name
        val color = when (phase) {
            Phase.IDLE -> Color.GRAY
            Phase.PREPARING, Phase.SCANNING, Phase.CAPTURING, Phase.CRACKING ->
                ContextCompat.getColor(this, com.wifiauditor.app.R.color.accent_amber)
            Phase.DONE -> ContextCompat.getColor(this, com.wifiauditor.app.R.color.accent)
            Phase.ERROR -> ContextCompat.getColor(this, com.wifiauditor.app.R.color.accent_red)
        }
        binding.statusDot.setBackgroundColor(color)
        service?.updateStatus(phase.name)
    }

    override fun onAps(aps: List<AccessPoint>) = runOnUiThread { adapter.submit(aps) }

    override fun onResult(success: Boolean, message: String) = runOnUiThread {
        val title = if (success) "Success" else "Finished"
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton("OK", null)
            .show()
    }

    // ---- helpers -----------------------------------------------------------

    private fun appendLog(line: String) {
        logBuffer.append(line).append('\n')
        if (logBuffer.length > 40_000) logBuffer.delete(0, logBuffer.length - 30_000)
        binding.txtLog.text = logBuffer.toString()
        binding.logScroll.post { binding.logScroll.fullScroll(android.view.View.FOCUS_DOWN) }
    }

    override fun onDestroy() {
        if (bound) {
            service?.manager?.listener = null
            unbindService(connection)
            bound = false
        }
        super.onDestroy()
    }
}
