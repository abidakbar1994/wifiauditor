package com.wifiauditor.app.core

import android.content.Context

/** Simple persisted settings. Defaults match a OnePlus + custom-kernel setup. */
class Prefs(context: Context) {

    private val sp = context.getSharedPreferences("wifiauditor", Context.MODE_PRIVATE)

    /** Monitor interface. Custom kernels that expose it directly use wlan1mon. */
    var monitorInterface: String
        get() = sp.getString("iface", "wlan1mon")!!
        set(v) = sp.edit().putString("iface", v).apply()

    /** The underlying managed interface, used by airmon-ng if we need to start it. */
    var managedInterface: String
        get() = sp.getString("managed_iface", "wlan1")!!
        set(v) = sp.edit().putString("managed_iface", v).apply()

    /**
     * Directory on-device holding the aircrack-ng binaries. Empty = rely on PATH
     * (e.g. tools installed into /system/xbin or exported from Termux).
     */
    var binDir: String
        get() = sp.getString("bin_dir", "")!!
        set(v) = sp.edit().putString("bin_dir", v).apply()

    /** Wordlist used by aircrack-ng for WPA cracking. */
    var wordlistPath: String
        get() = sp.getString("wordlist", "/sdcard/wordlists/rockyou.txt")!!
        set(v) = sp.edit().putString("wordlist", v).apply()

    /** Seconds to capture before giving up waiting for a handshake. */
    var captureTimeout: Int
        get() = sp.getInt("capture_timeout", 90)
        set(v) = sp.edit().putInt("capture_timeout", v).apply()

    /** Number of deauth packets per burst (0 = continuous). */
    var deauthCount: Int
        get() = sp.getInt("deauth_count", 6)
        set(v) = sp.edit().putInt("deauth_count", v).apply()

    /** Try a clientless PMKID attack (hcxdumptool) before deauth capture. */
    var tryPmkid: Boolean
        get() = sp.getBoolean("try_pmkid", true)
        set(v) = sp.edit().putBoolean("try_pmkid", v).apply()
}
