package com.wifiauditor.app.core

/** A discovered access point, parsed from airodump-ng CSV output. */
data class AccessPoint(
    val bssid: String,
    var essid: String,
    var channel: Int,
    var power: Int,          // signal, dBm (negative; 0 = unknown)
    var privacy: String,     // WPA2, WPA3, WPA, WEP, OPN...
    var cipher: String,
    var auth: String,
    var beacons: Long = 0,
    var dataPackets: Long = 0,
    var clients: Int = 0,
    var hasHandshake: Boolean = false,
    var pmkidFound: Boolean = false
) {
    val isCrackableWpa: Boolean
        get() = privacy.contains("WPA", ignoreCase = true)

    val signalBars: Int
        get() = when {
            power == 0 -> 0
            power >= -55 -> 4
            power >= -67 -> 3
            power >= -78 -> 2
            else -> 1
        }
}

/** A connected station (client) seen on an AP — used to target deauth. */
data class Station(
    val mac: String,
    val associatedBssid: String,
    var power: Int = 0
)

/** High-level phase of the automated workflow, mirrored in the UI. */
enum class Phase {
    IDLE,
    PREPARING,      // installing binaries, bringing up monitor mode
    SCANNING,
    CAPTURING,      // airodump locked on target + deauth running
    CRACKING,
    DONE,
    ERROR
}
