package com.wifiauditor.app.core

/**
 * Parser for airodump-ng's `-w <prefix> --output-format csv` file.
 *
 * The file has two sections separated by a blank line:
 *   1. APs:      BSSID, First seen, Last seen, channel, Speed, Privacy,
 *                Cipher, Authentication, Power, # beacons, # IV, LAN IP,
 *                ID-length, ESSID, Key
 *   2. Stations: Station MAC, First seen, Last seen, Power, # packets,
 *                BSSID, Probed ESSIDs
 */
object AirodumpCsv {

    data class Parsed(val aps: List<AccessPoint>, val stations: List<Station>)

    fun parse(content: String): Parsed {
        val aps = mutableListOf<AccessPoint>()
        val stations = mutableListOf<Station>()
        var section = 0 // 0 = header pending, 1 = APs, 2 = stations

        content.lineSequence().forEach { raw ->
            val line = raw.trim()
            when {
                line.isEmpty() -> { /* section boundary */ }
                line.startsWith("BSSID,") -> section = 1
                line.startsWith("Station MAC,") -> section = 2
                section == 1 -> parseAp(line)?.let { aps.add(it) }
                section == 2 -> parseStation(line)?.let { stations.add(it) }
            }
        }

        // Count clients per AP.
        val clientCounts = stations.groupingBy { it.associatedBssid.uppercase() }.eachCount()
        aps.forEach { it.clients = clientCounts[it.bssid.uppercase()] ?: 0 }

        return Parsed(aps.filter { it.essid.isNotBlank() || it.bssid.isNotBlank() }, stations)
    }

    private fun parseAp(line: String): AccessPoint? {
        val f = line.split(",").map { it.trim() }
        if (f.size < 14) return null
        val bssid = f[0]
        if (!bssid.contains(":")) return null
        return AccessPoint(
            bssid = bssid,
            essid = f.getOrElse(13) { "" }.ifBlank { "<hidden>" },
            channel = f.getOrElse(3) { "0" }.toIntOrNull() ?: 0,
            power = f.getOrElse(8) { "0" }.toIntOrNull() ?: 0,
            privacy = f.getOrElse(5) { "" },
            cipher = f.getOrElse(6) { "" },
            auth = f.getOrElse(7) { "" },
            beacons = f.getOrElse(9) { "0" }.toLongOrNull() ?: 0,
            dataPackets = f.getOrElse(10) { "0" }.toLongOrNull() ?: 0
        )
    }

    private fun parseStation(line: String): Station? {
        val f = line.split(",").map { it.trim() }
        if (f.size < 6) return null
        val mac = f[0]
        if (!mac.contains(":")) return null
        val bssid = f[5]
        if (!bssid.contains(":")) return null // not associated
        return Station(
            mac = mac,
            associatedBssid = bssid,
            power = f.getOrElse(3) { "0" }.toIntOrNull() ?: 0
        )
    }
}
