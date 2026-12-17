package com.wifiauditor.app.ui

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.wifiauditor.app.R
import com.wifiauditor.app.core.AccessPoint

class NetworkAdapter(
    private val onClick: (AccessPoint) -> Unit
) : RecyclerView.Adapter<NetworkAdapter.VH>() {

    private val items = mutableListOf<AccessPoint>()

    fun submit(aps: List<AccessPoint>) {
        items.clear()
        items.addAll(aps)
        notifyDataSetChanged()
    }

    class VH(v: View) : RecyclerView.ViewHolder(v) {
        val signal: TextView = v.findViewById(R.id.txtSignal)
        val essid: TextView = v.findViewById(R.id.txtEssid)
        val meta: TextView = v.findViewById(R.id.txtMeta)
        val badge: TextView = v.findViewById(R.id.txtBadge)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val v = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_network, parent, false)
        return VH(v)
    }

    override fun onBindViewHolder(holder: VH, position: Int) {
        val ap = items[position]
        holder.signal.text = bars(ap.signalBars)
        holder.essid.text = ap.essid
        val clients = if (ap.clients > 0) " · ${ap.clients}c" else ""
        val pwr = if (ap.power != 0) " · ${ap.power}dBm" else ""
        holder.meta.text = "${ap.bssid} · ch ${ap.channel} · ${ap.privacy.trim().ifBlank { "?" }}$pwr$clients"
        holder.badge.text = when {
            ap.hasHandshake -> "✓ HS"
            ap.isCrackableWpa -> "WPA"
            else -> ""
        }
        holder.itemView.setOnClickListener { onClick(ap) }
    }

    override fun getItemCount() = items.size

    private fun bars(n: Int): String = when (n) {
        4 -> "▂▄▆█"
        3 -> "▂▄▆ "
        2 -> "▂▄  "
        1 -> "▂   "
        else -> "    "
    }
}
