package com.rustmesh.vpn

import java.util.Locale

/** Formats lisibles (virgule décimale française). */
object Format {
    private fun f(v: Double): String =
        if (v >= 100) String.format(Locale.FRANCE, "%.0f", v) else String.format(Locale.FRANCE, "%.1f", v)

    /** Débit en bit/s -> « 12,3 kb/s », « 1,5 Mb/s »… */
    fun rate(bps: Double): String = when {
        bps >= 1e9 -> "${f(bps / 1e9)} Gb/s"
        bps >= 1e6 -> "${f(bps / 1e6)} Mb/s"
        bps >= 1e3 -> "${f(bps / 1e3)} kb/s"
        else -> "${bps.toInt()} b/s"
    }

    /** Volume en octets -> « 12,3 Ko », « 1,5 Mo »… */
    fun bytes(n: Long): String {
        val v = n.toDouble()
        return when {
            v >= 1e12 -> "${f(v / 1e12)} To"
            v >= 1e9 -> "${f(v / 1e9)} Go"
            v >= 1e6 -> "${f(v / 1e6)} Mo"
            v >= 1e3 -> "${f(v / 1e3)} Ko"
            else -> "$n o"
        }
    }

    fun age(secs: Long): String = when {
        secs < 120 -> "$secs s"
        secs < 7200 -> "${secs / 60} min"
        else -> "${secs / 3600} h"
    }
}
