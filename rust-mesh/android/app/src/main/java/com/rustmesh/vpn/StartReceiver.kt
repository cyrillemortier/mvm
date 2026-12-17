package com.rustmesh.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log

/**
 * Relance le VPN après un redémarrage de l'appareil ou une mise à jour de l'application, si le propriétaire
 * l'avait laissé actif (Settings.wantUp) et que l'autorisation VPN est déjà accordée (sinon rien : elle exige
 * l'application au premier plan). Ces deux diffusions autorisent le démarrage d'un service de premier plan.
 */
class StartReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        if (!Settings.wantUp(ctx) || MeshVpnService.running) return
        if (VpnService.prepare(ctx) != null) {
            Log.i(MeshVpnService.TAG, "relance du VPN impossible : autorisation VPN à redonner dans l'application")
            return
        }
        Log.i(MeshVpnService.TAG, "relance du VPN (${intent.action})")
        ctx.startForegroundService(Intent(ctx, MeshVpnService::class.java))
    }
}
