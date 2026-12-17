package com.rustmesh.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress

/** Service VPN au premier plan : établit le TUN et lance le moteur Rust. */
class MeshVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var wifiLock: android.net.wifi.WifiManager.WifiLock? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var activeUnderlying: Network? = null
    private var lastUnderlyingNetwork: Network? = null
    private val main = Handler(Looper.getMainLooper())

    private val networkRebindTask = Runnable {
        restartEngineForNetworkChange()
    }

    /** Nombre de relevés consécutifs en désaccord avec la configuration appliquée (évite de reconstruire sur un battement). */
    private var exitPending = 0
    private var routePending = 0
    private var appliedRoutes: Set<String> = emptySet()

    private val exitWatch = object : Runnable {
        override fun run() {
            if (running) checkExit()
            if (running) main.postDelayed(this, EXIT_POLL_MS)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            Settings.setWantUp(this, false)
            lastUnderlyingNetwork = null
            stopMesh()
            stopSelf()
            return START_NOT_STICKY
        }
        startForegroundCompat()
        if (intent?.action == ACTION_RESTART) {
            // Choix de la sortie modifié : on reconstruit le VPN (routes, DNS) avec la nouvelle configuration.
            stopMesh()
            exitDns = null
        }
        if (!startMesh()) {
            stopMesh()
            stopSelf()
            return START_NOT_STICKY
        }
        Settings.setWantUp(this, true)
        return START_STICKY
    }

    private fun strings(a: JSONArray?): List<String> = (0 until (a?.length() ?: 0)).map { a!!.getString(it) }

    private fun startMesh(routeOn: Boolean = true): Boolean {
        if (running) return true
        val dir = stateDir(this)
        val cfg = MeshBridge.parse(MeshBridge.nativeConfig(dir))
        if (cfg.has("error") || !cfg.has("address")) {
            Log.e(TAG, "config: ${cfg.optString("error")}")
            lastError = cfg.optString("error", "config invalide")
            return false
        }
        // Le moteur protège ses sockets TCP (relais WSS) avec ce service : sans cela ils boucleraient dans le tunnel.
        MeshBridge.nativeSetProtector(this)
        val builder = Builder()
            .setSession("Rust Mesh")
            .setMtu(cfg.getInt("mtu"))
            .addAddress(cfg.getString("address"), cfg.getInt("prefix"))
            .setBlocking(false)
        val routes = cfg.getJSONArray("routes")
        val routeSet = LinkedHashSet<String>()
        for (i in 0 until routes.length()) {
            val r = routes.getString(i)
            routeSet.add(r)
            val (net, len) = r.split("/").let { it[0] to it[1].toInt() }
            builder.addRoute(net, len)
        }
        // IPv6 du mesh (Contrats v21) : adresse /64 du nœud et route du /48 (les paquets IPv6 du mesh vont dans le tunnel).
        // Un échec n'est pas fatal : le mesh continue en IPv4 seul.
        cfg.optJSONObject("ipv6")?.let { v6 ->
            try {
                builder.addAddress(v6.getString("address"), v6.getInt("prefix"))
                builder.addRoute(v6.getString("network"), v6.getInt("routePrefix"))
            } catch (e: IllegalArgumentException) {
                Log.w(TAG, "IPv6 du mesh non configuré : ${e.message}")
            }
        }
        val exit = cfg.optJSONObject("exit")
        val exitOn = exit != null && routeOn
        // DNS du mesh (Contrats v20) : le DNS du VPN reçoit TOUTES les requêtes ; le moteur répond au suffixe du mesh et
        // relaie le reste (DNS du réseau sous-jacent, relevés AVANT que le VPN ne devienne le réseau actif).
        val meshDns = cfg.optJSONObject("meshDns")
        val dnsIp = meshDns?.optString("ip").orEmpty().takeIf { it.isNotEmpty() && it != "null" }
        val dnsSharedOn = Settings.dnsSharedEnabled(this)
        val dnsOn = dnsIp != null && meshDns!!.optBoolean("enabled") && (Settings.dnsEnabled(this) || dnsSharedOn)
        val upstream = if (dnsOn) underlyingDns() else ""
        if (exit != null && exitOn) addExitRoutes(builder, exit, addDns = !dnsOn)
        if (dnsOn) {
            builder.addDnsServer(dnsIp!!)
            meshDns!!.optString("suffix").takeIf { it.isNotEmpty() }?.let { builder.addSearchDomain(it) }
        }
        val pfd = builder.establish()
        if (pfd == null) {
            lastError = "VPN non autorisé"
            return false
        }
        val udpFd = MeshBridge.nativeCreateSocket(dir)
        if (udpFd < 0 || !protect(udpFd)) {
            lastError = "socket UDP impossible"
            pfd.close()
            return false
        }
        tun = pfd
        exitRouteApplied = exitOn
        appliedRoutes = routeSet
        exitPending = 0
        routePending = 0
        // detachFd : Rust devient propriétaire du fd TUN.
        if (!MeshBridge.nativeStart(dir, pfd.detachFd(), udpFd, exitOn, dnsOn, dnsSharedOn, upstream)) {
            lastError = "démarrage du moteur échoué"
            tun = null
            return false
        }
        lastError = null
        running = true
        registerNetworkMonitor()
        if (Settings.wifiLowLatency(this)) {
            runCatching {
                val wm = applicationContext.getSystemService(android.net.wifi.WifiManager::class.java)
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    android.net.wifi.WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    @Suppress("DEPRECATION")
                    android.net.wifi.WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                wifiLock = wm?.createWifiLock(mode, "rust-mesh:vpn")?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }.onFailure { Log.w(TAG, "WifiLock indisponible : ${it.message}") }
        }
        TrafficMonitor.start(this)
        main.removeCallbacks(exitWatch)
        main.postDelayed(exitWatch, EXIT_POLL_MS)
        return true
    }

    /**
     * Sortie Internet : 0.0.0.0/0 et ::/0 dans le tunnel. Réseau local hors tunnel (`allowLan`) : `excludeRoute` dès Android 13,
     * sinon routes complémentaires calculées côté Rust. `::/0` est capturé : le moteur Rust achemine les paquets IPv6 vers la sortie
     * si elle supporte `v6` (NAT66, Contrats v36), ou les jette si elle est IPv4 seule. DNS : celui annoncé par la sortie, sinon un
     * défaut joint à travers le tunnel.
     */
    private fun addExitRoutes(builder: Builder, exit: JSONObject, addDns: Boolean = true) {
        val exclude = strings(exit.optJSONArray("exclude"))
        if (exclude.isEmpty()) {
            builder.addRoute("0.0.0.0", 0)
        } else if (Build.VERSION.SDK_INT >= 33) {
            builder.addRoute("0.0.0.0", 0)
            for (e in exclude) {
                val (net, len) = e.split("/").let { it[0] to it[1].toInt() }
                builder.excludeRoute(IpPrefix(InetAddress.getByName(net), len))
            }
        } else {
            for (c in strings(exit.optJSONArray("complement"))) {
                val (net, len) = c.split("/").let { it[0] to it[1].toInt() }
                builder.addRoute(net, len)
            }
        }
        if (exit.optBoolean("blockV6", true)) {
            builder.addRoute("::", 0)
            val excludeV6 = strings(exit.optJSONArray("excludeV6"))
            if (Build.VERSION.SDK_INT >= 33 && excludeV6.isNotEmpty()) {
                for (e in excludeV6) {
                    runCatching {
                        val (net, len) = e.split("/").let { it[0] to it[1].toInt() }
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(net), len))
                    }
                }
            }
        }
        // Avec le DNS du mesh, le moteur relaie lui-même vers la DNS de la sortie (par le tunnel) : un seul serveur déclaré.
        if (addDns) {
            val dns = exitDns?.let { listOf(it) } ?: strings(exit.optJSONArray("dns"))
            for (d in dns) builder.addDnsServer(d)
        }
    }

    /**
     * DNS du réseau actif hors VPN (LinkProperties), séparés par des virgules ; sans suffixe `%zone` ni link-local `fe80:`.
     * Repli sur `2606:4700:4700::1111,1.1.1.1` si aucun résolveur utilisable n'est annoncé. À lire avant `establish()`.
     */
    @Suppress("DEPRECATION") // `allNetworks` : pas de remplaçant synchrone (lecture ponctuelle avant establish()).
    private fun underlyingDns(): String {
        val servers = runCatching {
            val cm = getSystemService(ConnectivityManager::class.java)
            val nets = listOfNotNull(cm.activeNetwork) + cm.allNetworks.toList()
            for (n in nets) {
                val caps = cm.getNetworkCapabilities(n) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val list = cm.getLinkProperties(n)?.dnsServers?.mapNotNull { addr ->
                    if (addr.isLinkLocalAddress) return@mapNotNull null
                    val host = addr.hostAddress?.substringBefore('%')?.trim()?.takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                    if (host.lowercase().startsWith("fe80:")) null else host
                }.orEmpty()
                if (list.isNotEmpty()) return@runCatching list
            }
            emptyList()
        }.getOrDefault(emptyList())
        val effective = if (servers.isNotEmpty()) servers else listOf("2606:4700:4700::1111", "1.1.1.1")
        return effective.joinToString(",")
    }

    /**
     * Surveille le réseau par défaut du système (Wi-Fi <-> 4G), met à jour `setUnderlyingNetworks`
     * et planifie avec debounce (~800 ms) un rebind doux des sockets UDP/WSS protégés (`protect(fd)`)
     * afin qu'aucun socket ne reste figé sur l'ancienne interface cellulaire `rmnet_data*` ou `wlan*`.
     */
    private fun registerNetworkMonitor() {
        unregisterNetworkMonitor()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val caps = cm.getNetworkCapabilities(network) ?: return
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                val prev = lastUnderlyingNetwork
                activeUnderlying = network
                lastUnderlyingNetwork = network
                runCatching { setUnderlyingNetworks(arrayOf(network)) }
                if (running && prev != null && prev != network) {
                    Log.i(TAG, "transition réseau sous-jacent ($prev -> $network) : rebind sockets planifié dans ${NETWORK_REBIND_DEBOUNCE_MS} ms")
                    main.removeCallbacks(networkRebindTask)
                    main.postDelayed(networkRebindTask, NETWORK_REBIND_DEBOUNCE_MS)
                }
            }

            override fun onLost(network: Network) {
                if (network == activeUnderlying) {
                    activeUnderlying = null
                    runCatching { setUnderlyingNetworks(null) }
                }
            }
        }
        if (runCatching { cm.registerDefaultNetworkCallback(cb) }.isSuccess) {
            networkCallback = cb
        }
    }

    private fun unregisterNetworkMonitor() {
        main.removeCallbacks(networkRebindTask)
        val cb = networkCallback ?: return
        networkCallback = null
        activeUnderlying = null
        val cm = getSystemService(ConnectivityManager::class.java)
        runCatching { cm?.unregisterNetworkCallback(cb) }
        runCatching { setUnderlyingNetworks(null) }
    }

    /**
     * Redémarre à chaud le moteur natif lors d'une bascule `4G <-> Wi-Fi` sans couper la notification
     * foreground ni perdre le profil/sortie actif, afin que les sockets UDP WireGuard et TCP WSS
     * soient immédiatement recréés et `protect(fd)` sur la nouvelle interface réseau active.
     */
    private fun restartEngineForNetworkChange() {
        if (!running) return
        val keepExit = exitRouteApplied
        val keepNetwork = lastUnderlyingNetwork
        Log.i(TAG, "rebind doux du moteur natif sur le nouveau réseau sous-jacent ($keepNetwork)")
        stopMesh()
        lastUnderlyingNetwork = keepNetwork
        if (!startMesh(keepExit)) {
            lastUnderlyingNetwork = null
            stopMesh()
            stopSelf()
        }
    }

    /**
     * Surveille les routes de sous-réseaux des pairs (ex. `192.168.100.0/24` appris au premier Hello) et la sortie :
     * sans kill switch, la route par défaut est retirée quand la sortie est injoignable (trafic direct) et remise
     * quand elle revient ; le DNS annoncé par la sortie est appliqué. Chaque changement reconstruit le VPN, après
     * deux relevés concordants.
     */
    private fun checkExit() {
        val cfg = MeshBridge.parse(MeshBridge.nativeConfig(stateDir(this)))
        val wantRoutes = strings(cfg.optJSONArray("routes")).toSet()
        if (wantRoutes.isNotEmpty() && wantRoutes != appliedRoutes) {
            if (++routePending >= 2) {
                Log.i(TAG, "routes des pairs mises à jour ($appliedRoutes -> $wantRoutes), reconstruction du VPN")
                val keepExit = exitRouteApplied
                stopMesh()
                if (!startMesh(keepExit)) {
                    stopMesh()
                    stopSelf()
                }
                return
            }
        } else {
            routePending = 0
        }
        val st = MeshBridge.parse(MeshBridge.nativeStatus())
        val sel = st.strOrEmpty("exit_selected")
        val wanted = sel.isNotEmpty() || st.optBoolean("exit_all") || (st.optJSONArray("exit_set")?.length() ?: 0) > 0
        if (!wanted) return
        val desired = st.optBoolean("exit_kill_switch") || st.optBoolean("exit_route_on")
        var dns: String? = null
        val nodes = st.optJSONArray("exit_nodes")
        for (i in 0 until (nodes?.length() ?: 0)) {
            val n = nodes!!.getJSONObject(i)
            if (n.optBoolean("elected")) dns = n.optString("dns").takeIf { it.isNotEmpty() && it != "null" }
        }
        val dnsChanged = desired && dns != null && dns != exitDns
        if (desired != exitRouteApplied || dnsChanged) {
            if (++exitPending >= 2) {
                Log.i(TAG, "sortie : route=$desired dns=$dns, reconstruction du VPN")
                if (dnsChanged) exitDns = dns
                stopMesh()
                if (!startMesh(desired)) {
                    stopMesh()
                    stopSelf()
                }
            }
        } else {
            exitPending = 0
        }
    }

    private fun stopMesh() {
        unregisterNetworkMonitor()
        main.removeCallbacks(networkRebindTask)
        main.removeCallbacks(exitWatch)
        TrafficMonitor.stop() // dernier relevé avant l'arrêt du moteur
        MeshBridge.nativeStop()
        wifiLock?.let { runCatching { if (it.isHeld) it.release() } }
        wifiLock = null
        tun?.let { runCatching { it.close() } } // fd déjà détaché : sans effet
        tun = null
        running = false
    }

    override fun onRevoke() {
        // Un autre VPN a pris la main (ou l'utilisateur a coupé le VPN dans les réglages) : ne pas le relancer seul.
        Settings.setWantUp(this, false)
        lastUnderlyingNetwork = null
        stopMesh()
        stopSelf()
    }

    override fun onDestroy() {
        lastUnderlyingNetwork = null
        stopMesh()
        super.onDestroy()
    }

    private fun startForegroundCompat() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "Rust Mesh", NotificationManager.IMPORTANCE_LOW)
        )
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this, 1,
            Intent(this, MeshVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        val n = Notification.Builder(this, CHANNEL)
            .addAction(
                Notification.Action.Builder(null, "Déconnecter", stop).build()
            )
            .setContentTitle("Rust Mesh")
            .setContentText("VPN mesh actif")
            .setSmallIcon(R.drawable.ic_stat_mesh)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1, n)
        }
    }

    companion object {
        const val TAG = "MeshVpn"
        const val CHANNEL = "mesh"
        const val ACTION_STOP = "com.rustmesh.vpn.STOP"
        /** Reconstruit le VPN (nouvelle sortie, options) sans passer par l'arrêt complet. */
        const val ACTION_RESTART = "com.rustmesh.vpn.RESTART"
        private const val EXIT_POLL_MS = 3000L
        private const val NETWORK_REBIND_DEBOUNCE_MS = 800L

        @Volatile var running = false
        @Volatile var lastError: String? = null

        /** La route 0.0.0.0/0 est dans le VPN actuellement construit. */
        @Volatile var exitRouteApplied = false

        /** DNS annoncé par la sortie, appris du statut (null : défaut de la configuration). */
        @Volatile var exitDns: String? = null

        fun stateDir(ctx: android.content.Context): String =
            File(ctx.filesDir, "rust-mesh").apply { mkdirs() }.absolutePath
    }
}
