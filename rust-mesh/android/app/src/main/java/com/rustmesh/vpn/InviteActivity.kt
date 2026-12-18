package com.rustmesh.vpn

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.WindowManager
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.NetworkInterface
import java.util.concurrent.Executors

/**
 * « Inviter un appareil » : demande un code à l'autorité par le mesh (VPN actif), démarre un relais
 * d'enrôlement sur l'IP Wi-Fi du téléphone et affiche le QR plein écran (lien multi-entrées
 * `https://<public>/j/<code>#ak=…&lan=<ip:port>`). Le relais et le code sont arrêtés à la fermeture
 * ou à l'expiration.
 *
 * Si cet appareil EST l'autorité (réseau créé ici, Contrats v27), le code est créé localement et le serveur d'invitation
 * est celui de l'autorité sur l'IP Wi-Fi : lien `http://<IP Wi-Fi>:<port>/j/<code>#ak=…&lan=…`, sans URL publique ni relais Internet.
 *
 * Le socket sortant du relais passe par le VPN de l'app (l'IP de l'autorité est dans le CIDR du mesh ;
 * l'app n'est pas exclue de son propre VPN : aucun `addDisallowedApplication`).
 */
class InviteActivity : Activity() {
    private companion object {
        const val REQ_BLE = 43
    }

    private val handler = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor()
    private lateinit var info: TextView
    private lateinit var countdown: TextView
    private lateinit var qr: QrView
    private lateinit var share: Button
    private var link: String? = null
    private var expiresAt = 0L
    private var codeId: String? = null
    private var authorityIp = ""
    private var relayOn = false
    /** Cet appareil EST l'autorité du réseau (Contrats v27) : code créé localement, serveur d'invitation sur le Wi-Fi. */
    private var localAuthority = false
    private var discoverBaseUrl: String? = null
    private var discoverAdmittedCount = 0
    private var closed = false
    private lateinit var ble: Button
    private var advertiser: BlePairing.Advertiser? = null

    private val discoverPollTick = object : Runnable {
        override fun run() {
            val base = discoverBaseUrl ?: return
            if (closed || link == null || io.isShutdown) return
            runCatching {
                io.execute {
                    if (closed) return@execute
                    val poll = MeshBridge.parse(
                        MeshBridge.nativeMeshAdmin(MeshVpnService.stateDir(this@InviteActivity), "discover_poll", base, "", "")
                    )
                    val n = if (poll.optBoolean("ok")) poll.optInt("admitted", 0) else 0
                    if (n > 0) {
                        discoverAdmittedCount += n
                        runOnUiThread {
                            if (!closed) {
                                info.text = "Relais éphémère Zero-Knowledge (vpn.mortier.live) actif — joignable directement en 4G/5G ou Wi-Fi sans Reverse Tunnel\n$discoverAdmittedCount appareil(s) admis !"
                            }
                        }
                    }
                    if (!closed && discoverBaseUrl != null) {
                        handler.postDelayed(this, 1200L)
                    }
                }
            }
        }
    }

    private val tick = object : Runnable {
        override fun run() {
            if (link == null || closed) return
            val left = expiresAt - System.currentTimeMillis() / 1000
            if (left <= 0) {
                expire()
                return
            }
            countdown.text = "Expire dans %d:%02d".format(left / 60, left % 60)
            handler.postDelayed(this, 1000)
        }
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setBackgroundColor(Color.WHITE)
            setPadding(dp(16), dp(24), dp(16), dp(16))
        }
        val titleRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        titleRow.addView(ImageView(this).apply {
            setImageResource(R.drawable.ic_mvm_logo)
            contentDescription = "MVM"
            layoutParams = LinearLayout.LayoutParams(dp(26), dp(26)).apply { marginEnd = dp(10) }
        })
        titleRow.addView(TextView(this).apply {
            text = "Inviter un appareil"
            textSize = 22f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.BLACK)
        })
        root.addView(titleRow)
        info = TextView(this).apply {
            text = "Création du code d'invitation…"
            textSize = 14f
            setTextColor(Color.DKGRAY)
            setPadding(0, dp(8), 0, dp(8))
        }
        root.addView(info)
        qr = QrView(this)
        root.addView(qr, LinearLayout.LayoutParams(-1, -2))
        countdown = TextView(this).apply {
            textSize = 20f
            gravity = Gravity.CENTER
            setTextColor(Color.BLACK)
            setPadding(0, dp(8), 0, dp(8))
        }
        root.addView(countdown, LinearLayout.LayoutParams(-1, -2))
        share = Button(this).apply {
            text = "Partager le lien"
            isEnabled = false
            setOnClickListener { shareLink() }
        }
        root.addView(share, LinearLayout.LayoutParams(-1, -2))
        ble = Button(this).apply {
            text = "Partager par Bluetooth"
            isEnabled = false
            setOnClickListener { bleShare() }
        }
        root.addView(ble, LinearLayout.LayoutParams(-1, -2))
        root.addView(Button(this).apply {
            text = "Fermer"
            setOnClickListener { finish() }
        }, LinearLayout.LayoutParams(-1, -2))
        setContentView(ScrollView(this).apply { addView(root) })
        io.execute { prepare() }
    }

    private fun fail(msg: String) = runOnUiThread {
        info.text = msg
        info.setTextColor(Color.parseColor("#B71C1C"))
    }

    /** Autorité locale : essaie d'abord Blind Discover (4G/Wi-Fi sans Reverse Tunnel) si aucun Reverse Tunnel propre n'est configuré, puis repli hors-ligne sur `bestLocalHostAddress()`. */
    private fun prepareLocal(st: org.json.JSONObject, identity: org.json.JSONObject) {
        localAuthority = true
        val stateDir = MeshVpnService.stateDir(this)
        val existingRelay = identity.strOrEmpty("relayUrl")
        val hasReverseTunnel = existingRelay.isNotEmpty() && !existingRelay.contains("/d/")
        val vpnNote = if (MeshVpnService.running) "" else "\nConnectez le VPN de ce téléphone : le nouvel appareil doit pouvoir le joindre."

        if (!hasReverseTunnel) {
            val discoverUrl = "https://vpn.mortier.live"
            val disc = MeshBridge.parse(
                MeshBridge.nativeMeshAdmin(stateDir, "discover_register", discoverUrl, "600", "")
            )
            if (disc.optBoolean("ok")) {
                expiresAt = disc.optLong("expires_at")
                val url = disc.optString("join_url")
                discoverBaseUrl = discoverUrl
                discoverAdmittedCount = 0
                if (MeshVpnService.running) {
                    runOnUiThread {
                        if (!closed) {
                            startForegroundService(
                                Intent(this, MeshVpnService::class.java).setAction(MeshVpnService.ACTION_RESTART)
                            )
                        }
                    }
                }
                show(
                    url,
                    "Relais éphémère Zero-Knowledge (vpn.mortier.live) actif — joignable directement en 4G/5G ou Wi-Fi sans Reverse Tunnel$vpnNote"
                )
                handler.postDelayed(discoverPollTick, 1200L)
                return
            }
        }

        val host = bestLocalHostAddress(st.optString("mesh_ip"))
            ?: return fail("Aucune interface réseau active : activez le Wi-Fi, le point d'accès ou les données mobiles.")
        val server = MeshBridge.parse(MeshBridge.nativePortalStart(stateDir, host, 8099))
        if (!server.optBoolean("ok")) return fail("Serveur d'invitation impossible : ${server.optString("error")}")
        relayOn = true
        val res = MeshBridge.parse(MeshBridge.nativeLocalInviteCreate(900, 1, "Android " + (android.os.Build.MODEL ?: "")))
        if (!res.optBoolean("ok")) {
            MeshBridge.nativeRelayStop()
            relayOn = false
            return fail(res.optString("error", "erreur inconnue"))
        }
        codeId = res.optString("id")
        expiresAt = res.optLong("expires_at")
        val url = res.optString("url")
        val reachNote = if (host.contains(':')) {
            "Portail 4G/IPv6 direct actif (${server.optString("addr")}) — joignable en IPv6 si l'opérateur n'applique pas de pare-feu entrant, ou utilisez Bluetooth / un serveur relais."
        } else {
            "Le nouvel appareil doit être sur le même réseau (${server.optString("addr")})."
        }
        show(url, "$reachNote$vpnNote")
    }

    private fun show(url: String, lanNote: String) {
        val matrix = MeshBridge.nativeQr(url)
        runOnUiThread {
            if (closed) return@runOnUiThread
            if (!qr.setMatrix(matrix)) return@runOnUiThread fail("QR impossible à générer.")
            link = url
            info.text = "Scannez ce QR avec l'application rust-mesh du nouvel appareil (usage unique).\n$lanNote"
            share.isEnabled = true
            ble.isEnabled = true
            handler.post(tick)
        }
    }

    private fun prepare() {
        val st = MeshBridge.parse(MeshBridge.nativeStatus())
        val identity = MeshBridge.parse(MeshBridge.nativeIdentity(MeshVpnService.stateDir(this)))
        if (identity.optBoolean("isAuthority")) return prepareLocal(st, identity)
        if (!MeshVpnService.running || !st.has("mesh_name")) return fail("Connectez d'abord le VPN : le code est demandé à l'autorité par le mesh.")
        authorityIp = st.optString("authority_ip", "")
        if (authorityIp.isEmpty() || authorityIp == "null") return fail("Autorité injoignable pour le moment (aucun pair autorité connecté). Réessayez dans quelques secondes.")
        val res = MeshBridge.parse(MeshBridge.nativeInviteCreate(authorityIp, 900, 1, "Android " + (android.os.Build.MODEL ?: "")))
        if (!res.optBoolean("ok")) return fail(res.optString("error", "erreur inconnue"))
        codeId = res.optString("id")
        expiresAt = res.optLong("expires_at")
        var url = res.optString("url")
        // Entrée LAN : relais sur la meilleure adresse locale (Wi-Fi IPv4, IPv6 GUA 4G/Wi-Fi ou IPv4 cellulaire hors 464XLAT).
        val host = bestLocalHostAddress(st.optString("mesh_ip"))
        var lanNote = "Aucune adresse locale utilisable : le lien public seul est utilisable (l'invité doit joindre l'autorité)."
        if (host != null) {
            val relay = MeshBridge.parse(MeshBridge.nativeRelayStart(host, 8099, authorityIp))
            if (relay.optBoolean("ok")) {
                relayOn = true
                // Contrats v9 : dans le réseau interne -> lan= ; dehors -> pub=<IP publique vue par les pairs>:<port du relais>.
                val relayAddr = relay.optString("addr")
                if (st.optBoolean("internal_network")) {
                    url += "&lan=$relayAddr"
                } else {
                    val obs = st.optJSONArray("observed_endpoints")
                    val pubIp = (0 until (obs?.length() ?: 0)).map { obs!!.getString(it).substringBeforeLast(':') }
                        .firstOrNull { !it.startsWith("10.") && !it.startsWith("192.168.") && !it.startsWith("127.") && !it.contains(':') }
                    if (pubIp != null) url += "&pub=$pubIp:${relayAddr.substringAfterLast(':')}"
                }
                val port = st.optInt("listen_port", 51820)
                if (port != 51820) url += "&sp=$port"
                lanNote = if (host.contains(':')) {
                    "Portail 4G/IPv6 direct actif (${relay.optString("addr")}) — joignable en IPv6 si l'opérateur n'applique pas de pare-feu entrant, ou utilisez Bluetooth / un serveur relais."
                } else {
                    "Le nouvel appareil doit être sur le même réseau (${relay.optString("addr")}) ou joindre l'adresse publique."
                }
            } else {
                lanNote = "Relais local indisponible (${relay.optString("error")}) : lien public seul."
            }
        }
        show(url, lanNote)
    }

    private fun isMeshV4(addr: Inet4Address, meshIp: String): Boolean {
        val o = addr.address
        return addr.hostAddress == meshIp || ((o[0].toInt() and 0xFF) == 10 && (o[1].toInt() and 0xFF) == 73)
    }

    private fun isClatV4(addr: Inet4Address): Boolean {
        val o = addr.address
        return (o[0].toInt() and 0xFF) == 192 && (o[1].toInt() and 0xFF) == 0 && (o[2].toInt() and 0xFF) == 0
    }

    private fun isSiteLocalLanV4(addr: Inet4Address, meshIp: String): Boolean =
        !addr.isLoopbackAddress && !addr.isLinkLocalAddress && addr.isSiteLocalAddress && !isMeshV4(addr, meshIp)

    private fun isGlobalUnicastV6(addr: Inet6Address): Boolean {
        if (addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isMulticastAddress || addr.isSiteLocalAddress || addr.isAnyLocalAddress) {
            return false
        }
        val b = addr.address
        if (((b[0].toInt() and 0xFF) and 0xE0) != 0x20) return false
        val s0 = ((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)
        val s1 = ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)
        return !(s0 == 0x2001 && s1 == 0x0db8)
    }

    private fun isUsableCellOrPublicV4(addr: Inet4Address, meshIp: String): Boolean =
        !addr.isLoopbackAddress && !addr.isLinkLocalAddress && !addr.isMulticastAddress && !addr.isAnyLocalAddress &&
            !isClatV4(addr) && !isMeshV4(addr, meshIp)

    private fun linkAddressScore(la: android.net.LinkAddress): Int {
        val flags = runCatching { la.javaClass.getMethod("getFlags").invoke(la) as Int }.getOrDefault(0)
        val deprecated = (flags and 0x20) != 0
        val temporary = (flags and 0x01) != 0
        return (if (deprecated) 2 else 0) + (if (temporary) 1 else 0)
    }

    /**
     * Meilleure adresse locale d'écoute du téléphone (hors tunnel VPN `10.73.x.x` et hors CLAT `192.0.0.0/24`) :
     * 1) IPv4 site-local sur Wi-Fi / Ethernet ;
     * 2) IPv6 globale unicast (`2000::/3`, ex. 4G Orange ou Wi-Fi), en privilégiant les adresses stables ;
     * 3) IPv4 CGNAT/cellulaire ou publique (hors `192.0.0.0/24` et `127.0.0.0/8`).
     */
    @Suppress("DEPRECATION")
    private fun bestLocalHostAddress(meshIp: String): String? {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val networks = (listOfNotNull(cm.activeNetwork) + cm.allNetworks.toList()).distinct()
        val ifaces = runCatching {
            NetworkInterface.getNetworkInterfaces().toList().filter { it.isUp && !it.isLoopback && !it.name.startsWith("tun") }
        }.getOrDefault(emptyList())

        // 1) IPv4 site-local sur Wi-Fi / Ethernet (hors VPN)
        for (n in networks) {
            val caps = cm.getNetworkCapabilities(n) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) continue
            cm.getLinkProperties(n)?.linkAddresses?.map { it.address }?.filterIsInstance<Inet4Address>()
                ?.firstOrNull { isSiteLocalLanV4(it, meshIp) }?.hostAddress?.let { return it }
        }
        ifaces.filter { !it.name.startsWith("rmnet") && !it.name.startsWith("v4-rmnet") }
            .flatMap { it.inetAddresses.toList() }
            .filterIsInstance<Inet4Address>()
            .firstOrNull { isSiteLocalLanV4(it, meshIp) }?.hostAddress?.let { return it }

        // 2) IPv6 globale unicast (GUA 2000::/3, hors ULA/link-local, non dépréciée/non temporaire en priorité)
        val v6Candidates = ArrayList<Pair<Int, String>>()
        for (n in networks) {
            val caps = cm.getNetworkCapabilities(n) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            val linkAddrs = cm.getLinkProperties(n)?.linkAddresses ?: continue
            for (la in linkAddrs) {
                val addr = la.address as? Inet6Address ?: continue
                if (!isGlobalUnicastV6(addr)) continue
                val host = addr.hostAddress?.substringBefore('%')?.takeIf { it.isNotEmpty() } ?: continue
                v6Candidates.add(linkAddressScore(la) to host)
            }
        }
        v6Candidates.minByOrNull { it.first }?.second?.let { return it }
        ifaces.flatMap { it.inetAddresses.toList() }
            .filterIsInstance<Inet6Address>()
            .firstOrNull { isGlobalUnicastV6(it) }
            ?.hostAddress?.substringBefore('%')?.takeIf { it.isNotEmpty() }?.let { return it }

        // 3) IPv4 cellulaire / CGNAT / publique (hors 192.0.0.0/24 464XLAT et hors 127.0.0.0/8)
        for (n in networks) {
            val caps = cm.getNetworkCapabilities(n) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            cm.getLinkProperties(n)?.linkAddresses?.map { it.address }?.filterIsInstance<Inet4Address>()
                ?.firstOrNull { isUsableCellOrPublicV4(it, meshIp) }?.hostAddress?.let { return it }
        }
        return ifaces.flatMap { it.inetAddresses.toList() }
            .filterIsInstance<Inet4Address>()
            .firstOrNull { isUsableCellOrPublicV4(it, meshIp) }?.hostAddress
    }

    /** Annonce Bluetooth LE du lien (contrats v19) : l'autre appareil choisit « Rejoindre par Bluetooth ». */
    private fun bleShare() {
        val l = link ?: return
        if (advertiser != null) {
            advertiser?.stop()
            return
        }
        if (!BlePairing.ensurePermissions(this, REQ_BLE)) return
        val adv = BlePairing.Advertiser(this, l, onEvent = { msg ->
            runOnUiThread { info.text = msg + "\nCode de vérification : " + BlePairing.checkCode(l) }
        }, onDone = {
            runOnUiThread {
                advertiser = null
                ble.text = "Partager par Bluetooth"
            }
        })
        advertiser = adv
        ble.text = "Arrêter l'annonce Bluetooth (code ${BlePairing.checkCode(l)})"
        adv.start()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_BLE && grantResults.isNotEmpty() && grantResults.all { it == android.content.pm.PackageManager.PERMISSION_GRANTED }) {
            bleShare()
        } else if (requestCode == REQ_BLE) {
            info.text = "Autorisation Bluetooth refusée : utilisez le QR code ou le lien."
        }
    }

    private fun shareLink() {
        val l = link ?: return
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Invitation rust-mesh")
            putExtra(Intent.EXTRA_TEXT, "Rejoins mon mesh avec l'application rust-mesh (lien valable 15 minutes, usage unique) :\n$l")
        }
        startActivity(Intent.createChooser(send, "Partager le lien"))
    }

    private fun expire() {
        link = null
        discoverBaseUrl = null
        handler.removeCallbacks(discoverPollTick)
        advertiser?.stop()
        ble.isEnabled = false
        countdown.text = "Code expiré"
        share.isEnabled = false
        info.text = "Le code a expiré : fermez et recommencez."
        qr.visibility = android.view.View.INVISIBLE
        cleanup()
    }

    /** Arrête le relais et révoque le code (au mieux : l'autorité peut être injoignable). */
    private fun cleanup() {
        val id = codeId
        val ip = authorityIp
        val relay = relayOn
        val local = localAuthority
        codeId = null
        relayOn = false
        if (id == null && !relay) return
        Thread {
            if (!id.isNullOrEmpty() && local) MeshBridge.nativeLocalInviteRevoke(id)
            if (relay) MeshBridge.nativeRelayStop()
            if (!id.isNullOrEmpty() && ip.isNotEmpty() && !local) MeshBridge.nativeInviteRevoke(ip, id)
        }.start()
    }

    override fun onDestroy() {
        closed = true
        discoverBaseUrl = null
        advertiser?.stop()
        handler.removeCallbacksAndMessages(null)
        cleanup()
        io.shutdown()
        super.onDestroy()
    }
}
