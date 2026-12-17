package com.rustmesh.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.HandlerThread
import org.json.JSONObject

/** Réseau sous-jacent (hors VPN) sur lequel passe le tunnel. */
enum class Underlay(val key: String, val label: String) {
    WIFI("wifi", "Wi-Fi"),
    MOBILE("mobile", "Mobile"),
    ETHERNET("ethernet", "Ethernet"),
    OTHER("other", "Autre"),
    NONE("none", "Aucun réseau");
}

/** Chemin réseau vers un pair. */
enum class PathKind(val label: String) {
    LAN("LAN"),
    DIRECT("Internet direct"),
    RELAY("Relais"),
    DOWN("Pas de handshake récent"),
    NONE("Pas d'endpoint");

    companion object {
        /** Handshake considéré récent en dessous de cette ancienneté (REJECT_AFTER_TIME WireGuard). */
        const val FRESH_SECS = 180L

        fun of(endpoint: String?, state: String, handshakeSecs: Long?, wire: String = ""): PathKind {
            if (wire == "relay") {
                return if (state != "connected" || handshakeSecs == null || handshakeSecs > FRESH_SECS) DOWN else RELAY
            }
            if (endpoint.isNullOrEmpty()) return NONE
            if (state != "connected" || handshakeSecs == null || handshakeSecs > FRESH_SECS) return DOWN
            return if (isLocalAddress(hostOf(endpoint))) LAN else DIRECT
        }

        /** Extrait l'hôte de `1.2.3.4:5` ou `[fe80::1]:5`. */
        fun hostOf(endpoint: String): String =
            if (endpoint.startsWith("[")) endpoint.substringAfter('[').substringBefore(']')
            else endpoint.substringBeforeLast(':')

        /** RFC1918, lien-local, 100.64.0.0/10 (CGNAT/Tailscale) et équivalents IPv6 (fc00::/7, fe80::/10). */
        fun isLocalAddress(host: String): Boolean {
            if (host.contains(':')) {
                val h = host.lowercase()
                return h.startsWith("fe8") || h.startsWith("fe9") || h.startsWith("fea") ||
                    h.startsWith("feb") || h.startsWith("fc") || h.startsWith("fd")
            }
            val o = host.split('.').mapNotNull { it.toIntOrNull() }
            if (o.size != 4) return false
            return o[0] == 10 ||
                (o[0] == 172 && o[1] in 16..31) ||
                (o[0] == 192 && o[1] == 168) ||
                (o[0] == 169 && o[1] == 254) ||
                (o[0] == 100 && o[1] in 64..127)
        }
    }
}

/** Instantané d'un pair à un relevé. */
class PeerSample(
    val nodeId: String,
    val name: String,
    val meshIp: String,
    val meshIp6: String = "",
    val endpoint: String?,
    val state: String,
    val handshakeSecs: Long?,
    val rttMs: Int?,
    val txBytes: Long,
    val rxBytes: Long,
    var upBps: Double = 0.0,
    var downBps: Double = 0.0,
    /** Chemin annoncé par le moteur (`lan`, `internet`, `relay`, `inconnu`). */
    val wirePath: String = "",
    /** Aucun signe de vie depuis plus de 10 minutes (Contrats v10) : grisé, non compté parmi les pairs joignables. */
    val offline: Boolean = false,
    /** Rôles et étiquettes (`exit`, `authority`, `dns`, `invite`, `tag:<nom>`). */
    val roles: List<String> = emptyList(),
    /** Sous-réseaux routés par ce pair (`192.168.100.0/24`…). */
    val routes: List<String> = emptyList(),
    /** Capacités annoncées (`files`, `ssh`, `screen`). */
    val capabilities: List<String> = emptyList(),
    /** Propriétaire inscrit dans le certificat. */
    val owner: String? = null,
    /** Port SSH annoncé quand le pair offre la capacité `ssh` (Contrats v29) ; `null` sinon. */
    val sshPort: Int? = null,
    /** Écran offert par le pair (capacité `screen`, Contrats v30) : lien `vnc://ip:port` ou `rdp://ip:port` ; `null` sinon. */
    val screenUrl: String? = null,
    /** Version de l'agent annoncée par ce pair dans son `Hello` (`v0.16.4` ; vide si pair `<= 0.16.3`). */
    val version: String = "",
) {
    val path: PathKind get() = PathKind.of(endpoint, state, handshakeSecs, wirePath)
}

/** Arête de la topologie (a < b, node_id hexadécimaux) : lien local ou annoncé par un pair. */
class LinkEdge(
    val a: String,
    val b: String,
    val path: String,
    val rttMs: Int?,
    val local: Boolean,
) {
    fun other(id: String) = if (a == id) b else a
    fun touches(id: String) = a == id || b == id
}

/** Point d'historique de débit (bit/s). */
class RatePoint(val timeMs: Long, val upBps: Double, val downBps: Double)

class NetTotals(var tx: Long = 0, var rx: Long = 0) {
    val total get() = tx + rx
}

/** État immuable lu par l'activité. */
class TrafficSnapshot(
    val running: Boolean,
    val meshName: String,
    val nodeName: String,
    /** Version du contexte du mesh connu de cet appareil (0 = aucun). */
    val ctxVersion: Long,
    val meshIp: String,
    val selfId: String,
    val edges: List<LinkEdge>,
    val peers: List<PeerSample>,
    val upBps: Double,
    val downBps: Double,
    val history: List<RatePoint>,
    val peerHistory: Map<String, List<RatePoint>>,
    val underlay: Underlay,
    val perNetwork: Map<Underlay, NetTotals>,
    val sinceMs: Long,
    val session: NetTotals,
)

/**
 * Relève périodiquement `nativeStatus()` (dans le service, donc activité fermée ou non),
 * calcule les débits, et attribue les deltas d'octets du tunnel au réseau sous-jacent
 * courant. Les compteurs par réseau sont persistés dans les SharedPreferences.
 */
object TrafficMonitor {
    private const val PREFS = "traffic"
    private const val WINDOW_MS = 60_000L
    private val counted = listOf(Underlay.WIFI, Underlay.MOBILE, Underlay.ETHERNET, Underlay.OTHER)

    private val lock = Any()
    private var appCtx: Context? = null
    private var thread: HandlerThread? = null
    private var handler: Handler? = null
    private var cm: ConnectivityManager? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private val networks = LinkedHashMap<Network, Underlay>()

    private var started = false
    private var underlay = Underlay.NONE
    private var lastPeers = HashMap<String, Pair<Long, Long>>()
    private var lastTimeMs = 0L
    private var peers: List<PeerSample> = emptyList()
    private var meshName = ""
    private var nodeName = ""
    private var ctxVersion = 0L
    private var meshIp = ""
    private var selfId = ""
    private var edges: List<LinkEdge> = emptyList()
    private var upBps = 0.0
    private var downBps = 0.0
    private val history = ArrayDeque<RatePoint>()
    private val peerHistory = HashMap<String, ArrayDeque<RatePoint>>()
    private val totals = HashMap<Underlay, NetTotals>()
    private var sinceMs = 0L
    private val session = NetTotals()

    private val sampler = object : Runnable {
        override fun run() {
            sample()
            handler?.postDelayed(this, Settings.intervalMs(appCtx!!))
        }
    }

    fun start(ctx: Context) {
        synchronized(lock) {
            if (started) return
            started = true
            appCtx = ctx.applicationContext
            loadCounters()
            lastPeers = HashMap()
            lastTimeMs = 0L
            session.tx = 0
            session.rx = 0
            history.clear()
            peerHistory.clear()
            upBps = 0.0
            downBps = 0.0
            val t = HandlerThread("traffic-monitor").also { it.start() }
            thread = t
            handler = Handler(t.looper)
        }
        registerNetworkCallback()
        handler?.post(sampler)
    }

    fun stop() {
        val h: Handler?
        synchronized(lock) {
            if (!started) return
            h = handler
        }
        h?.removeCallbacksAndMessages(null)
        sample() // dernier relevé : le moteur tourne encore
        synchronized(lock) { started = false }
        unregisterNetworkCallback()
        thread?.quitSafely()
        synchronized(lock) {
            thread = null
            handler = null
            peers = emptyList()
            edges = emptyList()
            upBps = 0.0
            downBps = 0.0
            underlay = Underlay.NONE
        }
    }

    /** Remise à zéro des compteurs par réseau (la session en cours aussi). */
    fun reset(ctx: Context) {
        synchronized(lock) {
            appCtx = appCtx ?: ctx.applicationContext
            totals.clear()
            sinceMs = System.currentTimeMillis()
            session.tx = 0
            session.rx = 0
            saveCounters()
        }
    }

    fun snapshot(ctx: Context): TrafficSnapshot = synchronized(lock) {
        if (!started) {
            appCtx = appCtx ?: ctx.applicationContext
            loadCounters()
        }
        val per = LinkedHashMap<Underlay, NetTotals>()
        for (u in counted) per[u] = totals[u]?.let { NetTotals(it.tx, it.rx) } ?: NetTotals()
        TrafficSnapshot(
            running = started,
            meshName = meshName,
            nodeName = nodeName,
            ctxVersion = ctxVersion,
            meshIp = meshIp,
            selfId = selfId,
            edges = edges,
            peers = peers,
            upBps = upBps,
            downBps = downBps,
            history = history.toList(),
            peerHistory = peerHistory.mapValues { it.value.toList() },
            underlay = underlay,
            perNetwork = per,
            sinceMs = sinceMs,
            session = NetTotals(session.tx, session.rx),
        )
    }

    // ------------------------------------------------------------------ relevé

    private fun sample() {
        val st = MeshBridge.parse(MeshBridge.nativeStatus())
        val arr = st.optJSONArray("peers")
        val now = System.currentTimeMillis()
        val topo = st.optJSONArray("topology")
        val edgeList = ArrayList<LinkEdge>()
        if (topo != null) {
            for (i in 0 until topo.length()) {
                val o = topo.optJSONObject(i) ?: continue
                edgeList.add(
                    LinkEdge(
                        a = o.optString("a"), b = o.optString("b"), path = o.optString("path"),
                        rttMs = if (o.isNull("rtt_ms")) null else o.optInt("rtt_ms"),
                        local = o.optString("source") == "local",
                    )
                )
            }
        }
        val list = ArrayList<PeerSample>()
        if (arr != null) {
            for (i in 0 until arr.length()) list.add(parsePeer(arr.getJSONObject(i)))
        }
        synchronized(lock) {
            if (!started) return
            meshName = st.optString("mesh_name")
            nodeName = st.optString("node_name")
            ctxVersion = st.optLong("ctx_version", 0L)
            selfId = st.optString("node_id")
            edges = edgeList
            meshIp = if (st.isNull("mesh_ip")) "" else st.optString("mesh_ip")
            val dtSec = if (lastTimeMs == 0L) 0.0 else (now - lastTimeMs) / 1000.0
            var dTx = 0L
            var dRx = 0L
            val seen = HashMap<String, Pair<Long, Long>>()
            for (p in list) {
                val prev = lastPeers[p.nodeId]
                seen[p.nodeId] = p.txBytes to p.rxBytes
                if (prev != null) {
                    // compteur plus petit : pair recréé (nouveau Tunn), on repart de zéro
                    val dt = if (p.txBytes >= prev.first) p.txBytes - prev.first else p.txBytes
                    val dr = if (p.rxBytes >= prev.second) p.rxBytes - prev.second else p.rxBytes
                    dTx += dt
                    dRx += dr
                    if (dtSec > 0) {
                        p.upBps = dt * 8 / dtSec
                        p.downBps = dr * 8 / dtSec
                    }
                }
            }
            lastPeers = seen
            if (dtSec > 0) {
                upBps = dTx * 8 / dtSec
                downBps = dRx * 8 / dtSec
                push(history, RatePoint(now, upBps, downBps), now)
                for (p in list) {
                    push(peerHistory.getOrPut(p.nodeId) { ArrayDeque() }, RatePoint(now, p.upBps, p.downBps), now)
                }
                if (dTx > 0 || dRx > 0) {
                    val t = totals.getOrPut(if (underlay == Underlay.NONE) Underlay.OTHER else underlay) { NetTotals() }
                    t.tx += dTx
                    t.rx += dRx
                    session.tx += dTx
                    session.rx += dRx
                    saveCounters()
                }
            }
            lastTimeMs = now
            peerHistory.keys.retainAll(list.map { it.nodeId }.toSet())
            peers = list
        }
    }

    private fun push(q: ArrayDeque<RatePoint>, p: RatePoint, now: Long) {
        q.addLast(p)
        while (q.isNotEmpty() && now - q.first().timeMs > WINDOW_MS) q.removeFirst()
    }

    private fun strList(a: org.json.JSONArray?): List<String> =
        if (a == null) emptyList() else (0 until a.length()).mapNotNull { a.optString(it).takeIf(String::isNotEmpty) }

    private fun parsePeer(o: JSONObject) = PeerSample(
        nodeId = o.optString("node_id"),
        name = o.optString("name"),
        meshIp = if (o.isNull("mesh_ip")) "" else o.optString("mesh_ip"),
        meshIp6 = if (o.isNull("mesh_ip6")) "" else o.optString("mesh_ip6"),
        endpoint = if (o.isNull("endpoint")) null else o.optString("endpoint"),
        state = o.optString("state"),
        handshakeSecs = if (o.isNull("last_handshake_secs")) null else o.optLong("last_handshake_secs"),
        rttMs = if (o.isNull("rtt_ms")) null else o.optInt("rtt_ms"),
        txBytes = o.optLong("tx_bytes"),
        rxBytes = o.optLong("rx_bytes"),
        wirePath = o.optString("path"),
        offline = o.optBoolean("offline", false),
        roles = strList(o.optJSONArray("roles")),
        routes = strList(o.optJSONArray("routes")),
        capabilities = strList(o.optJSONArray("capabilities")),
        owner = if (o.isNull("owner")) null else o.optString("owner").takeIf(String::isNotEmpty),
        sshPort = o.optJSONArray("capabilities")?.let { caps ->
            if ((0 until caps.length()).any { caps.optString(it) == "ssh" }) (if (o.isNull("ssh_port")) 22 else o.optInt("ssh_port", 22)) else null
        },
        screenUrl = o.optJSONArray("capabilities")?.let { caps ->
            if ((0 until caps.length()).any { caps.optString(it) == "screen" }) {
                screenUrl(if (o.isNull("mesh_ip")) "" else o.optString("mesh_ip"), if (o.isNull("screen_proto")) null else o.optString("screen_proto"),
                    if (o.isNull("screen_port")) null else o.optInt("screen_port", 0))
            } else null
        },
        version = if (o.isNull("version")) "" else o.optString("version", ""),
    )

    /**
     * Lien d'ouverture de l'écran d'un pair (Contrats v30) : `vnc://ip:port` ou `rdp://ip:port`. Protocole inconnu, ou pair sans IP mesh :
     * `null` (annonce ignorée). Port absent ou nul : défaut du protocole (5900 en vnc, 3389 en rdp).
     */
    fun screenUrl(ip: String, proto: String?, port: Int?): String? {
        val p = proto?.trim()?.lowercase()
        if (ip.isEmpty() || (p != "vnc" && p != "rdp")) return null
        val n = if (port == null || port <= 0 || port > 65535) (if (p == "rdp") 3389 else 5900) else port
        return "$p://$ip:$n"
    }

    // ------------------------------------------------------------ réseau sous-jacent

    private fun registerNetworkCallback() {
        val ctx = appCtx ?: return
        val mgr = ctx.getSystemService(ConnectivityManager::class.java) ?: return
        cm = mgr
        // Réseaux réels uniquement : le VPN lui-même est exclu (NOT_VPN).
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                classify(network, mgr.getNetworkCapabilities(network))
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                classify(network, caps)
            }

            override fun onLost(network: Network) {
                synchronized(lock) {
                    networks.remove(network)
                    updateUnderlay()
                }
            }
        }
        callback = cb
        runCatching { mgr.registerNetworkCallback(req, cb) }
    }

    private fun unregisterNetworkCallback() {
        callback?.let { cb -> runCatching { cm?.unregisterNetworkCallback(cb) } }
        callback = null
        synchronized(lock) { networks.clear() }
    }

    private fun classify(network: Network, caps: NetworkCapabilities?) {
        caps ?: return
        val u = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> return
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Underlay.ETHERNET
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Underlay.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Underlay.MOBILE
            else -> Underlay.OTHER
        }
        synchronized(lock) {
            networks[network] = u
            updateUnderlay()
        }
    }

    /** Le système préfère Ethernet, puis Wi-Fi, puis mobile : même ordre ici. */
    private fun updateUnderlay() {
        val order = listOf(Underlay.ETHERNET, Underlay.WIFI, Underlay.MOBILE, Underlay.OTHER)
        underlay = order.firstOrNull { it in networks.values } ?: Underlay.NONE
    }

    // -------------------------------------------------------------- persistance

    private fun prefs() = appCtx!!.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun loadCounters() {
        val pr = prefs()
        totals.clear()
        for (u in counted) {
            totals[u] = NetTotals(pr.getLong("${u.key}_tx", 0), pr.getLong("${u.key}_rx", 0))
        }
        sinceMs = pr.getLong("since", 0).takeIf { it > 0 } ?: System.currentTimeMillis().also {
            pr.edit().putLong("since", it).apply()
        }
    }

    private fun saveCounters() {
        val e = prefs().edit().putLong("since", sinceMs)
        for ((u, t) in totals) e.putLong("${u.key}_tx", t.tx).putLong("${u.key}_rx", t.rx)
        e.apply()
    }
}
