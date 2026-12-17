package com.rustmesh.vpn

import android.content.Context
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.DashPathEffect
import android.graphics.Paint
import android.graphics.Typeface
import android.view.MotionEvent
import android.view.View
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.ln
import kotlin.math.min
import kotlin.math.sin

/**
 * Carte du mesh : tous les nœuds connus en cercle (ce nœud en haut), toutes les arêtes connues :
 * liens locaux (épaisseur selon le débit) et liens annoncés par les autres nœuds (trait plus fin).
 * Couleur selon le chemin (LAN vert, Internet bleu, inconnu / sans handshake gris, pointillé si
 * pas de lien). Toucher un nœud le sélectionne : ses liens sont mis en évidence, les autres atténués.
 * Ce nœud est sélectionné par défaut.
 */
class MeshMapView(ctx: Context) : View(ctx) {
    private var snap: TrafficSnapshot? = null
    var selectedId: String? = null
    var onSelect: ((String) -> Unit)? = null

    private val d = resources.displayMetrics.density
    private val night = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
        Configuration.UI_MODE_NIGHT_YES
    private val fg = if (night) 0xFFEEEEEE.toInt() else 0xFF212121.toInt()
    private val sub = if (night) 0xFFB0B0B0.toInt() else 0xFF616161.toInt()
    private val bg = if (night) 0xFF1E1E1E.toInt() else 0xFFF5F5F5.toInt()
    private val cLan = if (night) 0xFF66BB6A.toInt() else 0xFF2E7D32.toInt()
    private val cRelay = if (night) 0xFFFFB74D.toInt() else 0xFFEF6C00.toInt()
    private val cDirect = if (night) 0xFF64B5F6.toInt() else 0xFF1565C0.toInt()
    private val cSelf = if (night) 0xFFBA68C8.toInt() else 0xFF6A1B9A.toInt()
    private val cDown = if (night) 0xFF757575.toInt() else 0xFF9E9E9E.toInt()

    private val edge = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeCap = Paint.Cap.ROUND }
    private val fill = Paint(Paint.ANTI_ALIAS_FLAG)
    private val ring = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = 3 * d }
    private val name = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = 13 * d; typeface = Typeface.DEFAULT_BOLD; textAlign = Paint.Align.CENTER; color = fg
    }
    private val small = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = 11 * d; textAlign = Paint.Align.CENTER; color = sub
    }

    /** Nœud affiché : ce nœud, un pair, ou un nœud connu seulement par les annonces des autres. */
    private class Spot(val id: String, val name: String, val ip: String, val peer: PeerSample?, val self: Boolean) {
        var x = 0f
        var y = 0f
    }

    private var spots: List<Spot> = emptyList()

    fun setData(s: TrafficSnapshot) {
        snap = s
        if (selectedId == null || (selectedId != s.selfId && s.peers.none { it.nodeId == selectedId } &&
                s.edges.none { it.touches(selectedId!!) })
        ) {
            selectedId = s.selfId.ifEmpty { null }
        }
        invalidate()
    }

    private fun colorOf(path: String) = when (path) {
        "lan" -> cLan
        "internet" -> cDirect
        "relay" -> cRelay
        else -> cDown
    }

    private fun withAlpha(c: Int, a: Int) = (c and 0x00FFFFFF) or (a shl 24)

    override fun onMeasure(wSpec: Int, hSpec: Int) {
        val w = MeasureSpec.getSize(wSpec)
        val h = min(w, (400 * d).toInt()).coerceAtLeast((300 * d).toInt())
        setMeasuredDimension(w, h)
    }

    private fun buildSpots(s: TrafficSnapshot): List<Spot> {
        val list = ArrayList<Spot>()
        list.add(Spot(s.selfId, s.nodeName.ifEmpty { "Moi" }, s.meshIp, null, true))
        for (p in s.peers) list.add(Spot(p.nodeId, p.name, p.meshIp, p, false))
        for (e in s.edges) for (id in listOf(e.a, e.b)) {
            if (list.none { it.id == id }) list.add(Spot(id, id.take(8), "", null, false))
        }
        val cx = width / 2f
        val cy = height / 2f
        val radius = min(width, height) / 2f - 62 * d
        list.forEachIndexed { i, sp ->
            val a = -PI / 2 + 2 * PI * i / list.size
            sp.x = cx + (radius * cos(a)).toFloat()
            sp.y = cy + (radius * sin(a)).toFloat()
        }
        return list
    }

    override fun onDraw(c: Canvas) {
        c.drawColor(bg)
        val s = snap ?: return
        val list = buildSpots(s)
        spots = list
        val byId = list.associateBy { it.id }
        val sel = selectedId
        val cy = height / 2f

        // pairs sans lien local connu : trait pointillé gris vers ce nœud
        val me = byId[s.selfId]
        if (me != null) {
            for (sp in list) {
                if (sp.peer == null || sp.peer.offline) continue
                if (s.edges.any { it.local && it.touches(sp.id) }) continue
                edge.color = withAlpha(cDown, if (sel == null || sp.id == sel || sel == me.id) 255 else 70)
                edge.strokeWidth = 1.5f * d
                edge.pathEffect = DashPathEffect(floatArrayOf(8 * d, 6 * d), 0f)
                c.drawLine(me.x, me.y, sp.x, sp.y, edge)
            }
        }
        // arêtes : annoncées d'abord, puis locales, puis celles du nœud sélectionné par-dessus
        val sorted = s.edges.sortedBy { (if (it.touches(sel ?: "")) 2 else 0) + (if (it.local) 1 else 0) }
        for (e in sorted) {
            val a = byId[e.a] ?: continue
            val b = byId[e.b] ?: continue
            val hl = sel != null && e.touches(sel)
            val peer = byId[if (e.a == s.selfId) e.b else e.a]?.peer
            val bps = if (e.local && peer != null) peer.upBps + peer.downBps else 0.0
            val base = if (e.local) 2f else 1f
            edge.color = withAlpha(colorOf(e.path), if (hl) 255 else if (sel == null) 200 else 80)
            edge.strokeWidth = (base + (if (bps > 1) (ln(bps / 1000 + 1.0) * 1.2).toFloat() else 0f)).coerceAtMost(9f) *
                d * (if (hl) 1.5f else 1f)
            edge.pathEffect = null
            c.drawLine(a.x, a.y, b.x, b.y, edge)
            if (hl && bps >= 1000) {
                small.color = colorOf(e.path)
                small.textAlign = Paint.Align.LEFT
                c.drawText(Format.rate(bps), (a.x + b.x) / 2 + 8 * d, (a.y + b.y) / 2, small)
                small.textAlign = Paint.Align.CENTER
                small.color = sub
            }
        }
        for (sp in list) {
            val linked = s.edges.firstOrNull { it.local && it.touches(sp.id) }
            val off = sp.peer?.offline == true
            fill.color = when {
                sp.self -> cSelf
                off -> withAlpha(cDown, 110)
                linked != null -> colorOf(linked.path)
                else -> cDown
            }
            c.drawCircle(sp.x, sp.y, if (sp.self) 18 * d else 14 * d, fill)
            if (sp.id == sel) {
                ring.color = fg
                c.drawCircle(sp.x, sp.y, (if (sp.self) 23 else 19) * d, ring)
            }
            val above = sp.y < cy - 4 * d
            val y0 = if (above) sp.y - 38 * d else sp.y + 32 * d
            name.alpha = if (off) 110 else 255
            c.drawText(if (sp.self && s.nodeName.isNotEmpty()) sp.name + " (moi)" else sp.name, sp.x, y0, name)
            name.alpha = 255
            if (off) {
                c.drawText(sp.ip + " · hors ligne", sp.x, y0 + 14 * d, small)
            } else if (sp.ip.isNotEmpty() || sp.peer?.rttMs != null) {
                val l2 = sp.ip + (sp.peer?.rttMs?.let { " · $it ms" } ?: "")
                c.drawText(l2, sp.x, y0 + 14 * d, small)
            }
        }
        if (s.peers.none { !it.offline }) c.drawText("Aucun pair joignable", width / 2f, cy + 90 * d, small)
    }

    override fun onTouchEvent(e: MotionEvent): Boolean {
        // Ne capte le geste que s'il démarre sur un nœud : le reste fait défiler la page.
        if (e.action == MotionEvent.ACTION_DOWN) {
            return spots.any { hypot(it.x - e.x, it.y - e.y) < 34 * d }
        }
        if (e.action == MotionEvent.ACTION_UP) {
            val hit = spots.minByOrNull { hypot(it.x - e.x, it.y - e.y) }
                ?.takeIf { hypot(it.x - e.x, it.y - e.y) < 34 * d }
            if (hit != null) {
                selectedId = hit.id
                invalidate()
                performClick()
                onSelect?.invoke(hit.id)
            }
        }
        return true
    }

    override fun performClick(): Boolean = super.performClick()
}
