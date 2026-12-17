package com.rustmesh.vpn

import android.content.Context
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.view.View

/** Mini-graphique Canvas du débit montant (orange) et descendant (bleu) sur 60 s. */
class Sparkline(ctx: Context, private val windowMs: Long = 60_000L) : View(ctx) {
    private var points: List<RatePoint> = emptyList()
    private val d = resources.displayMetrics.density
    private val night = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
        Configuration.UI_MODE_NIGHT_YES
    private val up = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = 2 * d; color = if (night) 0xFFFFB74D.toInt() else 0xFFE65100.toInt()
    }
    private val down = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = 2 * d; color = if (night) 0xFF64B5F6.toInt() else 0xFF1565C0.toInt()
    }
    private val grid = Paint().apply {
        strokeWidth = 1f; color = if (night) 0x33FFFFFF else 0x22000000
    }
    private val text = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = 10 * d; color = if (night) 0xAAFFFFFF.toInt() else 0x99000000.toInt()
    }

    fun setData(p: List<RatePoint>) {
        points = p
        invalidate()
    }

    override fun onDraw(c: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        c.drawLine(0f, h - 1, w, h - 1, grid)
        c.drawLine(0f, h / 2, w, h / 2, grid)
        if (points.size < 2) return
        val maxV = maxOf(points.maxOf { maxOf(it.upBps, it.downBps) }, 1000.0)
        val end = points.last().timeMs
        fun path(sel: (RatePoint) -> Double): Path {
            val path = Path()
            points.forEachIndexed { i, p ->
                val x = w - ((end - p.timeMs).toFloat() / windowMs) * w
                val y = h - 2 * d - (sel(p) / maxV).toFloat() * (h - 4 * d)
                if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            return path
        }
        c.drawPath(path { it.downBps }, down)
        c.drawPath(path { it.upBps }, up)
        c.drawText(Format.rate(maxV), 2 * d, 10 * d, text)
    }

    override fun onMeasure(wSpec: Int, hSpec: Int) {
        val h = if (MeasureSpec.getMode(hSpec) == MeasureSpec.EXACTLY) MeasureSpec.getSize(hSpec) else (48 * d).toInt()
        setMeasuredDimension(MeasureSpec.getSize(wSpec), h)
    }
}
