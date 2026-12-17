package com.rustmesh.vpn

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.view.View

/** Affiche un QR code (matrice fournie par `MeshBridge.nativeQr`) en noir sur blanc, avec marge. */
class QrView(context: Context) : View(context) {
    private var rows: List<String> = emptyList()
    private val dark = Paint().apply { color = Color.BLACK; isAntiAlias = false }
    private val light = Paint().apply { color = Color.WHITE }

    /** `false` si la matrice est invalide. */
    fun setMatrix(raw: String): Boolean {
        val lines = raw.lines().filter { it.isNotEmpty() }
        val w = lines.firstOrNull()?.toIntOrNull()
        val r = lines.drop(1)
        if (raw.startsWith("ERROR") || w == null || r.size != w || r.any { it.length != w }) return false
        rows = r
        invalidate()
        return true
    }

    override fun onMeasure(widthSpec: Int, heightSpec: Int) {
        val w = MeasureSpec.getSize(widthSpec)
        setMeasuredDimension(w, w)
    }

    override fun onDraw(canvas: Canvas) {
        canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), light)
        val n = rows.size
        if (n == 0) return
        val quiet = 4 // modules de marge exigés par la norme
        val cell = (width / (n + 2 * quiet)).coerceAtLeast(1)
        val off = (width - cell * n) / 2f
        for (y in 0 until n) for (x in 0 until n) {
            if (rows[y][x] == '1') {
                val l = off + x * cell
                val t = off + y * cell
                canvas.drawRect(l, t, l + cell, t + cell, dark)
            }
        }
    }
}
