package com.rustmesh.vpn

import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.view.Gravity
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import java.io.File

/**
 * Console d'administration embarquée (WebView sécurisée) pour MVM (Mortier VPN Mesh).
 *
 * Se connecte soit au sidecar local `mesh-admin-gui` (`http://127.0.0.1:<port>`),
 * soit à la console d'administration privée du réseau (`https://vpn.priv.example.internal/`).
 * Toute navigation vers une origine externe non autorisée est bloquée.
 */
class AdminActivity : Activity() {
    companion object {
        private const val PREFS = "mvm_admin_gui"
        private const val KEY_URL = "admin_url"
        private const val DEFAULT_URL = "http://127.0.0.1:47890/"
    }

    private lateinit var webView: WebView
    private lateinit var subtitleView: TextView

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun isAllowedUri(uri: Uri?): Boolean {
        if (uri == null) return false
        val scheme = uri.scheme?.lowercase() ?: return false
        val host = uri.host?.lowercase() ?: return false
        if (scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1")) {
            return true
        }
        if (scheme == "https" && (host.contains(".priv.") || host.endsWith(".local"))) {
            return true
        }
        return false
    }

    private fun isLocalDeviceAdmin(): Boolean {
        val dir = MeshVpnService.stateDir(this)
        if (!File(dir, "cert.toml").exists()) return false
        val id = MeshBridge.parse(MeshBridge.nativeIdentity(dir))
        if (id.optBoolean("isAdmin") || id.optBoolean("isAuthority")) return true
        val roles = id.optJSONArray("roles")
        if (roles != null) {
            for (i in 0 until roles.length()) {
                val r = roles.optString(i).lowercase()
                if (r == "admin" || r == "authority") return true
            }
        }
        return false
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (!isLocalDeviceAdmin()) {
            Toast.makeText(this, "Accès réservé aux administrateurs du réseau", Toast.LENGTH_SHORT).show()
            finish()
            return
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#F7F8FA"))
        }

        // Barre supérieure
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.WHITE)
            setPadding(dp(12), dp(36), dp(12), dp(10))
        }

        val backBtn = TextView(this).apply {
            text = "←"
            textSize = 20f
            setTextColor(Color.parseColor("#0F172A"))
            setPadding(dp(6), dp(4), dp(10), dp(4))
            setOnClickListener { finish() }
        }
        bar.addView(backBtn)

        val logoView = ImageView(this).apply {
            setImageResource(R.drawable.ic_mvm_logo)
            contentDescription = "MVM"
            scaleType = ImageView.ScaleType.FIT_CENTER
        }
        bar.addView(logoView, LinearLayout.LayoutParams(dp(22), dp(22)).apply { rightMargin = dp(8) })

        val titleCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        titleCol.addView(TextView(this).apply {
            text = "MVM Admin"
            textSize = 16f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor("#0F172A"))
        })
        subtitleView = TextView(this).apply {
            text = currentUrl()
            textSize = 11.5f
            setTextColor(Color.parseColor("#64748B"))
        }
        titleCol.addView(subtitleView)
        bar.addView(titleCol, LinearLayout.LayoutParams(0, -2, 1f))

        val cfgBtn = TextView(this).apply {
            text = "URL ⚙"
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor("#2563EB"))
            setPadding(dp(10), dp(6), dp(6), dp(6))
            setOnClickListener { showUrlDialog() }
        }
        bar.addView(cfgBtn)
        root.addView(bar, LinearLayout.LayoutParams(-1, -2))

        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val uri = request?.url
                    if (isAllowedUri(uri)) return false
                    Toast.makeText(this@AdminActivity, "Origine bloquée par sécurité : ${uri?.host}", Toast.LENGTH_SHORT).show()
                    return true
                }
            }
        }
        root.addView(webView, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)

        loadAdminUrl(currentUrl())
    }

    private fun currentUrl(): String =
        getSharedPreferences(PREFS, MODE_PRIVATE).getString(KEY_URL, DEFAULT_URL) ?: DEFAULT_URL

    private fun loadAdminUrl(url: String) {
        val uri = Uri.parse(url)
        if (!isAllowedUri(uri)) {
            Toast.makeText(this, "URL refusée (seuls 127.0.0.1 ou https://*.priv.* sont autorisés)", Toast.LENGTH_LONG).show()
            return
        }
        subtitleView.text = url
        webView.loadUrl(url)
    }

    private fun showUrlDialog() {
        val input = EditText(this).apply {
            setText(currentUrl())
            hint = "http://127.0.0.1:47890/#token=... ou https://vpn.priv.example.internal/"
        }
        AlertDialog.Builder(this)
            .setTitle("Adresse de la console Admin")
            .setMessage("Sidecar local (127.0.0.1) ou console privée (*.priv.*)")
            .setView(input)
            .setPositiveButton("Ouvrir") { _, _ ->
                val next = input.text.toString().trim()
                if (isAllowedUri(Uri.parse(next))) {
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_URL, next).apply()
                    loadAdminUrl(next)
                } else {
                    Toast.makeText(this, "URL non autorisée", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Annuler", null)
            .show()
    }

    override fun onBackPressed() {
        if (webView.canGoBack()) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }
}
