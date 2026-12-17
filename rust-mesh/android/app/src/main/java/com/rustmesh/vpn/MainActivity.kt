package com.rustmesh.vpn

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import com.google.android.gms.common.moduleinstall.ModuleInstall
import com.google.android.gms.common.moduleinstall.ModuleInstallRequest
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import java.io.File
import java.util.concurrent.Executors

/**
 * Interface principale MVM (Mortier VPN Mesh) :
 * barre supérieure (bouclier MVM, nom du mesh, statut et bascule VPN),
 * onglets (Machines | Trafic & Carte | Fichiers | Admin [si admin] | Ce réseau [si autorité]),
 * en-tête Machines avec menu d'ajout, recherche, filtres,
 * compteur « X machines » et table structurée MACHINE / ADRESSES / VERSION / •••.
 */
class MainActivity : Activity() {
    // Barre supérieure
    private lateinit var accountTitleView: TextView
    private lateinit var statusPillDot: View
    private lateinit var statusPillText: TextView
    private lateinit var statusPillBox: LinearLayout
    private lateinit var toggleBtn: TextView
    private lateinit var addDeviceBtn: TextView

    // Onglets
    private var activeTab: Int = TAB_MACHINES
    private lateinit var tabMachinesText: TextView
    private lateinit var tabMachinesBar: View
    private lateinit var tabTrafficText: TextView
    private lateinit var tabTrafficBar: View
    private lateinit var tabAdminBox: LinearLayout
    private lateinit var tabNetworkBox: LinearLayout
    private lateinit var machinesContainer: LinearLayout
    private lateinit var trafficContainer: LinearLayout

    // Bandeau appareil local & Exit Node rapide
    private lateinit var selfDot: View
    private lateinit var selfNameView: TextView
    private lateinit var selfIpView: TextView
    private lateinit var selfSubView: TextView
    private lateinit var exitChipView: TextView

    // Recherche, filtres et table des machines
    private lateinit var searchInput: EditText
    private lateinit var filterBtn: TextView
    private lateinit var countBadge: TextView
    private lateinit var peersBox: LinearLayout
    private var searchQuery: String = ""
    private var activeFilter: String = FILTER_ALL

    // Sections Trafic & Carte (onglet 2)
    private lateinit var rateSection: LinearLayout
    private lateinit var rateText: TextView
    private lateinit var rateGraph: Sparkline
    private lateinit var netSection: LinearLayout
    private lateinit var netText: TextView
    private lateinit var netTable: LinearLayout
    private lateinit var mapSection: LinearLayout
    private lateinit var mapView: MeshMapView
    private lateinit var mapDetail: TextView

    // États d'enrôlement / dialogues
    private var dialog: AlertDialog? = null
    private var bleScanner: BlePairing.Scanner? = null
    private val handler = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor()
    private var joining = false

    private val ticker = object : Runnable {
        override fun run() {
            refreshStatus()
            handler.postDelayed(this, Settings.intervalMs(this@MainActivity))
        }
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    /** Hauteur minimale de la barre d'état système Android (batterie, réseau, heure, poinçon caméra). */
    private fun statusBarHeight(): Int {
        val id = resources.getIdentifier("status_bar_height", "dimen", "android")
        val h = if (id > 0) resources.getDimensionPixelSize(id) else 0
        return maxOf(h, dp(36))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val pageRoot = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor(COL_BG))
        }

        // Bande réservée à la barre d'état Android (évite tout chevauchement avec Batterie / 4G / Heure en edge-to-edge SDK 35)
        val statusBarSpacer = View(this).apply {
            setBackgroundColor(Color.parseColor(COL_SURFACE))
        }
        pageRoot.addView(statusBarSpacer, LinearLayout.LayoutParams(-1, statusBarHeight()))

        // ------------------------------------------------------------------ 1. Barre supérieure MVM
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor(COL_SURFACE))
            setPadding(dp(16), dp(8), dp(16), dp(10))
        }
        val appLogoView = ImageView(this).apply {
            setImageResource(R.drawable.ic_mvm_logo)
            contentDescription = "MVM"
            scaleType = ImageView.ScaleType.FIT_CENTER
        }
        topBar.addView(appLogoView, LinearLayout.LayoutParams(dp(24), dp(24)).apply { rightMargin = dp(10) })

        accountTitleView = TextView(this).apply {
            text = currentMeshName()
            textSize = 15f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_TEXT))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        topBar.addView(accountTitleView, LinearLayout.LayoutParams(0, -2, 1f))

        statusPillBox = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(9), dp(4), dp(9), dp(4))
            background = roundedRect(COL_BADGE_GREY_BG, dp(999))
        }
        statusPillDot = View(this).apply {
            background = circleDrawable(COL_DOT_OFFLINE)
        }
        statusPillText = TextView(this).apply {
            text = "Arrêté"
            textSize = 12f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_MUTED))
        }
        statusPillBox.addView(statusPillDot, LinearLayout.LayoutParams(dp(7), dp(7)).apply { rightMargin = dp(6) })
        statusPillBox.addView(statusPillText)
        topBar.addView(statusPillBox, LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(8) })

        toggleBtn = TextView(this).apply {
            text = "Connecter"
            textSize = 12.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.WHITE)
            setPadding(dp(12), dp(6), dp(12), dp(6))
            background = roundedRect(COL_BLUE, dp(7))
            setOnClickListener { onToggle() }
        }
        topBar.addView(toggleBtn, LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(6) })

        val gearBtn = TextView(this).apply {
            text = "⚙"
            textSize = 15f
            setTextColor(Color.parseColor(COL_TEXT))
            setPadding(dp(10), dp(5), dp(10), dp(5))
            background = roundedRect("#F3F2F0", dp(7), COL_BORDER)
            setOnClickListener { showSettings() }
        }
        topBar.addView(gearBtn)
        pageRoot.addView(topBar, LinearLayout.LayoutParams(-1, -2))
        pageRoot.addView(dividerView())

        // ------------------------------------------------------------------ 2. Barre d'onglets (Machines | Trafic & Carte | Fichiers | Ce réseau)
        val tabBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor(COL_SURFACE))
            setPadding(dp(16), 0, dp(16), 0)
        }

        fun makeTab(label: String, onClick: () -> Unit): Triple<LinearLayout, TextView, View> {
            val box = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(dp(4), dp(8), dp(4), 0)
                setOnClickListener { onClick() }
            }
            val tv = TextView(this).apply {
                text = label
                textSize = 13.5f
                setSingleLine()
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(Color.parseColor(COL_MUTED))
                setPadding(dp(6), 0, dp(6), dp(7))
            }
            tv.measure(View.MeasureSpec.UNSPECIFIED, View.MeasureSpec.UNSPECIFIED)
            val bar = View(this).apply {
                setBackgroundColor(Color.TRANSPARENT)
            }
            box.addView(tv, LinearLayout.LayoutParams(-2, -2))
            box.addView(bar, LinearLayout.LayoutParams(tv.measuredWidth, dp(2)))
            return Triple(box, tv, bar)
        }

        val (tMachBox, tMachTv, tMachBar) = makeTab("Machines") { switchTab(TAB_MACHINES) }
        tabMachinesText = tMachTv
        tabMachinesBar = tMachBar
        tabBar.addView(tMachBox, LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(12) })

        val (tTrafBox, tTrafTv, tTrafBar) = makeTab("Trafic & Carte") { switchTab(TAB_TRAFFIC) }
        tabTrafficText = tTrafTv
        tabTrafficBar = tTrafBar
        tabBar.addView(tTrafBox, LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(12) })

        val (tFilesBox, _, _) = makeTab("Fichiers") {
            startActivity(Intent(this@MainActivity, FilesActivity::class.java))
        }
        tabBar.addView(tFilesBox, LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(12) })

        val (tAdminBox, _, _) = makeTab("Admin") {
            if (isAdmin()) {
                startActivity(Intent(this@MainActivity, AdminActivity::class.java))
            } else {
                toast("Accès réservé aux administrateurs du réseau")
            }
        }
        tabAdminBox = tAdminBox
        tabAdminBox.visibility = View.GONE
        tabBar.addView(tabAdminBox, LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(12) })

        val (tNetBox, _, _) = makeTab("Ce réseau") { showNetworkSettings() }
        tabNetworkBox = tNetBox
        tabNetworkBox.visibility = View.GONE
        tabBar.addView(tabNetworkBox, LinearLayout.LayoutParams(-2, -2))

        val tabScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            setBackgroundColor(Color.parseColor(COL_SURFACE))
            addView(tabBar, LinearLayout.LayoutParams(-2, -2))
        }
        pageRoot.addView(tabScroll, LinearLayout.LayoutParams(-1, -2))
        pageRoot.addView(dividerView())

        // Contenu défilant
        val contentRoot = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(28))
        }

        // ================================================================== ONGLET 1 : MACHINES
        machinesContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        // En-tête « Machines » + sous-titre + bouton d'ajout
        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val titleCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        titleCol.addView(TextView(this).apply {
            text = "Machines"
            textSize = 24f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_TEXT))
        })
        titleCol.addView(TextView(this).apply {
            text = "Gérez les appareils connectés à votre réseau mesh."
            textSize = 13f
            setTextColor(Color.parseColor(COL_MUTED))
            setPadding(0, dp(2), 0, 0)
        })
        headerRow.addView(titleCol, LinearLayout.LayoutParams(0, -2, 1f).apply { rightMargin = dp(10) })

        addDeviceBtn = TextView(this).apply {
            text = "Add device  ▾"
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.WHITE)
            setPadding(dp(14), dp(9), dp(14), dp(9))
            background = roundedRect(COL_BLUE, dp(7))
            setOnClickListener { showAddDeviceMenu() }
        }
        headerRow.addView(addDeviceBtn)
        machinesContainer.addView(headerRow, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(14) })

        // Bandeau compact : Cet appareil + sélecteur rapide Exit Node
        val selfCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = roundedRect(COL_SURFACE, dp(8), COL_BORDER)
        }
        val selfTop = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        selfDot = View(this).apply { background = circleDrawable(COL_DOT_OFFLINE) }
        selfTop.addView(selfDot, LinearLayout.LayoutParams(dp(8), dp(8)).apply { rightMargin = dp(8) })
        selfNameView = TextView(this).apply {
            text = defaultName()
            textSize = 14f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_TEXT))
        }
        selfTop.addView(selfNameView)
        selfTop.addView(makeBadge("Cet appareil", COL_BADGE_GREY_BG, COL_BADGE_GREY_FG, pill = true),
            LinearLayout.LayoutParams(-2, -2).apply { leftMargin = dp(6) })
        selfTop.addView(View(this), LinearLayout.LayoutParams(0, dp(1), 1f))
        selfIpView = TextView(this).apply {
            text = "- ▾"
            textSize = 13f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor(COL_TEXT))
            setPadding(dp(6), dp(2), dp(4), dp(2))
            setOnClickListener { showSelfAddressesDialog() }
        }
        selfTop.addView(selfIpView)
        selfCard.addView(selfTop)

        val selfBottom = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(6), 0, 0)
        }
        selfSubView = TextView(this).apply {
            text = "VPN arrêté"
            textSize = 12f
            setTextColor(Color.parseColor(COL_MUTED))
        }
        selfBottom.addView(selfSubView, LinearLayout.LayoutParams(0, -2, 1f))
        exitChipView = TextView(this).apply {
            text = "Exit Node : Aucun ▾"
            textSize = 11.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_BADGE_GREY_FG))
            setPadding(dp(9), dp(4), dp(9), dp(4))
            background = roundedRect("#F3F2F0", dp(6), COL_BORDER)
            setOnClickListener { showQuickExitDialog() }
        }
        selfBottom.addView(exitChipView)
        selfCard.addView(selfBottom)
        machinesContainer.addView(selfCard, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })

        // Barre de recherche + bouton « Filters ▾ » (comme sur la capture Tailscale)
        val searchRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        searchInput = EditText(this).apply {
            hint = "🔍  Search by name, owner, tag, version…"
            setSingleLine()
            textSize = 13.5f
            setTextColor(Color.parseColor(COL_TEXT))
            setHintTextColor(Color.parseColor("#8C8A87"))
            setPadding(dp(12), dp(9), dp(12), dp(9))
            background = roundedRect(COL_SURFACE, dp(7), "#D9D7D4")
            addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                    searchQuery = s?.toString()?.trim()?.lowercase().orEmpty()
                    refreshStatus()
                }
                override fun afterTextChanged(s: android.text.Editable?) {}
            })
        }
        searchRow.addView(searchInput, LinearLayout.LayoutParams(0, -2, 1f).apply { rightMargin = dp(8) })

        filterBtn = TextView(this).apply {
            text = "▽  Filters  ▾"
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_TEXT))
            setPadding(dp(12), dp(9), dp(12), dp(9))
            background = roundedRect(COL_SURFACE, dp(7), "#D9D7D4")
            setOnClickListener { showFilterMenu() }
        }
        searchRow.addView(filterBtn)
        machinesContainer.addView(searchRow, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(10) })

        // Pill « X machines »
        countBadge = TextView(this).apply {
            text = "0 machines"
            textSize = 12f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_BADGE_GREY_FG))
            setPadding(dp(10), dp(4), dp(10), dp(4))
            background = roundedRect(COL_BADGE_GREY_BG, dp(999))
        }
        machinesContainer.addView(countBadge, LinearLayout.LayoutParams(-2, -2).apply { bottomMargin = dp(12) })

        // Table des machines (en-tête MACHINE / ADDRESSES ⓘ / VERSION + lignes séparées par 1dp)
        val tableCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedRect(COL_SURFACE, dp(8), COL_BORDER)
        }
        val tableHead = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        tableHead.addView(tableHeaderText("MACHINE"), LinearLayout.LayoutParams(0, -2, 1.25f))
        tableHead.addView(tableHeaderText("ADDRESSES ⓘ"), LinearLayout.LayoutParams(0, -2, 0.95f))
        tableHead.addView(tableHeaderText("VERSION"), LinearLayout.LayoutParams(0, -2, 0.85f))
        tableHead.addView(View(this), LinearLayout.LayoutParams(dp(28), dp(1)))
        tableCard.addView(tableHead)
        tableCard.addView(dividerView())

        peersBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        tableCard.addView(peersBox)
        machinesContainer.addView(tableCard, LinearLayout.LayoutParams(-1, -2))
        contentRoot.addView(machinesContainer)

        // ================================================================== ONGLET 2 : TRAFIC & CARTE DU MESH
        trafficContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }

        rateSection = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(14))
            background = roundedRect(COL_SURFACE, dp(8), COL_BORDER)
        }
        rateSection.addView(sectionHeading("Débit en temps réel"))
        rateText = TextView(this).apply {
            textSize = 15f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_TEXT))
            setPadding(0, dp(4), 0, dp(6))
        }
        rateSection.addView(rateText)
        rateGraph = Sparkline(this)
        rateSection.addView(rateGraph, LinearLayout.LayoutParams(-1, dp(80)))
        rateSection.addView(TextView(this).apply {
            text = "60 dernières secondes : ↑ émission (orange), ↓ réception (bleu)"
            textSize = 11.5f
            setTextColor(Color.parseColor(COL_MUTED))
            setPadding(0, dp(4), 0, 0)
        })
        trafficContainer.addView(rateSection, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })

        netSection = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(14))
            background = roundedRect(COL_SURFACE, dp(8), COL_BORDER)
        }
        netSection.addView(sectionHeading("Volume par réseau sous-jacent"))
        netText = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor(COL_MUTED))
            setPadding(0, dp(4), 0, dp(8))
        }
        netSection.addView(netText)
        netTable = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        netSection.addView(netTable)
        netSection.addView(TextView(this).apply {
            text = "Remettre à zéro"
            textSize = 12.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_TEXT))
            setPadding(dp(12), dp(7), dp(12), dp(7))
            background = roundedRect("#F3F2F0", dp(6), COL_BORDER)
            setOnClickListener { confirmReset() }
        }, LinearLayout.LayoutParams(-2, -2).apply { topMargin = dp(10) })
        trafficContainer.addView(netSection, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })

        mapSection = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(14))
            background = roundedRect(COL_SURFACE, dp(8), COL_BORDER)
        }
        mapSection.addView(sectionHeading("Carte du réseau mesh"))
        mapView = MeshMapView(this)
        mapSection.addView(mapView, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(6) })
        mapDetail = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor(COL_TEXT))
            setPadding(0, dp(8), 0, 0)
        }
        mapSection.addView(mapDetail)
        mapView.onSelect = { refreshMapDetail() }
        trafficContainer.addView(mapSection, LinearLayout.LayoutParams(-1, -2))
        contentRoot.addView(trafficContainer)

        pageRoot.addView(ScrollView(this).apply {
            setBackgroundColor(Color.parseColor(COL_BG))
            addView(contentRoot)
        }, LinearLayout.LayoutParams(-1, 0, 1f))

        pageRoot.setOnApplyWindowInsetsListener { _, insets ->
            val topInset = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                insets.getInsets(WindowInsets.Type.statusBars() or WindowInsets.Type.displayCutout()).top
            } else {
                @Suppress("DEPRECATION")
                insets.systemWindowInsetTop
            }
            val bottomInset = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                insets.getInsets(WindowInsets.Type.navigationBars()).bottom
            } else {
                @Suppress("DEPRECATION")
                insets.systemWindowInsetBottom
            }
            val desiredTop = maxOf(topInset, statusBarHeight())
            val lp = statusBarSpacer.layoutParams
            if (lp != null && lp.height != desiredTop) {
                lp.height = desiredTop
                statusBarSpacer.layoutParams = lp
            }
            contentRoot.setPadding(dp(16), dp(12), dp(16), maxOf(bottomInset, dp(16)) + dp(20))
            insets
        }

        setContentView(pageRoot)
        window.statusBarColor = Color.parseColor(COL_SURFACE)
        window.decorView
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.insetsController?.setSystemBarsAppearance(
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS,
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
            )
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
        }
        pageRoot.requestApplyInsets()
        switchTab(TAB_MACHINES)

        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        handleIntent(intent)
    }

    private fun switchTab(tab: Int) {
        activeTab = tab
        val isMach = tab == TAB_MACHINES
        machinesContainer.visibility = if (isMach) View.VISIBLE else View.GONE
        trafficContainer.visibility = if (isMach) View.GONE else View.VISIBLE
        tabMachinesText.setTextColor(Color.parseColor(if (isMach) COL_TEXT else COL_MUTED))
        tabMachinesBar.setBackgroundColor(if (isMach) Color.parseColor(COL_BLUE) else Color.TRANSPARENT)
        tabTrafficText.setTextColor(Color.parseColor(if (!isMach) COL_TEXT else COL_MUTED))
        tabTrafficBar.setBackgroundColor(if (!isMach) Color.parseColor(COL_BLUE) else Color.TRANSPARENT)
        refreshStatus()
    }

    private fun dividerView() = View(this).apply {
        setBackgroundColor(Color.parseColor(COL_BORDER))
        layoutParams = LinearLayout.LayoutParams(-1, dp(1))
    }

    private fun tableHeaderText(label: String) = TextView(this).apply {
        text = label
        textSize = 10.5f
        setTypeface(typeface, Typeface.BOLD)
        setTextColor(Color.parseColor(COL_MUTED))
        letterSpacing = 0.05f
    }

    private fun sectionHeading(t: String) = TextView(this).apply {
        text = t
        textSize = 16f
        setTypeface(typeface, Typeface.BOLD)
        setTextColor(Color.parseColor(COL_TEXT))
    }

    private fun heading(t: String) = TextView(this).apply {
        text = t
        textSize = 16f
        setTypeface(typeface, Typeface.BOLD)
        setTextColor(Color.parseColor(COL_TEXT))
        setPadding(0, dp(14), 0, dp(4))
    }

    private fun roundedRect(bgHex: String, radiusPx: Int, strokeHex: String? = null): GradientDrawable =
        GradientDrawable().apply {
            cornerRadius = radiusPx.toFloat()
            setColor(Color.parseColor(bgHex))
            if (strokeHex != null) setStroke(dp(1), Color.parseColor(strokeHex))
        }

    private fun circleDrawable(hex: String): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Color.parseColor(hex))
        }

    private fun makeBadge(label: String, bgHex: String, fgHex: String, pill: Boolean = false, borderHex: String? = null): TextView =
        TextView(this).apply {
            text = label
            textSize = 11f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(fgHex))
            setPadding(dp(7), dp(2), dp(7), dp(2))
            background = roundedRect(bgHex, dp(if (pill) 999 else 4), borderHex)
        }

    /** Menu « Add device ▾ » style Tailscale regroupant toutes les actions d'ajout et d'enrôlement. */
    private fun showAddDeviceMenu() {
        val running = MeshVpnService.running
        val st = MeshBridge.parse(MeshBridge.nativeStatus())
        val canInvite = running && st.optBoolean("can_invite")
        val items = ArrayList<Pair<String, () -> Unit>>()
        if (canInvite) {
            items.add("Inviter un appareil (générer un lien / QR)" to {
                startActivity(Intent(this@MainActivity, InviteActivity::class.java))
            })
        }
        items.add("Scanner un QR code d'enrôlement" to { scanQr() })
        items.add("Rejoindre un réseau (lien ou code rminv1…)" to { showJoinDialog(null) })
        items.add("Rejoindre par proximité Bluetooth" to { bleJoin() })
        items.add("Créer un nouveau réseau mesh" to { startCreate() })
        if (isAuthority()) {
            items.add("Administrer ce réseau (Autorité)" to { showNetworkSettings() })
        }
        AlertDialog.Builder(this)
            .setTitle("Add device / Réseau")
            .setItems(items.map { it.first }.toTypedArray()) { _, which ->
                items[which].second.invoke()
            }
            .setNegativeButton("Fermer", null)
            .show()
    }

    /** Menu « Filters ▾ » style Tailscale. */
    private fun showFilterMenu() {
        val options = arrayOf(
            "Toutes les machines" to FILTER_ALL,
            "En ligne uniquement" to FILTER_ONLINE,
            "Subnets (routeurs LAN)" to FILTER_SUBNETS,
            "Exit Nodes (nœuds de sortie)" to FILTER_EXIT,
            "Autorités (Authority)" to FILTER_AUTH,
            "SSH / Partage de fichiers" to FILTER_SERVICES,
        )
        AlertDialog.Builder(this)
            .setTitle("Filtrer les machines")
            .setItems(options.map { it.first }.toTypedArray()) { _, which ->
                activeFilter = options[which].second
                filterBtn.text = if (activeFilter == FILTER_ALL) "▽  Filters  ▾" else "▽  ${options[which].first.substringBefore(" (")}  ▾"
                refreshStatus()
            }
            .show()
    }

    /** Sélecteur rapide de nœud de sortie depuis le bandeau supérieur. */
    private fun showQuickExitDialog() {
        val dir = MeshVpnService.stateDir(this)
        val cur = MeshBridge.parse(MeshBridge.nativeExitState(dir))
        val killSwitch = if (cur.optBoolean("killSwitch", false)) 1 else 0
        val allowLan = if (cur.optBoolean("allowLan", true)) 1 else 0
        val st = MeshBridge.parse(MeshBridge.nativeStatus())
        val nodes = st.optJSONArray("exit_nodes")
        val items = ArrayList<Triple<String, String, String>>()
        items.add(Triple("Aucun (trafic Internet direct, LAN 192.168.100.0/24 via mesh)", "", ""))
        items.add(Triple("Automatique (sortie la plus rapide)", "*", "auto"))
        for (i in 0 until (nodes?.length() ?: 0)) {
            val n = nodes!!.getJSONObject(i)
            val nm = n.optString("name")
            val ip = n.optString("mesh_ip")
            val online = if (n.optBoolean("online")) "en ligne" else "hors ligne"
            val rtt = if (n.has("rtt_ms") && !n.isNull("rtt_ms")) " · ${n.optInt("rtt_ms")} ms" else ""
            items.add(Triple("$nm ($ip) — $online$rtt", nm, "fixe"))
        }
        AlertDialog.Builder(this)
            .setTitle("Nœud de sortie (Exit Node)")
            .setItems(items.map { it.first }.toTypedArray()) { _, which ->
                val (_, choice, mode) = items[which]
                val r = MeshBridge.parse(MeshBridge.nativeExitChoice(dir, choice, mode, killSwitch, allowLan))
                if (!r.optBoolean("ok")) {
                    toast("Sortie : ${r.optString("error", "échec")}")
                } else {
                    if (MeshVpnService.running) {
                        MeshVpnService.exitDns = null
                        startForegroundService(Intent(this, MeshVpnService::class.java).setAction(MeshVpnService.ACTION_RESTART))
                    }
                    refreshStatus()
                }
            }
            .setNeutralButton("Tous les paramètres") { _, _ -> showSettings() }
            .setNegativeButton("Annuler", null)
            .show()
    }

    private fun showSelfAddressesDialog() {
        val st = MeshBridge.parse(MeshBridge.nativeStatus())
        val items = ArrayList<Pair<String, String>>()
        val ip4 = st.optString("mesh_ip", "")
        if (ip4.isNotEmpty()) items.add("IPv4 mesh : $ip4" to ip4)
        val ip6 = st.optString("mesh_ip6", "").takeIf { it.isNotEmpty() && it != "null" }.orEmpty()
        if (ip6.isNotEmpty()) items.add("IPv6 ULA : $ip6" to ip6)
        val meshName = st.optString("mesh_name", currentMeshName())
        val devName = st.optString("node_name", defaultName()).ifEmpty { defaultName() }
        val fqdn = "$devName.$meshName.mesh"
        items.add("MagicDNS : $fqdn" to fqdn)
        val pubEps = st.optJSONArray("public_endpoints")
        if (pubEps != null) {
            for (i in 0 until pubEps.length()) {
                val ep = pubEps.optString(i)
                if (ep.isNotEmpty()) items.add("Endpoint public : $ep" to ep)
            }
        }
        st.strOrEmpty("nat_type").takeIf { it.isNotEmpty() }?.let {
            items.add("Type de NAT : $it" to it)
        }
        if (items.isEmpty()) {
            toast("Connectez le VPN pour afficher les adresses de cet appareil")
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Adresses de $devName")
            .setItems(items.map { it.first }.toTypedArray()) { _, which ->
                copyToClipboard(devName, items[which].second)
            }
            .setNegativeButton("Fermer", null)
            .show()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(i: Intent?) {
        i ?: return
        val input = when (i.action) {
            Intent.ACTION_SEND -> i.getStringExtra(Intent.EXTRA_TEXT)?.let(::extractInput)
            Intent.ACTION_VIEW -> i.data?.let { d ->
                when (d.scheme) {
                    "http", "https" -> d.toString()
                    else -> d.getQueryParameter("url")?.trim() ?: d.getQueryParameter("invite")?.trim()
                }
            }
            else -> null
        }
        i.action = null
        i.data = null
        if (input != null) {
            handler.post { showJoinDialog(input) }
        }
    }

    private fun extractInput(text: String): String? =
        Regex("https?://[^\\s\"<>]+/j/[^\\s\"<>]+").find(text)?.value
            ?: Regex("rminv1\\.[A-Za-z0-9_=\\-]+").find(text)?.value

    private fun scanQr() {
        val opts = GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).enableAutoZoom().build()
        val scanner = GmsBarcodeScanning.getClient(this, opts)
        val installer = ModuleInstall.getClient(this)
        installer.areModulesAvailable(scanner)
            .addOnSuccessListener { r ->
                if (r.areModulesAvailable()) startScan(scanner)
                else {
                    toast("Installation du scanner de QR code (Google Play Services)…")
                    installer.installModules(ModuleInstallRequest.newBuilder().addApi(scanner).build())
                        .addOnSuccessListener { startScan(scanner) }
                        .addOnFailureListener { scanUnavailable(it) }
                }
            }
            .addOnFailureListener { scanUnavailable(it) }
    }

    private fun startScan(scanner: com.google.mlkit.vision.codescanner.GmsBarcodeScanner) {
        scanner.startScan()
            .addOnSuccessListener { code ->
                val raw = code.rawValue.orEmpty()
                val input = extractInput(raw)
                if (input != null) showJoinDialog(input) else toast("Ce QR code n'est pas un lien rust-mesh")
            }
            .addOnCanceledListener { }
            .addOnFailureListener { scanUnavailable(it) }
    }

    private fun scanUnavailable(e: Exception) {
        android.util.Log.w("rust-mesh", "scanner QR indisponible", e)
        AlertDialog.Builder(this)
            .setTitle("Scanner indisponible")
            .setMessage("Le scanner de Google Play Services n'a pas pu démarrer (${e.message ?: e.javaClass.simpleName}).\n\n" +
                "Autres moyens : scannez le QR avec l'appareil photo ou Google Lens (le lien ouvre l'application), " +
                "utilisez « Rejoindre par Bluetooth », ou collez le lien dans « Rejoindre le mesh ».")
            .setPositiveButton("OK", null)
            .show()
    }

    override fun onResume() {
        super.onResume()
        handler.post(ticker)
    }

    override fun onPause() {
        handler.removeCallbacks(ticker)
        super.onPause()
    }

    override fun onDestroy() {
        bleScanner?.cancel()
        io.shutdown()
        super.onDestroy()
    }

    private fun defaultName() = Build.MODEL ?: "android"

    private fun bleJoin() {
        if (bleScanner != null) return
        if (!BlePairing.ensurePermissions(this, REQ_BLE)) return
        toast("Recherche Bluetooth d'un appareil qui invite à proximité…")
        val sc = BlePairing.Scanner(this, onLink = { link ->
            bleDone()
            showJoinDialog(link, BlePairing.checkCode(link))
        }, onError = { err ->
            bleDone()
            toast(err)
        })
        bleScanner = sc
        sc.start()
    }

    private fun bleDone() {
        bleScanner = null
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQ_BLE) return
        if (grantResults.isNotEmpty() && grantResults.all { it == android.content.pm.PackageManager.PERMISSION_GRANTED }) {
            bleJoin()
        } else {
            toast("Autorisation Bluetooth refusée : rejoignez par QR code ou par lien")
        }
    }

    private fun showJoinDialog(prefill: String?, check: String? = null) {
        dialog?.dismiss()
        val pad = dp(16)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, 0)
        }
        val invite = EditText(this).apply {
            hint = "Lien d'enrôlement (https://…) ou invitation (rminv1…)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 2
            prefill?.let { setText(it) }
        }
        val name = EditText(this).apply {
            hint = "Nom de l'appareil"
            setText(defaultName())
            setSingleLine()
        }
        box.addView(invite)
        box.addView(name)
        dialog = AlertDialog.Builder(this)
            .setTitle("Rejoindre le mesh")
            .apply { if (check != null) setMessage("Reçu par Bluetooth. Code de vérification : $check\nIl doit être identique sur l'appareil qui invite ; sinon, annulez.") }
            .setView(box)
            .setNegativeButton("Annuler", null)
            .setPositiveButton("Rejoindre") { _, _ ->
                val txt = invite.text.toString().trim()
                val tok = extractInput(txt) ?: txt
                if (!tok.startsWith("rminv1.") && !tok.startsWith("https://") && !tok.startsWith("http://")) {
                    toast("Lien invalide (https://…/j/… ou rminv1.…)")
                } else {
                    startJoin(tok, name.text.toString().trim().ifEmpty { defaultName() })
                }
            }
            .show()
    }

    private fun stateDirFile() = File(MeshVpnService.stateDir(this))

    private fun isMember() = File(stateDirFile(), "cert.toml").exists()

    private fun currentMeshName(): String {
        MeshBridge.parse(MeshBridge.nativeStatus()).optString("mesh_name").takeIf { it.isNotEmpty() }?.let { return it }
        return runCatching {
            Regex("(?m)^name\\s*=\\s*\"([^\"]*)\"").find(File(stateDirFile(), "mesh.toml").readText())?.groupValues?.get(1)
        }.getOrNull() ?: "homelab"
    }

    private fun startJoin(input: String, name: String) {
        if (joining) return
        if (isMember()) {
            val mesh = currentMeshName()
            dialog = AlertDialog.Builder(this)
                .setTitle("Changer de mesh ?")
                .setMessage("Quitter « $mesh » et rejoindre le nouveau mesh ? Le VPN sera arrêté ; l'ancienne configuration est sauvegardée.")
                .setNegativeButton("Annuler", null)
                .setPositiveButton("Quitter et rejoindre") { _, _ -> join(input, name, leave = true) }
                .show()
        } else {
            join(input, name, leave = false)
        }
    }

    private fun join(input: String, name: String, leave: Boolean) {
        if (joining) return
        if (!leave && MeshVpnService.running) {
            toast("Déconnectez le VPN avant de rejoindre un réseau")
            return
        }
        joining = true
        toast("Connexion au réseau…")
        val dir = MeshVpnService.stateDir(this)
        val isUrl = input.startsWith("http://") || input.startsWith("https://")
        var promptDialog: AlertDialog? = null
        var promptedCode = ""
        val promptPoller = object : Runnable {
            override fun run() {
                if (!joining) return
                val p = MeshBridge.parse(MeshBridge.nativeJoinPrompt())
                if (p.optBoolean("pending")) {
                    val userCode = p.strOrEmpty("userCode")
                    val uri = p.strOrEmpty("verificationUriComplete").ifEmpty { p.strOrEmpty("verificationUri") }
                    if (userCode.isNotEmpty() && userCode != promptedCode) {
                        promptedCode = userCode
                        promptDialog?.dismiss()
                        promptDialog = AlertDialog.Builder(this@MainActivity)
                            .setTitle("Connexion Keycloak requise")
                            .setMessage(
                                "Ce lien exige une authentification.\n\n" +
                                    "Code de vérification : $userCode\n\n" +
                                    "Ouvrez la page de connexion dans le navigateur, identifiez-vous, puis revenez dans l'application."
                            )
                            .setCancelable(false)
                            .setPositiveButton("Ouvrir la page de connexion", null)
                            .setNegativeButton("Annuler") { _, _ ->
                                MeshBridge.nativeJoinCancel()
                            }
                            .create()
                            .also { dlg ->
                                dlg.setOnShowListener {
                                    dlg.getButton(AlertDialog.BUTTON_POSITIVE)?.setOnClickListener {
                                        if (uri.isNotEmpty()) {
                                            runCatching {
                                                startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(uri)))
                                            }.onFailure {
                                                toast("Impossible d'ouvrir : $uri")
                                            }
                                        }
                                    }
                                }
                                dlg.show()
                            }
                    }
                }
                if (joining) handler.postDelayed(this, 400L)
            }
        }
        if (isUrl) handler.postDelayed(promptPoller, 400L)
        io.execute {
            var backup: File? = null
            if (leave) {
                if (MeshVpnService.running) {
                    runOnUiThread { disconnect() }
                    var n = 0
                    while (MeshVpnService.running && n++ < 60) Thread.sleep(100)
                }
                backup = backupAndLeave()
            }
            val res = MeshBridge.parse(
                if (isUrl) {
                    MeshBridge.nativeJoinUrl(dir, input, name)
                } else {
                    MeshBridge.nativeJoinInvite(dir, input, name)
                }
            )
            if (!res.optBoolean("ok") && backup != null) restoreBackup(backup)
            runOnUiThread {
                handler.removeCallbacks(promptPoller)
                promptDialog?.dismiss()
                promptDialog = null
                joining = false
                if (res.optBoolean("ok")) {
                    toast("Réseau rejoint : ${res.optString("meshName")} (${res.optString("meshIp")})")
                    connect()
                } else {
                    toast("Échec : ${res.optString("error", "erreur inconnue")}" +
                        if (backup != null) " (ancienne configuration restaurée)" else "")
                }
                refreshStatus()
            }
        }
    }

    private val leaveFiles = listOf("cert.toml", "mesh.toml", "node.toml")
    private val leaveAuthorityFiles = listOf("revocations.toml", "context.toml", "authority_cert.toml")

    private fun backupAndLeave(): File {
        val dir = stateDirFile()
        val bk = File(dir, "backup-" + System.currentTimeMillis()).apply { mkdirs() }
        for (f in leaveFiles + leaveAuthorityFiles) {
            val src = File(dir, f)
            if (src.exists()) {
                src.copyTo(File(bk, f), overwrite = true)
                src.delete()
            }
        }
        File(dir, "authority").takeIf { it.isDirectory }?.let { a ->
            a.copyRecursively(File(bk, "authority"), overwrite = true)
            a.deleteRecursively()
        }
        return bk
    }

    private fun restoreBackup(bk: File) {
        val dir = stateDirFile()
        for (f in leaveFiles + leaveAuthorityFiles) {
            val src = File(bk, f)
            if (src.exists()) src.copyTo(File(dir, f), overwrite = true)
        }
        File(bk, "authority").takeIf { it.isDirectory }?.let { it.copyRecursively(File(dir, "authority"), overwrite = true) }
    }

    private fun isAuthority() = isMember() &&
        MeshBridge.parse(MeshBridge.nativeIdentity(MeshVpnService.stateDir(this))).optBoolean("isAuthority")

    private fun isAdmin(): Boolean {
        if (!isMember()) return false
        val id = MeshBridge.parse(MeshBridge.nativeIdentity(MeshVpnService.stateDir(this)))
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

    private fun startCreate() {
        if (joining) return
        if (isMember()) {
            val mesh = currentMeshName()
            val auth = isAuthority()
            dialog?.dismiss()
            dialog = AlertDialog.Builder(this)
                .setTitle("Créer un nouveau réseau ?")
                .setMessage(
                    "Quitter « $mesh » et créer un nouveau réseau ? Le VPN sera arrêté ; l'ancienne configuration est sauvegardée." +
                        if (auth) "\n\nCe téléphone est l'AUTORITÉ de « $mesh » : les appareils de ce réseau continueront de fonctionner, " +
                            "mais vous n'en serez plus l'administrateur ici." else ""
                )
                .setNegativeButton("Annuler", null)
                .setPositiveButton("Continuer") { _, _ -> showCreateDialog(leave = true) }
                .show()
        } else {
            showCreateDialog(leave = false)
        }
    }

    private fun showCreateDialog(leave: Boolean) {
        dialog?.dismiss()
        val pad = dp(16)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, 0)
        }
        val meshName = EditText(this).apply {
            hint = "Nom du réseau"
            setText("maison")
            setSingleLine()
        }
        val devName = EditText(this).apply {
            hint = "Nom de cet appareil"
            setText(defaultName())
            setSingleLine()
        }
        val range = EditText(this).apply {
            hint = "Plage d'adresses (vide = tirée au hasard)"
            setSingleLine()
        }
        box.addView(meshName)
        box.addView(devName)
        box.addView(range)
        box.addView(TextView(this).apply {
            text = "Ce téléphone devient l'autorité du réseau (un seul votant) : il admet et révoque les appareils. " +
                "La clé d'autorité reste SUR CE TÉLÉPHONE et n'est pas exportable."
            textSize = 12f
            setPadding(0, dp(8), 0, 0)
        })
        dialog = AlertDialog.Builder(this)
            .setTitle("Créer un réseau")
            .setView(ScrollView(this).apply { addView(box) })
            .setNegativeButton("Annuler", null)
            .setPositiveButton("Créer") { _, _ ->
                createMesh(
                    meshName.text.toString().trim().ifEmpty { "maison" },
                    devName.text.toString().trim().ifEmpty { defaultName() },
                    range.text.toString().trim(),
                    leave,
                )
            }
            .show()
    }

    private fun createMesh(meshName: String, device: String, range: String, leave: Boolean) {
        if (joining) return
        if (!leave && MeshVpnService.running) {
            toast("Déconnectez le VPN avant de créer un réseau")
            return
        }
        joining = true
        val dir = MeshVpnService.stateDir(this)
        io.execute {
            var backup: File? = null
            if (leave) {
                if (MeshVpnService.running) {
                    runOnUiThread { disconnect() }
                    var n = 0
                    while (MeshVpnService.running && n++ < 60) Thread.sleep(100)
                }
                backup = backupAndLeave()
            }
            val res = MeshBridge.parse(MeshBridge.nativeMeshAdmin(dir, "create", meshName, device, range))
            if (!res.optBoolean("ok") && backup != null) restoreBackup(backup)
            runOnUiThread {
                joining = false
                if (res.optBoolean("ok")) {
                    toast("Réseau créé : ${res.optString("meshName")} (${res.optString("cidr")}) — connexion au VPN…")
                    connect()
                } else {
                    toast("Échec : ${res.optString("error", "erreur inconnue")}" + if (backup != null) " (ancienne configuration restaurée)" else "")
                }
                refreshStatus()
            }
        }
    }

    private fun showNetworkSettings() {
        val dir = MeshVpnService.stateDir(this)
        val info = MeshBridge.parse(MeshBridge.nativeMeshAdmin(dir, "info", "", "", ""))
        if (!info.optBoolean("ok")) {
            toast("Réglages indisponibles : ${info.optString("error")}")
            return
        }
        dialog?.dismiss()
        val pad = dp(16)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, 0)
        }
        val members = info.optJSONArray("members")
        val count = (0 until (members?.length() ?: 0)).count { !members!!.getJSONObject(it).optBoolean("revoked") }
        box.addView(TextView(this).apply {
            text = "Réseau : ${info.optString("meshName")}\nPlage : ${info.optString("cidr")}\nMembres : $count"
            textSize = 16f
        })
        val defaults = info.optJSONArray("defaultRoles")
        val canInviteByDefault = (0 until (defaults?.length() ?: 0)).any { defaults!!.getString(it) == "invite" }
        val inviteDefault = CheckBox(this).apply {
            text = "Les appareils invités peuvent eux-mêmes inviter"
            isChecked = canInviteByDefault
        }
        box.addView(inviteDefault)
        box.addView(heading("Membres"))
        for (i in 0 until (members?.length() ?: 0)) {
            val m = members!!.getJSONObject(i)
            val roles = m.optJSONArray("roles")
            val rl = (0 until (roles?.length() ?: 0)).map { roles!!.getString(it) }
            val revoked = m.optBoolean("revoked")
            val self = m.optBoolean("self")
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(6), 0, dp(6))
                alpha = if (revoked) 0.45f else 1f
            }
            row.addView(TextView(this).apply {
                text = "${m.optString("name")}  ${m.optString("meshIp")}" +
                    (if (self) "  (ce téléphone)" else "") + (if (revoked) "  (révoqué)" else "") + "\n" + rl.joinToString(", ")
            })
            if (!self && !revoked) {
                val btns = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
                fun roleButton(role: String, label: String) {
                    val has = rl.contains(role)
                    btns.addView(Button(this).apply {
                        text = if (has) "Retirer $label" else "Accorder $label"
                        textSize = 11f
                        setOnClickListener {
                            val r = MeshBridge.parse(MeshBridge.nativeMeshAdmin(dir, "grant", m.optString("name"), role, if (has) "0" else "1"))
                            toast(if (r.optBoolean("ok")) "$label ${if (has) "retiré" else "accordé"} à ${m.optString("name")}"
                                else "Échec : ${r.optString("error")}")
                            showNetworkSettings()
                        }
                    }, LinearLayout.LayoutParams(0, -2, 1f))
                }
                roleButton("invite", "inviter")
                roleButton("exit", "sortie")
                btns.addView(Button(this).apply {
                    text = "Révoquer"
                    textSize = 11f
                    setOnClickListener { confirmRevoke(m.optString("name")) }
                }, LinearLayout.LayoutParams(0, -2, 1f))
                row.addView(btns)
            }
            box.addView(row)
        }
        dialog = AlertDialog.Builder(this)
            .setTitle("Ce réseau")
            .setView(ScrollView(this).apply { addView(box) })
            .setNegativeButton("Fermer", null)
            .setPositiveButton("Enregistrer") { _, _ ->
                if (inviteDefault.isChecked != canInviteByDefault) {
                    val r = MeshBridge.parse(MeshBridge.nativeMeshAdmin(dir, "default_roles", if (inviteDefault.isChecked) "member,invite" else "member", "", ""))
                    toast(if (r.optBoolean("ok")) "Rôles par défaut enregistrés" else "Échec : ${r.optString("error")}")
                }
            }
            .show()
    }

    private fun confirmRevoke(name: String) {
        dialog?.dismiss()
        dialog = AlertDialog.Builder(this)
            .setTitle("Révoquer $name ?")
            .setMessage("L'appareil ne pourra plus rejoindre le réseau (irréversible).")
            .setNegativeButton("Annuler") { _, _ -> showNetworkSettings() }
            .setPositiveButton("Révoquer") { _, _ ->
                val r = MeshBridge.parse(MeshBridge.nativeMeshAdmin(MeshVpnService.stateDir(this), "revoke", name, "", ""))
                toast(if (r.optBoolean("ok")) "$name révoqué" else "Échec : ${r.optString("error")}")
                showNetworkSettings()
            }
            .show()
    }

    private fun onToggle() {
        if (MeshVpnService.running) disconnect() else connect()
    }

    private fun connect() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, REQ_VPN)
        } else {
            startVpn()
        }
    }

    @Deprecated("API simple suffisante ici")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) startVpn() else toast("Autorisation VPN refusée")
        }
    }

    private fun startVpn() {
        startForegroundService(Intent(this, MeshVpnService::class.java))
        handler.postDelayed({ MeshVpnService.lastError?.let { toast(it) } }, 1500)
    }

    private fun disconnect() {
        startService(Intent(this, MeshVpnService::class.java).setAction(MeshVpnService.ACTION_STOP))
    }

    private fun refreshStatus() {
        val running = MeshVpnService.running
        val st = MeshBridge.parse(MeshBridge.nativeStatus())
        val snap = TrafficMonitor.snapshot(this)
        val meshName = st.optString("mesh_name").ifEmpty { currentMeshName() }
        val nodeName = st.optString("node_name").ifEmpty { snap.nodeName.ifEmpty { defaultName() } }
        val meshIp = st.optString("mesh_ip").ifEmpty { snap.meshIp.ifEmpty { "-" } }

        // Barre supérieure
        accountTitleView.text = meshName
        if (running) {
            statusPillDot.background = circleDrawable(COL_DOT_ONLINE)
            statusPillText.text = "Connecté"
            statusPillText.setTextColor(Color.parseColor("#15803D"))
            statusPillBox.background = roundedRect("#DCFCE7", dp(999))
            toggleBtn.text = "Déconnecter"
            toggleBtn.setTextColor(Color.parseColor(COL_TEXT))
            toggleBtn.background = roundedRect("#F3F2F0", dp(7), COL_BORDER)
        } else {
            statusPillDot.background = circleDrawable(COL_DOT_OFFLINE)
            statusPillText.text = "Déconnecté"
            statusPillText.setTextColor(Color.parseColor(COL_MUTED))
            statusPillBox.background = roundedRect(COL_BADGE_GREY_BG, dp(999))
            toggleBtn.text = "Connecter"
            toggleBtn.setTextColor(Color.WHITE)
            toggleBtn.background = roundedRect(COL_BLUE, dp(7))
        }

        tabAdminBox.visibility = if (isAdmin()) View.VISIBLE else View.GONE
        tabNetworkBox.visibility = if (isAuthority()) View.VISIBLE else View.GONE

        // Bandeau Cet appareil & Exit Node
        selfDot.background = circleDrawable(if (running) COL_DOT_ONLINE else COL_DOT_OFFLINE)
        selfNameView.text = nodeName
        selfIpView.text = "$meshIp ▾"
        val exitLbl = if (running) exitLabel(st) else null
        if (running) {
            val pubEps = st.optJSONArray("public_endpoints")
            val hasV6 = pubEps != null && (0 until pubEps.length()).any { pubEps.optString(it).startsWith("[") }
            val nat = st.strOrEmpty("nat_type").takeIf { it.isNotEmpty() && it != "inconnu" }
            val parts = ArrayList<String>()
            parts.add(snap.underlay.label)
            if (hasV6) parts.add("IPv6 direct actif")
            if (nat != null) parts.add("NAT $nat")
            selfSubView.text = parts.joinToString(" · ")
        } else {
            selfSubView.text = MeshVpnService.lastError?.let { "Erreur : $it" } ?: "VPN arrêté — touchez Connecter"
        }

        if (exitLbl != null) {
            exitChipView.text = "Exit Node : $exitLbl ▾"
            exitChipView.setTextColor(Color.parseColor(COL_BADGE_BLUE_FG))
            exitChipView.background = roundedRect(COL_BADGE_BLUE_BG, dp(6))
        } else {
            exitChipView.text = "Exit Node : Aucun ▾"
            exitChipView.setTextColor(Color.parseColor(COL_BADGE_GREY_FG))
            exitChipView.background = roundedRect("#F3F2F0", dp(6), COL_BORDER)
        }

        // Onglet Trafic & Carte
        rateText.text = "↑ ${Format.rate(snap.upBps)}   ↓ ${Format.rate(snap.downBps)}"
        rateGraph.setData(snap.history)
        refreshNetworks(snap, running)
        mapView.setData(snap)
        refreshMapDetail()

        // Table des machines
        peersBox.removeAllViews()
        if (!running && snap.peers.isEmpty()) {
            countBadge.text = "0 machines"
            peersBox.addView(TextView(this).apply {
                text = "VPN déconnecté. Touchez « Connecter » en haut à droite pour rejoindre vos machines."
                textSize = 13.5f
                setTextColor(Color.parseColor(COL_MUTED))
                setPadding(dp(16), dp(20), dp(16), dp(20))
            })
            return
        }

        val filtered = snap.peers.sortedWith(compareBy<PeerSample> { it.offline }.thenBy { it.name.lowercase() }).filter { p ->
            val matchFilter = when (activeFilter) {
                FILTER_ONLINE -> !p.offline && p.state == "connected"
                FILTER_SUBNETS -> p.routes.isNotEmpty()
                FILTER_EXIT -> p.roles.contains("exit")
                FILTER_AUTH -> p.roles.contains("authority")
                FILTER_SERVICES -> p.capabilities.isNotEmpty() || p.sshPort != null || p.screenUrl != null
                else -> true
            }
            if (!matchFilter) false
            else if (searchQuery.isEmpty()) true
            else {
                val hay = (listOf(p.name, p.meshIp, p.meshIp6, p.owner.orEmpty(), p.endpoint.orEmpty(), p.path.label) +
                    p.roles + p.routes + p.capabilities).joinToString(" ").lowercase()
                hay.contains(searchQuery)
            }
        }

        countBadge.text = "${filtered.size} machine" + if (filtered.size > 1) "s" else ""
        if (filtered.isEmpty()) {
            peersBox.addView(TextView(this).apply {
                text = if (snap.peers.isEmpty()) "Aucune machine découverte pour l'instant…" else "Aucune machine ne correspond à votre filtre."
                textSize = 13.5f
                setTextColor(Color.parseColor(COL_MUTED))
                setPadding(dp(16), dp(18), dp(16), dp(18))
            })
            return
        }

        filtered.forEachIndexed { idx, p ->
            if (idx > 0) peersBox.addView(dividerView())
            peersBox.addView(peerTableRow(p, meshName, snap.peerHistory[p.nodeId].orEmpty()))
        }
    }

    private fun copyToClipboard(label: String, value: String) {
        val cm = getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
        cm.setPrimaryClip(android.content.ClipData.newPlainText(label, value))
        Toast.makeText(this, "$label copié : $value", Toast.LENGTH_SHORT).show()
    }

    /** Ligne de la table `Machines` fidèle à la console Tailscale (MACHINE | ADDRESSES | VERSION | •••). */
    private fun peerTableRow(p: PeerSample, meshName: String, hist: List<RatePoint>): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.TOP
            setPadding(dp(12), dp(12), dp(8), dp(12))
            alpha = if (p.offline) 0.58f else 1f
            setBackgroundColor(Color.parseColor(COL_SURFACE))
            setOnClickListener { showPeerActionsDialog(p, meshName, hist) }
        }

        val online = !p.offline && p.state == "connected"

        // ---------------- COLONNE 1 : MACHINE (point vert/gris + nom + tag/owner + badges)
        val colMachine = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, 0, dp(8), 0)
        }
        val nameLine = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val dot = View(this).apply {
            background = circleDrawable(if (online) COL_DOT_ONLINE else COL_DOT_OFFLINE)
        }
        nameLine.addView(dot, LinearLayout.LayoutParams(dp(8), dp(8)).apply { rightMargin = dp(8) })
        nameLine.addView(TextView(this).apply {
            text = p.name
            textSize = 14.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_TEXT))
        })
        colMachine.addView(nameLine)

        // Sous-ligne : pill `tag:<nom>` (style Tailscale avec bordure) ou propriétaire
        val tags = p.roles.filter { it.startsWith("tag:") }.toMutableList()
        if (tags.isEmpty() && (p.roles.contains("authority") || p.name.startsWith("rust-mesh-"))) {
            tags.add("tag:$meshName")
        }
        if (tags.isNotEmpty()) {
            val tagLine = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(dp(16), dp(4), 0, 0)
            }
            for (tg in tags) {
                tagLine.addView(
                    makeBadge(tg, COL_SURFACE, COL_TEXT, pill = true, borderHex = "#D5D3D0"),
                    LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(4) }
                )
            }
            colMachine.addView(tagLine)
        }
        val ownerLabel = p.owner?.takeIf { it.isNotEmpty() } ?: if (tags.isEmpty()) "cyrille@mortier.live" else null
        if (ownerLabel != null) {
            colMachine.addView(TextView(this).apply {
                text = ownerLabel
                textSize = 12f
                setTextColor(Color.parseColor(COL_MUTED))
                setPadding(dp(16), dp(2), 0, 0)
            })
        }

        // Ligne de badges Tailscale : Expiry disabled, Subnets, Exit Node, SSH, Files, Authority, DNS
        val badgesScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            setPadding(dp(16), dp(5), 0, 0)
        }
        val badgesRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun addB(tv: TextView) {
            badgesRow.addView(tv, LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(4) })
        }
        if (p.roles.contains("authority") || tags.isNotEmpty()) {
            addB(makeBadge("Expiry disabled", COL_BADGE_GREY_BG, COL_BADGE_GREY_FG))
        }
        if (p.routes.isNotEmpty()) {
            addB(makeBadge("Subnets", COL_BADGE_BLUE_BG, COL_BADGE_BLUE_FG))
        }
        if (p.roles.contains("exit")) {
            addB(makeBadge("Exit Node", COL_BADGE_BLUE_BG, COL_BADGE_BLUE_FG))
        }
        if (p.capabilities.contains("ssh") || p.sshPort != null) {
            addB(makeBadge("SSH", COL_BADGE_GREEN_BG, COL_BADGE_GREEN_FG))
        }
        if (p.capabilities.contains("files")) {
            addB(makeBadge("Files", COL_BADGE_GREEN_BG, COL_BADGE_GREEN_FG))
        }
        if (p.roles.contains("dns")) {
            addB(makeBadge("DNS", COL_BADGE_PURPLE_BG, COL_BADGE_PURPLE_FG))
        }
        if (badgesRow.childCount > 0) {
            badgesScroll.addView(badgesRow)
            colMachine.addView(badgesScroll)
        }
        row.addView(colMachine, LinearLayout.LayoutParams(0, -2, 1.25f))

        // ---------------- COLONNE 2 : ADDRESSES (10.73.0.x ▾ cliquable pour copier)
        val colAddr = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, 0, dp(6), 0)
        }
        colAddr.addView(TextView(this).apply {
            text = "${p.meshIp} ▾"
            textSize = 13f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor(COL_TEXT))
            setOnClickListener { showPeerAddressesMenu(p, meshName) }
        })
        if (p.routes.isNotEmpty()) {
            colAddr.addView(TextView(this).apply {
                text = p.routes.joinToString(", ")
                textSize = 11f
                setTextColor(Color.parseColor(COL_MUTED))
                setPadding(0, dp(2), 0, 0)
            })
        }
        row.addView(colAddr, LinearLayout.LayoutParams(0, -2, 0.95f))

        // ---------------- COLONNE 3 : VERSION & CHEMIN (version de l'agent + Direct IPv6 / LAN / Relais)
        val colVer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        colVer.addView(TextView(this).apply {
            text = p.version.ifEmpty { localAppVersion }
            textSize = 12.5f
            setTextColor(Color.parseColor(COL_TEXT))
        })
        val isV6 = p.endpoint?.startsWith("[") == true
        val (pathText, pathColor) = when {
            p.offline -> "Hors ligne" to COL_MUTED
            isV6 && p.path == PathKind.DIRECT -> "Direct IPv6" to "#15803D"
            p.path == PathKind.LAN -> "Direct LAN" to "#15803D"
            p.path == PathKind.DIRECT -> "Direct IPv4" to "#15803D"
            p.path == PathKind.RELAY -> "Relais" to "#B45309"
            else -> p.path.label to COL_MUTED
        }
        val rttSuffix = p.rttMs?.let { " · ${it}ms" }.orEmpty()
        colVer.addView(TextView(this).apply {
            text = "$pathText$rttSuffix"
            textSize = 11.5f
            setTextColor(Color.parseColor(pathColor))
            setPadding(0, dp(2), 0, 0)
        })
        row.addView(colVer, LinearLayout.LayoutParams(0, -2, 0.85f))

        // ---------------- COLONNE 4 : BOUTON « ••• »
        val menuBtn = TextView(this).apply {
            text = "•••"
            textSize = 14f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_MUTED))
            gravity = Gravity.CENTER
            setPadding(dp(4), dp(2), dp(4), dp(2))
            setOnClickListener { showPeerActionsDialog(p, meshName, hist) }
        }
        row.addView(menuBtn, LinearLayout.LayoutParams(dp(28), -2))

        return row
    }

    private fun showPeerAddressesMenu(p: PeerSample, meshName: String) {
        val items = ArrayList<Pair<String, String>>()
        if (p.meshIp.isNotEmpty()) items.add("IPv4 : ${p.meshIp}" to p.meshIp)
        if (p.meshIp6.isNotEmpty()) items.add("IPv6 ULA : ${p.meshIp6}" to p.meshIp6)
        val fqdn = "${p.name}.$meshName.mesh"
        items.add("MagicDNS : $fqdn" to fqdn)
        if (!p.endpoint.isNullOrEmpty()) items.add("Endpoint : ${p.endpoint}" to p.endpoint)
        if (p.routes.isNotEmpty()) items.add("Subnets : ${p.routes.joinToString(", ")}" to p.routes.joinToString(", "))
        AlertDialog.Builder(this)
            .setTitle("Adresses de ${p.name}")
            .setItems(items.map { it.first }.toTypedArray()) { _, which ->
                copyToClipboard(p.name, items[which].second)
            }
            .setNegativeButton("Fermer", null)
            .show()
    }

    /** Menu « ••• » d'une machine : détails de liaison, sparkline de débit, copie d'adresses, Exit Node, SSH, Écran. */
    private fun showPeerActionsDialog(p: PeerSample, meshName: String, hist: List<RatePoint>) {
        val pad = dp(16)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, dp(10), pad, 0)
        }
        val isV6 = p.endpoint?.startsWith("[") == true
        val pathLabel = if (isV6 && p.path == PathKind.DIRECT) "Direct IPv6" else p.path.label
        val hs = p.handshakeSecs?.let { "il y a ${Format.age(it)}" } ?: "aucun handshake"
        val rtt = p.rttMs?.let { "$it ms" } ?: "-"
        box.addView(TextView(this).apply {
            text = "IP mesh : ${p.meshIp}" + (if (p.meshIp6.isNotEmpty()) "\nIPv6 ULA : ${p.meshIp6}" else "") +
                "\nMagicDNS : ${p.name}.$meshName.mesh" +
                "\nChemin : $pathLabel · RTT : $rtt · Handshake : $hs" +
                "\nEndpoint : ${p.endpoint ?: "-"}" +
                (if (p.routes.isNotEmpty()) "\nSubnets : ${p.routes.joinToString(", ")}" else "") +
                "\nTrafic : ↓ ${Format.bytes(p.rxBytes)} (${Format.rate(p.downBps)})   ↑ ${Format.bytes(p.txBytes)} (${Format.rate(p.upBps)})"
            textSize = 13f
            setTextColor(Color.parseColor(COL_TEXT))
        })
        box.addView(Sparkline(this).also { it.setData(hist) }, LinearLayout.LayoutParams(-1, dp(42)).apply {
            topMargin = dp(8)
            bottomMargin = dp(8)
        })

        val actions = ArrayList<Pair<String, () -> Unit>>()
        if (p.meshIp.isNotEmpty()) actions.add("Copier l'adresse IPv4 (${p.meshIp})" to { copyToClipboard("IPv4", p.meshIp) })
        if (p.meshIp6.isNotEmpty()) actions.add("Copier l'adresse IPv6 (${p.meshIp6})" to { copyToClipboard("IPv6", p.meshIp6) })
        val fqdn = "${p.name}.$meshName.mesh"
        actions.add("Copier le nom MagicDNS ($fqdn)" to { copyToClipboard("MagicDNS", fqdn) })
        if (p.roles.contains("exit")) {
            actions.add("Utiliser ${p.name} comme Exit Node" to {
                val dir = MeshVpnService.stateDir(this)
                val cur = MeshBridge.parse(MeshBridge.nativeExitState(dir))
                val r = MeshBridge.parse(
                    MeshBridge.nativeExitChoice(
                        dir, p.name, "fixe",
                        if (cur.optBoolean("killSwitch", false)) 1 else 0,
                        if (cur.optBoolean("allowLan", true)) 1 else 0
                    )
                )
                if (r.optBoolean("ok")) {
                    toast("Exit Node activé : ${p.name}")
                    if (MeshVpnService.running) {
                        MeshVpnService.exitDns = null
                        startForegroundService(Intent(this, MeshVpnService::class.java).setAction(MeshVpnService.ACTION_RESTART))
                    }
                    refreshStatus()
                } else {
                    toast("Erreur : ${r.optString("error")}")
                }
            })
        }
        p.sshPort?.let { port ->
            val cmd = "ssh " + (if (port != 22) "-p $port " else "") + "utilisateur@${p.meshIp}"
            actions.add("Copier la commande SSH ($cmd)" to { copyToClipboard("SSH", cmd) })
        }
        p.screenUrl?.let { url ->
            actions.add("Ouvrir l'écran distant ($url)" to {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)))
                } catch (e: android.content.ActivityNotFoundException) {
                    val kind = if (url.startsWith("rdp")) "RDP" else "VNC"
                    toast("Aucune application installée pour ouvrir $url (client $kind requis)")
                }
            })
        }

        for ((label, act) in actions) {
            box.addView(TextView(this).apply {
                text = label
                textSize = 13.5f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(Color.parseColor(COL_BLUE))
                setPadding(dp(8), dp(10), dp(8), dp(10))
                setOnClickListener {
                    dialog?.dismiss()
                    act.invoke()
                }
            })
        }

        dialog?.dismiss()
        dialog = AlertDialog.Builder(this)
            .setTitle(p.name)
            .setView(ScrollView(this).apply { addView(box) })
            .setNegativeButton("Fermer", null)
            .show()
    }

    private fun refreshNetworks(snap: TrafficSnapshot, running: Boolean) {
        val df = java.text.SimpleDateFormat("dd/MM/yyyy HH:mm", java.util.Locale.FRANCE)
        netText.text = (if (running) "Réseau du tunnel : ${snap.underlay.label}\n" +
            "Session : ↑ ${Format.bytes(snap.session.tx)}  ↓ ${Format.bytes(snap.session.rx)}\n" else "") +
            "Compteurs depuis le ${df.format(java.util.Date(snap.sinceMs))}"
        netTable.removeAllViews()
        netTable.addView(tableRow("Réseau", "↑", "↓", "Total", true))
        for ((u, t) in snap.perNetwork) {
            if (u == Underlay.OTHER && t.total == 0L) continue
            netTable.addView(tableRow(u.label, Format.bytes(t.tx), Format.bytes(t.rx), Format.bytes(t.total), false,
                running && u == snap.underlay))
        }
    }

    private fun tableRow(a: String, b: String, c: String, d: String, header: Boolean, current: Boolean = false): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(4), 0, dp(4))
        }
        listOf(a, b, c, d).forEachIndexed { i, t ->
            row.addView(TextView(this).apply {
                text = if (i == 0 && current) "$t ●" else t
                textSize = 13.5f
                setTextColor(Color.parseColor(if (header) COL_MUTED else COL_TEXT))
                gravity = if (i == 0) Gravity.START else Gravity.END
                if (header || current) setTypeface(typeface, Typeface.BOLD)
            }, LinearLayout.LayoutParams(0, -2, if (i == 0) 1.2f else 1f))
        }
        return row
    }

    private fun refreshMapDetail() {
        val snap = TrafficMonitor.snapshot(this)
        val id = mapView.selectedId ?: snap.selfId
        val me = snap.selfId
        fun label(nid: String): String {
            if (nid == me) return if (snap.nodeName.isEmpty()) "moi" else "${snap.nodeName} (moi)"
            val p = snap.peers.firstOrNull { it.nodeId == nid } ?: return nid.take(8)
            return p.name + if (p.meshIp.isNotEmpty()) " (${p.meshIp})" else ""
        }
        if (id.isEmpty()) {
            mapDetail.text = "Touchez un nœud pour voir ses liens."
            return
        }
        val sb = StringBuilder()
        val peer = snap.peers.firstOrNull { it.nodeId == id }
        sb.append(label(id)).append('\n')
        if (peer != null) {
            sb.append("Endpoint : ${peer.endpoint ?: "-"} · ${peer.path.label}\n")
        } else if (id == me) {
            sb.append("Ce nœud · ${snap.meshName} · contexte v${snap.ctxVersion}\n")
        }
        val links = snap.edges.filter { it.touches(id) }
        if (links.isEmpty()) {
            sb.append("Relié à : aucun lien connu")
        } else {
            sb.append("Relié à :")
            for (e in links.sortedBy { label(it.other(id)) }) {
                val o = e.other(id)
                val path = when (e.path) { "lan" -> "LAN"; "internet" -> "Internet"; "relay" -> "Relais"; else -> "chemin inconnu" }
                sb.append("\n• ${label(o)} · $path")
                e.rttMs?.let { sb.append(" · $it ms") }
                if (e.local && (id == me || o == me)) {
                    val pr = snap.peers.firstOrNull { it.nodeId == (if (id == me) o else id) }
                    if (pr != null) sb.append(" · ↑ ${Format.rate(pr.upBps)} ↓ ${Format.rate(pr.downBps)}")
                } else if (!e.local) {
                    sb.append(" · annoncé")
                }
            }
        }
        mapDetail.text = sb.toString()
    }

    private fun confirmReset() {
        AlertDialog.Builder(this)
            .setTitle("Remettre à zéro ?")
            .setMessage("Les volumes par réseau (Wi-Fi, mobile, Ethernet) et de la session seront effacés.")
            .setNegativeButton("Annuler", null)
            .setPositiveButton("Remettre à zéro") { _, _ ->
                TrafficMonitor.reset(this)
                refreshStatus()
            }
            .show()
    }

    private fun exitLabel(st: org.json.JSONObject): String? {
        val wanted = st.strOrEmpty("exit_selected").isNotEmpty() || st.optBoolean("exit_all") ||
            (st.optJSONArray("exit_set")?.length() ?: 0) > 0
        if (!wanted) return null
        val nodes = st.optJSONArray("exit_nodes")
        var name = "inconnue"
        val mode = st.optString("exit_mode")
        val active = ArrayList<String>()
        for (i in 0 until (nodes?.length() ?: 0)) {
            val n = nodes!!.getJSONObject(i)
            if (n.optBoolean("elected")) active.add(n.optString("name"))
            else if (name == "inconnue" && n.optBoolean("selected") && active.isEmpty()) name = n.optString("name")
        }
        if (active.isNotEmpty()) name = if (mode == "repartition") active.joinToString(", ") else active[0]
        val v6 = if (st.optBoolean("exit_route_v6")) " (v4+v6)" else ""
        val suffix = when (mode) { "auto" -> " (auto)"; "repartition" -> " (répartition)"; else -> "" }
        val down = !st.optBoolean("exit_route_on") && !st.optBoolean("exit_kill_switch")
        return name + v6 + suffix + when {
            down -> " (direct)"
            st.optBoolean("exit_kill_switch") && !st.optBoolean("exit_route_on") -> " (bloqué)"
            else -> ""
        }
    }

    private fun showSettings() {
        val pad = dp(16)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, 0)
        }
        val mapBox = CheckBox(this).apply {
            text = "Afficher la carte du réseau mesh"
            isChecked = Settings.showMap(this@MainActivity)
        }
        box.addView(mapBox)
        box.addView(TextView(this).apply {
            text = "Intervalle de rafraîchissement"
            setPadding(0, dp(12), 0, 0)
        })
        val spin = Spinner(this)
        val labels = Settings.intervalsSec.map { "$it s" }
        spin.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
        spin.setSelection(Settings.intervalsSec.indexOf(Settings.intervalSec(this)))
        box.addView(spin)
        val dnsBox = CheckBox(this).apply {
            text = "DNS du mesh (<nom>.<suffixe>, ex. latitude7330.homelab.mesh)"
            isChecked = Settings.dnsEnabled(this@MainActivity)
        }
        box.addView(dnsBox)
        val dnsSharedBox = CheckBox(this).apply {
            text = "Utiliser les DNS partagés du mesh (ex. *.priv.example.internal)"
            isChecked = Settings.dnsSharedEnabled(this@MainActivity)
        }
        box.addView(dnsSharedBox)
        val ipv6Was = Settings.ipv6Enabled(this)
        val ipv6Box = CheckBox(this).apply {
            text = "IPv6 dans le mesh"
            isChecked = ipv6Was
        }
        box.addView(ipv6Box)
        val wifiLowLatWas = Settings.wifiLowLatency(this)
        val wifiLowLatBox = CheckBox(this).apply {
            text = "Wi-Fi faible latence en veille"
            isChecked = wifiLowLatWas
        }
        box.addView(wifiLowLatBox)

        val dir = MeshVpnService.stateDir(this)
        val share = MeshBridge.parse(MeshBridge.nativeFilesShare(dir, "", ""))
        val shareWas = share.optBoolean("on", false)
        val shareBox = CheckBox(this).apply {
            text = "Partager un dossier (${Settings.shareDir(this@MainActivity)})"
            isChecked = shareWas
            isEnabled = isMember()
        }
        box.addView(shareBox)

        val cur = MeshBridge.parse(MeshBridge.nativeExitState(dir))
        val curMode = cur.optString("mode", "fixe")
        val curAll = cur.optBoolean("all", false)
        val curNames = ArrayList<String>()
        for (i in 0 until (cur.optJSONArray("names")?.length() ?: 0)) curNames.add(cur.optJSONArray("names")!!.getString(i))
        val legacyId = cur.strOrEmpty("selected")
        box.addView(heading("Nœud de sortie"))
        val st = MeshBridge.parse(MeshBridge.nativeStatus())
        val nodes = st.optJSONArray("exit_nodes")
        if (curNames.isEmpty() && !curAll && legacyId.isNotEmpty()) {
            for (i in 0 until (nodes?.length() ?: 0)) {
                val n = nodes!!.getJSONObject(i)
                if (n.optString("node_id") == legacyId) curNames.add(n.optString("name"))
            }
        }
        val curKey = when {
            curMode == "auto" && (curAll || curNames.isNotEmpty()) -> "@auto"
            curMode == "repartition" && (curAll || curNames.isNotEmpty()) -> "@balance"
            curNames.isNotEmpty() -> "n:" + curNames[0]
            legacyId.isNotEmpty() -> "n:?"
            else -> ""
        }
        val ids = ArrayList<String>()
        val radios = android.widget.RadioGroup(this)
        fun radio(label: String, id: String, enabled: Boolean = true) {
            val rb = android.widget.RadioButton(this).apply {
                text = label
                isEnabled = enabled
                alpha = if (enabled) 1f else 0.5f
                this.id = View.generateViewId()
            }
            radios.addView(rb)
            ids.add(id)
            if (id == curKey) rb.isChecked = true
        }
        radio("Aucun (trafic direct)", "")
        radio("Automatique (la plus rapide)", "@auto")
        radio("Répartition de charge (par connexion)", "@balance")
        val nodeNames = ArrayList<String>()
        for (i in 0 until (nodes?.length() ?: 0)) {
            val n = nodes!!.getJSONObject(i)
            val online = n.optBoolean("online")
            val path = when (n.optString("path")) { "relay" -> "relais"; "lan", "internet" -> "direct"; else -> "-" }
            val rtt = if (n.has("rtt_ms") && !n.isNull("rtt_ms")) " · ${n.optInt("rtt_ms")} ms" else ""
            val v6 = if (n.optBoolean("v6")) " · IPv4+IPv6" else ""
            nodeNames.add(n.optString("name"))
            radio("${n.optString("name")}  ${n.optString("mesh_ip")}\n" +
                (if (online) "en ligne" else "hors ligne") + " · $path$rtt$v6", "n:" + n.optString("name"))
        }
        if (curKey.startsWith("n:") && !ids.contains(curKey)) radio("Sortie choisie (${curKey.removePrefix("n:")})", curKey, true)
        box.addView(radios)
        val setBoxes = ArrayList<CheckBox>()
        for (nm in nodeNames) {
            val cb = CheckBox(this).apply {
                text = nm
                isChecked = curAll || curNames.isEmpty() || curNames.contains(nm)
            }
            setBoxes.add(cb)
            box.addView(cb)
        }
        val killBox = CheckBox(this).apply {
            text = "Kill switch : bloquer l'Internet si la sortie est injoignable"
            isChecked = cur.optBoolean("killSwitch", false)
        }
        val lanBox = CheckBox(this).apply {
            text = "Accès au réseau local (hors du tunnel)"
            isChecked = cur.optBoolean("allowLan", true)
        }
        box.addView(killBox)
        box.addView(lanBox)
        box.addView(TextView(this).apply {
            text = "Licences open-source tierces (359 crates)"
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor(COL_BLUE))
            setPadding(0, dp(12), 0, dp(4))
            setOnClickListener { showThirdPartyNotices() }
        })

        AlertDialog.Builder(this)
            .setTitle("Paramètres")
            .setView(ScrollView(this).apply { addView(box) })
            .setNegativeButton("Annuler", null)
            .setPositiveButton("Enregistrer") { _, _ ->
                Settings.setShowMap(this, mapBox.isChecked)
                Settings.setIntervalSec(this, Settings.intervalsSec[spin.selectedItemPosition])
                Settings.setDnsEnabled(this, dnsBox.isChecked)
                Settings.setDnsSharedEnabled(this, dnsSharedBox.isChecked)
                Settings.setIpv6Enabled(this, ipv6Box.isChecked)
                Settings.setWifiLowLatency(this, wifiLowLatBox.isChecked)
                if (ipv6Box.isChecked != ipv6Was && isMember()) {
                    val r = MeshBridge.parse(MeshBridge.nativeSetIpv6(dir, ipv6Box.isChecked))
                    if (!r.optBoolean("ok")) {
                        toast("IPv6 : ${r.optString("error", "échec")}")
                    } else if (MeshVpnService.running) {
                        startForegroundService(Intent(this, MeshVpnService::class.java).setAction(MeshVpnService.ACTION_RESTART))
                    }
                }
                if (shareBox.isChecked != shareWas) {
                    val r = MeshBridge.parse(MeshBridge.nativeFilesShare(dir, if (shareBox.isChecked) "1" else "0", Settings.shareDir(this)))
                    if (!r.optBoolean("ok")) {
                        toast("Partage : ${r.optString("error", "échec")}")
                    } else if (MeshVpnService.running) {
                        startForegroundService(Intent(this, MeshVpnService::class.java).setAction(MeshVpnService.ACTION_RESTART))
                    }
                }
                val checked = radios.indexOfChild(radios.findViewById(radios.checkedRadioButtonId))
                val newKey = ids.getOrElse(checked) { curKey }
                val picked = nodeNames.filterIndexed { i, _ -> setBoxes[i].isChecked }
                val allPicked = picked.size == nodeNames.size || picked.isEmpty()
                val (choice, mode) = when {
                    newKey == "" -> Pair("", "")
                    newKey == "@auto" -> Pair(if (allPicked) "*" else picked.joinToString(","), "auto")
                    newKey == "@balance" -> Pair(if (allPicked) "*" else picked.joinToString(","), "repartition")
                    else -> Pair(newKey.removePrefix("n:"), "fixe")
                }
                val changed = newKey != curKey || killBox.isChecked != cur.optBoolean("killSwitch", false) ||
                    lanBox.isChecked != cur.optBoolean("allowLan", true) ||
                    ((newKey == "@auto" || newKey == "@balance") && choice != (if (curAll) "*" else curNames.joinToString(",")))
                if (changed && newKey != "n:?") {
                    val r = MeshBridge.parse(
                        MeshBridge.nativeExitChoice(dir, choice, mode, if (killBox.isChecked) 1 else 0, if (lanBox.isChecked) 1 else 0)
                    )
                    if (!r.optBoolean("ok")) {
                        toast("Sortie : ${r.optString("error", "échec")}")
                    } else if (MeshVpnService.running) {
                        MeshVpnService.exitDns = null
                        startForegroundService(Intent(this, MeshVpnService::class.java).setAction(MeshVpnService.ACTION_RESTART))
                    }
                }
                refreshStatus()
            }
            .show()
    }

    private fun showThirdPartyNotices() {
        val txt = runCatching {
            assets.open("THIRD-PARTY-NOTICES.txt").bufferedReader(Charsets.UTF_8).use { it.readText() }
        }.getOrElse { "Inventaire des licences disponible sur https://vpn.mortier.live/THIRD-PARTY-NOTICES.txt" }
        val tv = TextView(this).apply {
            text = txt
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor(COL_TEXT))
            val p = dp(14)
            setPadding(p, p, p, p)
        }
        AlertDialog.Builder(this)
            .setTitle("Licences open-source tierces")
            .setView(ScrollView(this).apply { addView(tv) })
            .setPositiveButton("Fermer", null)
            .show()
    }

    private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_LONG).show()

    private val localAppVersion: String by lazy {
        @Suppress("DEPRECATION")
        runCatching { packageManager.getPackageInfo(packageName, 0).versionName }
            .getOrNull()
            ?.takeIf { it.isNotEmpty() }
            ?: "0.16.7"
    }

    companion object {
        const val REQ_VPN = 100
        const val REQ_BLE = 42
        const val TAB_MACHINES = 0
        const val TAB_TRAFFIC = 1

        const val FILTER_ALL = "all"
        const val FILTER_ONLINE = "online"
        const val FILTER_SUBNETS = "subnets"
        const val FILTER_EXIT = "exit"
        const val FILTER_AUTH = "auth"
        const val FILTER_SERVICES = "services"

        // Palette officielle Tailscale Light
        const val COL_BG = "#F9F9F8"
        const val COL_SURFACE = "#FFFFFF"
        const val COL_TEXT = "#1F1E1D"
        const val COL_MUTED = "#6F6D6A"
        const val COL_BORDER = "#E5E3E0"
        const val COL_BLUE = "#3B5CCC"
        const val COL_DOT_ONLINE = "#15B077"
        const val COL_DOT_OFFLINE = "#C6C4C2"
        const val COL_BADGE_GREY_BG = "#EBE9E6"
        const val COL_BADGE_GREY_FG = "#444341"
        const val COL_BADGE_BLUE_BG = "#DDE8FF"
        const val COL_BADGE_BLUE_FG = "#1D4ED8"
        const val COL_BADGE_GREEN_BG = "#DCFCE7"
        const val COL_BADGE_GREEN_FG = "#15803D"
        const val COL_BADGE_PURPLE_BG = "#F3E8FF"
        const val COL_BADGE_PURPLE_FG = "#6B21A8"
    }
}
