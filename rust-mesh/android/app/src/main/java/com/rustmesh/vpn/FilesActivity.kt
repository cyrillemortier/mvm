package com.rustmesh.vpn

import android.app.Activity
import android.content.ContentValues
import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.view.Gravity
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.util.concurrent.Executors

/**
 * « Fichiers » (Contrats v28) : choisir un pair du mesh qui annonce la capacité `files`, lister son dossier partagé, télécharger
 * un fichier dans Téléchargements, envoyer un fichier choisi avec le sélecteur Android (`ACTION_OPEN_DOCUMENT`).
 *
 * Les transferts passent par le VPN de l'application (l'IP du pair est dans le CIDR du mesh) et par le client Rust
 * (`MeshBridge.nativeFiles`). Le pair décide de l'accès : même propriétaire par défaut, sinon refus (403).
 */
class FilesActivity : Activity() {
    private companion object {
        const val REQ_PICK = 61
    }

    private val handler = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor()
    private lateinit var peerSpinner: Spinner
    private lateinit var pathView: TextView
    private lateinit var listBox: LinearLayout
    private lateinit var statusView: TextView
    private lateinit var upButton: Button
    private lateinit var sendButton: Button
    private val peerNames = ArrayList<String>()
    private val peerIps = ArrayList<String>()
    private var path = "/"
    private var busy = false
    private var closed = false
    /** Dernier message d'un transfert, conservé après le rafraîchissement de la liste. */
    private var note = ""

    private val progressTick = object : Runnable {
        override fun run() {
            if (closed || !busy) return
            val p = MeshBridge.nativeFilesProgress().split("/")
            val done = p.getOrNull(0)?.toLongOrNull() ?: 0L
            val total = p.getOrNull(1)?.toLongOrNull() ?: 0L
            if (done > 0) {
                statusView.text = if (total > 0) "${Format.bytes(done)} / ${Format.bytes(total)}  (${done * 100 / total} %)" else Format.bytes(done)
            }
            handler.postDelayed(this, 300)
        }
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun statusBarHeight(): Int {
        val id = resources.getIdentifier("status_bar_height", "dimen", "android")
        val h = if (id > 0) resources.getDimensionPixelSize(id) else 0
        return maxOf(h, dp(36))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), statusBarHeight() + dp(12), dp(16), dp(24))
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
            text = "Fichiers"
            textSize = 22f
            setTypeface(typeface, Typeface.BOLD)
        })
        root.addView(titleRow)
        root.addView(TextView(this).apply {
            text = "Appareils du mesh qui partagent un dossier. Les échanges restent dans le mesh (chiffrés), jamais sur Internet."
            textSize = 12f
        })
        peerSpinner = Spinner(this)
        root.addView(peerSpinner, LinearLayout.LayoutParams(-1, -2))
        pathView = TextView(this).apply {
            textSize = 14f
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(8), 0, dp(4))
        }
        root.addView(pathView)
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        upButton = Button(this).apply {
            text = "Dossier parent"
            setOnClickListener { goUp() }
        }
        row.addView(upButton, LinearLayout.LayoutParams(0, -2, 1f))
        sendButton = Button(this).apply {
            text = "Envoyer un fichier"
            setOnClickListener { pickFile() }
        }
        row.addView(sendButton, LinearLayout.LayoutParams(0, -2, 1f))
        root.addView(row)
        statusView = TextView(this).apply {
            textSize = 13f
            setPadding(0, dp(4), 0, dp(4))
        }
        root.addView(statusView)
        listBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(listBox)
        root.addView(Button(this).apply {
            text = "Fermer"
            setOnClickListener { finish() }
        })
        setContentView(ScrollView(this).apply { addView(root) })
        loadPeers()
    }

    override fun onDestroy() {
        closed = true
        handler.removeCallbacksAndMessages(null)
        io.shutdown()
        super.onDestroy()
    }

    /** Pairs en ligne qui annoncent `files` (statut du moteur). */
    private fun loadPeers() {
        val st = MeshBridge.parse(MeshBridge.nativeStatus())
        val peers = st.optJSONArray("peers")
        for (i in 0 until (peers?.length() ?: 0)) {
            val p = peers!!.getJSONObject(i)
            val caps = p.optJSONArray("capabilities")
            var files = false
            for (j in 0 until (caps?.length() ?: 0)) if (caps!!.optString(j) == "files") files = true
            val ip = p.strOrEmpty("mesh_ip")
            if (files && ip.isNotEmpty() && !p.optBoolean("offline")) {
                peerNames.add(p.optString("name"))
                peerIps.add(ip)
            }
        }
        if (peerNames.isEmpty()) {
            pathView.text = if (MeshVpnService.running) "Aucun appareil ne partage de dossier." else "Connectez le VPN."
            statusView.text = "Sur un autre appareil : `mesh share on` (PC) ou Paramètres > Partager un dossier (Android). Seuls les appareils du même propriétaire y ont accès."
            upButton.isEnabled = false
            sendButton.isEnabled = false
            peerSpinner.visibility = View.GONE
            return
        }
        peerSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, peerNames)
        peerSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                path = "/"
                refresh()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
    }

    private fun peerIp(): String = peerIps.getOrElse(peerSpinner.selectedItemPosition) { "" }

    private fun goUp() {
        if (path == "/") return
        path = path.trimEnd('/').substringBeforeLast('/', "").ifEmpty { "/" }
        refresh()
    }

    private fun join(dir: String, name: String) = (if (dir.endsWith("/")) dir else "$dir/") + name

    private fun refresh() {
        val ip = peerIp()
        if (ip.isEmpty() || busy) return
        pathView.text = "${peerNames.getOrElse(peerSpinner.selectedItemPosition) { "" }}:$path"
        upButton.isEnabled = path != "/"
        statusView.text = "Chargement…"
        listBox.removeAllViews()
        val asked = path
        io.execute {
            val r = MeshBridge.parse(MeshBridge.nativeFiles("list", ip, asked, ""))
            handler.post { if (!closed && asked == path) showList(r) }
        }
    }

    private fun showList(r: org.json.JSONObject) {
        listBox.removeAllViews()
        if (!r.optBoolean("ok")) {
            statusView.text = r.optString("error", "échec")
            return
        }
        val entries = r.optJSONArray("entries")
        statusView.text = note.ifEmpty { if ((entries?.length() ?: 0) == 0) "Dossier vide." else "" }
        note = ""
        for (i in 0 until (entries?.length() ?: 0)) {
            val e = entries!!.getJSONObject(i)
            val name = e.optString("name")
            val dir = e.optBoolean("dir")
            listBox.addView(Button(this).apply {
                text = if (dir) "📁 $name" else "$name  (${Format.bytes(e.optLong("size"))})"
                isAllCaps = false
                gravity = android.view.Gravity.START or android.view.Gravity.CENTER_VERTICAL
                setOnClickListener {
                    if (dir) {
                        path = join(path, name)
                        refresh()
                    } else {
                        download(name)
                    }
                }
            }, LinearLayout.LayoutParams(-1, -2))
        }
    }

    private fun setBusy(b: Boolean) {
        busy = b
        sendButton.isEnabled = !b
        upButton.isEnabled = !b && path != "/"
        if (b) handler.post(progressTick)
    }

    /** Télécharge `name` du dossier courant : fichier temporaire (cache) puis copie dans Téléchargements (MediaStore). */
    private fun download(name: String) {
        if (busy) return
        val ip = peerIp()
        val remote = join(path, name)
        val tmp = File(cacheDir, "dl-" + System.nanoTime())
        setBusy(true)
        statusView.text = "Téléchargement de $name…"
        io.execute {
            val r = MeshBridge.parse(MeshBridge.nativeFiles("get", ip, remote, tmp.absolutePath))
            var msg: String
            if (r.optBoolean("ok")) {
                msg = try {
                    saveToDownloads(tmp, name)
                    "$name enregistré dans Téléchargements."
                } catch (e: Exception) {
                    "Enregistrement impossible : ${e.message}"
                }
            } else {
                msg = r.optString("error", "échec")
            }
            tmp.delete()
            handler.post {
                if (closed) return@post
                setBusy(false)
                statusView.text = msg
            }
        }
    }

    private fun saveToDownloads(src: File, name: String) {
        val safe = name.replace(Regex("[\\\\/:*?\"<>|]"), "_")
        if (Build.VERSION.SDK_INT >= 29) {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, safe)
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: throw IllegalStateException("Téléchargements inaccessible")
            contentResolver.openOutputStream(uri)!!.use { out -> src.inputStream().use { it.copyTo(out) } }
            values.clear()
            values.put(MediaStore.Downloads.IS_PENDING, 0)
            contentResolver.update(uri, values, null, null)
        } else {
            // Android 8 et 9 : dossier de l'application visible dans le gestionnaire de fichiers (pas de permission de stockage demandée).
            val dir = File(getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: filesDir, "")
            dir.mkdirs()
            src.copyTo(File(dir, safe), overwrite = true)
        }
    }

    private fun pickFile() {
        if (busy || peerIp().isEmpty()) return
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        try {
            startActivityForResult(i, REQ_PICK)
        } catch (_: android.content.ActivityNotFoundException) {
            val fallback = Intent(Intent.ACTION_GET_CONTENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
            }
            try {
                startActivityForResult(fallback, REQ_PICK)
            } catch (_: android.content.ActivityNotFoundException) {
                Toast.makeText(this, "Aucun sélecteur de fichiers installé sur cet appareil.", Toast.LENGTH_LONG).show()
            }
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val uri = data?.data
        if (requestCode == REQ_PICK && resultCode == RESULT_OK && uri != null) upload(uri)
    }

    private fun displayName(uri: Uri): String {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) return c.getString(0)
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "fichier"
    }

    /** Copie le document choisi dans le cache puis le dépose dans le dossier courant du pair. */
    private fun upload(uri: Uri) {
        val ip = peerIp()
        val name = displayName(uri).replace(Regex("[\\\\/:*?\"<>|\\p{Cntrl}]"), "_").trimEnd(' ', '.').ifEmpty { "fichier" }
        val remote = join(path, name)
        val tmp = File(cacheDir, "up-" + System.nanoTime())
        setBusy(true)
        statusView.text = "Envoi de $name…"
        io.execute {
            var msg: String
            try {
                contentResolver.openInputStream(uri)!!.use { input -> tmp.outputStream().use { input.copyTo(it) } }
                val r = MeshBridge.parse(MeshBridge.nativeFiles("put", ip, remote, tmp.absolutePath))
                msg = if (r.optBoolean("ok")) "$name envoyé." else r.optString("error", "échec")
            } catch (e: Exception) {
                msg = "Lecture impossible : ${e.message}"
            }
            tmp.delete()
            handler.post {
                if (closed) return@post
                setBusy(false)
                statusView.text = msg
                note = msg
                refresh()
            }
        }
    }

    @Suppress("unused")
    private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_LONG).show()
}
