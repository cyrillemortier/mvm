package com.rustmesh.vpn

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import java.security.MessageDigest
import java.util.UUID

/**
 * Appairage Bluetooth LE (contrats v19) : l'appareil qui invite annonce le service [SERVICE] et sert le lien
 * d'enrôlement en lecture (caractéristique [LINK]) ; l'appareil qui rejoint scanne ce service, lit le lien et
 * ouvre la fenêtre « Rejoindre le mesh » habituelle. Le lien porte l'empreinte de l'autorité (`#ak=`), vérifiée à
 * l'enrôlement comme pour un QR. Les deux écrans affichent un code de vérification à 4 chiffres tiré du lien
 * ([checkCode]) : s'ils diffèrent, un autre appareil a répondu. L'annonce s'arrête après la première lecture
 * complète ou au bout de [ADVERTISE_MS] ; le code d'invitation reste à usage unique et de courte durée.
 */
object BlePairing {
    val SERVICE: UUID = UUID.fromString("7f3a1c52-4b8e-4d61-9a2f-6d0e5b1c8a01")
    val LINK: UUID = UUID.fromString("7f3a1c52-4b8e-4d61-9a2f-6d0e5b1c8a02")
    const val ADVERTISE_MS = 120_000L
    const val SCAN_MS = 30_000L
    private const val MAX_LINK = 1024

    /** Code de vérification affiché des deux côtés : 4 chiffres tirés du SHA-256 du lien. */
    fun checkCode(link: String): String {
        val h = MessageDigest.getInstance("SHA-256").digest(link.toByteArray(Charsets.UTF_8))
        val n = ((h[0].toInt() and 0xff) shl 16) or ((h[1].toInt() and 0xff) shl 8) or (h[2].toInt() and 0xff)
        return "%04d".format(n % 10000)
    }

    /** Lien d'enrôlement plausible (forme seulement ; l'autorité est vérifiée à l'enrôlement par `#ak=`). */
    fun isEnrollLink(s: String): Boolean =
        s.length <= MAX_LINK && (s.startsWith("https://") || s.startsWith("http://")) && s.contains("/j/") && s.contains("#ak=")

    fun permissions(): Array<String> =
        if (Build.VERSION.SDK_INT >= 31) {
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE)
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }

    /** Vrai si les permissions sont accordées ; sinon les demande (réponse dans onRequestPermissionsResult). */
    fun ensurePermissions(a: Activity, requestCode: Int): Boolean {
        val missing = permissions().filter { a.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isEmpty()) return true
        a.requestPermissions(missing.toTypedArray(), requestCode)
        return false
    }

    /** Erreur lisible si le Bluetooth est absent ou éteint, sinon null. */
    fun unavailable(ctx: Context): String? {
        val bm = ctx.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager ?: return "Bluetooth absent sur cet appareil"
        val ad = bm.adapter ?: return "Bluetooth absent sur cet appareil"
        return if (!ad.isEnabled) "Activez le Bluetooth puis réessayez" else null
    }

    /** Côté invitant : annonce + serveur GATT qui sert [link]. */
    @SuppressLint("MissingPermission")
    class Advertiser(
        private val ctx: Context,
        private val link: String,
        private val onEvent: (String) -> Unit,
        private val onDone: () -> Unit,
    ) {
        private val handler = Handler(Looper.getMainLooper())
        private val bm = ctx.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        private var server: BluetoothGattServer? = null
        private var running = false
        private val value = link.toByteArray(Charsets.UTF_8)

        private val adCb = object : AdvertiseCallback() {
            override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) = onEvent("Annonce Bluetooth active : sur l'autre appareil, « Rejoindre par Bluetooth ».")
            override fun onStartFailure(errorCode: Int) {
                onEvent("Annonce Bluetooth impossible (erreur $errorCode)")
                stop()
            }
        }

        private val mtu = HashMap<String, Int>()

        private val gattCb = object : BluetoothGattServerCallback() {
            override fun onMtuChanged(device: BluetoothDevice, m: Int) {
                mtu[device.address] = m
            }

            override fun onCharacteristicReadRequest(device: BluetoothDevice, requestId: Int, offset: Int, ch: BluetoothGattCharacteristic) {
                val s = server ?: return
                if (ch.uuid != LINK || offset > value.size) {
                    s.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
                    return
                }
                // Lecture longue : le client relit par tranches (offset) tant que la tranche est pleine.
                s.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value.copyOfRange(offset, value.size))
                // Une réponse plus courte que ATT_MTU - 1 est la dernière tranche (lecture longue terminée) :
                // laisser le client finir puis s'arrêter (le code d'invitation est à usage unique).
                if (value.size - offset < (mtu[device.address] ?: 23) - 1) {
                    handler.postDelayed({
                        if (running) {
                            onEvent("Lien transmis par Bluetooth. Vérifiez que l'autre appareil affiche le même code.")
                            stop()
                        }
                    }, 3000)
                }
            }
        }

        fun start() {
            unavailable(ctx)?.let { onEvent(it); onDone(); return }
            val adv = bm.adapter.bluetoothLeAdvertiser ?: run { onEvent("Ce téléphone ne sait pas annoncer en Bluetooth LE"); onDone(); return }
            val srv = bm.openGattServer(ctx, gattCb) ?: run { onEvent("Serveur Bluetooth indisponible"); onDone(); return }
            val svc = BluetoothGattService(SERVICE, BluetoothGattService.SERVICE_TYPE_PRIMARY)
            svc.addCharacteristic(BluetoothGattCharacteristic(LINK, BluetoothGattCharacteristic.PROPERTY_READ, BluetoothGattCharacteristic.PERMISSION_READ))
            srv.addService(svc)
            server = srv
            running = true
            val settings = AdvertiseSettings.Builder()
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
                .setConnectable(true)
                .setTimeout(0)
                .build()
            // Pas de nom d'appareil dans l'annonce : seul l'UUID du service (31 octets max).
            val data = AdvertiseData.Builder().setIncludeDeviceName(false).addServiceUuid(ParcelUuid(SERVICE)).build()
            adv.startAdvertising(settings, data, adCb)
            handler.postDelayed({ if (running) { onEvent("Annonce Bluetooth arrêtée (2 min écoulées)"); stop() } }, ADVERTISE_MS)
        }

        fun stop() {
            if (!running) return
            running = false
            handler.removeCallbacksAndMessages(null)
            runCatching { bm.adapter.bluetoothLeAdvertiser?.stopAdvertising(adCb) }
            runCatching { server?.close() }
            server = null
            onDone()
        }
    }

    /** Côté nouvel appareil : scanne le service, lit le lien du premier appareil trouvé. */
    @SuppressLint("MissingPermission")
    class Scanner(
        private val ctx: Context,
        private val onLink: (String) -> Unit,
        private val onError: (String) -> Unit,
    ) {
        private val handler = Handler(Looper.getMainLooper())
        private val bm = ctx.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        private var gatt: BluetoothGatt? = null
        private var done = false

        private val scanCb = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                if (done || gatt != null) return
                stopScan()
                gatt = result.device.connectGatt(ctx, false, gattCb, BluetoothDevice.TRANSPORT_LE)
            }

            override fun onScanFailed(errorCode: Int) = finish(null, "Recherche Bluetooth impossible (erreur $errorCode)")
        }

        private val gattCb = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    if (!g.requestMtu(517)) g.discoverServices()
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    finish(null, "Connexion Bluetooth perdue")
                }
            }

            override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
                g.discoverServices()
            }

            override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
                val ch = g.getService(SERVICE)?.getCharacteristic(LINK) ?: return finish(null, "Service d'invitation introuvable")
                if (!g.readCharacteristic(ch)) finish(null, "Lecture Bluetooth impossible")
            }

            @Deprecated("API < 33")
            override fun onCharacteristicRead(g: BluetoothGatt, ch: BluetoothGattCharacteristic, status: Int) {
                @Suppress("DEPRECATION")
                onRead(status, ch.value ?: ByteArray(0))
            }

            override fun onCharacteristicRead(g: BluetoothGatt, ch: BluetoothGattCharacteristic, value: ByteArray, status: Int) =
                onRead(status, value)
        }

        private fun onRead(status: Int, value: ByteArray) {
            if (status != BluetoothGatt.GATT_SUCCESS) return finish(null, "Lecture Bluetooth refusée ($status)")
            val s = String(value, Charsets.UTF_8).trim()
            if (!isEnrollLink(s)) return finish(null, "Réponse Bluetooth qui n'est pas un lien d'invitation")
            finish(s, null)
        }

        fun start() {
            unavailable(ctx)?.let { onError(it); return }
            val sc = bm.adapter.bluetoothLeScanner ?: run { onError("Recherche Bluetooth indisponible"); return }
            val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE)).build()
            val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
            sc.startScan(listOf(filter), settings, scanCb)
            handler.postDelayed({ finish(null, "Aucun appareil n'invite à proximité (30 s). Sur l'autre appareil : « Inviter un appareil ».") }, SCAN_MS)
        }

        private fun stopScan() {
            runCatching { bm.adapter.bluetoothLeScanner?.stopScan(scanCb) }
        }

        fun cancel() = finish(null, null)

        private fun finish(link: String?, err: String?) {
            if (done) return
            done = true
            handler.removeCallbacksAndMessages(null)
            stopScan()
            runCatching { gatt?.disconnect(); gatt?.close() }
            gatt = null
            handler.post {
                if (link != null) onLink(link) else if (err != null) onError(err)
            }
        }
    }
}
