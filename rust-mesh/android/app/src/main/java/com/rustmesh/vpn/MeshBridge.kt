package com.rustmesh.vpn

import org.json.JSONObject

/** Pont JNI vers libmesh_android.so. */
object MeshBridge {
    init {
        System.loadLibrary("mesh_android")
    }

    /** Renvoie un token `rmjoin1.…`, ou `ERROR: …`. */
    @JvmStatic external fun nativeRequest(stateDir: String, name: String): String

    /** JSON `{ok, meshIp, meshName}` ou `{ok:false, error}`. */
    @JvmStatic external fun nativeJoin(stateDir: String, token: String): String

    /** Invitation en ligne `rminv1.…` : JSON `{ok, meshIp, meshName}` ou `{ok:false, error}`. */
    @JvmStatic external fun nativeJoinInvite(stateDir: String, invite: String, name: String): String

    /** Lien d'enrôlement `https://hôte/j/<code>#ak=<empreinte>` : JSON `{ok, meshIp, meshName}` ou `{ok:false, error}`. */
    @JvmStatic external fun nativeJoinUrl(stateDir: String, url: String, name: String): String

    /** État du device flow OIDC (Keycloak) lors d'une adhésion en cours : JSON `{pending, verificationUri, verificationUriComplete, userCode, expiresIn}`. */
    @JvmStatic external fun nativeJoinPrompt(): String

    /** Annule l'attente du device flow OIDC en cours. */
    @JvmStatic external fun nativeJoinCancel()

    /** Active ou coupe l'IPv6 dans le mesh (`node.toml`, Contrats v21/v36) : JSON `{ok, ipv6}` ou `{ok:false, error}`. */
    @JvmStatic external fun nativeSetIpv6(stateDir: String, on: Boolean): String

    /** Identité locale (certificat) : JSON `{ok, meshIp, roles[], canInvite, isAuthority, revoked}`. */
    @JvmStatic external fun nativeIdentity(stateDir: String): String

    /**
     * Crée un code d'enrôlement par l'API mesh de l'autorité (`authorityIp`, joint par le tunnel) :
     * JSON `{ok, id, url, expires_at, …}` ou `{ok:false, error}`.
     */
    @JvmStatic external fun nativeInviteCreate(authorityIp: String, ttlSecs: Long, uses: Int, note: String): String

    /** Révoque un code créé par [nativeInviteCreate] : JSON `{ok}` ou `{ok:false, error}`. */
    @JvmStatic external fun nativeInviteRevoke(authorityIp: String, id: String): String

    /** Matrice d'un QR : 1re ligne = largeur, puis une ligne de `0`/`1` par rangée ; `ERROR: …` sinon. */
    @JvmStatic external fun nativeQr(text: String): String

    /** Démarre le relais d'enrôlement sur `bindIp:port` (port occupé : éphémère) : JSON `{ok, addr, port}`. */
    @JvmStatic external fun nativeRelayStart(bindIp: String, port: Int, authorityIp: String): String

    /** Arrête le relais d'enrôlement et le serveur d'invitation local (Contrats v27). */
    @JvmStatic external fun nativeRelayStop()

    /**
     * Création et administration du mesh de CET appareil (Contrats v27) ; JSON `{ok, …}` ou `{ok:false, error}`. `op` :
     * `create` (a = nom du réseau, b = nom de l'appareil, c = plage CIDR ou vide = tirée au hasard) ; `info` (nom, plage, membres,
     * rôles par défaut) ; `default_roles` (a = `member` ou `member,invite`) ; `revoke` (a = nom du membre) ; `grant` (a = nom,
     * b = `invite` ou `exit`, c = `1` accorder / `0` retirer).
     */
    @JvmStatic external fun nativeMeshAdmin(stateDir: String, op: String, a: String, b: String, c: String): String

    /**
     * Autorité locale : démarre le serveur d'invitation sur l'IP Wi-Fi (`bindIp:port`, port occupé : éphémère), sans URL publique :
     * JSON `{ok, addr}`. Arrêté par [nativeRelayStop].
     */
    @JvmStatic external fun nativePortalStart(stateDir: String, bindIp: String, port: Int): String

    /** Autorité locale : crée un code (sans passer par le mesh) et rend le lien : JSON `{ok, id, url, expires_at}`. */
    @JvmStatic external fun nativeLocalInviteCreate(ttlSecs: Long, uses: Int, note: String): String

    /** Autorité locale : révoque un code créé par [nativeLocalInviteCreate] : JSON `{ok}`. */
    @JvmStatic external fun nativeLocalInviteRevoke(id: String): String

    /** JSON `{address, prefix, mtu, routes[], listenPort, meshDns{enabled, ip, suffix}, exit?}` ou `{error}`. */
    @JvmStatic external fun nativeConfig(stateDir: String): String

    /** fd UDP brut (à protéger avec VpnService.protect), -1 si échec. */
    @JvmStatic external fun nativeCreateSocket(stateDir: String): Int

    /**
     * Prend possession des deux fds. `exitRoute` : le VPN a été construit avec la route 0.0.0.0/0 vers la sortie.
     * `dnsOn` : le VPN a été construit avec le DNS du mesh ; `dnsShared` : utiliser les DNS partagés annoncés par les pairs
     * (Contrats v25) ; `dnsUpstream` : DNS du réseau sous-jacent (séparés par des
     * virgules), vers lesquels le moteur relaie les requêtes hors suffixe.
     */
    @JvmStatic external fun nativeStart(
        stateDir: String, tunFd: Int, udpFd: Int, exitRoute: Boolean, dnsOn: Boolean, dnsShared: Boolean, dnsUpstream: String
    ): Boolean

    /**
     * Enregistre le service pour que le moteur protège ses sockets TCP (relais WSS) avec `VpnService.protect`,
     * sans quoi ils bouclent dans le tunnel quand une sortie Internet est active.
     */
    @JvmStatic external fun nativeSetProtector(service: android.net.VpnService)

    /**
     * Choisit (`node` = node_id hexadécimal) ou retire (chaîne vide) la sortie Internet ; `killSwitch` / `allowLan` :
     * -1 inchangé, 0 non, 1 oui. JSON `{ok, selected, killSwitch, allowLan}`. Le VPN doit ensuite être reconstruit
     * (`MeshVpnService.ACTION_RESTART`).
     */
    @JvmStatic external fun nativeExitSet(stateDir: String, node: String, killSwitch: Int, allowLan: Int): String

    /**
     * Choix de sorties par NOM (Contrats v26) : `choice` vide = aucune, `*` = toutes, sinon des noms séparés par des virgules ;
     * `mode` vide = inchangé, sinon `fixe`, `auto` ou `repartition` ; `killSwitch` / `allowLan` : -1 inchangé, 0 non, 1 oui.
     * JSON `{ok, names, all, mode, killSwitch, allowLan}`. Le VPN doit ensuite être reconstruit.
     */
    @JvmStatic external fun nativeExitChoice(stateDir: String, choice: String, mode: String, killSwitch: Int, allowLan: Int): String

    /** Choix courant lu dans node.toml (VPN arrêté) : JSON `{ok, selected, names[], all, mode, killSwitch, allowLan}`. */
    @JvmStatic external fun nativeExitState(stateDir: String): String

    /**
     * Partage d'un dossier (Contrats v28) : `on` = `1` activer, `0` couper, autre = lire l'état ; `shareDir` = dossier de l'application
     * (créé). JSON `{ok, on, dir, allow[]}`. Pris en compte au prochain démarrage du VPN (`MeshVpnService.ACTION_RESTART`).
     */
    @JvmStatic external fun nativeFilesShare(stateDir: String, on: String, shareDir: String): String

    /**
     * Client de fichiers d'un pair, par le tunnel (bloquant : hors du fil principal). `op` : `list` (path) -> `{ok, path, entries[{name,size,modified,dir}]}`,
     * `get` (path -> fichier local `local`), `put` (fichier local `local` -> path), `delete` (path). Erreur : `{ok:false, error}`.
     */
    @JvmStatic external fun nativeFiles(op: String, ip: String, path: String, local: String): String

    /** Progression du transfert en cours : `<octets faits>/<total>` (total 0 : inconnu). */
    @JvmStatic external fun nativeFilesProgress(): String

    @JvmStatic external fun nativeStop()

    /** JSON du dernier Status (`{}` si arrêté). */
    @JvmStatic external fun nativeStatus(): String

    fun parse(json: String): JSONObject = try {
        JSONObject(json)
    } catch (e: Exception) {
        JSONObject()
    }
}

/** Chaîne d'un champ JSON, vide si le champ est absent ou `null` (`optString` rendrait la chaîne littérale « null »). */
fun JSONObject.strOrEmpty(key: String): String = if (isNull(key)) "" else optString(key, "")
