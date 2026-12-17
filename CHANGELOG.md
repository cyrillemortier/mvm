# Journal des versions

Versions [semver](https://semver.org/lang/fr/) : un tag `vX.Y.Z` publie la GitHub Release (binaires Linux, Windows, APK) et l'image `ghcr.io/cyrillemortier/mvm:X.Y.Z`. Tant que la version est en `0.y.z`, une version mineure peut casser la compatibilité (protocole, état).

| Incrément | Quand |
| --- | --- |
| **majeur** (X) | rupture du protocole ou du format d'état (après 1.0) |
| **mineur** (Y) | nouvelle fonction (client, commande, plan de contrôle) |
| **correctif** (Z) | correction sans changement de protocole |

## 0.16.7 — 2026-12-17

- **Application mobile Android & Console (`versionCode = 43`)** :
  - Remplacement de la grille 3×3 de points par le véritable logo bouclier + maillage de l'application MVM (`res/drawable/ic_mvm_logo.xml`, aligné sur `assets/icon.svg` et `mesh-admin-gui`).
  - Masquage strict de l'onglet **`Admin`** (et verrouillage de `AdminActivity`) sur tout appareil ne disposant pas du rôle `admin` ou `authority` dans le réseau actif (`op_identity.isAdmin` + `Status.node_role`).

## 0.16.6 — 2026-12-17

- **Ceinture Egress : ClientHello TLS 1.3 Post-Quantique segmenté (`MTU = 1280`), HTTP `:80` Raw-IP & DNSSEC unifié** :
  - `parse_tls_client_hello_sni` (`mesh-egress/src/sni.rs`) extrait l'extension `server_name` (`0x0000`) dès le 1er segment TCP (`MSS = 1228` sur `mesh0`) d'un `ClientHello` TLS 1.3 hybride `X25519MLKEM768` (~1700 o), tout en restant *fail-closed* (`None`) si l'extension `server_name` elle-même est tronquée.
  - `EgressFilterEngine` (`mesh-egress/src/engine.rs`) inspecte désormais l'en-tête `Host:` des requêtes HTTP claires (`parse_http_host`) sans bloquer le `SYN` TCP initial : blocage `raw-ip-blocked` sur littéral IP ou `Host` absent lorsque `block_raw_ip_connections` est actif, et évaluation des listes blanche/noire/RPZ/DoH sur le nom de domaine.
  - Unification DNSSEC de `EgressFilterPolicy` autour de `require_dnssec` (`false` par défaut, synchronisé avec `dnssec_required` et affiché dans `mesh egress show`).
- **Shield Ingress stateful L4, mode forensic `Admin` en quarantaine & propagation `< 1 s` du `MeshContext`** :
  - Suivi d'état borné des flux sortants (`OutboundFlowTable`, `4096` entrées max/pair, TTL `120 s` TCP / `30 s` UDP & ICMP) partagé entre `State` et le chemin rapide Linux `pump/linux.rs` : autorise légitimement les `SYN-ACK`/`ACK`/`RST` (hors `SYN` pur), réponses UDP et `Echo Reply` correspondant aux connexions initiées localement.
  - Quarantaine forensic (`allow_admin_forensic = true`) : un nœud `Admin` bloque toute initiation entrante depuis le poste en quarantaine (`drop_all`) mais accepte les paquets retour de ses propres sessions forensic (`ping`, `ssh`, HTTP).
  - Diffusion immédiate (`EngineCmd::SetContext` + `State::push_context_to_peers` en UDP direct + relais WSS et scrutation `500 ms` sur l'autorité) lors de `Quarantine`, `Unquarantine` et toute mise à jour de politique réseau (`< 1 s` même en latéral `Endpoint ↔ Endpoint`).
- **Bureau à distance / `mesh consent` en P2P UDP direct & révocation propagée** :
  - Envoi dual `State::send_control_to_peer` (UDP P2P direct + relais WSS) pour `RemoteControlRequest` et `RemoteControlDecision` (fonctionne sans relais WSS).
  - `State::revoke_consent` signe et transmet immédiatement un `SignedRemoteControlDecision { accepted: false }` à chaque `Admin` concerné pour purger instantanément `remote_grants`.
- **Verrouillage MDM multi-mesh (`Fleet::join`) & App & Fleet sur `Endpoint` géré** :
  - Application *fail-closed* de `MdmPolicy::validate_join_invite` / `validate_mesh_params` dans `Fleet::join` et `Fleet::adopt` (`MESH_MDM_POLICY` et `MESH_MDM_POLICY_FILE`).
  - Autorisation de `AppFleetApply` sur les `Endpoint` gérés (vérification Ed25519 contre l'autorité et les `Admin` du `MeshContext`), échec *fail-closed* si un artefact local avec `sha256_hex` déclaré est absent, ajout de `mesh fleet sign` et mise à jour de `mesh grant --help`.
- **Transport réseau P2P réel pour `P2P Chat & Visio` & CIDR overlay dynamiques** :
  - Transport de contrôle fragmenté et signé Ed25519 (`Message::ChatChunk`, `sig_context::CHAT_PAYLOAD`, `P2pChatWire`) entre démons via `EngineCmd::SendChatWire` / `ChatSink`, avec accusé automatique `ChatAck`.
  - Validation ICE/SDP dynamique selon le vrai CIDR IPv4 du mesh (`validate_ice_candidate_with_cidr`, `10.0.0.0/8` + `100.64.0.0/10`) et support des `--cidr` personnalisés + alias `--mesh-ip` dans `mesh si-souverain init`.
- **Android : rebind doux des sockets lors d'une transition `4G ↔ Wi-Fi` (`MeshVpnService.kt`, `versionCode = 42`)** :
  - Suivi de `lastUnderlyingNetwork` et redémarrage doux avec debounce (`800 ms`, `restartEngineForNetworkChange`) recréant et `protect(fd)` immédiatement les sockets UDP WireGuard et TCP WSS sur la nouvelle interface active sans interrompre le service foreground.

## 0.16.5 — 2026-12-17

- **Continuité du relais WSS en grappe multi-réplicas lors d'une bascule réseau (`rust-mesh-0/1/2`)** :
  - `State::set_my_relay_clients` déclenche un `Hello` immédiat (`handover_hello_pending`) dès qu'un client rejoint ou quitte le hub WSS d'une réplique, permettant aux pairs de suivre en `< 250 ms` un mobile dont la reconnexion WSS atterrit sur un autre pod.
  - `State::handle_hello` purge immédiatement l'ancien porteur dans `carriers` lorsque `sender` n'annonce plus un client dans `relay_clients`, éliminant la rétention obsolète de `CARRIER_TTL` (`120 s`).
  - `State::on_relay_frame` assure un transfert de repli borné à 1 saut sans boucle (`carrier == f.src`) vers la nouvelle réplique porteuse ou l'endpoint UDP/IPv6 direct lorsqu'un client vient de quitter le hub WSS local.

## 0.16.4 — 2026-12-16

- **Affichage dynamique de la version réelle de chaque nœud (`Hello.agent_version`)** :
  - Chaque `Hello` (local et fédéré) annonce `agent_version: Option<String>` renseigné à `CARGO_PKG_VERSION`, assaini à la réception (ASCII imprimable `<= 32` octets, rétrocompatible `None` pour `<= 0.16.3`) et exposé dans `Status.version`, `PeerStatus.version`, `/api/status` et `/api/console/overview`.
  - Suppression de l'ancienne version figée `"0.10.3"` sur la console web (`pages.rs`) et dans l'application Android (`MainActivity.kt`, lecture dynamique de `PackageInfo.versionName` avec repli sur `0.16.4`).
- **Codes courts `mesh invite --qr` fiables à 100 % derrière `service/rust-mesh-portail` multi-réplicas (`rust-mesh-0/1/2`)** :
  - **`Storage::SharedMemory(Arc<MemStore>)` dans `mesh-raft` / `mesh-daemon`** : conserve le magasin Raft en mémoire (`HardState` `term`/`vote`, `log`, `membership` et machine à états) lors d'un redémarrage moteur intra-processus (`me.restart` après réception de `authority.key`, `mesh renew` ou `mesh dns on/off`), éliminant les rejets `vote T1 is rejected by local vote T7` sur les répliques votantes.
  - **Enrôlement linéaire sur suiveur Raft (`portal::enroll`, `CodeStore::is_replicated`)** : en mode Raft multi-pods, un code absent de la mémoire locale d'un suiveur en léger retard d'`AppendEntries` n'est plus rejeté prématurément en `403` ; après vérification locale Ed25519 de la `JoinRequest` (et rechargement si `portal-codes.json` a changé sur disque), la consommation est déléguée linéairement au leader Raft (avec propagation sans consommation de `CodeError::LoginRequired` / `401` si le code exige OIDC), tout en préservant le rejet `403` immédiat anti-DoS sans écriture disque en mode standalone.
- **Handover asymétrique `Direct LAN → Relais` `< 1 s` (passage Wi-Fi → 4G face à un pair LAN IPv4 privé)** :
  - **Compteur monotone de génération WSS (`WssClient.generation: watch::Receiver<u64>`)** : surveillé dans `tokio::select!` par `Engine::run` (`RelaySyncTracker`) pour détecter instantanément toute reconnexion rapide `true → false → true` entre deux ticks, déclenchant immédiatement `State::on_relay_connected` et `State::flush_handover_hellos` sur la nouvelle session 4G (avec reconnexion WSS rapide `< 50 ms` sur coupure d'une session établie et détection de socket muet après `nudge()`).
  - **Bascule immédiate côté pair LAN (`State::handle_hello`)** : tout `Hello` authentifié reçu par le relais (`reply == false` ou `reply == true`) dont `local_endpoints` ne contient plus l'ancien endpoint direct LAN en cache bascule immédiatement l'endpoint du pair sur le relais, efface `last_direct_rx`, réarme `ProbeSchedule` et émet un keepalive/handshake WireGuard immédiat (`< 1 RTT`, zéro trou de 12–15 s).

## 0.16.3 — 2026-12-16

- **Resynchronisation automatique de la PSK Post-Quantique ML-KEM-768 au redémarrage à chaud (`Hello.boot_id`)** :
  - Chaque instance moteur (`State::new`) génère un identifiant aléatoire non nul `boot_id` annoncé dans `Hello` (rétrocompatible avec `0` pour `<= 0.16.2`).
  - Lorsqu'un pair (répondeur ou initiateur, par exemple une réplique Raft `rust-mesh-1/2` redémarrant son moteur après admission et réception de la clé d'autorité) perd sa PSK ML-KEM-768 en RAM, les pairs survivants détectent immédiatement le nouveau `boot_id`, réinitialisent leur tunnel WireGuard sans PSK bloquante et renégocient une nouvelle PSK post-quantique en 1 RTT (`< 50 ms`).
- **Site vitrine technico-commercial (`site-0.16.5`)** :
  - Refonte tarifaire en 3 Packs (**Connect** 1 €/mach. min 15 €, **Business** 3,25 €/mach. min 25 €, **Secure Enterprise** 4,90 €/mach.) + plug-ins modulaires à la carte, configurateur technico-commercial (RAM, disque, compatibilité OS, impact mensuel, activation à chaud SSE `< 2 s` sans redémarrer `mvm-core`) et matrice de qualification `v1.0.0` en 10 domaines (`Intégré` → `Qualifié` → `Validé pour la production`).

## 0.16.2 — 2026-12-16

- **Service « Blind Discover » Zero-Knowledge (`vpn.mortier.live/d/<mesh_id>`)** :
  - Création et jonction d'un mesh directement entre appareils en 4G/CGNAT sans Reverse Tunnel ni port entrant à configurer.
  - Le fondateur signe localement chaque `AdmissionBundle` sur son téléphone sans jamais confier sa clé privée d'autorité à `vpn.mortier.live`, complété par un relais WSS éphémère le temps du perçage P2P IPv6/UDP.
- **Option Pod Relais Éphémère isolé par réseau sur K8s Cloud externe (`scale-to-zero`)** :
  - Commande `mesh discover pod-manifest` et manifeste [rust-mesh/docker/k8s/ephemeral-discover-cloud.yaml](rust-mesh/docker/k8s/ephemeral-discover-cloud.yaml) isolé par `mesh_id` (`activeDeadlineSeconds`, `NetworkPolicy` deny-all inter-pods, quotas `24Mi` RAM / `50m` CPU, répondeur STUN UDP `:3478` et arrêt automatique `exit(0)` après TTL).
- **Conservation à 100 % de l'option Reverse Tunnel / Ancre On-Premise (`<uuid>.domaine`)** :
  - Maintien intégral du mode auto-hébergé historique pour les déploiements *air-gapped* et SI Souverains autonomes.
- **Handover Wi-Fi ↔ 4G instantané (`< 1 s`)** :
  - Émission immédiate de `Hello` dès reconnexion WSS ou changement d'IP locale (`State::on_relay_connected` + invalidation rapide d'endpoint obsolète).
- **Analytics souverain sans cookie & `/llms.txt` sur `vpn.mortier.live`** :
  - Télémétrie strictement anonyme (`/api/pulse` avec HMAC-SHA256 quotidien en RAM, `/metrics` Prometheus privé et dashboard Grafana) et publication du descriptif `/llms.txt`.

## 0.16.1 — 2026-12-16

- **Support cellulaire Android 4G/5G IPv6 pur** :
  - Création et invitation locale en IPv6 sans Wi-Fi requis.
  - Exclusion des plages 464XLAT (`192.0.0.0/24`, RFC 7335) des candidats underlay.
  - Résolution DNS A/AAAA protégée hors TUN pour le relais WSS et bascule réseau propre via `setUnderlyingNetworks`.

## 0.16.0 — 2026-12-15

- **Messagerie Interne Souveraine P2P (`mesh-proto::chat`, `mesh chat`, panneau GUI)** :
  - **Chat P2P signé Ed25519 lié au SSO OIDC** : enveloppes de messages (`RUST-MESH-CHAT-ENVELOPE-V1`) signées par la clé Ed25519 du pair et associées à son identité OIDC vérifiée (`RUST-MESH-OIDC-CHAT-ID-V1`), sans aucun serveur de messagerie central.
  - **Appels Audio / Vidéo / Partage d'écran WebRTC P2P** : négociation ICE en mode `strict_overlay_only` strictement bornée aux adresses IP overlay WireGuard PQ, avec rejet de toute adresse IP publique et sans serveur STUN/TURN tiers.
- **Pack SI Souverain *On-Premise* (`mesh si-souverain init`, `rust-mesh/packaging/si-souverain/`)** :
  - Déploiement local chez le client (zéro hébergement HDS chez l'éditeur) des briques **Unbound DNSSEC**, **Keycloak + `lldap`** (fédérable Entra ID), **Stalwart + Roundcube** (OAUTHBEARER, séparation stricte vis-à-vis des domaines **MSSanté / Mailiz**), **Nextcloud Hub + Talk + Collabora** (« Teams souverain ») et du profil optionnel **Matrix Synapse + Element E2EE**.
  - **Exposition exclusivement intra-mesh** : liaison réseau contrôlée par `is_valid_mesh_bind_ip` sur l'IP overlay `10.73.x.y` uniquement (refus explicite de `0.0.0.0`, `::` et de toute IP non-overlay).

## 0.15.0 — 2026-12-15

- **Topologie Multi-Sites Hub & Spoke (`SiteGatewayConfig`)** :
  - Raccordement des sites et agences derrière box locale au réseau parent Groupe via des passerelles de site sans aucun port entrant ouvert.
  - Routage inter-sites sur sous-réseaux IPv4/IPv6 contrôlé par ACL fines et évalué en mode `fail-closed` par `evaluate_intersite_flow`.
- **Ceinture Egress *(Zscaler-like)* & Anti-Exfiltration sans MITM TLS** :
  - **Sortie forcée (`Forced Exit`) + `Kill-Switch` verrouillé MDM** : routage obligatoire du trafic Internet IPv4/IPv6 par une passerelle de sortie du Groupe sans fuite directe si le tunnel tombe.
  - **Filtrage DNS (AdGuard + zones RPZ) & DNSSEC (`EDNS0 DO` / `AD` / `SERVFAIL`)** : moteur de filtrage compatible listes AdGuard et zones **RPZ**, validation DNSSEC stricte côté résolveur, générateur de configuration **Unbound DNSSEC** souverain et blocage anti-bypass DNS (`UDP/TCP 53`, `DoT 853`, DoH).
  - **Filtrage SNI / IP brutes / ports & presets métiers** : blocage des IP brutes et ports sortants non autorisés, listes blanches **Santé FR** (`*.esante.gouv.fr`, `*.mssante.fr`, `*.ameli.fr`) et **Microsoft 365**, et détection d'exfiltration sur pic d'upload sans déchiffrement TLS invasif.

## 0.14.0 — 2026-12-15

- **Sidecar GUI d'administration multi-plateforme (`mesh-admin-gui`)** :
  - Nouveau sidecar officiel **`admin-gui`** (serveur loopback `127.0.0.1` + jeton éphémère 256 bits + anti-CSRF + scopes IPC dédiés `admin:nodes` / `admin:policy`, sans accès aux clés privées WireGuard/Raft).
  - Interface SPA moderne inspirée d'Android/Tailscale (mode clair/sombre) embarquée sur **Windows** (menu `Console Admin (GUI)…` dans `mesh-tray.exe` + installeur NSIS), **Linux** (`mesh admin-gui` + `rust-mesh.desktop`), **macOS** (`.dmg` universel Intel + Apple Silicon avec `Console Admin.command`) et **Android** (onglet `Admin` → `AdminActivity.kt` en WebView sécurisée).
  - Gestion complète des machines distantes : rôles (`group-admin`, `admin`, `endpoint`, `exit`, `dns`, `invite`, `egress-gateway`, `site-gateway`, `tag:*`), demandes de prise en main SSH/Écran avec consentement, quarantaine `< 1 s`, révocation et invitations avec **QR code SVG**.
- **Hiérarchie « Réseau de Réseaux » (Mesh de Meshes), `group-admin` et déploiement organique des sidecars** :
  - Rôle **`group-admin`** (`AdminScope::Group`) donnant une vue consolidée sur tous les bâtiments/meshes reliés, tandis qu'un **`admin`** (`AdminScope::Mesh`) reste strictement cloisonné à son réseau (`mesh_id`).
  - Vue **Groupe → Bâtiments (Réseaux) → Sous-réseaux (`tag:*` / `/24`) → Machines** dans la GUI + carte interactive **« Vue de dessus (Réseau de Réseaux) »** avec zoom en 1 clic sur chaque bâtiment.
  - Politique **`ModulesFleetPolicy`** répliquée via Raft PQ (`Request::ModuleToggle`, `ModulesFleetPolicyShow/Set`) permettant d'activer/désactiver chaque sidecar (`remote`, `fleet`, `egress-gw`, `admin-gui`) par **Groupe**, **Bâtiment**, **Sous-réseau** ou **Machine** directement depuis la GUI.
  - **Propagation organique P2P inter-bâtiments** (`mesh-modules`) : cascade `LocalCache` → `MeshPeer` (pairs du bâtiment) → `FederatedPeer` (passerelle d'un bâtiment voisin relié) → `TowerPq` (enveloppe PQ ML-KEM-768, 1 seul téléchargement externe puis redistribution P2P), avec mode air-gapped `building_peers_only`.
- **Anti-Ransomware : Micro-segmentation Ingress, Quarantaine `< 1 s` & `Strict Mesh Firewall`** :
  - `IngressPolicy` (`default_action`, `isolate_endpoints`, `rules`, `quarantined`) + `PeerIngressFilter` évalué localement côté récepteur avant l'injection TUN (chemin portable et fast-path Linux), avec profils ACL **Santé** prêts à l'emploi dans le dataplane et quarantaine `< 1 s` pilotable via GUI/CLI (`mesh quarantine` / `mesh unquarantine`).
  - **`Strict Mesh Firewall`** (`nftables` Linux / `WFP` Windows / `pf` macOS) verrouillant le LAN physique indépendamment de `ForcedExit` pour empêcher tout contournement hors tunnel.
- **Journal d'audit signé Ed25519, prise en main P2P enrichie & App & Fleet Manager** :
  - Journal d'audit horodaté et signé Ed25519 exportable en **JSONL**, **Syslog RFC 5424** et **SIEM CEF**.
  - Prise en main à distance P2P enrichie : curseur distant et annotations à l'écran, mini-chat et audio/vidéo P2P, et explorateur/transfert de fichiers sous consentement explicite.
  - **App & Fleet Manager natif signé Ed25519** (déploiement déclaratif et exécution de scripts vérifiés `fail-closed` sur signature Ed25519 et SHA-256), accompagné de l'étude comparative `FleetDM` / `WAPT` (`docs/etude-mdm-fleetdm-wapt.md`).
- **Architecture Core léger + Sidecars signés Ed25519 & Packaging macOS `.dmg` universel** :
  - Crate `mesh-modules` (vérification Ed25519 + SHA-256, enveloppe PQ ML-KEM-768, superviseur scopé) et `mesh-egress` (`SiteGatewayConfig`, socle Egress).
  - `ci-build-macos-dmg.sh` et `release.yml` compilent `mesh` et `mesh-admin-gui` en binaire universel (`x86_64` + `arm64`) avec `Installer.command`, `Desinstaller.command` et `Console Admin.command`.

## 0.13.0 — 2026-12-15

- **Entreprise, MDM & Microsoft Intune** : rôles `Admin` / `Endpoint` cloisonnés par `mesh_id`, prise de contrôle à distance soumise au consentement explicite de l'`Endpoint` (`mesh consent`), `NetworkPolicy` distribuée et chiffrée PQ via Raft, SSO OIDC PKCE (Microsoft Entra ID / Keycloak) et kit silencieux Microsoft Intune (`/S /NETWORK=... /ANCHOR=... /ROLE=endpoint`).

## 0.12.0 — 2026-12-15

- **Tour de Contrôle `mesh-tower`, Licence propriétaire & Site vitrine `vpn.mortier.live` (MVM)** : certificats de licence Ed25519 (`LicenseRef-RustMesh-Proprietary`), réactivation temps réel par **SSE**, mode dégradé `512 Kbit/s` sans coupure brutale, site public bilingue FR/EN avec simulateur tarifaire et conformité préparatoire CRA (UE 2024/2847).

## 0.11.1 — 2026-12-15

- **Audit sécurité complet & Post-Quantique hybride ML-KEM-768 (FIPS 203)** : correction de toutes les vulnérabilités de l'audit, échange hybride PQ WireGuard + Raft AEAD, icône unifiée, installeur Windows natif `.exe` (NSIS) et paquets Linux `nfpm` (`.deb`, `.rpm`, `.pkg.tar.zst`).

## 0.10.6 — 2026-11-28

- **Android : suppression de l'espace vide sous la barre supérieure et connexion automatique après enrôlement (`MainActivity.kt`)** :
  - Correction de la barre d'onglets (`Machines | Trafic & Carte | Fichiers | Ce réseau`) : le curseur souligné utilisait `LayoutParams(-1, dp(2))` (`MATCH_PARENT`) dans une boîte `WRAP_CONTENT`, ce qui étirait le premier onglet sur toute la largeur et faisait passer les suivants sur ~14 lignes en hauteur (`~577 px` d'espace blanc entre la barre de connexion et le corps). Remplacement par la largeur exacte mesurée du texte (`singleLine = true`), un `HorizontalScrollView` compact et des marges resserrées.
  - Connexion VPN automatique dès l'enrôlement réussi (`join()` et `createMesh()` appellent désormais `connect()` immédiatement, sans obliger à cliquer ensuite sur `Connecter`).

## 0.10.5 — 2026-11-28

- **Android : correction du crash au démarrage sous Android 16 / OxygenOS (`MainActivity.kt`)** :
  - L'accès à `window.insetsController` et `window.statusBarColor` dans `MainActivity.onCreate()` était exécuté avant `setContentView(pageRoot)`, provoquant un `NullPointerException` sur `DecorView.getWindowInsetsController()` sur OnePlus 9 (`LE2113`).
  - Déplacement de la configuration `statusBarColor`, `insetsController?.setSystemBarsAppearance` et `decorView` juste après `setContentView(pageRoot)`.
- **CI GitHub Actions, Release & site GitHub Pages (`.github/workflows/`, `docs/site/`)** :
  - Correction de la référence `taiki-e/install-action@v2` (`tool: cargo-ndk`) dans `ci.yml` et `release.yml`, et activation de la publication `workflow_dispatch` sur `release.yml`.

## 0.10.4 — 2026-11-28

- **Android : bandeau supérieur réservé à la barre d'état (`MainActivity.kt`, `FilesActivity.kt`)** :
  - Avec `targetSdk = 35` (mode edge-to-edge imposé par Android 15+), la barre d'état système (batterie, 4G/réseau, heure, poinçon caméra) se superposait au bandeau supérieur et aux boutons `Connecter` / `Déconnecter` et `⚙`.
  - Ajout d'une bande dédiée (`statusBarSpacer`, `statusBarHeight()` minimum `36 dp`, ajustée dynamiquement par `setOnApplyWindowInsetsListener` sur `WindowInsets.Type.statusBars() or WindowInsets.Type.displayCutout()`) et du mode d'icônes sombres `APPEARANCE_LIGHT_STATUS_BARS` en haut de l'écran, ainsi que d'une marge de barre de navigation en bas.
- **Accès 4G → réseau interne (`*.priv.example.internal`, `*.ops.example.internal`, `*.lab.example.internal`, `192.168.100.0/24`) et routage multi-répliques** :
  - `mesh_platform::linux::enable_subnet_router` insère désormais `iptables`/`ip6tables -I FORWARD 1 -i/-o <ifname> -j ACCEPT` (retirés dans `drop_guard`) en complément de `table inet rust_mesh` : sur un hôte où Docker positionne la politique `iptables FORWARD` à `DROP` (comme `gen8` qui héberge `rust-mesh-1`), le trafic relayé par le nœud de sortie ou le routeur de sous-réseau n'est plus jeté par `table ip filter`.
  - `mesh_daemon` attribue `MESH_INIT_ROUTES` (`192.168.100.0/24`) à toutes les répliques de `MESH_RAFT_PEERS` (`rust-mesh-0`, `rust-mesh-1`, `rust-mesh-2`) lors de l'admission Kubernetes par jeton (`K8sPolicy.pod_routes`), et `State::refresh_routes` / `State::on_timer` basculent automatiquement une route de sous-réseau partagée sur les pairs connectés (`p.up`).
  - Sous Android (`AndroidRoutes::set_routes`), l'appel `set_routes(&[])` de `State::shutdown()` lors de `stopMesh()` n'efface plus `peer-routes.txt` ni `LEARNED_ROUTES` juste avant `startMesh()`, supprimant la boucle de reconstruction du `VpnService` toutes les 3 s observée sur `Core-T4` ; ajout de la permission `android.permission.WAKE_LOCK` au manifeste pour le `WifiLock` faible latence.

## 0.10.3 — 2026-11-28

- **Correction de la collision `SO_MARK` (`0x5274` → `0x1274`) avec `KUBE-MARK-MASQ` (`0x4000`) dans Kubernetes** :
  - Sous Linux (`mesh_platform::linux::FWMARK`), la marque `0x5274` avait le bit 14 (`0x4000`) à 1, qui correspond dans `kube-proxy` à `KUBE-MARK-MASQ` (`KUBE-POSTROUTING : MASQUERADE --random-fully`). Sur les pods `rust-mesh-0/1/2` en `hostNetwork: true`, chaque paquet UDP émis depuis `[::]:51820` voyait son port source 51820 réécrit aléatoirement par `KUBE-POSTROUTING`, empêchant le perçage des pare-feu IPv6 stateful (RB5009 et 4G Orange).
  - Passage de `FWMARK` à `0x1274` (bits 14..31 à 0, remplacement automatique de toute ancienne règle `ip rule` de priorité `5274`) : les paquets UDP IPv4 et IPv6 conservent leur port source `51820` sans masquerade parasite, et la bascule du relais WSS vers l'IPv6 direct (`[2000::/3]:51820`) en 4G s'effectue automatiquement en moins de 10 s (RTT ~32 ms).
- **Perçage IPv6 global continu tant qu'un pair est sur le relais et activation DNS partagé sous Android** :
  - `State::handle_hello` et `State::on_hello_tick` sondent systématiquement les candidats IPv6 globaux (`is_global_ip`) d'un pair tant qu'il est sur le relais (`on_relay`), évitant tout déphasage entre les fenêtres `ProbeSchedule` des deux extrémités.
  - Sous Android (`MeshVpnService.kt`), le résolveur DNS du moteur (`10.73.255.254`) est activé dès que `dnsEnabled` **ou** `dnsSharedEnabled` (`*.priv.example.internal`) est coché.
- **Mises à jour de dépendances Renovate** :
  - `chacha20poly1305` `0.10` → `0.11`, `sha2` `0.10` → `0.11`, `qrcode` `0.14` → `0.15`, `tokio-tungstenite` `0.29` → `0.30`, `clap` `4.6.10`, utilisation directe de `frost_ed25519::rand_core::OsRng` (retrait de la dépendance directe `rand_core 0.6` dans `mesh-crypto`), épinglage SHA-256 des images Docker de base (`pin-dependencies`) et ajout de `renovate.json`.

## 0.10.2 — 2026-11-28

- **Refonte complète de l'application Android selon l'ergonomie Tailscale (`MainActivity.kt`)** :
  - Palette claire explicite Tailscale (`#F9F9F8` fond, `#FFFFFF` cartes/table, `#1F1E1D` texte, `#6F6D6A` secondaire, `#3B5CCC` bleu primaire, `#15B077` en ligne, `#C6C4C2` hors ligne) indépendante du thème sombre système.
  - Barre supérieure avec logo Tailscale à 9 points, nom du tailnet (`homelab`), pastille d'état (`Connecté` / `Déconnecté`), bouton de bascule VPN et bouton `⚙` (Paramètres).
  - Barre d'onglets (`Machines` par défaut | `Trafic & Carte` | `Fichiers` | `Ce réseau`) plaçant immédiatement la liste des machines en haut de l'écran.
  - En-tête `Machines` avec bouton bleu `Add device ▾` (regroupant `Inviter un appareil`, `Scanner un QR code`, `Rejoindre par lien/code`, `Rejoindre par Bluetooth`, `Créer un réseau`), bandeau compact `Cet appareil` + sélecteur rapide `Exit Node ▾`, barre de recherche + bouton `▽ Filters ▾`, compteur `X machines` et table structurée `MACHINE / ADDRESSES ⓘ / VERSION / •••` avec pastilles `tag:<nom>` et badges Tailscale (`Expiry disabled`, `Subnets`, `Exit Node`, `SSH`, `Files`, `DNS`).
- **Filtrage strict des adresses overlay hors des candidats underlay (`State::filter_underlay_eps`, `State::is_underlay_endpoint`)** :
  - `State::new`, `State::set_local_endpoints`, `State::note_observed` et `State::handle_hello` (`local_endpoints` et `hints`) écartent désormais toute adresse IPv4 appartenant à `mesh.address_space` (`10.73.0.0/16`) ou IPv6 appartenant au préfixe ULA du mesh (`self.ip6`), empêchant qu'une adresse de tunnel `tun0`/`mesh0` soit sondée comme endpoint UDP sous-jacent.

## 0.10.1 — 2026-11-27

- **Perçage direct IPv6 en 4G (bascule relais WSS → IPv6 direct)** (`Contrats v22 / v37`) :
  - `mesh_dataplane::local_endpoints` protège désormais les sockets UDP éphémères de découverte (`probe4` et `probe6`) par `protect_fd(s.as_raw_fd())` avant `connect()` : sous Android (`VpnService`) et sous Linux avec nœud de sortie actif, la découverte de l'adresse locale physique (4G/Wi-Fi/Ethernet, notamment la GUA IPv6 de l'opérateur mobile) ne passe plus dans `tun0`/`mesh0`.
  - Dans `State::handle_hello`, la réception d'un `Hello` par le relais pendant une fenêtre de sondage (`via_relay && peer.probe.window(now)`) envoie immédiatement un `Hello` UDP vers les `local_endpoints` annoncés par le pair (perçage simultané des pare-feu IPv6 stateful RB5009 et 4G en quelques dizaines de millisecondes), et l'initiation WireGuard de bascule directe force `format_handshake_initiation(..., true)`.
  - Le `StatefulSet/rust-mesh` k3s tourne en `hostNetwork: true` (`dnsPolicy: ClusterFirstWithHostNet`, 1 pod par nœud grâce à `podAntiAffinity`) : chaque réplique `rust-mesh-0/1/2` découvre et annonce directement l'adresse IPv6 GUA SLAAC dynamique Orange (`[2000::/3]:51820`) de son nœud dans `Hello.local_endpoints`, sans être masquée par l'overlay ULA Flannel (`fd00:100:60:4200::/56`) ni par `ip6tables MASQUERADE --random-fully`. La `NetworkPolicy` `rust-mesh-admission` (port 8083) autorise les IP VTEP `flannel.1` (`10.42.x.0/32`) et LAN des nœuds k3s.
- **Accès aux ressources internes du homelab (`192.168.100.0/24`, `*.priv.example.internal`) depuis Android en 4G** :
  - `mesh-android` implémente désormais un `RouteSink` dédié (`AndroidRoutes`) qui mémorise et persiste (`peer-routes.txt`) les routes de sous-réseaux annoncées par les pairs (`192.168.100.0/24` porté par `rust-mesh-0`) ; `op_config` les ajoute à `routes` (`VpnService.Builder.addRoute`) même sans nœud de sortie, et les inclut dans `keep` de `exit_json_with_v6` pour que `allow_lan = true` ne les exclue jamais du tunnel.
  - `MeshVpnService` surveille les routes de sous-réseaux apprises des pairs toutes les 3 s et reconstruit automatiquement le tunnel `tun0` dès qu'une nouvelle route de pair apparaît.
- **Refonte UI/UX façon Tailscale Admin Console (Web & Android)** :
  - Console web locale (`console_page()`, `/api/console/overview`, `POST /api/console/nodes/{node}/tag`) : barre supérieure avec identité du mesh et onglets (`Machines`, `Topologie & DNS`, `Fédérations`), bouton primaire `Ajouter un appareil ▾`, barre de recherche instantanée + menu `Filtres`, compteur `X machines`, table `MACHINE / ADDRESSES / VERSION & CHEMIN / •••` avec pastilles d'état, badges colorés (`Expiry disabled`, `Subnets`, `Exit Node`, `Authority`, `DNS`, `SSH`, `Files`, `tag:<nom>`), menu déroulant de copie d'adresses (`IPv4`, `IPv6 ULA`, `MagicDNS`, `Endpoint`, `Subnets`) et menu `•••` par machine (gestion des rôles, ajout/retrait d'étiquettes `tag:*` et révocation).
  - Application Android (`MainActivity.kt`, `TrafficMonitor.kt`) : barre de recherche, compteur `X machines`, cartes d'appareils style Tailscale avec point d'état, menu de copie d'adresses (`IPv4 / IPv6 / Endpoint / Subnets`) et badges colorés (`Subnets`, `Exit Node`, `Authority`, `DNS`, `SSH`, `Files`, `tag:*`).

## 0.10.0 — 2026-11-27

- **FROST 2 sur 3 branché à l'autorité et récupération par parts de secours** (`L1`, Contrats v37) : signature à seuil *avant* proposition Raft (`AuthCmd::PreSigned`, `mesh_node::frost`) pour que toutes les répliques appliquent admissions, révocations, renouvellements et contextes signés de façon déterministe sans jamais détenir `authority/authority.key` complète (la part locale `authority/frost-share.toml` en `0600` est exclue des instantanés Raft, seul `authority/frost-public.toml` est répliqué). Commandes `mesh frost dkg`, `mesh frost backup-share` (partage réparable RTS sans reconstitution de clé), `mesh frost status` et `mesh recover --with-shares <part1.toml> <part2.toml>` (reconstruction complète de l'IPAM, de la CRL et d'un nouveau `context.toml` signé de version supérieure depuis le contexte porté par un appareil membre après perte totale du quorum en mémoire, sans réenrôler les appareils).
- **Étiquettes (`tag:<nom>`) par appareil** (`N10`, Contrats v37) : `mesh tag <nœud> <tag> [--remove]` (`mesh_core::normalize_tag`, stockées dans `roles` sous la forme `tag:<nom>`, héritées au remplacement d'un pod Kubernetes relancé) ; acceptées dans les listes d'accès des services protégés (`ssh_allow`, `screen_allow`), du partage de fichiers (`files_allow`, pairs locaux) et des exports de fédération.
- **Data plane Linux multi-cœurs, reprise de téléchargement et état de migration** (`P1.3`, `L2 F1`, `L3 F7`, Contrats v37) : chiffrement parallèle par pair (`CryptoPool`, `RUST_MESH_WORKERS`, chemin mono-pair zéro-copie préservé) dans le chemin rapide Linux ; reprise automatique des téléchargements `mesh files get` sur `<dest>.part` via `Range: bytes=<offset>-` (HTTP 206) ; affichage de `[migration : vers <mesh> (<état>)]` dans `mesh meshes`.
- **Android : faible latence en veille, device flow OIDC, interrupteur IPv6 et diagnostic NAT** (`N7`, `L4 S2`, Contrats v37) : `WifiLock` `WIFI_MODE_FULL_LOW_LATENCY` tant que le VPN tourne (interrupteur dans les Paramètres), fenêtre « Connexion Keycloak requise » lors d'un enrôlement `login_required` (`nativeJoinPrompt` / `nativeJoinCancel`), interrupteur « IPv6 dans le mesh » (`nativeSetIpv6`) et affichage du type de NAT et des endpoints publics sur l'écran principal.
- **IPv6 vers Internet par le nœud de sortie (NAT66), fédération IPv6 et client de sortie Windows/macOS** (`L9 suite`, Contrats v36) : une sortie dont l'IPv6 est actif annonce désormais `ExitOffer.v6 = true` par défaut (`exit_v6` de `node.toml`, `MESH_EXIT_IPV6=on|off`, `mesh exit offer on [--v6|--no-v6]`) et active le routage IPv6 du noyau (`net.ipv6.conf.all.forwarding = 1`, NAT66 assuré par la table nftables `inet rust_mesh`). Le moteur route `::/0` vers la sortie IPv6 élue ou répartit les flux IPv6 par 5-uplet (`lookup6_flow`, chemin rapide Linux compris), tout en gardant prioritaires les `/128` des pairs et en refusant d'envoyer vers Internet toute adresse ULA des meshes locaux ou fédérés (`v6_local`) ou non globale ; au retour, les sources IPv6 publiques (`is_public_v6`) de la sortie active sont acceptées sans permettre l'usurpation d'une adresse ULA du mesh. Sous Linux, la table `5274` bascule entre `ip -6 route replace default dev <if>` (sortie IPv6) et `unreachable default` (sortie IPv4 seule, aucune fuite) ; sous Android 13+, `excludeV6` exclut les plages locales en scindant `fc00::/7` autour du `/48` ULA du mesh ; sous Windows et macOS, un client peut désormais choisir une sortie (`0.0.0.0/1` + `128.0.0.0/1` et `::/1` + `8000::/1`). En fédération, une sortie partagée relaie aussi l'IPv6 public et les sous-réseaux ULA `/64` des meshes voisins acceptés sont installés dans le système (`RouteSink::set_routes6`). CLI `mesh ipv6 on|off|status`, affichage IPv6 des sorties dans `mesh status`, `mesh exit list|status`, la page de statut, la console et Android.

## 0.9.2 — 2026-11-26

- **Routes d'un pod relancé** : une nouvelle identité de pod (mise à jour du StatefulSet, admission Kubernetes) reprend les routes de sous-réseau de la précédente, comme ses rôles ; le pod `MESH_INIT_NODE` reçoit en outre d'office `MESH_INIT_ROUTES`. Avant, le fondateur perdait `192.168.100.0/24` au premier redémarrage : plus d'accès au réseau local ni de DNS partagé (`priv.example.internal`) depuis les appareils.
- Compilation Android sans avertissement : code du chemin rapide Linux marqué comme tel (mort sous Android), `allNetworks` déprécié annoté, champ `rust-version` inutilisé retiré du workspace.
## 0.9.1 — 2026-11-26

- Android : « Scanner un QR code » installe d'abord le module de scanner de Google Play Services s'il manque (ModuleInstall), puis lance le scan ; en cas d'échec, une fenêtre donne la cause et les autres moyens (appareil photo ou Google Lens, Bluetooth, lien collé) au lieu d'un simple message.

## 0.9.0 — 2026-11-26

- **Relais entre meshes** (Contrats v35 E) : un accord peut annoncer l'URL du relais WSS d'un mesh (`MeshRef.relay_url`, signée avec l'accord ; `MESH_FEDERATION_RELAY_URL` ou `federation_relay_url` de `node.toml`) ; deux nœuds de meshes différents sans chemin direct (NAT symétrique des deux côtés, UDP bloqué) se joignent par ce relais, en repli seulement (8 s sans pair du voisin connecté). Le relais reste aveugle et n'admet un pair étranger que sur preuve : certificat vérifié avec la clé d'autorité de l'accord, accord actif signé des deux côtés et identique à celui du relais, non révoqué, nœud exporté, liste de révocation du mesh voisin connue (sinon refus) ; il n'atteint que les nœuds locaux exportés. Révocation ou expiration de l'accord, nœud révoqué ou retiré de l'export : trames refusées aussitôt, session fermée dans la seconde. `ClientHello` étendu d'un accord facultatif (un relais antérieur refuse proprement, un client antérieur n'est pas affecté) ; accords v32 à v34 sans URL : comportement inchangé. Testé entre deux moteurs simulés et par WebSocket ; pas d'essai réel entre deux meshes.
- **Migration d'un mesh vers un mesh fédéré** (F7, Contrats v35) : le mesh d'accueil crée une campagne (un code multi-usage borné à 500 appareils et 30 jours, un usage par appareil) ; l'administrateur du mesh d'origine colle le lien dans sa console et lance la migration : ordre `Migration` signé dans le contexte du mesh, revérifié par chaque nœud (accord actif, empreinte d'autorité du lien, échéance, `allow_migration`), adhésion au mesh cible en multi-mesh puis départ de l'ancien (`leave_after_join`) seulement après connexion ; état `pending/joined/failed/left` signé par chaque nœud et affiché dans l'onglet Fédérations.
- **Flux par accord et mode Keycloak** (F5 et F6, Contrats v34) : chaque nœud compte octets et paquets par pair étranger et par accord (`federations[].traffic`, `peers[].rx_packets/tx_packets`, pairs vus direct/relais, sorties partagées utilisées), affichés par `mesh federation ls` (ligne « flux ») et par la carte « Flux par accord » de l'onglet Fédérations (compteurs de la réplique d'autorité qui sert la console, depuis son démarrage, sans stockage). Mode Keycloak optionnel par mesh : avec Keycloak configuré (`mesh oidc set`) ET `MESH_FEDERATION_REQUIRE_LOGIN=true` (défaut false), créer une offre et accepter une offre exigent la connexion OIDC (device flow) d'un membre du groupe `MESH_OIDC_ADMIN_GROUP` (défaut `MESH_PORTAL_ADMIN_GROUP`) ; son identité est inscrite dans `signed_by_a` / `signed_by_b`, couverts par la signature, et affichée par l'autre autorité (le refus F2 d'un `signed_by` est levé). Invitations « connexion requise » (`require_login` à la création d'un code dans la console) : l'enrôlement exige l'ID token (401 `login_required`, device flow du client) et inscrit `owner_sub` dans le certificat. Panne de Keycloak : seules ces étapes échouent, avec un message clair ; sans réglage, comportement inchangé. Correctif : l'onglet Fédérations ne plantait plus l'affichage des pairs étrangers (variable `fb` masquée).
- **Confiance croisée et sorties partagées** (F3 et F4, Contrats v33) : un appareil accepte les nœuds exportés d'un mesh voisin sous un accord actif (certificat vérifié avec la clé d'autorité de l'accord, liste de révocation du voisin obligatoire et relayée par `Revocations`, adresse dans la plage du voisin, nœud exporté par nom ou rôle) ; filtrage des deux côtés (un pair étranger n'atteint que les nœuds, sous-réseaux et sorties que l'accord exporte, anti-usurpation IPv4 et IPv6, ServiceGuard par `nom@mesh` seulement, jamais « même propriétaire »), Hello réduit vers le voisin, points d'entrée signés dans l'accord (`MeshRef.seeds`, `federation_seeds`, `MESH_FEDERATION_SEEDS`), plage du voisin routée par la TUN, révocation ou expiration de l'accord qui coupent aussitôt, liste de révocation initiale créée par l'autorité. Les sorties du voisin (`exits` exporté) sont listées `nom@mesh` et se choisissent par `mesh exit use nom@mesh` ; la règle de masquerade d'une sortie vise l'interface du mesh. Statut : `peers[].mesh`, `exit_nodes[].mesh`, carte « Pairs étrangers vus » de la console. Direct seulement (le relais entre meshes vient avec la v35 E).
- **Accord de fédération** (F2, Contrats v32) : `FederationAgreement` (deux meshes, ce que chacun exporte, validité) signé par les autorités des deux côtés (Ed25519, encodage CBOR canonique), refusé si les plages IPv4 ou ULA se chevauchent, s'il est expiré ou si une signature manque ou est fausse ; révocation signée par l'un ou l'autre côté. Création sans Keycloak depuis les consoles locales : A crée une offre (exports, durée) avec un code à usage unique de 15 minutes et un lien portant l'empreinte de son autorité, B colle le lien dans sa console, choisit ses exports et signe, A vérifie, contresigne et stocke (état répliqué par Raft, commandes `FedAdd`/`FedRevoke`). Accords et révocations sont diffusés aux nœuds dans le contexte signé (`federation`, champ optionnel) et exposés dans le statut (`federations`, page de statut, `mesh federation ls`). Onglet « Fédérations » de la console (offre, lien reçu, accords, révocation). Pas encore de confiance croisée dans le plan de données (F3) : stockage, diffusion et affichage seulement.
- **Multi-mesh sur l'appareil** (fédération F1, Contrats v31) : l'état passe à un répertoire par mesh (`meshes/<uuid>/`, migration transparente et idempotente de l'état mono-mesh, copie : un démon ancien relit sa racine), un moteur et une interface TUN par mesh (`mesh0`, `mesh1`…) dans le même démon, refus clair d'un mesh dont la plage IPv4 ou le préfixe ULA chevauche un mesh déjà rejoint, une seule sortie Internet par appareil, DNS par mesh avec son suffixe. CLI : `mesh join` ajoute un mesh (`--replace` remplace l'unique), `mesh meshes`, `mesh leave <nom|uuid>`, `--mesh <nom|uuid>` global, `mesh status` affiche tous les meshes ; erreur claire si plusieurs meshes et commande ambiguë. Démons serveur (Raft, Kubernetes, portail, relais) inchangés, mono-mesh. Android reste mono-mesh.
- **Capacité écran** (F4, Contrats v30) : un nœud annonce `screen` (protocole `vnc` ou `rdp` et port du serveur de bureau à distance du système) avec `mesh share screen on|off [--proto] [--port] [--allow]` (`[capabilities] screen`, défaut non) ; rust-mesh n'embarque aucun protocole d'écran, il annonce, protège et ouvre le serveur existant. Le filtrage SSH du plan de données devient générique (services protégés : `ServiceGuard`, un bit par pair et par service, même propriétaire par défaut, `*_allow`), sans changement pour SSH ni pour le Hello v29. `mesh screen <nœud>` lance le premier client trouvé (vncviewer, remmina, xdg-open, xfreerdp), sinon affiche l'URL ; Android : bouton « Ouvrir l'écran » (Intent `vnc://` / `rdp://`), Android n'offre pas son écran (MediaProjection hors périmètre). Affiché dans `mesh status`, la page de statut, la console et Android. Recommandation : serveur à l'écoute sur l'IP mesh seulement ou pare-feu, le chiffrement est celui de WireGuard.
- **Capacité SSH** (F3, Contrats v29) : un nœud annonce `ssh` (port et clé d'hôte PUBLIQUE lue dans `/etc/ssh/ssh_host_ed25519_key.pub`) avec `mesh share ssh on|off [--port] [--allow]` (`[capabilities] ssh`, défaut non) ; il s'appuie sur le `sshd` du système et le moteur abandonne les paquets TCP vers ce port venant d'un pair non autorisé (même propriétaire, ou `ssh_allow`), IPv4 et IPv6. `mesh ssh known-hosts` et `mesh ssh [utilisateur@]<nœud> [-- args]` (clés d'hôte du mesh, vérification stricte, pas de gestion de clés utilisateur). Android : « ssh » et bouton « Copier la commande ssh » sur les pairs. Un nœud 0.8.0 ignore les nouveaux champs du Hello.
- **Capacités par nœud** (F0, Contrats v28) : le Hello annonce `capabilities` (`files`), affichées dans `mesh status`, la page de statut et la console ; réglage `[capabilities]` de `node.toml` et `mesh share on|off [--dir] [--allow] [--write]`. Défaut : aucune capacité offerte. Un nœud 0.8.0 ignore le champ.
- **Transfert de fichiers entre appareils** (F1, Contrats v28) : serveur HTTP sur le port 8090 des seules adresses mesh (IPv4 et IPv6), accès au même propriétaire par défaut (`files_allow` pour élargir, 403 sinon), liste, téléchargement avec `Range`, dépôt atomique limité à 2 Gio, suppression si `files_write` ; chemins normalisés strictement, liens symboliques sortants refusés, débit et requêtes bornés par appelant. CLI `mesh files ls|get|put|rm <nœud>[:/chemin]` ; Android : écran « Fichiers » (téléchargement dans Téléchargements, envoi par le sélecteur) et case « Partager un dossier » dans les Paramètres.
- **Créer un réseau depuis Android** (L6, Contrats v27) : bouton « Créer un réseau » (nom, appareil, plage /16 tirée au hasard dans `10.64.0.0/10`, jamais `10.73.0.0/16`) ; le téléphone devient l'autorité à un seul votant (fichiers, sans Raft) avec les rôles `member, authority, invite`. « Inviter un appareil » crée le code localement et sert l'enrôlement sur l'IP Wi-Fi, sans URL publique ni relais : lien `http://<ip>:<port>/j/<code>#ak=…&lan=…` (QR, partage, Bluetooth v19). Écran « Ce réseau » (autorité seulement) : membres, rôles par défaut des invités (`member` ou `member,invite`, `default_roles` de `node.toml`), accorder `invite` / `exit`, révoquer. Avertissement : la clé d'autorité n'existe que sur ce téléphone (parts de secours FROST plus tard). `mesh_node::create`, `mesh_node::local_join_link`, `mesh_web::serve_public`.
- Une adhésion par un lien dont la base est `http://<IPv4>:<port>` ne définit plus de `relay_url` (ce n'est pas un relais WSS) et ajoute l'adresse locale de l'autorité aux seeds, même sans `lan=`.

## 0.8.0 — 2026-11-26

- **Sorties Internet multiples** (Contrats v26) : choix par NOM (survit au redémarrage d'un pod), ensemble de sorties, modes `fixe`, `auto` (la plus rapide, hystérésis 20 % / 10 ms / 30 s) et `repartition` (par flux) ; `mesh exit use a,b|auto|all`, `mesh exit mode`, `mesh exit status` ; Android : Automatique / Répartition / sortie précise ; statut `exit_mode`, `exit_set`, `exit_elected`.

- **Purge des identités révoquées** (Contrats v26) : une identité révoquée depuis plus de `MESH_PRUNE_REVOKED_DAYS` jours (défaut 7) est retirée de l'IPAM par une commande Raft ; l'IP d'une identité active n'est jamais libérée.

- **Relais entre répliques** (Contrats v26) : un appareil accroché au relais WSS d'une réplique d'autorité est de nouveau joignable depuis les autres répliques (handshake, sortie Internet, route du homelab depuis la 4G) : le porteur qui détient le client passe avant le relais WSS distant.

## 0.7.1 — 2026-11-25

- **Correctif : une réplique d'autorité redémarrant son moteur fondait un second cluster Raft** (incident du 2026-11-25, mise à jour 0.7.0) : après avoir reçu la clé d'autorité par Raft, `rust-mesh-0` redémarre son moteur ; son magasin Raft en mémoire étant vide et la clé présente, il créait un cluster à un votant, perturbait le leader et n'était plus votant (sonde « pas encore votant », pod retiré des services). Une réplique ne fonde plus jamais un cluster après un premier démarrage Raft dans le même processus (`joined_quorum`, code inclus dans le commit ac79208b). Relais WSS provisoirement servi par `rust-mesh-0` seul dans homelab-k8s (sortie et homelab joignables depuis la 4G), même si la sonde échoue.

- **DNS partagés annoncés par les nœuds** (L8, contrats v25, 0.7.1) : un appareil hors du réseau (téléphone en 4G) résout `*.priv.example.internal`. Un nœud ayant le rôle `dns` (nouveau, accordé comme `exit` : `mesh grant <nœud> dns`, console, hérité par les pods) annonce dans son Hello des routes DNS `{ domaine, serveurs }` (`dns_share` de `node.toml`, `MESH_DNS_SHARE="priv.example.internal=192.168.100.200"`, `mesh dns share add|rm|list`) ; une annonce n'est retenue que si le certificat a le rôle et si chaque serveur est l'IP mesh du nœud ou dans une route qu'il annonce. Les autres appareils (`dns_use_shared`, `mesh dns shared on|off`, interrupteur Android « Utiliser les DNS partagés du mesh ») relaient ces noms vers le serveur annoncé à travers le tunnel (plus long suffixe, pair connecté, plus petit RTT, 3 s, serveur suivant), avant le relais générique. `resolvectl` (`~domaine`), règles NRPT et `/etc/resolver/<domaine>` sont mis à jour quand les domaines changent ; `mesh dns status`, `/api/status`, page de statut et table « DNS partagés » de la console les listent. Manifeste : `MESH_DNS_SHARE` sur les pods (annoncé par `rust-mesh-0`, qui porte la route `192.168.100.0/24`). Compatible 0.7.0 (champ `serde(default)`).

- **URL de relais suivie depuis l'autorité** (contrats v24) : un appareil enrôlé par l'ancien nom `mesh.mortier.live` reprend l'URL de relais annoncée par l'autorité (`<uuid>.mortier.live`) et redémarre son client relais à chaud. Préalable au retrait des alias `mesh.*` demandé par le propriétaire. Manifeste de référence : `MESH_PUBLIC_URL` / `MESH_PRIVATE_URL` sur les noms `<uuid>`.

- **Chemins directs : underlay IPv6 et diagnostic NAT** (contrats v22, 0.7.1) : le socket UDP du moteur est double pile (`[::]`, `IPV6_V6ONLY=0`, repli IPv4 seul ; Android : même socket, toujours protégé par `VpnService.protect`) ; les adresses IPv6 **globales** de l'underlay (ni lien local, ni ULA, ni adresses du mesh) sont publiées comme candidats dans le Hello et essayées en parallèle de l'IPv4 ; un Hello authentifié reçu en IPv6 fait passer le pair en IPv6 (IPv6 direct > IPv4 direct > relais, le LAN restant premier). Le NAT IPv4 est classé d'après l'adresse vue par chaque pair (`aucun`, `indépendant`, `dépendant`, `inconnu`), annoncé dans le Hello (`nat`, optionnel) et exposé dans le statut (`nat_type`, `public_endpoints`), `mesh status`, la page de statut et la console. Perçage : sondage du direct avec recul exponentiel borné (2 s à 60 s) tant qu'un pair reste sur le relais, prédiction de port bornée (64 ports) seulement quand nous sommes indépendants et le pair dépendant, changement de réseau détecté en 5 s (endpoints observés et NAT réinitialisés, sondages relancés). Compatible 0.7.0 : champs `serde(default)`.

## 0.7.0 — 2026-11-25

- **IPv6 dans le mesh** (L9, contrats v21) : chaque nœud a aussi une adresse IPv6, déduite sans rien changer au certificat : préfixe ULA /48 dérivé du `mesh_id` (`fd` + 40 bits de SHA-256, RFC 4193) et IPv4 du nœud sur les 32 bits de poids faible (`fdXX:XXXX:XXXX::a49:5` pour `10.73.0.5`). `ping -6 <ip6>` et `ping <nom>.homelab.mesh` (AAAA) marchent entre nœuds sur Linux, Windows, macOS et Android. Le moteur route les paquets IPv6 dans les deux sens (chemin rapide Linux compris) et rejette toute source IPv6 autre que l'adresse déduite du pair. Adresse `/64` posée sur l'interface (`ip -6 addr`, `netsh interface ipv6`, `ifconfig inet6`, `addAddress` + `addRoute` /48 sur Android) ; IPv6 désactivé sur la machine : avertissement et IPv4 seul. Le DNS répond aux AAAA et accepte les requêtes en IPv6 sur `<préfixe>::53`. `ipv6 = true|false` dans `node.toml`, `mesh_ip6` dans le statut, `mesh status` et l'écran principal Android. Les nœuds 0.6.x restent compatibles (IPv4 seul). Hors périmètre : IPv6 vers Internet par le nœud de sortie (NAT66).

- **DNS du mesh** (L8, contrats v20) : `ping latitude7330.homelab.mesh` (`<nom-du-nœud>.<nom-du-mesh>.mesh`) résout l'IP mesh du nœud depuis n'importe quel appareil. Le résolveur est dans le moteur (une IP réservée, la dernière adresse hôte de l'espace du mesh, `10.73.255.254` : les paquets UDP port 53 lus sur la TUN sont interceptés et la réponse réécrite dans la TUN, sans socket), donc le même code sert Linux, Windows, macOS et Android. Noms normalisés (`[a-z0-9-]`), A seulement (AAAA : réponse vide), NXDOMAIN sous le suffixe, TTL 30 s, révoqués exclus, doublon : le certificat le plus récent. Intégration : systemd-resolved (domaine de routage, coexiste avec la DNS d'une sortie), règle NRPT (Windows), `/etc/resolver/<suffixe>` (macOS), `addDnsServer` + `addSearchDomain` (Android, qui relaie le reste vers le DNS du réseau). Activable : `MESH_DNS=on|off` et `MESH_DNS_SUFFIX` sur l'autorité (contexte du mesh signé), `dns` / `dns_suffix` dans `node.toml`, `mesh dns on|off|status`, interrupteur « DNS du mesh » dans les Paramètres Android ; `dns_enabled`, `dns_suffix`, `dns_ip` dans le statut. L'adresse du résolveur n'est plus jamais attribuée à un nœud.

- **Licence GPL v3** (`GPL-3.0-or-later`, fichier `LICENSE`) en vue de la publication sur GitHub ; remplace `MIT OR Apache-2.0` déclaré dans le Cargo.toml.

- **Correctif : « Inviter un appareil » échouait sur Android (« autorité injoignable »)** quand le premier pod d'autorité trouvé avait un lien mort (ordre quelconque de la table des pairs, fréquent juste après une mise à jour des pods) : le statut désigne maintenant une réplique d'autorité connectée, puis la plus petite IP.

- **Appairage Bluetooth LE sur Android** (L7, contrats v19) : sur l'écran « Inviter un appareil », « Partager par Bluetooth » annonce le lien d'invitation ; sur le nouvel appareil, « Rejoindre par Bluetooth » le trouve et ouvre la fenêtre « Rejoindre le mesh » préremplie. Un code de vérification à 4 chiffres s'affiche des deux côtés. Annonce sans nom d'appareil, arrêtée à la première lecture ou au bout de 2 min.

## 0.6.3 — 2026-11-25

- **Correctif : un lien d'invitation ouvert dans le navigateur Android n'ouvrait pas l'application** : l'App Link `*.mortier.live` ne peut pas être vérifié (Android vérifie le domaine parent `mortier.live` pour un joker, et il ne répond pas), le lien restait dans le navigateur et le bouton « Ouvrir dans l'app » pointait sur la même page. Sur Android, le bouton passe maintenant par une URL `intent://join?url=…` (schéma `rustmesh`, fragment `#ak=` encodé), avec repli vers la page des releases si l'app n'est pas installée. Testé sur la tablette : la fenêtre « Rejoindre le mesh » s'ouvre avec le lien complet.
- **Enrôlement : réessai idempotent** (N6, contrats v18) : si la réponse du portail se perd (4G, délai dépassé, entrée suivante du lien), le même appareil peut réessayer avec le même code : il est réadmis à la même adresse sans consommer un second usage. Un autre appareil reste refusé. Une demande d'adhésion invalide est maintenant refusée avant de toucher au code. Tests : magasin de codes (réessai, autre appareil, délai de grâce, remboursement, révocation) et portail.
- Console : page élargie (1280 px) et boutons du tableau des nœuds plus compacts, le tableau ne déborde plus.

## 0.6.2 — 2026-11-25

- **Correctif : un pod d'autorité relancé perdait ses rôles accordés** (`exit`, `invite`) : à chaque mise à jour du StatefulSet, le pod repart sans état avec une nouvelle identité ; l'admission par jeton lui donnait `member, authority` seulement, et `rust-mesh-0` cessait d'offrir la sortie Internet. La nouvelle identité reprend maintenant les rôles `exit` et `invite` de la dernière identité du même nom de pod. Test : pod relancé qui garde `exit`, l'autre pod non touché.

## 0.6.1 — 2026-11-25

- **Correctif : un renouvellement de certificat produisait 4 certificats.** La demande partait vers toutes les adresses connues de toutes les répliques d'autorité, et chaque réplique qui répondait émettait un certificat (4 entrées Raft par démarrage d'un VPN Android). Une seule adresse est visée par essai, à tour de rôle ; le recul exponentiel (5 s, doublé) assure les essais suivants. Test : une seule demande par essai.
- **Android : le VPN se relance seul après un redémarrage de l'appareil ou une mise à jour de l'application** s'il était actif (préférence `want_up`, remise à faux par « Déconnecter » ou quand un autre VPN prend la main), et si l'autorisation VPN est déjà accordée. Testé sur la tablette : réinstallation, VPN relancé par `MY_PACKAGE_REPLACED`, pairs joignables.

## 0.6.0 — 2026-11-25

- **Console d'administration réservée au réseau local** (Contrats v17) : `https://mesh.priv.example.internal/` (nom interne seulement, jamais par le tunnel). Carte du mesh (topologie diffusée, chemins LAN / Internet / relais), liste des nœuds (en ligne, rôles, chemin, RTT), sorties Internet, invitations (QR et lien, durée, nombre d'utilisations, droit d'inviter), rôles `invite` et `exit` à accorder ou retirer, révocation d'un appareil. Servie par chaque réplique d'autorité sur l'IP du pod (`MESH_CONSOLE_ADDR`, port 8084, jamais l'IP mesh) ; refus des requêtes venues du tunnel (`Cf-Connecting-Ip`) ou d'une source du mesh ; en-tête anti-CSRF sur les écritures. Sonde Gatus.
- Tests : vue d'ensemble, invitation avec QR, rôles (refus d'`authority`), révocation (refus d'une réplique d'autorité), refus du tunnel, d'une écriture sans en-tête et d'une source du mesh.

## 0.5.6 — 2026-11-25

- **Rôles par défaut du réseau** (Contrats v16) : `MESH_DEFAULT_ROLES` sur les répliques d'autorité (manifeste GitOps, donc propre à chaque mesh). Seuls `member` et `invite` sont permis ; `exit` et `authority` restent accordés un par un. Mesh `homelab` : `member,invite`, tout appareil enrôlé par code peut inviter à son tour (règle du propriétaire). Étiquettes par appareil : plus tard.
- Test du relais WSS : borne du rejet immédiat portée de 100 ms à 1 s (échouait sous charge ; reste bien sous `HELLO_TIMEOUT` de 2 s).

## 0.5.5 — 2026-11-25

Client Android seulement (pas de changement côté k3s, qui reste en 0.5.4).

- **Correctif : un appareil Android ne recevait jamais un rôle accordé après son enrôlement** (`mesh grant <nœud> invite|exit`) : son certificat n'a pas d'échéance donc ne se renouvelle jamais seul, et Android n'a pas de `mesh renew`. Le moteur Android demande maintenant un renouvellement à chaque démarrage du VPN ; le certificat renouvelé est enregistré. Effet : après `mesh grant Core-T4 invite`, le bouton « Inviter un appareil » apparaît à la reconnexion (testé sur la tablette : invitation à usage unique créée, QR et lien).
- Manifeste k8s : `rollingUpdate.maxUnavailable` retiré (effacé par l'API sans la feature gate `MaxUnavailableStatefulSet` : ArgoCD restait « OutOfSync ») ; le comportement est inchangé (un pod à la fois).

## 0.5.4 — 2026-11-25

- **Correctif : `mesh invite` refusé dans les pods d'autorité (403 « nœud révoqué »).** Un pod remplacé (relance k8s, Contrats v10/v14) garde son IP mesh et son ancienne identité est révoquée ; l'API d'invitation identifiait l'appelant par la première identité trouvée pour cette IP, souvent la révoquée. Elle retient maintenant l'identité non révoquée de cette IP (la plus récente) et ne répond « révoqué » que si toutes le sont. Constaté en réenrôlant le OnePlus : les 3 pods refusaient d'inviter.
- Test : IP reprise par une nouvelle identité après révocation de l'ancienne. `cargo clippy --workspace --all-targets -- -D warnings` propre ; `cargo test --workspace` OK.

## 0.5.3 — 2026-11-25

Incident réel (mise à jour 0.5.1 → 0.5.2 dans k3s, 02:25) : `podManagementPolicy: Parallel` a relancé `rust-mesh-2` et `rust-mesh-1` à 3 s d'intervalle (2 votants sur 3 perdus, quorum et état en mémoire anéantis) ; `rust-mesh-0` a paniqué (`btree/search.rs:121`) puis, relancé, a **fondé un nouveau mesh** : PC et tablette sont restés sur le mesh mort.

- **Correctif : panique du journal Raft** : `BTreeMap::range` recevait un intervalle inversé ou vide quand un apprenant réclamait des entrées purgées (ajout d'une réplique après un instantané). Les bornes sont normalisées, l'intervalle vide est une réponse valide. `loosen-follower-log-revert` activé (suiveur relancé à journal vide, normal en mémoire).
- **Ancre publique du mesh** (ConfigMap `rust-mesh-ancre`, données publiques seulement, Contrats v15) : écrite par le leader dès qu'un mesh existe. Le fondateur ne fonde **que si l'ancre n'existe pas** ; sinon, sans réplique du mesh, il reste en état `quorum perdu : récupération nécessaire` (`mesh status`, journaux, pod non prêt) et rejoint si une réplique réapparaît. Un pod admis par jeton refuse un mesh qui ne correspond pas à l'ancre (`mesh_id` et clé d'autorité). Récupération volontaire : supprimer le ConfigMap (tous les appareils se réenrôlent) ; plus tard, parts de secours FROST (`mesh recover`).
- **`mesh ready`** : code 0 seulement si le pod est leader, ou votant ayant rattrapé le journal du leader (readinessProbe).
- **Manifeste** : `OrderedReady`, `RollingUpdate` (`maxUnavailable: 1`), `minReadySeconds: 20`, `PodDisruptionBudget` `minAvailable: 2`, RBAC `configmaps`, sonde `mesh ready`.
- Tests : intervalles dégénérés du journal, position Raft depuis métriques simulées, fondateur avec ancre sans réplique (ne fonde pas) et sans ancre (fonde puis écrit l'ancre), refus d'un mesh différent de l'ancre, disponibilité, mise à jour progressive des 3 répliques une à une (même `mesh_id`, état et contexte conservés). `cargo clippy --workspace --all-targets -- -D warnings` propre ; `cargo test --workspace` OK ; compilation macOS sans `openraft` ni `CoreFoundation`.

## 0.5.2 — 2026-11-25

- **Correctif : le relais d'enrôlement est identique sur chaque réplique d'autorité.** Le fondateur répondait 403 à `/api/info` (il relayait vers sa propre IP mesh, source non reconnue) et les pods admis par jeton n'avaient pas `/relay` (hub WSS créé seulement si un mesh existait au démarrage). Une réplique d'autorité sert maintenant elle-même `/j/`, `/api/enroll`, `/api/info`, `/.well-known/assetlinks.json` et `/relay` ; hub et portail sont résolus à chaque requête ; un membre simple continue de relayer à l'autorité.
- **Correctif : `mesh invite` dans le pod fondateur** (403 « accès réservé aux membres du mesh ») : un appel local à l'API d'invitation est identifié comme ce nœud.
- `mesh show <nœud>` : enregistrement d'un nœud (nom ou préfixe du `node_id`) depuis le registre d'une réplique d'autorité.

## 0.5.1 — 2026-11-25

- **Admission Kubernetes des pods du StatefulSet, sans secret stocké** (`MESH_K8S_ADMISSION=on`, Contrats v14) : un pod sans état présente son jeton de compte de service projeté (audience `rust-mesh`, 10 min) à une autre réplique ; elle le fait valider par l'API TokenReview, vérifie le compte de service, l'audience et que le pod figure dans `MESH_RAFT_PEERS`, puis l'admet avec le rôle `authority` (promotion en votant par le quorum). Plus de `MESH_INVITE`, de Secret ni d'étape manuelle (`kubectl exec`, `mesh join`, `mesh grant`) : trois votants dès le démarrage.
- **Un pod relancé remplace son identité** : même nom, même IP mesh ; son ancienne identité (celle du fondateur comprise) est révoquée dans la même commande répliquée, puis retirée du quorum par le leader.
- **Le fondateur ne crée jamais un second mesh** : `MESH_INIT_NODE` sonde les autres pods (`MESH_K8S_FOUNDER_WAIT`) et rejoint par jeton si l'un porte un mesh.
- Rejet immédiat sans écriture : jeton absent, invalide, expiré, autre audience, autre compte de service, pod hors liste, nom de nœud différent du pod. Serveur d'admission sur un port dédié (`8083`, réservé au cluster : NetworkPolicy, requêtes de proxy refusées, débit limité).
- Manifeste complet `rust-mesh/docker/k8s/rust-mesh.yaml` (StatefulSet de 3, RBAC `tokenreviews` + `pods`, volume de jeton projeté, Services MetalLB, sans PVC ni Secret) ; `docker/README.md` mis à jour.
- Tests : `cargo clippy --workspace --all-targets -- -D warnings` propre ; `cargo test --workspace` OK ; compilation macOS sans `openraft` ni `CoreFoundation`.

## 0.5.0 — 2026-11-25

- **Quorum Raft en mémoire** (`MESH_RAFT_STORAGE=memory`, défaut avec `MESH_RAFT=on`) : journal, vote et instantanés uniquement en RAM, durabilité = quorum (2 sur 3) ; une réplique relancée repart vide et rattrape le leader par instantané. Le magasin chiffré (`MESH_RAFT_STORAGE=disk`, `MESH_STATE_KEY_FILE`) reste disponible mais n'est plus exigé. Un mesh à une réplique est inchangé. Contrats v13.
- **Contexte du mesh signé, porté par chaque appareil** : paramètres, membres (identité, IP, rôles, série), version de la liste de révocation (liste embarquée), votants, points d'entrée. Versionné, signé par l'autorité, propagé de pair à pair par fragments après le Hello (seulement si le pair est plus ancien), persisté dans `context.toml`. Un appareil vérifie un membre et applique une révocation sans joindre le quorum ; les contextes forgés ou plus anciens sont ignorés. Version affichée dans `mesh status`, le statut web et Android.
- **Promotion des votants par le quorum** : `mesh grant <nœud> authority` remplace l'invitation `authority` ; le membre renouvelle son certificat, rejoint le quorum et reçoit l'état. Un votant révoqué est retiré du quorum ; `mesh revoke` accepte une réplique votante.
- **FROST 2 sur 3** (`frost-ed25519`) : bibliothèque de DKG, de signature à seuil (signatures Ed25519 ordinaires, vérifiées par le code existant) et de parts de secours (partage réparable) pour la récupération après perte du quorum. **Pas encore branchée à la signature de l'autorité** : les répliques reçoivent toujours la clé d'autorité par l'instantané Raft (voir Contrats v13, « Limites »).
- `MESH_INIT_NODE` : seul le pod nommé fonde le mesh ; avec `MESH_INVITE`, le nœud rejoint (pas de nouveau mesh après une perte d'état).
- **Correctif** : `mesh grant <soi> exit` sur l'autorité est pris en compte tout de suite (le moteur recharge son certificat, l'offre de sortie devient active sans redémarrage).
- Tests : `cargo clippy --workspace --all-targets -- -D warnings` propre ; `cargo test --workspace` OK (voir PROGRESS.md pour les nombres) ; compilation macOS sans `openraft` ni `CoreFoundation`.

## 0.4.1 — 2026-11-25

- **Correctif release macOS** : Raft n'est plus lié sur macOS (openraft → chrono → `CoreFoundation`, introuvable en compilation croisée) ; un nœud macOS n'est jamais votant. La release 0.4.0 n'avait pas été publiée à cause de cet échec (image Docker `0.4.0` publiée, binaires non).

## 0.4.0 — 2026-11-24

- **Autorité répliquée par Raft** (`openraft`) : 3 répliques identiques (StatefulSet), chacune votante, relais WSS et portail ; les appareils restent sans état. Écritures (admission, révocation, renouvellement, usage d'invitation, codes du portail) = commandes déterministes du journal ; un suiveur transmet au leader ; bascule du leader sans interruption d'enrôlement. Contrats v11.
- **Chiffrement au repos** : journal et instantanés Raft scellés en XChaCha20-Poly1305 (`MESH_STATE_KEY_FILE`), clé d'autorité répliquée chiffrée ; démarrage refusé sans clé (plusieurs répliques) ou avec une clé fausse.
- **Transport Raft** sur l'IP mesh (`MESH_RAFT_ADDR`, 7400), authentifié par certificat de rôle `authority`.
- **Migration sans réenrôlement** : l'état d'une autorité unique (IPAM, CRL, invitations, codes, OIDC, clé d'autorité) est importé au premier démarrage avec `MESH_RAFT=on` ; mesh_id et clés inchangés.
- **Élection** : la direction Raft remplace le Lease pour le label du pod leader (`MESH_K8S_LEADER_LABEL=on`) ; le Lease reste disponible.
- Un mesh à une réplique (téléphone, CLI) fonctionne comme avant.
- **Nœud de sortie Internet** (Contrats v12) : rôle `exit` accordé par l'autorité (`mesh grant <nœud> exit`, répliqué par Raft), offre locale (`mesh exit offer on`, Linux : NAT nftables) ; liste et choix sur chaque appareil (`mesh exit list|use|off`, page web, Paramètres Android « Nœud de sortie ») ; tout le trafic Internet passe par la sortie choisie, mesh et sous-réseaux routés inchangés ; accès au réseau local et coupe-circuit en option ; DNS annoncé par la sortie ; sockets du relais protégés hors tunnel.
- **CI** : APK de CI et de release signés avec une clé fixe (secret `ANDROID_KEYSTORE_B64`), empreinte affichée et vérifiée en release : installables par-dessus l'app existante, App Links vérifiés.

## 0.3.2 — 2026-11-24

- **Remplacement d'identité** : un appareil qui se réenrôle dans le même mesh signe la demande avec son ancienne identité (`replaces`, Contrats v10) ; l'autorité révoque alors l'ancien nœud dans la même transaction (CRL) et réutilise son IP. Sans preuve valide, rien n'est révoqué.
- **Pairs hors ligne** : plus de signe de vie depuis 10 min = grisé « hors ligne » (Android, page web, CLI) et non compté parmi les pairs ; oubliés après 1 h.
- **Nom public par mesh** : plus aucun nom d'hôte en dur (le filtre App Links Android passe à `*.mortier.live`) ; l'UUID du mesh est exposé (`mesh status`, `/api/info`, `/api/status`) pour nommer l'hôte `<uuid>.mortier.live` ; section « Déployer un mesh » dans `docker/README.md`.
- Contrats v10, compatible 0.3.1.

## 0.3.1 — 2026-11-24

- **Fin du battement direct/relais** : un lien sain au repos reste direct ; la bascule vers le relais n'a lieu que si une initiation de handshake directe reste sans réponse pendant 8 s (plus de « aucun trafic direct » toutes les 9 s).
- **Android** : le journal du moteur Rust part vers logcat (tag `rust-mesh`, niveau INFO) ; client WSS durci (délais DNS/TCP/TLS par étape, IPv4 d'abord, en-tête `Host` sans port par défaut) et chaque échec de connexion au relais est journalisé en WARN.
- **URL de relais annoncée** : l'autorité (`MESH_PUBLIC_URL`) publie l'URL du relais dans son Hello ; un nœud enrôlé avant 0.3.0 (sans `relay_url`) la retient, l'écrit dans `node.toml` et se connecte au relais sans réenrôlement.
- **Politique d'endpoints** (`MESH_INTERNAL_CIDRS`, défaut `192.168.0.0/16` et `10.42.0.0/16`) : un nœud du réseau interne ne publie plus l'IP publique du homelab (entrée par le relais et `lan=`) ; un appareil hors réseau publie son endpoint public et ses liens d'invitation portent `pub=ip:port`. `internal_network` dans le statut.
- **Amorçage par le relais** : le bundle d'enrôlement porte le certificat de l'autorité, qui devient un pair dès le départ et est joint par le relais WSS (un pod membre fait suivre) même sans aucun chemin UDP ; journaux INFO du relais côté client et serveur.
- Contrats v9, compatible 0.3.0.

## 0.3.0 — 2026-11-24

- **Relais WSS** (`/relay`, `MESH_RELAY_WS=on`) : un nœud sans UDP vers les autres (4G, CGNAT, tunnel Cloudflare HTTP seulement) rejoint le mesh par WebSocket ; trames WireGuard opaques (chiffrées de bout en bout), relais entre pods par le mesh (un saut).
- **Chemin `relay`** côté client (`MESH_RELAY_URL`, ou déduit du lien d'enrôlement) : bascule automatique sur le relais après 8 s sans paquet direct, **perçage de NAT coordonné** par le relais, retour automatique en direct dès qu'un handshake direct aboutit. Affiché partout (statut, CLI, page web, carte Android en orange).
- **Fail fast** (Contrats v8) : tout client sans justificatif valide est rejeté immédiatement, sans session ni écriture — relais WSS (premier message sous 2 s, taille, fraîcheur, certificat, CRL, signature, nonce), enrôlement (taille et code avant tout décodage), WireGuard (mac1 et cookies vérifiés avant tout calcul Diffie-Hellman).
- **Élection du point d'entrée** par Lease Kubernetes (`MESH_K8S_LEADER_LEASE`) : le leader porte le label `rust-mesh.mortier.live/leader=true`.

## 0.2.1 — 2026-11-24

- **Inviter depuis n'importe quel membre autorisé** : rôle `invite` dans le certificat (`admin` et `authority` l'impliquent), API d'invitation par le mesh sur l'autorité (`/api/mesh/codes`, appelant identifié par son IP mesh, sans Keycloak).
- **Android** : bouton « Inviter un appareil » — QR code plein écran avec compte à rebours, « Partager le lien » (mail, SMS), relais temporaire sur l'IP Wi-Fi du téléphone.
- **Liens multi-entrées** : `…#ak=…&lan=ip:port` ; le nouvel appareil essaie le relais du téléphone, puis l'URL privée, puis la publique, en vérifiant l'autorité à chaque étape.
- **Relais d'enrôlement** (`MESH_RELAY_ADDR`) : un membre sert les 4 routes publiques et les relaie à l'autorité par le mesh — une seule URL publique servie par plusieurs pods.
- **CLI** : `mesh invite --qr` (QR code dans le terminal), `--can-invite`, `--lan`.
- **Correctif** : erreur clippy `collapsible_if` qui faisait échouer la CI depuis 0.2.0.
- Contrats v7.

## 0.2.0 — 2026-11-24

- **Serveur HTTP du démon** : page de statut par nœud sur son IP mesh (`http://10.73.0.X:8080`, réservée aux membres), JSON `/api/status`.
- **Portail d'enrôlement** (autorité) : QR code tournant et liens d'invitation à envoyer par mail (durée, nombre d'usages, révocation), privé derrière Keycloak (`mesh.priv.example.internal`), usage public restreint par Cloudflare (`mesh.mortier.live`) ; codes de 130 bits, épinglage de l'autorité (`#ak=`), `mesh join <lien>`. Contrats v5.
- **Topologie du mesh** : chaque nœud annonce ses liens dans le Hello (compatible 0.1.0) ; carte complète avec état des liens, nœud local sélectionné par défaut, toucher un nœud montre à quoi il est relié (Android et page web). Contrats v6.
- **Android** : débit, volume par réseau sous-jacent (Wi-Fi / mobile / Ethernet), carte du mesh activable dans les paramètres, liens `https://mesh.mortier.live/j/…` (App Links), bouton « Scanner un QR code », changement de mesh avec sauvegarde.
- **Linux** : routage par politique (fwmark + table 5274) : plus de boucle quand un pair est dans un sous-réseau routé.
- **Data plane** : renégociation proactive du handshake à 120 s (`last_handshake_secs` toujours renseigné).

## 0.1.0 — 2026-11-24

Première release : binaires Linux x86_64 et arm64, Windows (service + systray), DMG macOS universel (non signé, non testé sur un vrai Mac), APK Android (debug), image `ghcr.io/cyrillemortier/mvm:0.1.0`.

- **Release** : DMG macOS universel (cargo-zigbuild), Linux arm64, essai à blanc manuel ; démon launchd et socket `/var/run/rust-mesh` sur macOS ; `MESH_INIT_ROUTES` et `ip_forward` hérité (déploiement en pod k3s).
- **CI/CD Gitea** : dépôt `admin/homelab-vpn`, runner runner-build, jobs parallèles (clippy, tests, Windows, APK, image), image Harbor `homelab/rust-mesh` à chaque push sur `main`, release sur tag semver.
- **Authentification Keycloak** (OIDC device flow) à l'enrôlement.
- **Révocation** (CRL signée) et renouvellement automatique des certificats.
- **Data plane Linux** : offload TUN, UDP GSO/GRO, deux threads (~3,4 Gbit/s).
- **Clients** : Android (APK), Windows (service + systray), Docker (GitOps), démon Linux à la Tailscale.
- Socle phase 1 : certificats, invitations, découverte par seeds et hints.
