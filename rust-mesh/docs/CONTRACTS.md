# Contrats inter-crates (phase 1)

> **Document cumulatif** : chaque version de contrat s'ajoute aux précédentes, rien n'est réécrit. Les champs ajoutés sont
> toujours optionnels (`serde(default)`) : un nœud ancien ignore ce qu'il ne connaît pas. Avancement et reste à faire :
> [SUIVI-AVANCEMENT.md](../../SUIVI-AVANCEMENT.md). Index de la documentation : [README.md](README.md).

| Version | Sujet | Release |
| --- | --- | --- |
| v1 | contrats inter-crates (phase 1) : moteur, plateforme, nœud, CLI, Android | 0.1.0 |
| [v2](#contrats-v2-mode-tailscale-like-démon-ipc-invitations-en-ligne) | mode « Tailscale-like » (démon + IPC + invitations en ligne) | 0.1.0 |
| [v3](#contrats-v3-révocation-et-renouvellement-de-certificats-note-de-cadrage-21-33-34) | révocation et renouvellement de certificats (note de cadrage §21, §33, §34) | 0.1.0 |
| [v4](#contrats-v4-authentification-humaine-oidc-keycloak-à-lenrôlement) | authentification humaine OIDC (Keycloak) à l'enrôlement | 0.1.0 |
| [v5](#contrats-v5-serveur-http-du-démon-page-de-statut-et-portail-denrôlement) | serveur HTTP du démon : page de statut et portail d'enrôlement | 0.2.0 |
| [v6](#contrats-v6-topologie-du-mesh-liens-annoncés-dans-le-hello) | topologie du mesh (liens annoncés dans le Hello) | 0.2.0 |
| [v7](#contrats-v7-inviter-depuis-nimporte-quel-membre-autorisé-qr-multi-entrées-relais-denrôlement) | inviter depuis n'importe quel membre autorisé, QR multi-entrées, relais d'enrôlement | 0.2.1 |
| [v8](#contrats-v8-fail-fast-et-relais-wss-030) | fail fast et relais WSS | 0.3.0 |
| [v9](#contrats-v9-correctifs-relais-url-de-relais-annoncée-politique-dendpoints-031) | correctifs relais, URL de relais annoncée, politique d'endpoints | 0.3.1 |
| [v10](#contrats-v10-remplacement-didentité-à-lenrôlement-pairs-hors-ligne-032) | remplacement d'identité à l'enrôlement, pairs hors ligne | 0.3.2 |
| [v11](#contrats-v11-autorité-répliquée-par-raft-chiffrée-au-repos-040) | autorité répliquée par Raft, chiffrée au repos | 0.4.0 |
| [v12](#contrats-v12-nœud-de-sortie-internet-exit-node-040) | nœud de sortie Internet (« exit node », 0.4.0) | 0.4.0 |
| [v13](#contrats-v13-quorum-en-mémoire-contexte-du-mesh-promotion-des-votants-frost-050) | quorum en mémoire, contexte du mesh partagé, promotion des votants, FROST et parts de secours | 0.5.0 |
| [v14](#contrats-v14-admission-kubernetes-des-pods-par-jeton-de-compte-de-service-051) | admission Kubernetes des pods par jeton de compte de service (sans secret stocké) | 0.5.1 |
| [v15](#contrats-v15-ancre-publique-du-mesh-quorum-perdu-disponibilité-et-mise-à-jour-progressive-053) | ancre publique du mesh (ConfigMap), quorum perdu sans nouveau mesh, `mesh ready`, mise à jour progressive | 0.5.3 |
| [v16](#contrats-v16-rôles-par-défaut-du-réseau-et-renouvellement-android-055056) | rôles par défaut du réseau (`MESH_DEFAULT_ROLES`), renouvellement du certificat Android à chaque démarrage | 0.5.5, 0.5.6 |
| [v17](#contrats-v17-console-dadministration-réservée-au-réseau-local-060) | console d'administration réservée au réseau local (`MESH_CONSOLE_ADDR`) | 0.6.0 |
| [v18](#contrats-v18-réessai-denrôlement-idempotent-063) | réessai d'enrôlement idempotent (réponse perdue) | 0.6.3 |
| [v19](#contrats-v19-appairage-bluetooth-le-android-070) | appairage Bluetooth LE (Android) | 0.7.0 |
| [v20](#contrats-v20-dns-du-mesh-070) | DNS du mesh (`<nom>.<suffixe>`, résolveur dans le moteur, `MESH_DNS`, `mesh dns`) | 0.7.0 |
| [v21](#contrats-v21-ipv6-dans-le-mesh-070) | IPv6 dans le mesh (adresse ULA déduite du `mesh_id` et de l'IPv4, AAAA, `ipv6` dans `node.toml`) | 0.7.0 |
| [v22](#contrats-v22-chemins-directs-underlay-ipv6-et-diagnostic-nat-071) | chemins directs : underlay IPv6 double pile, diagnostic NAT (`nat_type`), perçage borné, reprise du direct | 0.7.1 |
| [v24](#contrats-v24-url-de-relais-suivie-depuis-lautorité-071) | URL de relais suivie depuis l'autorité (retrait des alias `mesh.*`) | 0.7.1 |
| [v25](#contrats-v25-dns-partagés-annoncés-par-les-nœuds-071) | DNS partagés annoncés par les nœuds (`dns_share`, rôle `dns`, `MESH_DNS_SHARE`, `mesh dns share`) | 0.7.1 |
| [v26](#contrats-v26-relais-entre-répliques-sorties-multiples-purge-des-révoqués-080) | relais entre répliques, sorties Internet multiples (par nom, élection, répartition), purge des identités révoquées | 0.8.0 |
| [v27](#contrats-v27-créer-un-mesh-depuis-android-090) | créer un mesh depuis Android (autorité locale à un votant, plage tirée au hasard, invitation sans URL publique, réglages du mesh) | 0.9.0 |
| [v28](#contrats-v28-capacités-et-transfert-de-fichiers-090) | capacités par nœud (`capabilities` du Hello) et transfert de fichiers entre appareils, dans le mesh seulement | 0.9.0 |
| [v29](#contrats-v29-capacité-ssh-090) | capacité SSH : port et clé d'hôte publique annoncés, accès filtré par le moteur, `mesh ssh` / `mesh ssh known-hosts` | 0.9.0 |
| [v30](#contrats-v30-capacité-écran-090) | capacité écran : protocole (`vnc`/`rdp`) et port annoncés, accès filtré comme SSH (services protégés génériques), `mesh screen <nœud>`, bouton « Ouvrir l'écran » Android | 0.9.0 |
| [v31](#contrats-v31-multi-mesh-sur-lappareil-090) | multi-mesh sur l'appareil (fédération F1) : `meshes/<uuid>/`, un moteur et une TUN par mesh, `mesh join` qui ajoute, `mesh meshes`, `--mesh`, une seule sortie | 0.9.0 |
| [v32](#contrats-v32-accord-de-fédération-090) | accord de fédération (F2) : `FederationAgreement` signé par les deux autorités, offre à code unique, contresignature, révocation par l'un ou l'autre côté, diffusion dans le contexte signé, onglet Fédérations de la console, `mesh federation ls` | 0.9.0 |
| [v33](#contrats-v33-confiance-croisée-et-sorties-partagées-090) | confiance croisée et sorties partagées (F3, F4) : un appareil accepte les nœuds exportés d'un mesh voisin sous accord actif (certificat vérifié avec la clé d'autorité de l'accord, liste de révocation du voisin, plage, export), filtrage des paquets des deux côtés, points d'entrée signés dans l'accord, sorties du voisin listées `nom@mesh` | 0.9.0 |
| [v34](#contrats-v34-flux-par-accord-et-mode-keycloak-090) | flux par accord et mode Keycloak optionnel (F5, F6) : octets et paquets par pair étranger et par accord (statut, `mesh federation ls`, console), connexion OIDC d'un administrateur pour offrir, accepter et contresigner si `MESH_FEDERATION_REQUIRE_LOGIN`, identité dans `signed_by_a/b`, invitations « connexion requise » avec `owner_sub` | 0.9.0 |
| [v35](#contrats-v35-migration-et-relais-entre-meshes-090) | migration d'un mesh vers un mesh fédéré (F7) : campagne d'accueil, ordre signé dans le contexte, rapports d'état des nœuds, `allow_migration` ; relais entre meshes (`MeshRef.relay_url`, `ClientHello` avec accord, admission par la vue de fédération, repli seulement) | 0.9.0 |
| v36–v37 | sortie IPv6 NAT66, FROST 2/3, étiquettes `tag:<nom>`, multi-cœurs Linux, UI/UX Tailscale, `FWMARK 0x1274`, routage multi-répliques et correctifs Android (inchangé protocolairement en 0.10.5–0.10.6) | 0.10.0–0.10.6 |


Ce document fige les API publiques entre crates pour permettre un développement
en parallèle. **Ne pas changer une signature ci-dessous sans mettre à jour ce
document.** Crates déjà écrits (référence, à lire) : `mesh-core`, `mesh-crypto`,
`mesh-proto`.

Rust edition 2024, toolchain 1.100. Dépendances : uniquement celles déclarées dans
`[workspace.dependencies]` du `Cargo.toml` racine (ajouter au workspace si besoin
d'une nouvelle, avec version exacte majeure).

APIs externes vérifiées :
- `boringtun 0.7.1` (`default-features = false`) : `boringtun::noise::{Tunn, TunnResult, Packet, errors::WireGuardError, handshake::parse_handshake_anon}`,
  `Tunn::new(StaticSecret, PublicKey, Option<[u8;32]>, Option<u16> keepalive, u32 index, Option<Arc<RateLimiter>>)`,
  `encapsulate(&mut self, src, dst) -> TunnResult`, `decapsulate(&mut self, Option<IpAddr>, datagram, dst) -> TunnResult`
  (si `WriteToNetwork`, rappeler avec datagram vide jusqu'à `Done`), `update_timers(&mut self, dst)`,
  `format_handshake_initiation(&mut self, dst, force_resend: bool)`, `stats() -> (Option<Duration>, usize tx, usize rx, f32 loss, Option<u32> rtt_ms)`,
  `Tunn::parse_incoming_packet(&[u8]) -> Result<Packet, _>` (variants `HandshakeInit(_)`, `HandshakeResponse{receiver_idx,..}`, `PacketCookieReply{receiver_idx,..}`, `PacketData{receiver_idx,..}`),
  `Tunn::dst_address(&[u8]) -> Option<IpAddr>`, `parse_handshake_anon(&StaticSecret, &PublicKey, &HandshakeInit) -> Result<HalfHandshake{peer_index, peer_static_public: [u8;32]}>`.
  L'index interne de session = `index << 8` → retrouver le pair avec `receiver_idx >> 8`. Types x25519 : `mesh_crypto::x25519` (ré-export boringtun, x25519-dalek 2).
- `tun-rs 2.8.18` feature `async_tokio` : `tun_rs::DeviceBuilder::new().name(..).ipv4(addr, prefix_u8, None).mtu(u16).build_async() -> io::Result<tun_rs::AsyncDevice>` (ajoute la route connectée du préfixe),
  `AsyncDevice::recv(&self, &mut [u8]).await`, `send(&self, &[u8]).await`, `name()`, `if_index()` (unix/windows), `unsafe AsyncDevice::from_fd(RawFd)` (unix/android). Windows : `wintun.dll` à côté de l'exécutable.

---

## mesh-dataplane

Moteur userspace : 1 tâche tokio, `select!` sur TUN, UDP, timer 250 ms, Hello 5 s, shutdown.

```rust
pub struct EngineConfig {
    pub mesh: mesh_core::MeshParams,
    pub node_id: mesh_core::NodeId,
    pub identity: std::sync::Arc<mesh_crypto::DeviceIdentity>,
    pub wg: mesh_crypto::WgKeys,
    pub cert: mesh_core::SignedCert,          // propre certificat signé
    pub seeds: Vec<String>,                   // "hôte:port", résolus au démarrage puis toutes les 60 s
    pub persistent_keepalive: u16,            // 25 par défaut, 0 = désactivé
    pub status_file: Option<std::path::PathBuf>, // JSON écrit atomiquement (tmp + rename) toutes les 2 s
}

pub trait RouteSink: Send + Sync + 'static {
    /// Ensemble COMPLET des sous-réseaux joignables via le mesh (routes des
    /// certificats des pairs, hors address_space du mesh et hors routes du nœud
    /// local). Appelé à chaque changement ; l'implémentation fait le diff.
    fn set_routes(&self, routes: &[ipnet::Ipv4Net]);
}
pub struct NoRoutes; // impl RouteSink no-op

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Status {
    pub mesh_name: String,
    pub node_id: String,
    pub node_name: String,
    pub mesh_ip: Option<std::net::Ipv4Addr>,
    pub listen_port: u16,
    pub observed_endpoints: Vec<std::net::SocketAddr>, // vus par les pairs (≈ STUN)
    pub local_endpoints: Vec<std::net::SocketAddr>,
    pub peers: Vec<PeerStatus>,
    pub updated_at: u64,                                // epoch secs
}
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct PeerStatus {
    pub node_id: String,
    pub name: String,
    pub mesh_ip: Option<std::net::Ipv4Addr>,
    pub endpoint: Option<std::net::SocketAddr>,
    pub state: String,                 // "connected" | "handshaking" | "no-endpoint"
    pub last_handshake_secs: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub rtt_ms: Option<u32>,
    pub routes: Vec<ipnet::Ipv4Net>,
}

pub struct Engine;
impl Engine {
    pub async fn run(
        cfg: EngineConfig,
        tun: tun_rs::AsyncDevice,
        udp: tokio::net::UdpSocket,
        routes: std::sync::Arc<dyn RouteSink>,
        status: tokio::sync::watch::Sender<Status>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> anyhow::Result<()>;
}

/// Adresses locales candidates (astuce : `connect` UDP vers 192.0.2.1:9 sans
/// envoi, puis `local_addr`), port remplacé par `port`.
pub fn local_endpoints(port: u16) -> Vec<std::net::SocketAddr>;
```

Comportement attendu (voir `mesh-proto` pour Hello) :
- TUN → IPv4 dst → pair par plus long préfixe (mesh_ip/32 + routes du cert) → `encapsulate` → UDP vers l'endpoint du pair. IPv6 ignoré (phase 1).
- UDP : si `mesh_proto::is_control` → `mesh_proto::open` ; anti-rejeu : `timestamp_ms` strictement croissant par émetteur.
  Sinon WireGuard : init → `parse_handshake_anon` → pair par clé WG ; autres → `receiver_idx >> 8`.
  Paquet déchiffré : **vérifier que l'IP source est dans les allowed IPs du pair** sinon drop. Succès d'authentification → endpoint du pair = adresse source (roaming).
- Hello reçu : upsert pair depuis le cert (nouveau, ou serial supérieur / clé WG changée → recréer `Tunn`) ; ignorer son propre NodeId ;
  endpoint = source si aucun endpoint actif (pas de réception depuis 15 s) ; ajouter `local_endpoints` comme candidats ; `observed_addr` → observed_endpoints ;
  hints : pairs connus → candidats, inconnus → liste de cibles à « puncher » (envoi de Hello) pendant 60 s ;
  si `!reply` → répondre immédiatement `reply: true`. Nouveau pair → `format_handshake_initiation` envoyé tout de suite.
- Architecture données/contrôle (signature d'`Engine::run` inchangée) : sous Linux, si le TUN est en mode offload
  (`mesh_platform::create_tun` le crée ainsi, repli classique sinon ou avec `RUST_MESH_NO_OFFLOAD=1`), 2 threads de données
  (`pump::linux` : TUN→chiffrement→UDP en GSO/`sendmmsg`, UDP GRO/`recvmmsg`→déchiffrement→TUN en `GROTable`) lisent un instantané
  de la table de pairs (`table::Publish`, reconstruit par le thread de contrôle à chaque `refresh_routes`) et verrouillent le
  `Mutex<Tunn>` du pair une fois par lot. Le contrôle reste mono-thread (boucle tokio, propriétaire de `State`) ; il reçoit par canal borné
  (`try_send`, jamais bloquant) les datagrammes de contrôle et de handshake WG, et les événements d'itinérance. Ailleurs (Windows, macOS,
  Android) : boucle paquet à paquet monotâche. `RUST_MESH_NO_GSO=1` désactive UDP GSO/GRO.
- Hello périodique (5 s, 2 s tant qu'aucun pair n'est connecté) vers : endpoint de chaque pair, candidats des pairs sans endpoint actif, cibles de punch, seeds.
- Timers : `update_timers` pour chaque pair ; `RouteSink::set_routes` à chaque changement de l'ensemble.

---

## mesh-platform

Dépend de `mesh-dataplane` (pour `RouteSink`). Implémentations par `cfg(target_os)` : linux, macos, windows, android (no-op).

```rust
pub fn default_state_dir() -> std::path::PathBuf;
//   linux : /var/lib/rust-mesh ; macOS : /Library/Application Support/rust-mesh ;
//   windows : %ProgramData%\rust-mesh ; autres : ./rust-mesh-state
//   Surchargé par la variable d'env RUST_MESH_DIR.
pub fn default_interface_name() -> Option<String>; // linux Some("mesh0"), windows Some("rust-mesh"), macOS None (utunN auto)
pub fn is_privileged() -> bool;                    // root (geteuid==0) / admin Windows (best effort)

pub struct TunParams { pub name: Option<String>, pub address: std::net::Ipv4Addr, pub prefix_len: u8, pub mtu: u16 }
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn create_tun(p: &TunParams) -> anyhow::Result<tun_rs::AsyncDevice>; // à appeler dans un runtime tokio

pub fn bind_udp(port: u16) -> anyhow::Result<std::net::UdpSocket>; // 0.0.0.0:port, non bloquant, buffers 4 MiB si possible

/// Routes système vers l'interface mesh. Diff ajout/suppression ; supprime tout au Drop.
pub struct SystemRoutes { /* ifname, if_index, Mutex<BTreeSet<Ipv4Net>> */ }
impl SystemRoutes { pub fn new(ifname: String, if_index: u32) -> Self; }
impl mesh_dataplane::RouteSink for SystemRoutes { .. }
//   linux : `ip route replace NET dev IF` / `ip route del NET dev IF`
//   macOS : `route -n add -net NET -interface IF` / `route -n delete -net NET`
//   windows : `netsh interface ipv4 add route prefix=NET interface=IFINDEX store=active` / `delete route`

/// Active le rôle subnet router (routes approuvées dans le propre cert).
/// linux : sysctl net.ipv4.ip_forward=1 + table nft dédiée `inet rust_mesh`
///   (forward accept iif/oif IF, masquerade ip saddr MESH_CIDR ip daddr ROUTES),
///   appliquée via `nft -f -` de façon idempotente (delete table puis add) ; retirée au Drop.
/// autres OS : log warn, Ok(guard no-op).
pub struct ForwardingGuard;
pub fn enable_subnet_router(ifname: &str, mesh_cidr: ipnet::Ipv4Net, routes: &[ipnet::Ipv4Net]) -> anyhow::Result<ForwardingGuard>;
```

Les commandes système passent par `std::process::Command` (pas de shell), avec log `tracing` de la commande et de stderr en cas d'échec.

---

## mesh-node

Gestion de l'état local et de l'enrôlement. Utilisé par `mesh-agent` (CLI) et `mesh-android` (JNI).

Fichiers dans le state dir :
- `identity.key`, `wireguard.key` : base64 de 32 octets, permissions 0600 (unix) ;
- `node.toml` : `NodeConfig` ; `mesh.toml` : `MeshParams` ; `cert.toml` : `SignedCert` ;
- `authority/ipam.toml` (autorité seulement) : `{ next_serial, assigned: { "<node_id>" = "10.73.0.x" } }`.

```rust
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct NodeConfig {
    pub node_id: mesh_core::NodeId,
    pub name: String,
    pub listen_port: u16,            // défaut 51820
    pub interface: Option<String>,
    pub mtu: u16,                    // défaut 1280
    pub seeds: Vec<String>,
    pub persistent_keepalive: u16,   // défaut 25
}

pub struct InitOptions { pub mesh_name: String, pub cidr: ipnet::Ipv4Net, pub node_name: String, pub listen_port: u16, pub routes: Vec<ipnet::Ipv4Net> }
pub fn init_mesh(dir: &std::path::Path, o: &InitOptions) -> anyhow::Result<mesh_core::MemberCert>;
//   fondateur = autorité ; IP = 1re adresse hôte du CIDR ; rôles ["authority","admin"].

pub fn create_join_request(dir: &std::path::Path, node_name: &str, listen_port: u16) -> anyhow::Result<String>;
//   crée identité + clés WG + node.toml si absents ; renvoie un token `rmjoin1.`

pub struct AdmitOptions { pub ip: Option<std::net::Ipv4Addr>, pub routes: Vec<ipnet::Ipv4Net>, pub roles: Vec<String>, pub seeds: Vec<String>, pub ttl_days: Option<u64> }
pub fn admit(authority_dir: &std::path::Path, request_token: &str, o: &AdmitOptions) -> anyhow::Result<(mesh_core::MemberCert, String)>;
//   vérifie la demande, alloue l'IP (ipam), signe le cert, renvoie le token `rmadmit1.` ;
//   seeds par défaut = endpoints locaux de l'autorité (mesh_dataplane::local_endpoints) + seeds de son node.toml.

pub fn join(dir: &std::path::Path, bundle_token: &str) -> anyhow::Result<mesh_core::MemberCert>;
//   vérifie : signature autorité, identity_key & wg_key == clés locales ; écrit mesh.toml, cert.toml, ajoute seeds.

pub struct LoadedNode { pub config: NodeConfig, pub mesh: mesh_core::MeshParams, pub identity: std::sync::Arc<mesh_crypto::DeviceIdentity>, pub wg: mesh_crypto::WgKeys, pub cert: mesh_core::SignedCert, pub cert_body: mesh_core::MemberCert }
pub fn load(dir: &std::path::Path) -> anyhow::Result<LoadedNode>;
impl LoadedNode { pub fn engine_config(&self, status_file: Option<std::path::PathBuf>) -> mesh_dataplane::EngineConfig; }
pub fn status_file(dir: &std::path::Path) -> std::path::PathBuf; // dir/status.json
```

---

## mesh-agent (binaire `mesh`)

```
mesh [--state-dir DIR] init --mesh-name NAME [--cidr 10.73.0.0/16] [--name NODE] [--port 51820] [--route CIDR]...
mesh [--state-dir DIR] request --name NODE [--port 51820]            # affiche le token rmjoin1.
mesh [--state-dir DIR] admit <TOKEN> [--ip IP] [--route CIDR]... [--seed HOST:PORT]... [--ttl-days N]
mesh [--state-dir DIR] join <TOKEN>
mesh [--state-dir DIR] up                                           # root/admin requis
mesh [--state-dir DIR] status [--json]
mesh [--state-dir DIR] show                                         # identité, IP, mesh
```

## mesh-android (cdylib `libmesh_android.so`)

Classe Kotlin `com.rustmesh.vpn.MeshBridge` (object, méthodes `@JvmStatic external`) :
`nativeRequest(stateDir, name): String`, `nativeJoin(stateDir, token): String` (JSON résultat),
`nativeConfig(stateDir): String` (JSON `{address, prefix, mtu, routes[], listenPort}`),
`nativeCreateSocket(stateDir): Int` (fd UDP à passer à `VpnService.protect`),
`nativeStart(stateDir, tunFd, udpFd): Boolean`, `nativeStop()`, `nativeStatus(): String` (JSON `Status`).

---

# Contrats v2 — mode « Tailscale-like » (démon + IPC + invitations en ligne)

Objectif UX : `mesh join <invitation>` puis `mesh up` / `mesh down`, démon persistant (service
systemd / service Windows / container), clients légers (CLI, tray Windows, waybar plus tard, Android).

## Invitation en ligne (mesh-core + mesh-proto + mesh-dataplane + mesh-node)

`mesh-core` (ajouts) :
```rust
pub mod sig_context { pub const INVITE: &[u8] = b"rust-mesh/invite/v1\0"; pub const JOIN_ONLINE: &[u8] = b"rust-mesh/join-online/v1\0"; }
id16!(InviteId);
pub struct InviteBody { pub version: u8, pub mesh: MeshParams, pub invite_id: InviteId, pub issuer: NodeId,
    pub seeds: Vec<String>, pub roles: Vec<String>, pub routes: Vec<Ipv4Net>,
    pub max_uses: u32, pub created_at: u64, pub expires_at: u64 }
pub struct Invite { pub body: ByteBuf, pub signature: Sig64 }   // signé par l'autorité (ctx INVITE)
pub const INVITE_PREFIX: &str = "rminv1.";
```
`mesh-crypto` : `sign_invite(authority, &InviteBody) -> Invite`, `verify_invite(&Invite, now) -> InviteBody`
(vérifie avec `body.mesh.authority_key` — auto-portant : l'invité ne connaît rien d'autre ; l'autorité
re-vérifie que `mesh.authority_key` == sa propre clé), `verify_invite_for(&Invite, &MeshParams, now)`.

`mesh-proto` (ajouts ; `Message` gagne 2 variantes, `open` continue de n'accepter que Hello) :
```rust
pub enum Message { Hello(Hello), JoinRequest(OnlineJoin), JoinResponse(JoinResult) }
pub struct OnlineJoin { pub request: JoinRequest, pub invite: Invite }
pub struct JoinResult { pub bundle: Option<AdmissionBundle>, pub error: Option<String> }
pub enum Kind { Hello, JoinRequest, JoinResponse }
pub fn peek_kind(packet: &[u8]) -> Option<Kind>;
pub fn encode_join_request(identity: &DeviceIdentity, node_id: NodeId, ts_ms: u64, j: &OnlineJoin) -> Result<Vec<u8>>;
/// vérifie : enveloppe signée par la clé d'identité de la demande, demande signée (preuve de possession), horodatage.
pub fn open_join_request(packet: &[u8], now_ms: u64) -> Result<(JoinRequestBody, OnlineJoin)>;
pub fn encode_join_response(authority: &DeviceIdentity, authority_node: NodeId, ts_ms: u64, r: &JoinResult) -> Result<Vec<u8>>;
/// vérifie la signature de l'enveloppe avec `authority_key`.
pub fn open_join_response(packet: &[u8], authority_key: &Key32, now_ms: u64) -> Result<JoinResult>;
```
`mesh-dataplane` : `EngineConfig` gagne `pub admission: Option<Arc<dyn Admission>>` et
```rust
pub trait Admission: Send + Sync + 'static {
    /// Appelé par le moteur de l'AUTORITÉ sur réception d'un JoinRequest valide.
    fn admit_online(&self, body: &JoinRequestBody, join: &OnlineJoin) -> Result<AdmissionBundle, String>;
}
```
Le moteur répond par JoinResponse à l'adresse source ; limite 5 demandes / 10 s par IP source.
Le nouveau pair apparaîtra ensuite via ses Hello.

`mesh-node` (ajouts) :
```rust
pub struct InviteOptions { pub ttl_secs: u64, pub max_uses: u32, pub roles: Vec<String>, pub routes: Vec<Ipv4Net>, pub seeds: Vec<String> }
pub fn create_invite(authority_dir: &Path, o: &InviteOptions) -> anyhow::Result<String>;   // token rminv1.
pub struct NodeAdmission { /* dir */ } impl NodeAdmission { pub fn new(dir: PathBuf) -> Self }
impl mesh_dataplane::Admission for NodeAdmission  // vérifie invitation (signature, expiration, max_uses comptés dans authority/invites.toml), alloue IP, signe cert
pub async fn join_with_invite(dir: &Path, invite_token: &str, node_name: &str, listen_port: u16) -> anyhow::Result<MemberCert>;
//   crée clés si absentes, envoie JoinRequest en UDP (socket éphémère) à chaque seed, 3 tentatives / 5 s,
//   vérifie la réponse avec la clé d'autorité de l'invitation, puis applique comme `join`.
```
`LoadedNode::engine_config` remplit `admission` si le nœud est l'autorité.

## IPC démon (crate `mesh-ipc`)

JSON une ligne par message. Unix : socket `/run/rust-mesh/meshd.sock` (0660, groupe `rust-mesh` s'il
existe) ; Windows : named pipe `\\.\pipe\rust-mesh`. Surchargeable par `MESH_SOCKET`.
```rust
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request { Status, Up, Down, Join { invite: String, name: Option<String> }, Leave,
                   InviteCreate { ttl_secs: u64, max_uses: u32, routes: Vec<Ipv4Net>, roles: Vec<String> } }
pub struct Response { pub ok: bool, pub error: Option<String>, pub status: Option<DaemonStatus>, pub token: Option<String> }
pub struct DaemonStatus { pub state: String /* "needs-join"|"stopped"|"starting"|"running"|"error" */,
                          pub error: Option<String>, pub is_authority: bool, pub mesh: Option<mesh_dataplane::Status> }
pub fn default_endpoint() -> String;
pub async fn call(endpoint: &str, req: &Request) -> anyhow::Result<Response>;
pub fn call_blocking(endpoint: &str, req: &Request) -> anyhow::Result<Response>;  // pour GUI/tray (runtime current-thread interne)
pub async fn serve<H>(endpoint: &str, handler: H, shutdown: watch::Receiver<bool>) -> anyhow::Result<()>
    where H: Fn(Request) -> Pin<Box<dyn Future<Output = Response> + Send>> + Send + Sync + 'static;
```

## Démon (crate `mesh-daemon`)

```rust
pub struct DaemonOptions { pub state_dir: PathBuf, pub endpoint: String, pub env: EnvConfig }
pub struct EnvConfig { pub invite: Option<String>, pub node_name: Option<String>, pub listen_port: Option<u16>,
    pub extra_seeds: Vec<String>, pub auto_up: Option<bool>, pub init_mesh_name: Option<String>, pub init_cidr: Option<Ipv4Net> }
impl EnvConfig { pub fn from_env() -> Self }
pub async fn run(opts: DaemonOptions, shutdown: watch::Receiver<bool>) -> anyhow::Result<()>;
```
État désiré persistant `daemon.toml` (`want_up`), restauré au démarrage (comme tailscaled).
Au démarrage : si pas de mesh et `init_mesh_name` → `init_mesh` ; si pas de mesh et `invite` → `join_with_invite` ; puis up si `want_up` ou `auto_up`.

Variables d'environnement (container / GitOps) : `MESH_STATE_DIR`, `MESH_SOCKET`, `MESH_INVITE`, `MESH_NODE_NAME`,
`MESH_LISTEN_PORT`, `MESH_SEEDS` (virgules), `MESH_AUTO_UP` (true/false), `MESH_INIT_MESH_NAME`, `MESH_INIT_CIDR`, `RUST_LOG`.

## CLI `mesh` (v2)
`mesh daemon` (premier plan, utilisé par systemd/container) ; `mesh up` ; `mesh down` ; `mesh status [--json]` ;
`mesh join <rminv1…> [--name N]` ; `mesh leave` ; `mesh invite [--ttl 1h] [--uses 1] [--route CIDR]... [--role R]...`
(via IPC) ; commandes hors-ligne conservées : `init`, `request`, `admit`, `show`. Linux : `packaging/linux/install.sh`.

## Windows (crates `mesh-winsvc`, `mesh-tray`)
`mesh-service.exe` : service Windows (crate `windows-service`) qui appelle `mesh_daemon::run` ; sous-commandes
`install` / `uninstall` / `run`. `mesh-tray.exe` : icône de notification (crate `tray-icon`), menu
Connecter / Déconnecter / Rejoindre (coller invitation) / Statut / Quitter, via `mesh_ipc::call_blocking`.

---

# Contrats v3 — révocation et renouvellement de certificats (note de cadrage §21, §33, §34)

Autorité phase 1 = nœud fondateur : sa clé d'identité (`mesh.authority_key`) signe certificats, invitations
et listes de révocation. Tous les ajouts sont rétro-compatibles (champs `serde(default)`).

## Liste de révocation (mesh-core, mesh-crypto)
```rust
pub mod sig_context { pub const REVOCATION_LIST: &[u8] = b"rust-mesh/revocation-list/v1\0"; pub const RENEW: &[u8] = b"rust-mesh/renew/v1\0"; }
pub struct RevokedEntry { pub node_id: NodeId, pub reason: String /* <= 64 car. */, pub revoked_at: u64 }
pub struct RevocationList { pub mesh_id: MeshId, pub version: u64 /* strictement croissante */, pub entries: Vec<RevokedEntry>, pub issued_at: u64 }
pub struct SignedRevocationList { pub body: ByteBuf /* CBOR exact */, pub signature: Sig64 }   // ctx REVOCATION_LIST
pub const MAX_CRL_ENTRIES: usize = 200;
// mesh-crypto
pub fn sign_revocations(&DeviceIdentity, &RevocationList) -> Result<SignedRevocationList>;
pub fn verify_revocations(authority_key: &Key32, mesh_id: &MeshId, &SignedRevocationList) -> Result<RevocationList>; // signature, mesh_id, <= 200 entrées
```
La liste est un instantané COMPLET : la plus haute version remplace les précédentes. Un nœud ne l'accepte que
si elle est valide (clé d'autorité du mesh) ET `version` > version locale. Stockage : `revocations.toml`
(`SignedRevocationList` en TOML : `body` base64 + `signature`), dans le dossier d'état de chaque nœud, écrit
atomiquement AVANT application. `InviteBody` gagne `cert_ttl_secs: Option<u64>` (durée des certificats émis).

## Protocole (mesh-proto)
- `Hello.crl_version: u64` (`#[serde(default)]` = 0 pour les anciens pairs).
- `Message::Revocations(SignedRevocationList)` — `encode_revocations(identity, sender, ts, &crl)` /
  `open_revocations(packet, &mesh, now) -> (RevocationList, SignedRevocationList)`. L'enveloppe est signée par
  l'émetteur mais seule la signature de l'AUTORITÉ dans la liste fait foi (n'importe quel pair peut relayer ;
  rejeu inoffensif : monotonie).
- `Message::RenewRequest { cert: SignedCert }` — enveloppe signée par la clé d'identité du nœud, contexte `RENEW` ;
  `open_renew_request(packet, &mesh, now) -> MemberCert` vérifie : certificat courant valide (autorité, mesh, non
  expiré), émetteur = node_id, preuve de possession. Un certificat expiré ne peut plus être renouvelé (re-`join`).
- `Message::RenewResponse(RenewResult { cert: Option<SignedCert>, error: Option<String> })` — enveloppe signée par
  l'autorité (ctx `RENEW`) : `open_renew_response(packet, &authority_key, now)`.
- `Kind` gagne `Revocations`, `RenewRequest`, `RenewResponse`.

## Moteur (mesh-dataplane)
```rust
EngineConfig { …, revocations: Option<SignedRevocationList>, persist: Option<Arc<dyn Persist>>,
               commands: Option<UnboundedReceiver<EngineCmd>> }
pub enum EngineCmd { Revocations(SignedRevocationList) }          // autorité : poussée immédiate
pub trait Persist { fn save_revocations(&self, &SignedRevocationList) -> Result<(), String>; fn save_cert(&self, &SignedCert) -> Result<(), String>; }
Admission::renew(&self, &MemberCert) -> Result<SignedCert, String>   // défaut : refus
pub struct Revoked { pub reason: String }                           // erreur de Engine::run si CE nœud est révoqué
Status { …, crl_version: u64, cert_serial: u64, cert_expires_at: Option<u64> }   // champs ajoutés (defaults serde)
```
- **Distribution** : si le Hello d'un pair annonce `crl_version` < la nôtre, on lui envoie notre liste
  (au plus une fois / 3 s / pair), y compris à un pair révoqué (c'est ainsi qu'il l'apprend). À réception d'une
  liste valide et plus récente : persistance, RELAIS à tous les pairs connus (sauf la source), puis application.
  Le relais est sûr (boucle impossible : seule une version strictement supérieure est appliquée).
- **Application** : pairs listés retirés de la table (`by_index`, `by_wg`) → `refresh_routes` republie la `DataTable`
  (les threads de données cessent d'accepter/émettre pour ce pair : plus d'index ni de route ; la session WG est
  détruite avec le `Tunn`) et les routes du `RouteSink` sont recalculées ; leurs Hello sont rejetés ; leurs
  invitations/admissions/renouvellements refusés par l'autorité (`NodeAdmission`, par NodeId).
- **Auto-révocation** : liste contenant notre NodeId → `Engine::run` rend `Err(Revoked)` ; démon : état `revoked`.
  Au redémarrage, `mesh_node::load().revoked` empêche le démarrage. `mesh leave` sur un nœud révoqué efface aussi
  son identité (NodeId révoqué à vie) : nouvelle invitation requise.
- **Renouvellement (côté nœud, dans le moteur)** : tous les ~250 ms (peu coûteux) on teste `restant < durée/3` ;
  si oui `RenewRequest` vers l'autorité (endpoint du pair dont la clé d'identité = `authority_key`, sinon seeds), avec
  backoff 5 s → 300 s. La réponse est vérifiée (signature d'autorité, même node_id/clés/IP, serial strictement
  supérieur), persistée (`cert.toml`), puis le certificat des Hello est remplacé ; les pairs mettent à jour par serial.
  Le fondateur (sans expiration) ne se renouvelle pas.

## mesh-node
```rust
NodeConfig.cert_ttl_secs: Option<u64>      // node.toml de l'autorité : durée par défaut des certificats (absent = sans expiration)
InviteOptions.cert_ttl_secs, AdmitOptions.ttl_secs                      // priorité : option > ttl_days > node.toml
pub fn revoke(dir, target /* node_id, préfixe ≥ 4 hex, ou nom */, reason) -> Result<(RevokedEntry, SignedRevocationList)>;  // version + 1, écrit revocations.toml
pub fn list_nodes(dir) -> Result<Vec<NodeRecord>>;       // certificats émis (authority/ipam.toml, table `nodes`)
pub fn renew_cert(dir, &MemberCert) -> Result<SignedCert>;
pub struct NodeStore; impl mesh_dataplane::Persist for NodeStore;
LoadedNode { revocations: Option<SignedRevocationList>, revoked: Option<RevokedEntry>, … }
```
`authority/ipam.toml` mémorise par nœud : nom, IP, clés, routes, rôles, serial, expiration et `ttl_secs` (politique réappliquée au
renouvellement). Le renouvellement reconstruit le certificat depuis l'IPAM (pas depuis le certificat présenté : un vieux
certificat ne ressuscite pas d'anciens privilèges) ; refus si révoqué, inconnu (hors `ipam.assigned`) ou clés différentes.
Les nœuds admis avant la v3 (sans enregistrement) sont reconstruits depuis leur certificat présenté.
`revoke` refuse : l'autorité elle-même, un nœud inconnu/déjà révoqué, une liste pleine (200).

## IPC / démon / CLI
```rust
Request::InviteCreate { …, #[serde(default)] cert_ttl_secs: Option<u64> }
Request::Revoke { target: String, #[serde(default)] reason: Option<String> }   // autorité
Request::Nodes                                                                  // autorité
Response.nodes: Option<Vec<NodeInfo { name, node_id, mesh_ip, serial, expires_at: Option<u64>, revoked }>>
DaemonStatus.state: …| "revoked"   // `error` contient l'explication ; `mesh status --json` reste inchangé sinon
```
CLI : `mesh revoke <node-id|nom> [--reason R]`, `mesh nodes [--json]`, `mesh invite … [--cert-ttl 30d|60s]`,
`mesh admit … [--ttl-days N | --ttl-secs N]`. `mesh status` affiche « RÉVOQUÉ par l'autorité » + motif.
Sur `Revoke` le démon écrit la liste puis envoie `EngineCmd::Revocations` au moteur, qui la pousse immédiatement
à tous les pairs connectés.

**Recommandation** : émettre des certificats courts (`node.toml` : `cert_ttl_secs = 2592000`, soit 30 jours, ou
`mesh invite --cert-ttl 30d`) : le renouvellement est automatique tant que le nœud joint l'autorité dans le dernier tiers de
vie, et un nœud perdu cesse d'être accepté à l'expiration même si la liste n'a pas pu lui parvenir. Défaut conservé : sans expiration.

## Limites (phase 1)
- 200 entrées maximum ; au-delà de ~10 entrées le datagramme dépasse 1200 o et repose sur la fragmentation IP (pas de découpage applicatif).
- Pas de révocation de l'autorité elle-même (rotation de clé d'autorité = phase 3). L'autorité doit être joignable pour révoquer ; un pair
  hors ligne reçoit la liste à sa reconnexion (via `crl_version` dans le Hello), au pire il expire avec son certificat.
- Un nœud révoqué n'ayant jamais vu la liste (isolé) reste accepté par les pairs qui ne l'ont pas non plus.
- Un certificat expiré ne se renouvelle pas (nœud éteint plus longtemps que sa durée de vie : re-`join`).
- Les rôles/routes ne sont pas modifiables par renouvellement (identiques à l'émission initiale).
- Tests : `scripts/e2e-revoke.sh` (`unshare -rn bash scripts/e2e-revoke.sh`, ~70 s : révocation de C + renouvellement de B avec certificat de 60 s).

---

# Contrats v4 — authentification humaine OIDC (Keycloak) à l'enrôlement

Principe (note de cadrage §4.2) : Keycloak authentifie l'**humain** une seule fois, à l'enrôlement. Ensuite seuls l'identité du
device (Ed25519) et le certificat signé portent la confiance. Aucun appel OIDC dans le plan de données : Keycloak arrêté
n'affecte ni les tunnels en cours, ni les renouvellements de certificat ; seules les **nouvelles** adhésions OIDC échouent.

## Crate `mesh-oidc` (nouveau)
Dépendances : `ureq 3` (`default-features = false`, `rustls` = ring + webpki-roots, pas d'openssl/native-tls) et `ring` (déjà présent via boringtun) ;
pas de `jsonwebtoken` : JWT RS256/ES256 vérifiés directement avec `ring` (~150 lignes).
```rust
OidcConfig { issuer, client_id, allowed_groups: Vec<String>, allowed_emails: Vec<String> }   // authority/oidc.toml
DevicePrompt { verification_uri, verification_uri_complete: Option<String>, user_code, expires_in }
device_login(issuer, client_id, on_prompt: &mut dyn FnMut(&DevicePrompt), cancel: &dyn Fn()->bool) -> Result<String /*id_token*/>  // bloquant
verify_id_token(token, &OidcConfig, &JwksCache, now) -> Result<Identity{sub, owner, email, groups}, VerifyError{Transient|Invalid}>
JwksCache::{global(), refresh_in_background(issuer), refresh_blocking(issuer), set_keys(..)}
```
- Découverte `/.well-known/openid-configuration` (l'`issuer` du document doit égaler celui configuré). HTTPS obligatoire, sauf boucle locale
  (`127.0.0.x`, `localhost`) ou `MESH_OIDC_ALLOW_HTTP=1`.
- Device flow RFC 8628 : `device_authorization_endpoint` (scope `openid profile email`), polling du `token_endpoint` (`authorization_pending`,
  `slow_down` +5 s, `access_denied`, `expired_token`) -> `id_token`.
- Vérification : algorithmes `RS256` / `ES256` seulement (`none`, HS* refusés) ; clé choisie par `kid` dans le JWKS ; `iss` == issuer ;
  `aud` contient `client_id` et `azp` (si présent) == `client_id` ; `exp` (tolérance 60 s), `iat`/`nbf` pas dans le futur (+60 s) ; `sub` présent.
  Pas de nonce (inutile en device flow).
- Politique : si `allowed_groups` ou `allowed_emails` non vides, l'utilisateur doit avoir un groupe du claim `groups` (barre initiale ignorée)
  ou un e-mail de la liste ; sinon tout utilisateur authentifié du realm est accepté.
- JWKS : cache mémoire, **jamais** chargé dans le chemin du moteur. Kid inconnu -> rafraîchissement en arrière-plan (au plus une tentative
  / 10 s) et erreur transitoire préfixée `[réessayer] ` ; le joiner réessaie après 1,5 s (4 tentatives de 5 s). Préchargé au démarrage
  de l'autorité et à `oidc set`.

## Formats (compatibles : champs `serde(default)`, omis si vides)
- `MemberCert` : `owner: Option<String>` (`preferred_username`, sinon e-mail, sinon `sub`), `owner_sub: Option<String>`. Conservés au renouvellement (IPAM).
- `InviteBody` : `requires_oidc: bool`, `oidc_issuer`, `oidc_client_id` (signés par l'autorité : le joiner s'y fie).
- `OnlineJoin` : `id_token: Option<String>`.
- Autorité (`NodeAdmission::admit`) : si l'invitation exige OIDC -> `oidc.toml` doit exister avec le même `issuer`, `id_token` obligatoire et valide,
  sinon `JoinResult.error` (« authentification OIDC requise », « utilisateur « bob » non autorisé … », « ID token expiré », …).
  L'exigence est portée par l'invitation signée ; une invitation sans OIDC reste utilisable (`mesh invite --no-oidc`).

## mesh-node
```rust
load_oidc(authority_dir) -> Result<Option<OidcConfig>>;  set_oidc(dir, &OidcConfig);  clear_oidc(dir)      // authority/oidc.toml
InviteOptions { …, require_oidc: Option<bool> }   // None = oui si OIDC configuré ; Some(true) sans config = erreur
AdmitOptions  { …, owner: Option<(String /*owner*/, String /*sub*/)> }
NodeRecord    { …, owner: Option<String> }
JoinHooks { on_prompt: Arc<dyn Fn(&DevicePrompt)+Send+Sync>, cancel: Arc<AtomicBool> }        // Default : affiche sur stderr
join_with_invite_hooks(dir, token, name, port, extra_seeds, hooks)   // join_with_invite[_ex] inchangés (hooks par défaut)
```

## IPC / démon / CLI
```rust
Request::Join { invite, name }          // inchangé ; si OIDC : la réponse arrive dès que le code est connu
Response.prompt: Option<AuthPrompt { verification_uri, verification_uri_complete, user_code, expires_in }>  // adhésion continue en arrière-plan
DaemonStatus { state: …|"joining", pending_auth: Option<AuthPrompt> }  // "joining" = adhésion en cours ; erreur finale : state "needs-join" + error
Request::InviteCreate { …, #[serde(default)] require_oidc: Option<bool> }
Request::OidcSet { issuer, client_id, groups, emails } | OidcShow | OidcClear      // autorité ; Response.oidc: Option<OidcInfo>
NodeInfo.owner: Option<String>
```
- Le démon exécute l'adhésion dans une tâche (`JoinTask`) : `Status` et `Join` ne tiennent plus le verrou de commandes, donc `mesh status` répond
  pendant l'attente de l'humain (« en attente d'authentification » + URL + code). `MESH_INVITE` suit le même chemin (prompt journalisé en WARN).
  `Leave` pendant l'attente annule le polling. Sans OIDC : comportement one-shot identique (la réponse de `Join` arrive après démarrage du mesh).
- CLI : `mesh oidc set --issuer URL --client-id ID [--group G]... [--email E]...`, `mesh oidc show|clear`, `mesh invite [--oidc|--no-oidc]`,
  `mesh join <invitation>` (affiche URL + code puis attend), `mesh nodes` (colonne PROPRIÉTAIRE), `mesh show` (Propriétaire).

## Keycloak de test et e2e
`docker/keycloak/` (compose `quay.io/keycloak/keycloak:26.8.2`, `start-dev`, 127.0.0.1:8080, realm `rust-mesh`, client public `rust-mesh`
avec device grant, mapper `groups`, utilisateurs `alice` (groupe `mesh-users`) et `bob`). Test : `bash scripts/e2e-oidc.sh` (sans sudo).

## Limites (v4)
- Le jeton voyage dans le datagramme UDP `JoinRequest` (CBOR, non chiffré au-delà de l'enveloppe signée) : ~1–2 Ko, peut être fragmenté par IP ; un ID token
  volé (durée de vie courte, 5 min par défaut sous Keycloak) + une invitation valide permettent d'enrôler un autre appareil au nom de l'humain.
- Pas de liaison jeton <-> clé du device (pas de nonce / DPoP) ; pas de ré-authentification au renouvellement (le certificat garde son `owner`).
- Une révocation côté Keycloak (utilisateur désactivé) n'invalide pas les certificats déjà émis : utiliser `mesh revoke` (filtrer `mesh nodes` par propriétaire).
- JWKS uniquement en mémoire : autorité redémarrée pendant une panne Keycloak = pas de nouvelle adhésion OIDC jusqu'au retour de Keycloak.
- Android : `nativeJoinInvite` reste synchrone ; une invitation OIDC y affichera le prompt sur stderr seulement (UI d'authentification à faire).
- Clients privés / secret, PKCE, CA privée pour l'émetteur (webpki-roots uniquement) : non gérés.

---

# Contrats v5 — serveur HTTP du démon : page de statut et portail d'enrôlement

Crate `mesh-web` (axum 0.8 sans les fonctionnalités par défaut, `qrcode` en rendu SVG ; HTML/CSS/JS inline, clair/sombre, aucun framework).
Le démon héberge deux serveurs indépendants. L'UDP WireGuard est inchangé ; seul l'**enrôlement** passe par HTTP(S).

## A. Page de statut par nœud (tous les nœuds)
- Écoute `<IP mesh du nœud>:MESH_WEB_PORT` (défaut 8080 ; `MESH_WEB=off` la désactive). Démarrée avec le moteur (IP mesh connue),
  arrêtée avec lui (`mesh down`, révocation, erreur) et relancée au `mesh up`.
- Lecture seule : `GET /` (état, pairs, carte SVG en étoile, débit calculé côté JS par différence de compteurs), `GET /api/status` (JSON :
  mesh, nœud, IP, certificat, pairs avec `endpoint`, `path` = `lan`|`internet`|`inconnu`, `rtt_ms`, `last_handshake_secs`, `tx_bytes`, `rx_bytes`, `routes`).
- **Contrôle d'accès** : l'IP source de la connexion TCP doit appartenir au CIDR du mesh, sinon `403` (corps neutre). Aucune authentification
  applicative : appartenir au mesh (certificat + WireGuard) en tient lieu.

## B. Portail d'enrôlement (autorité seulement)
Activé par `MESH_PORTAL_ADDR` (ex. `0.0.0.0:8081`) ; absent = désactivé. Démarré si le nœud est l'autorité (sinon avertissement).

### Routes
| Route | Accès | Rôle |
|---|---|---|
| `GET /` | privé | page « Rejoindre le mesh » : QR, création de liens, liste/révocation |
| `GET /api/qr` | privé | `{url, svg, expires_at, private_url}` : code court (10 min, 1 usage) de l'utilisateur, réutilisé tant qu'il reste > 2 min, sinon régénéré |
| `GET /api/codes` | privé | liens actifs (les siens ; tous pour le groupe admin) |
| `POST /api/codes` | privé | `{ttl_secs ∈ {900, 86400, 604800}, max_uses 1..10, note ≤ 80}` -> lien |
| `POST /api/codes/{id}/revoke` | privé | révoque (propriétaire ou admin) |
| `GET /j/{code}` | **public** | page d'atterrissage identique pour tout code (« Ouvrir dans l'app », releases Gitea, `mesh join <lien>`), aucune fuite d'information |
| `POST /api/enroll` | **public** | enrôlement (ci-dessous) |
| `GET /api/info` | **public** | `{name, mesh_id, authority_fingerprint, public_url, private_url}` |
| `GET /.well-known/assetlinks.json` | **public** | Android App Links, paquet `com.rustmesh.vpn`, empreintes `MESH_ANDROID_CERT_SHA256` (liste vide si absente) |

**Séparation public / privé (déploiement)** : la route publique (Cloudflare Tunnel, `mesh.mortier.live`) ne doit exposer QUE les préfixes
`/j/`, `/api/enroll`, `/api/info` et `/.well-known/`, directement vers le port du portail, en **retirant** `X-Forwarded-Email/User/Groups`
côté Traefik. Toute route qui crée, liste ou révoque des codes (`/`, `/api/qr`, `/api/codes…`) est hors de ces quatre préfixes et n'est servie
qu'en privé (`mesh.priv.example.internal`, derrière oauth2-proxy / Keycloak, non joignable depuis Internet). Les quatre préfixes publics ne lisent
et n'exigent jamais d'en-tête d'identité (testé).

### Identité (routes privées)
Seuls `X-Forwarded-Email`, `X-Forwarded-User`, `X-Forwarded-Groups` (liste séparée par des virgules ; barre initiale ignorée) sont lus — oauth2-proxy
avec `--pass-user-headers` les écrase systématiquement. `X-Auth-Request-*` est **ignoré**. Sans en-tête d'identité : `401`. Admin = groupe
`MESH_PORTAL_ADMIN_GROUP` (défaut `admins`). Écritures : en-tête `X-Requested-With: mesh-portal` obligatoire (anti-CSRF : déclenche un preflight CORS
que le portail ne satisfait jamais) sinon `403`. Propriétaire d'un code = e-mail (sinon utilisateur) ; nom inscrit dans le certificat (`MemberCert.owner`)
= utilisateur (sinon e-mail), `owner_sub` = identifiant stable.

### Codes (`authority/portal-codes.json`, 0600, écriture atomique)
- 17 octets aléatoires du système (`getrandom`), 130 bits utilisés, base32 Crockford sans I/L/O/U : 26 caractères (saisie insensible à la casse ; O->0, I/L->1).
- Entrée : `id` public (distinct du code, sert à la révocation), `code`, `owner`, `owner_name`, `note`, `kind` (`link`|`qr`), `created_at`, `expires_at`, `max_uses`, `uses_left`, `revoked`.
- Consommation atomique (un seul verrou) ; usage rendu si l'admission échoue ; 50 liens actifs max par utilisateur ; entrées purgées 24 h après expiration.
- Lien/QR : `{MESH_PUBLIC_URL}/j/{code}#ak={empreinte}`. **Empreinte** = clé publique Ed25519 d'autorité en hexadécimal minuscule (64 car., `mesh_core::authority_fingerprint`).
  Le fragment `#ak=` n'est jamais envoyé au serveur par un navigateur ni par `ureq`.

### `POST /api/enroll`
Requête JSON `{ "code": "…", "join_request": "rmjoin1.…" }` — `join_request` est la `JoinRequest` signée **identique** à celle de l'adhésion hors ligne/en ligne
(CBOR + base64url, preuve de possession vérifiée par `mesh_crypto::verify_join_request`). Réponse `200 {"bundle": "rmadmit1.…"}` (`AdmissionBundle` signé par
l'autorité, même format qu'`admit`). Toute erreur : `{ "error": "demande refusée" }` générique (`400` requête, `403` code, `429` débit, `500`).
Traitement : limite de débit -> normalisation du code -> décrément atomique -> `mesh_node::admit_portal(dir, request, (owner_name, owner))` (même `admit_body` que
`NodeAdmission` : IPAM, révocations, certificat ; sérialisé par un verrou commun avec l'admission UDP) -> journal `info` « nœud admis par le portail » (propriétaire, nom, IP).
Limites : 10 requêtes / min / IP cliente (`CF-Connecting-IP`, sinon premier `X-Forwarded-For`, sinon pair TCP) et 5 tentatives / min / code. Corps ≤ 64 Ko.

### Client : `mesh join https://hôte/j/<code>#ak=<empreinte>`
`mesh_node::join_with_url(dir, url, nom, port, seeds)` (le démon la choisit quand l'« invitation » commence par `http(s)://`, y compris via `MESH_INVITE`) :
1. `#ak` **obligatoire** (sinon refus). 2. `GET /api/info` sur l'hôte du lien : si l'empreinte annoncée ≠ `ak`, abandon avant tout envoi. 3. Si `/api/info` annonce une
`private_url` qui répond en < 2 s avec la même empreinte, elle est utilisée ; sinon l'hôte du lien. 4. `POST /api/enroll`. 5. `check_bundle_authority` : l'empreinte de
`bundle.mesh.authority_key` doit valoir `ak`, puis `apply_bundle` (certificat vérifié avec la clé d'autorité du bundle, node_id/clés locales). Pas d'UDP, pas d'OIDC
(le code, émis après authentification Keycloak du propriétaire, fait foi). `ureq` + rustls (aucun OpenSSL). Android : `nativeJoinUrl(stateDir, url, name)` -> JSON
`{ok, meshIp, meshName}` ou `{ok:false, error}` (comme `nativeJoinInvite`) ; le Kotlin n'est pas modifié ici.

## Variables d'environnement
`MESH_WEB` (`off`), `MESH_WEB_PORT` (8080), `MESH_PORTAL_ADDR`, `MESH_PUBLIC_URL`, `MESH_PRIVATE_URL`, `MESH_ANDROID_CERT_SHA256` (virgules), `MESH_PORTAL_ADMIN_GROUP` (`admins`).

## Sécurité et menaces
- **Code volé / deviné** : 130 bits (inviable à deviner) + limites par IP et par code ; TTL court (15 min, 24 h ou 7 j), usages bornés, révocation immédiate. Un code volé
  pendant sa validité permet d'enrôler un appareil au nom de son propriétaire : préférer 15 min / 1 usage ; le QR d'accueil vit 10 min / 1 usage. `mesh revoke` reste le recours après coup.
- **Rejeu** : le décrément est atomique (testé en concurrence) ; une `JoinRequest` rejouée avec un code épuisé est refusée ; la même clé d'appareil ré-admise garde son IP.
- **MITM côté Cloudflare / Internet** : le lien contient l'empreinte de la clé d'autorité (`#ak`) ; le bundle est refusé si l'autorité diffère, et `/api/info` est comparé avant l'envoi.
  Un MITM peut toutefois lire le code et la `JoinRequest` (clés publiques) et consommer le code avant l'invité (déni de service ciblé) ; il ne peut pas forger de certificat ni
  substituer une autre autorité. Le tunnel TLS Cloudflare termine le TLS : ne pas y transporter de secret autre que le code à courte durée.
- **En-têtes d'identité falsifiés** : `X-Forwarded-*` ne valent que derrière oauth2-proxy. Le port `MESH_PORTAL_ADDR` ne doit être joignable que par oauth2-proxy
  (privé) et Traefik (public, en-têtes retirés) : **NetworkPolicy** côté k8s. Hors proxy, n'importe qui pourrait forger l'identité et créer des liens. Les routes publiques ne les lisent pas ;
  les routes privées répondent 401 sans eux.
- **CSRF** : en-tête personnalisé exigé sur les écritures privées. **XSS** : contenu dynamique inséré par `textContent` ; seul le SVG du QR (produit par le serveur) passe par `innerHTML`.
- **Page de statut** : exposée seulement sur l'IP mesh, clients du CIDR du mesh ; pas d'écriture ; le nom/endpoint des pairs est visible de tout membre (déjà vrai via les Hello).
- **Limites** : limitation de débit en mémoire (remise à zéro au redémarrage) ; l'IP cliente est celle déclarée par le proxy ; pas de journal d'audit au-delà des logs `info`.
- Tests : unitaires `mesh-web` (codes : TTL/usages/révocation/concurrence/persistance ; identité ; accès par CIDR ; portail complet) et `mesh-node` (analyse de lien, `ak`) ;
  e2e `unshare -rn bash scripts/e2e-portal.sh` (portail sur 0.0.0.0 car le nœud B vit dans un autre netns : création du code par en-têtes simulés, `mesh join <lien>`, ping,
  page de statut via le mesh, propriétaire dans `mesh nodes`, code réutilisé refusé, `ak` erroné refusé).

---

# Contrats v6 — topologie du mesh (liens annoncés dans le Hello)

Chaque nœud ne connaît que ses pairs ; pour dessiner la carte complète, le Hello signé périodique transporte les liens de l'émetteur.

## Protocole (`mesh-proto`)
```rust
Hello { …, #[serde(default, skip_serializing_if = "Vec::is_empty")] links: Vec<LinkInfo> }
LinkInfo(NodeId, u8 /*LINK_UNKNOWN 0 | LINK_LAN 1 | LINK_INTERNET 2*/, Option<u32> /*RTT ms*/)   // tableau CBOR, ~23 o
MAX_LINKS = 64 (émission ET réception : open() tronque), MAX_HELLO_BYTES = 1200
encode_hello(identity, sender, ts, Hello) -> paquet   // tronque `links` pour tenir dans 1200 o
```
- Un lien = un pair dont le handshake a moins de 3 min ; chemin déduit de l'endpoint (RFC 1918, lien local, loopback, 100.64/10 = LAN).
- **Compatibilité 0.1.0** : champ optionnel et omis s'il est vide ; un nœud 0.1.0 ignore le champ inconnu (testé dans les deux sens :
  `legacy_hello_still_decodes`), et un Hello 0.1.0 est lu avec `links` vide. Les nœuds 0.1.0 n'annoncent simplement aucun lien.
- Taille : un Hello complet avec 64 liens fait 1919 o ; `encode_hello` le tronque à ≤ 1200 o (environ 30 liens avec un certificat typique).

## Data plane (`mesh-dataplane`)
`Peer.links/links_at` : liens du dernier Hello valide de ce pair, expirés après 5 min (`LINKS_TTL`).
`Status.topology: Vec<Edge { a, b, path: "lan"|"internet"|"inconnu", rtt_ms, source: "local"|"annonce" }>` (`#[serde(default)]`),
arêtes dédupliquées avec `a < b` (node_id hexadécimaux) ; les liens locaux l'emportent sur les annonces. `GET /api/status`
(page de statut) et `nativeStatus` (Android) l'exposent sous `topology`.

## Clients
- Page de statut : toutes les arêtes, clic sur un nœud = liens en évidence + liste « relié à », nœud local sélectionné par défaut.
- Android : idem sur `MeshMapView` (liens annoncés en trait fin, débit pour les liens locaux) ; enrôlement par lien/QR (`nativeJoinUrl`,
  App Links `https://mesh.mortier.live/j/` et `https://mesh.priv.example.internal/j/`, scanner Google Play Services) : voir `android/README.md`.
- Test : `unshare -rn bash scripts/e2e-topology.sh` (3 nœuds, la topologie de C contient l'arête A–B annoncée).

---

# Contrats v7 — inviter depuis n'importe quel membre autorisé, QR multi-entrées, relais d'enrôlement

## Droit d'inviter (`mesh-core`)
Rôle `invite` dans `MemberCert.roles` (déjà un `Vec<String>` : aucun changement de format, anciens certificats lus tels quels).
`mesh_core::roles_allow_invite(&roles)` / `MemberCert::can_invite()` : vrai pour `invite`, `admin` ou `authority` (les deux derniers l'impliquent).
Attribution par l'autorité uniquement : `mesh invite --role invite` (alias `--roles`, invitation en ligne), `AdmitOptions.roles`, ou la case « peut inviter » du portail
(`POST /api/codes {…, can_invite:true}`, **administrateurs seulement**, sinon 403) ; l'API mesh l'accepte aussi des seuls `admin`/`authority`. `CodeEntry.grant_invite` (`#[serde(default)]`)
-> `Redeemed.grant_invite` -> `mesh_node::admit_portal(dir, req, owner, invite: bool)` (rôles `["member","invite"]`).
`Status.authority_ip: Option<Ipv4Addr>` (IP mesh de l'autorité, la nôtre si nous le sommes) et `Status.can_invite: bool` (`#[serde(default)]`) ; exposés par `nativeStatus`.
`mesh_node::NodeRecord.roles`, `invite_caller(dir, ip) -> Result<InviteCaller{name,node_id,owner,roles}, CallerError{NotMember|Revoked|Expired|NoInviteRight|Internal}>` (autorité : IPAM + liste de révocation + expiration).

## API d'invitation par le mesh (autorité)
Servie par le serveur de statut (`<IP mesh>:MESH_WEB_PORT`, clients du CIDR du mesh seulement, 403 sinon) ; démarrée avec le moteur si le nœud est l'autorité.
| Route | Rôle |
|---|---|
| `POST /api/mesh/codes` | `{ttl_secs 60..604800, max_uses 1..10, note ≤ 80, can_invite?}` -> `{id, url, ak, mesh_name, expires_at, uses_left, max_uses, can_invite, note, …}` |
| `GET /api/mesh/codes` | mes codes actifs (tous pour `admin`/`authority`) : `{mesh_name, user, is_admin, codes[]}` |
| `DELETE /api/mesh/codes/{id}` | révocation (propriétaire, ou admin) ; 404 sinon |
| `GET /api/info`, `POST /api/enroll`, `GET /j/{code}`, `GET /.well-known/assetlinks.json` | routes publiques du portail (sans identité), servies aussi ici |
- **Identité = IP source mesh** (WireGuard garantit qu'elle correspond au pair) -> enregistrement IPAM -> certificat. 403 si non membre, révoqué, expiré ou sans droit d'inviter.
- **Anti-CSRF** : `X-Requested-With: mesh-portal` obligatoire sur POST/DELETE (403 sinon), comme le portail.
- **Propriétaire du code** = `owner` du certificat de l'appelant, sinon le nom du nœud ; le nœud admis hérite de ce propriétaire (`MemberCert.owner`). Les codes du portail (e-mail) et du mesh
  (nom d'utilisateur) se retrouvent par `owner` **ou** `owner_name`. Les codes partagent `authority/portal-codes.json` avec le portail (un seul `PortalState` dans le démon).
- Lien du code : `{MESH_PUBLIC_URL}/j/{code}#ak=…` ; sans `MESH_PUBLIC_URL`, `http://<IP mesh>:8080/j/…` (joignable seulement depuis le mesh : utiliser `lan`).

## Relais d'enrôlement (`mesh-web::relay`)
`MESH_RELAY_ADDR` (ex. `0.0.0.0:8081`) sur n'importe quel nœud, ou démarré à la demande (Android : `nativeRelayStart(bindIp, port, authorityIp)`, port 8099 sinon éphémère).
Liste blanche **stricte** : `GET /j/{code}` (alphanumérique ≤ 64), `GET /api/info`, `POST /api/enroll`, `GET /.well-known/assetlinks.json` ; tout le reste -> 404 (jamais `/api/mesh/*`, `/api/codes`, `/`).
Relayé vers `http://<authority_ip>:8080` (par le tunnel). **Aucune identité** : seuls `Content-Type`, `Accept` et `X-Forwarded-For` (IP cliente : `CF-Connecting-IP`, sinon 1er `X-Forwarded-For`, sinon pair TCP) sont transmis ;
`X-Forwarded-Email/User/Groups`, `X-Auth-Request-*`, `Authorization`, cookies, `X-Requested-With` sont retirés. Limite de débit conservée côté relais (10 enrôlements / min / IP, 60 autres routes). Le statut HTTP de l'autorité est conservé ;
503 si l'IP de l'autorité est inconnue (mesh non établi), 502 si elle ne répond pas. Corps ≤ 64 Ko, réponse ≤ 256 Ko. L'autorité est découverte via `Status.authority_ip` (fichier de statut du moteur pour le démon ; statut fixe côté Android).

## QR « multi-entrées »
`https://<public>/j/<code>#ak=<empreinte>&lan=<ip:port>[&sp=<port UDP>]` : paramètres dans le **fragment** (jamais envoyé au serveur), l'URL publique reste valide seule ; `ak` reste obligatoire (le refus s'applique même avec `lan`).
`mesh_node::parse_join_url` -> `JoinUrl { base, code, ak, lan: Option<SocketAddrV4>, lan_udp_port }` (`lan` invalide ou non `ip:port` IPv4 : ignoré ; `sp` : port UDP WireGuard du relais, défaut 51820).
`join_with_url` essaie dans l'ordre : 1. `lan` (si présent, délai 2 s ; `/api/info` doit annoncer `ak`, sinon entrée ignorée), 2. `private_url` annoncée par `/api/info` du lien (2 s, même contrôle), 3. URL publique (`/api/info` avec un `ak` différent : abandon avant tout envoi).
Une erreur de transport passe à l'entrée suivante ; toute réponse HTTP (refus compris) met fin aux essais. Le bundle est de toute façon vérifié (`check_bundle_authority`). Si l'enrôlement a eu lieu par `lan`, `<ip>:<sp>` est ajouté aux seeds
(le relais est un membre : premier pair à contacter, ses hints font découvrir le reste).

## CLI
`mesh invite --qr [--ttl 15m] [--uses 1] [--lan ip:port] [--can-invite] [--note …]` : crée le code par l'API mesh (autorité atteinte par son IP mesh, y compris depuis l'autorité elle-même ; mesh démarré requis), affiche le QR en caractères Unicode (stderr) et le lien (stdout).
Refus lisibles : « ce nœud n'a pas le droit d'inviter », autorité injoignable / trop ancienne (404). `mesh invite --role invite` (sans `--qr`) émet une invitation en ligne dont le nœud aura le droit d'inviter.

## Android (JNI)
`nativeIdentity(stateDir)` (`{canInvite,isAuthority,…}`), `nativeInviteCreate(authorityIp, ttl, uses, note)`, `nativeInviteRevoke(authorityIp, id)`, `nativeQr(text)` (matrice `0`/`1`), `nativeRelayStart(bindIp, port, authorityIp)` / `nativeRelayStop()`.
Écran « Inviter un appareil » (`InviteActivity`, bouton visible si VPN actif et `can_invite`) : code 15 min / 1 usage, relais sur l'IP Wi-Fi, QR plein écran (rendu Canvas de la matrice Rust), compte à rebours, « Partager le lien » (`ACTION_SEND`) ; relais arrêté et code révoqué à la fermeture ou à l'expiration.
L'app n'est pas exclue de son propre VPN : le socket sortant du relais vers l'IP de l'autorité (dans le CIDR du mesh) emprunte le tunnel.

## Sécurité (v7)
- Un membre avec le droit d'inviter peut enrôler des appareils sous son identité : à n'accorder qu'aux appareils de confiance (révocation par `mesh revoke`, codes révocables, 50 codes actifs max par propriétaire).
- L'API mesh ne repose que sur l'IP source mesh : elle n'est jamais publiée ni relayée (liste blanche du relais, test dédié).
- Un relais malveillant (membre) peut lire code et `JoinRequest` en transit sur le LAN (HTTP clair) et consommer le code (déni de service) ; il ne peut ni forger de certificat ni changer d'autorité (`ak`).
- Limites : HTTP clair sur le LAN (le code est à usage unique et court) ; `lan` IPv4 seulement ; l'autorité découverte par le relais suppose le même `MESH_WEB_PORT` sur tous les nœuds.
- Tests : unitaires `mesh-core`, `mesh-node` (ordre lan -> privé -> public avec `ak`, `invite_caller`), `mesh-web` (API mesh refusée à un non-membre / sans droit / révoqué, CSRF, relais), `mesh-android` ; e2e `unshare -rn bash scripts/e2e-relay.sh`.

# Contrats v8 — fail fast et relais WSS (0.3.0)

## Invariant fail fast (appliqué)

Tout client qui ne présente pas une clé ou un justificatif valide est rejeté immédiatement : connexion/datagramme
abandonné, aucune session ni tampon conservé, aucune écriture. Les vérifications vont de la moins coûteuse à la plus coûteuse.

- **WireGuard UDP** (`mesh-dataplane`, `State::classify`) : une initiation passe d'abord par `RateLimiter::verify_packet`
  de boringtun (mac1 BLAKE2s, sans DH ; sous charge > 50 initiations/s, cookie mac2 exigé) ; seule une initiation au mac1
  valide coûte le DH de `parse_handshake_anon`. Les `Tunn` des pairs partagent ce limiteur (`reset_count` à chaque tick).
  Test : `initiation_au_mac1_faux_rejetee_avant_tout_dh` (1000 initiations forgées : 0 réponse, 0 pair, rejet < 1 ms chacune).
- **Enrôlement** (`/api/enroll`, portail et relais d'enrôlement) : limite de débit IP, puis taille du corps
  (`ENROLL_MAX_BODY` = 16 Kio ; `Content-Length` refusé avant toute lecture, lecture arrêtée à la limite), forme JSON, code
  (recherche en lecture seule `CodeStore::is_valid_code`), et SEULEMENT ENSUITE consommation du code et décodage de la
  JoinRequest. Échec : 403 générique, aucune écriture du magasin de codes. Tests : `enrolement_fail_fast_sans_ecriture`,
  `corps_trop_gros_refuse_avant_lecture_et_sans_relayer`.

## Relais WSS `/relay` (implémenté côté serveur)

Voir `crates/mesh-web/src/relay_ws.rs` et PROGRESS.md (« 0.3.0 en cours »). Premier message CBOR `ClientHello{cert, ts, nonce[16], sig}`
(signature Ed25519 de `mesh_id || ts || nonce` avec le contexte `rust-mesh/relay-auth/v1\0`, clé = `cert.identity_key`) ; réponse `OK` ; trames binaires
`[node_id:16][charge]`. Variables : `MESH_RELAY_WS=on` (avec `MESH_RELAY_ADDR`), `MESH_K8S_LEADER_LEASE`.

## Chemin `relay` (implémenté)

- Client : `MESH_RELAY_URL` ou `relay_url` (node.toml, déduit du lien d'enrôlement). Après l'accueil `OK`, trames `[dest:16][paquet]` ; `dest` = `0…0` pour « n'importe quel nœud du relais » (amorçage d'un client sans pair connu : le Hello est remis au moteur du pod).
- Entre pods : `Message::RelayFrame{src, dest, payload ≤ 2048}` dans l'enveloppe de contrôle signée par le pod porteur ; vérification dans l'ordre taille -> décodage -> horodatage -> émetteur connu -> taille de charge -> signature. Un seul saut (le destinataire final n'est atteint que s'il est le pair ou un client WSS du pod).
- Hello : `relay_clients: Vec<NodeId>` (absent si vide, compatible 0.2.x). `LinkInfo` : `LINK_RELAY = 3`. `Status.peers[].path` : `lan` | `internet` | `relay` | `inconnu`.
- Bascule : 8 s sans trafic direct authentifié -> relais ; handshake direct tenté dès qu'un Hello direct arrive (3 s entre deux essais) ; direct prioritaire tant qu'il a reçu un paquet authentifié dans les 5 dernières secondes.
- Tests : `bash`/`unshare -rn bash scripts/e2e-relay-ws.sh` (C sans UDP -> ping C<->B par le relais, chemin `relay`, client sans certificat rejeté en < 100 ms, puis UDP débloqué -> `direct`).

# Contrats v9 — correctifs relais, URL de relais annoncée, politique d'endpoints (0.3.1)

Rétrocompatible avec 0.3.0 : tous les ajouts sont des champs / paramètres optionnels ignorés par les anciens nœuds.

## Bascule vers le relais (corrige le battement direct/relais)

Un lien au repos ne reçoit que des keepalives (~25 s) : le silence n'est donc pas un signe de panne. Un pair ne bascule sur le relais
(`State::relay_fallback`) que si une **initiation de handshake envoyée en direct** (hors adresse virtuelle du relais) est restée **sans
réponse directe authentifiée** depuis `RELAY_AFTER` (8 s). `Peer::note_tx` arme l'attente, `Peer::direct_unanswered` la teste. Un lien avec un
handshake récent et rien en vol reste direct ; si le chemin direct tombe, boringtun réinitie au bout de ~15 s sans réponse, ce qui déclenche la bascule.

## Client WSS (journalisation et délais)

Chaque échec de session est journalisé en WARN (`relais WSS : session échouée`, avec l'étape : DNS, TCP vers `ip:port`, TLS, WebSocket,
accueil) et la prochaine attente. Délais par étape : DNS 10 s, TCP 5 s **par adresse** (IPv4 d'abord), TLS 10 s, WebSocket 10 s, accueil 5 s.
L'en-tête `Host` omet le port par défaut. Android : le journal `tracing` va vers logcat (tag `rust-mesh`, INFO).

## URL de relais annoncée par l'autorité

- `Hello.relay_url: Option<String>` (CBOR, `serde(default, skip_serializing_if)`) : URL publique du relais de l'émetteur.
  L'autorité la dérive de `MESH_PUBLIC_URL` (`https://h` -> `wss://h/relay`, `EngineConfig.announce_relay_url`).
- Seule l'URL émise par l'**autorité** (certificat dont `identity_key` = clé d'autorité) est retenue, et seulement par un nœud sans `relay_url` ;
  forme `ws(s)://`, ≤ 256 octets, ASCII imprimable. Le nœud la persiste dans `node.toml` (`Persist::save_relay_url`, jamais d'écrasement) et le
  moteur démarre le client WSS à chaud. `MESH_RELAY_URL` et un `relay_url` déjà configuré priment.
- Limite : l'annonce voyage dans un Hello (UDP direct ou relayé) ; un nœud qui n'a aucun chemin vers l'autorité ne peut pas l'apprendre.


## Politique d'endpoints : dedans / dehors

Un nœud est **à l'intérieur** (`State::inside`, `Status.internal_network`) si l'une de ses adresses locales IPv4 appartient à un réseau interne :
`MESH_INTERNAL_CIDRS` (liste séparée par des virgules), sinon `internal_cidrs` de `node.toml`, sinon `192.168.0.0/16` + `10.42.0.0/16` (LAN du homelab et
pods k3s ; `mesh_node::DEFAULT_INTERNAL_CIDRS`). Liste vide = jamais à l'intérieur. Réévalué toutes les 60 s avec les adresses locales.

- **À l'intérieur** (derrière le NAT du homelab, aucun port ouvert, infra-0004) : le Hello ne publie PAS l'endpoint public vu par les pairs
  (`observed`) ; il publie ses adresses locales et `relay_url` (point d'entrée externe : `wss://mesh.mortier.live/relay`). Un lien d'invitation créé de
  l'intérieur porte `lan=<ip:port du relais local>` en plus du lien public ; jamais l'IP publique du homelab.
- **Dehors** (4G, portable hors du domicile) : le Hello publie l'endpoint public (reflexif) pour le P2P, et un lien d'invitation porte
  `pub=<IP publique vue par les pairs>:<port HTTP du relais de l'appareil>` : l'appareil est lui-même une entrée.
- Lien : `#ak=…[&lan=ip:port][&pub=ip:port][&sp=udp]`. `pub=` n'accepte qu'une IPv4 globale (ni privée, loopback, lien-local, documentation). Ordre d'essai :
  `lan` (2 s) -> `pub` (3 s) -> URL privée annoncée par `/api/info` -> URL publique du lien ; chaque entrée est vérifiée par `/api/info` (empreinte `ak`) avant
  tout envoi, une autre autorité l'écarte. Si l'entrée `lan`/`pub` est utilisée, `ip:sp` (port UDP, défaut 51820) devient seed du nouveau nœud. 0.3.0 ignore `pub=`.
- API : `mesh_node::link_entries(relay, internal, observed)`, `mesh invite --qr --lan <ip:port du relais>` choisit `lan=` ou `pub=` selon `internal_network`;
  l'application Android fait de même (`InviteActivity`).
- Limite : le port UDP annoncé dans `pub=` est `sp` (port d'écoute) et non le port traduit par le NAT ; un appareil sur CGNAT 4G n'est en pratique pas joignable de l'extérieur.

## Amorçage par le relais : l'autorité connue dès l'enrôlement

- `AdmissionBundle.authority_cert: Option<SignedCert>` (serde default, absent d'une autorité 0.3.0) : certificat de l'autorité (clé WG, IP mesh, node_id),
  lu dans `cert.toml` de l'autorité à l'admission. Le membre le vérifie, l'écrit dans `authority_cert.toml` et le passe au moteur
  (`EngineConfig.authority_cert`) : l'autorité est un **pair dès le démarrage** (`State::seed_authority`).
- Nœud déjà enrôlé sans ce fichier : le premier Hello de l'autorité le fait apprendre et persister (`Persist::save_authority_cert`, jamais d'écrasement).
- Un pair sans endpoint ni candidat direct (l'autorité du bundle, seeds injoignables) passe sur le relais d'emblée (`relay_fallback`) ; tant qu'il n'a jamais
  fait de handshake, une initiation WG lui est envoyée par le relais toutes les 5 s (`on_hello_tick`). Son Hello part par le relais WSS : le pod qui porte
  le client le transmet à l'autorité par une `RelayFrame` (un saut, Contrats v8) ; la réponse revient par le pod porteur (`carriers`).
- Sans certificat d'autorité (ancien enrôlement) l'amorçage reste celui de v8 : Hello vers `0…0` (n'importe quel pod), puis hints.
- Journal INFO : client (`premier paquet envoyé/reçu par le relais`, `première trame reçue du relais WSS`, `amorçage par le relais`, bascule), serveur
  (`client authentifié`, `trame transmise à un autre nœud du mesh`). Un contrôle reçu par le relais et rejeté (ex. horloge décalée de plus de 2 min) est journalisé en WARN.
- Compatibilité : le serveur (pods, autorité) n'a pas besoin d'être en 0.3.1 pour que le client relaie ; seul le bundle doit venir d'une autorité 0.3.1 pour porter `authority_cert`.

---

# Contrats v10 — remplacement d'identité à l'enrôlement, pairs hors ligne (0.3.2)

Compatible 0.3.1 dans les deux sens (champs `serde(default)`).

## Remplacement d'une ancienne identité (`replaces`)

Un appareil qui s'enrôle à nouveau dans le MÊME mesh (changement de mesh d'Android qui supprime `node.toml`, réinstallation avec
sauvegarde, ancien `node_id` perdu) obtenait un nouveau `node_id` et laissait l'ancien « actif » dans le registre et sur les cartes.

- `JoinRequestBody.replaces: Vec<ReplaceProof>` (absent = vide, omis à la sérialisation). `ReplaceProof { node_id, signature }` : `node_id` est
  l'**ancien** nœud, `signature` est celle de l'ancienne clé d'identité (contexte `rust-mesh/replace/v1`) sur un `ReplaceStatement`
  `{ old_node_id, new_node_id, new_identity_key, new_wg_key, created_at }` : la preuve est liée à la nouvelle demande et ne se rejoue pas.
  `mesh_crypto::{sign_replace_proof, verify_replace_proof}`.
- Côté appareil (`mesh_node::new_join_body`) : anciennes identités cherchées dans le répertoire d'état (`backup-*/node.toml` et `cert.toml`, créés par
  l'app Android) ; la clé qui signe est celle dont la clé publique figure dans l'ancien `cert.toml` (clé courante conservée par Android, ou
  `backup-*/identity.key`) ; sans ancien certificat, la clé courante est essayée. Les trois chemins d'adhésion (lien HTTPS, invitation UDP, `mesh request`) l'emploient.
- Côté autorité (`admit_body`, sous le verrou d'admission) : pour chaque preuve (8 au plus) le nœud doit exister dans l'IPAM, ne pas être l'autorité ni
  la nouvelle demande, et la signature doit vérifier avec l'`identity_key` de son DERNIER certificat émis. Alors : liste de révocation signée, version + 1,
  écrite AVANT l'IPAM (motif « remplacé par … »), IP de l'ancien nœud libérée puis réutilisée pour le nouveau (sauf `--ip`). Un nœud déjà révoqué est toléré.
  **Sans preuve valide, rien n'est révoqué** : détenir un code ne permet jamais d'évincer un autre nœud (preuve forgée avec une autre clé, rejouée sur une autre
  demande, visant l'autorité : tests).
- Diffusion : l'admission par UDP (`Admission::current_revocations`) et par le portail (`PortalState::set_crl_sink`, branché sur `EngineCmd::Revocations`
  par le démon) applique la nouvelle liste dans le moteur et la pousse aux pairs. `mesh_node::admit_portal` renvoie en plus `Option<SignedRevocationList>`.

## Pairs hors ligne

- `PeerStatus.offline` et `PeerStatus.last_seen_secs` (serde default). Dernier signe de vie : Hello valide, paquet WireGuard reçu, handshake, création de
  l'entrée, ou lien frais annoncé par un autre pair. Sans signe de vie depuis **10 min** (`PEER_OFFLINE_AFTER`) : `offline = true`.
- Un pair sans signe de vie depuis **1 h** (`PEER_FORGET_AFTER`) est oublié (il revient par son Hello ou les hints s'il existe encore).
- Android (carte, liste, « Pairs : n (+ k hors ligne) »), page web (`/api/status`, carte et tableau, « n pair(s) joignable(s) ») et `mesh status` grisent / marquent
  « hors ligne » ; les révoqués n'apparaissent jamais (ils sont retirés des pairs à la révocation). Source des fantômes : la table de pairs du moteur,
  qui ne retirait un pair qu'à l'expiration de son certificat.

## Nom public par mesh (rien en dur)

- L'URL publique d'un mesh ne vient que de la configuration : `MESH_PUBLIC_URL` / `MESH_PRIVATE_URL` (autorité) -> lien d'invitation (`https://<hôte>/j/<code>#ak=…`),
  `/api/info` (`public_url`, `private_url`), `relay_url` du bundle et du Hello. Forme cible décidée : `https://<uuid du mesh>.mortier.live` ; `mesh.mortier.live` est
  seulement le déploiement homelab actuel. Plus aucun nom d'hôte n'est utilisé comme comportement dans le code Rust, les scripts ou l'app Kotlin (le filtre App Links d'Android
  est passé à `*.mortier.live`).
- `MeshId::uuid()` (8-4-4-4-12). Exposé par `GET /api/info` (`mesh_uuid`, en plus de `mesh_id` hexadécimal), `Status.mesh_uuid`, `/api/status` (`mesh_uuid`),
  `mesh status` (ligne `UUID :`) et `mesh status --json` (`mesh.mesh_uuid`), pour que l'auteur GitOps nomme l'hôte. Voir « Déployer un mesh » dans `docker/README.md`.

# Contrats v11 — autorité répliquée par Raft, chiffrée au repos (0.4.0)

Compatible 0.3.2 pour les membres : aucun changement de format de message ; seuls les nœuds portant le rôle `authority` changent. Une autorité à
UNE réplique, sans `MESH_RAFT`, se comporte exactement comme avant.

## Modèle

- L'autorité devient un service de **3 répliques identiques** (StatefulSet), chacune : votante Raft, relais WSS, portail d'enrôlement. Les appareils
  restent des membres sans état Raft. Un mesh créé depuis un téléphone n'a qu'un votant (pas de `MESH_RAFT`).
- Chaque réplique a sa propre identité de nœud (certificat avec le rôle `authority`, émis par la clé d'autorité) ; la **clé d'autorité** (celle de
  `MeshParams.authority_key`) est répliquée dans l'état Raft. Le fondateur garde `identity.key` == clé d'autorité ; les autres répliques la stockent dans
  `authority/authority.key.sealed` (chiffrée par la clé d'état) ou, sans clé d'état, `authority/authority.key` (0600). `mesh_node::load_authority_key` choisit.
- Les messages signés par « l'autorité » (JoinResponse, RenewResponse) sont signés par la clé d'autorité (`EngineConfig.authority_signer`), pas par
  l'identité du nœud. Un pair est reconnu comme autorité si son certificat a le rôle `authority` (ou si sa clé EST la clé d'autorité).

## État répliqué et commandes (`mesh_node::authority`)

`AuthCmd` : `Admit` (admission + remplacement d'identités + usage d'invitation, une seule commande), `Revoke`, `Renew`, `Files` (import / instantané),
`Ext` (codes du portail, `CodeOp` : Insert / Redeem / Refund / Revoke). Chaque commande porte `now` et la durée de vie résolue : l'application est
déterministe (Ed25519 déterministe), donc l'IPAM, la CRL (version), le compteur de série, les invitations et les codes sont identiques sur les 3 répliques.
Une erreur métier (révoqué, invitation épuisée, code invalide) est une réponse `error` sans changement d'état. Écritures : `authority::submit` (backend Raft
s'il est enregistré, sinon application locale).
Politique répliquée avec l'état : durée de vie des certificats (dans la commande), configuration OIDC (`authority/oidc.toml`, fichier d'instantané). L'URL
publique et les CIDR internes restent des variables d'environnement par pod (GitOps, identiques sur les 3 répliques).

## Transport (`mesh-raft::net`)

TCP, trames `u32` + JSON, port `MESH_RAFT_ADDR` (défaut 7400) sur l'IP mesh (annoncée `ip_mesh:port`). Poignée de main mutuelle : défi du serveur, certificat +
signature du défi par le client, preuve du serveur ; chaque côté exige un certificat signé par l'autorité du mesh, non expiré, non révoqué, **rôle `authority`**.
Rien n'est lu avant la poignée de main. Le trafic circule dans le tunnel WireGuard. Un suiveur transmet une écriture au leader (`Req::Forward`) ; pendant une
élection l'écriture est retentée (12 s) puis refusée.

## Chiffrement au repos

`raft/raft.state` (vote, journal, instantané) est scellé en **XChaCha20-Poly1305** (nonce aléatoire de 192 bits par écriture, AAD fixe) avec la clé de
`MESH_STATE_KEY_FILE` (32 octets bruts, 64 hex ou 44 base64). Avec plus d'une réplique (`MESH_RAFT_REPLICAS` / `MESH_RAFT_PEERS`) la clé est **obligatoire** :
le démon refuse de démarrer. Un magasin scellé avec une clé absente ou fausse est refusé ; un magasin en clair est relu et réécrit scellé si une clé est donnée.
La clé d'autorité n'existe sur disque qu'en `authority.key.sealed` quand une clé d'état est configurée. Non couverts (limites) : IPAM, CRL, invitations, codes et OIDC sont
matérialisés en clair sous `authority/` (comme avant, 0700) et `identity.key` du fondateur reste en clair (clé d'autorité d'une autorité unique, jusqu'à FROST).

## Amorçage, ajout de répliques, migration

- Magasin vide + clé d'autorité locale (fondateur, ou **import d'une autorité unique existante**) : `initialize` à un votant, puis première entrée `Files`
  = instantané de l'état local (IPAM, révocations, invitations, codes, OIDC, clé d'autorité). Aucun appareil à réenrôler : mesh_id, clé d'autorité, certificats et
  CRL sont inchangés.
- Le **leader** découvre (par les pairs du mesh portant le rôle `authority`, filtrés par `MESH_RAFT_PEERS`) les répliques absentes, les ajoute comme apprenantes (elles
  reçoivent l'instantané, donc la clé d'autorité), puis les promeut votantes. Une réplique qui vient de recevoir la clé redémarre son moteur une fois pour servir le portail.
- Élection : la direction Raft remplace le Lease Kubernetes pour le point d'entrée (`MESH_K8S_LEADER_LABEL=on` pose `rust-mesh.mortier.live/leader=true` selon Raft ;
  `MESH_K8S_LEADER_LEASE` reste disponible mais ne doit plus être combiné). Portail et relais fonctionnent sur chaque réplique (codes répliqués).

## Variables

`MESH_RAFT=on`, `MESH_RAFT_ADDR`, `MESH_RAFT_PEERS` (noms des répliques), `MESH_RAFT_REPLICAS`, `MESH_STATE_KEY_FILE`, `MESH_K8S_LEADER_LABEL`.
Statut : `PeerStatus.roles`.

## Limites

- Les écritures bloquent la boucle du moteur le temps d'un tour Raft (quelques ms ; jusqu'à 12 s sans quorum) : un moteur d'autorité sans quorum n'admet pas.
- Renouvellement de la liste de membres : pas de retrait automatique d'une réplique (à faire à la main) ; adresses mesh supposées stables (IP mesh fixe par certificat).
- Rejeu possible d'une commande si le processus meurt entre l'application et l'écriture de `last_applied` (admission idempotente par node_id).
- FROST (clé d'autorité jamais entière) : étape suivante ; ici chaque réplique détient la clé d'autorité.

# Contrats v12 — nœud de sortie Internet (« exit node », 0.4.0)

Un appareil (client) envoie TOUT son trafic Internet par un nœud de sortie du mesh choisi. Compatible 0.3.2 : tous les champs ajoutés ont une valeur par défaut
serde ; un nœud 0.3.2 ignore l'annonce (champ inconnu) et n'en propose pas.

## Offrir une sortie (rôle + opt-in)

- **Rôle `exit`** (`mesh_core::ROLE_EXIT`, `MemberCert::can_exit`) : décerné UNIQUEMENT par l'autorité, jamais implicite (`admin` et `authority` ne le donnent pas).
  À l'invitation : `mesh invite --role exit` (hors `--qr`). Sur un nœud existant : `mesh grant <nœud> exit` (`--remove` pour retirer ; aussi `invite`) sur l'autorité
  -> `mesh_node::set_role` met à jour le rôle dans l'IPAM ; le certificat est ré-émis (nouvelle série) par le chemin de renouvellement existant (`renew_cert` reprend
  les rôles de l'IPAM). Prise en compte au prochain renouvellement, ou tout de suite avec `mesh renew` sur le nœud cible (IPC `Renew` -> `EngineCmd::RenewNow` :
  `needs_renewal` ignore la règle des 2/3 de vie). Pour l'autorité elle-même le certificat local est ré-émis immédiatement (redémarrer le démon).
- **Opt-in local** : `MESH_EXIT_NODE=on|off` (prioritaire) ou `mesh exit offer on|off [--dns IP]` (persisté : `node.toml` `exit_offer`, `exit_dns` ; `MESH_EXIT_DNS` prioritaire).
  Sans le rôle, `mesh exit offer on` est refusé (message clair) et le moteur n'annonce rien (avertissement au démarrage).
- **Annonce** : `Hello.exit: Option<ExitOffer { v4: bool, v6: bool, dns: Option<IpAddr> }>` (`serde(default, skip_serializing_if = none)`). `v6` est réservé et toujours
  `false` (le plan de données ne porte pas IPv6). `dns` : résolveur que les clients utilisent à travers le tunnel ; absent : ils gardent le leur, mais via le tunnel.
- **Garde à la réception** (`mesh_dataplane::exit::accept_offer`) : l'annonce d'un pair n'est retenue que si le CERTIFICAT VÉRIFIÉ de l'émetteur porte le rôle `exit`
  (et `v4`) ; sinon ignorée (test `exit_annonce_ignoree_sans_role`). `Peer.exit` est recalculé à chaque Hello (retrait de l'offre ou du rôle = sortie retirée de la liste).

## Plan de données côté sortie (Linux seulement)

- `mesh_platform::enable_subnet_router(.., exit = true)` : `ip_forward = 1` (non réécrit s'il vaut déjà 1 : pod) et table nft `inet rust_mesh` **recréée** (idempotente) :
  `forward` accepte `iifname/oifname mesh0`, `postrouting` : `ip saddr <CIDR du mesh> oifname != "mesh0" masquerade` (une seule règle, englobe celle des sous-réseaux
  annoncés). Retirée au Drop du garde (arrêt du démon). L'image `docker/Dockerfile` contient déjà `nftables` et `iproute2`.
- Aucune règle d'allowed-IPs particulière : un paquet d'un pair est accepté si sa SOURCE est dans les allowed-IPs du pair ; la destination est libre (le noyau route et
  masquerade). Le contrôle est donc côté offre (rôle + opt-in), pas côté paquet. Docker positionne la policy FORWARD à DROP : voir la note de `enable_subnet_router`.
- Windows / macOS : offrir une sortie n'est pas pris en charge (erreur claire de `mesh exit offer on` ; ignoré au démarrage avec avertissement).

## Liste et choix (client)

- `Status` (serde default) : `exit_offering`, `exit_nodes: Vec<ExitNodeStatus { node_id, name, mesh_ip, online, path, rtt_ms, last_handshake_secs, dns, selected }>`,
  `exit_selected` (node_id), `exit_route_on`, `exit_kill_switch`, `exit_allow_lan`. Les mêmes champs sont dans `/api/status` (page web : carte « Sorties Internet »),
  `mesh exit list [--json]` (`*` devant la sortie choisie) et `mesh status` (ligne `Sortie :`) ; Android : Paramètres > « Nœud de sortie ».
  `online` = tunnel établi et signe de vie < 10 min ; `path` = `lan` / `internet` (direct) ou `relay`.
- IPC : `ExitUse { target }` (nom, node_id ou préfixe >= 4 car. d'un nœud de `exit_nodes`), `ExitOff`, `ExitOptions { kill_switch, allow_lan }`, `ExitOffer { on, dns }`,
  `Grant { target, role, remove }`, `Renew`. Persisté dans `node.toml` : `exit_node` (hex), `exit_kill_switch` (défaut false), `exit_allow_lan` (défaut true) ;
  appliqué à chaud par `EngineCmd::SetExit(ExitSelection)` (aucun redémarrage). `mesh exit use <nœud> [--kill-switch|--no-kill-switch] [--lan|--no-lan]`, `mesh exit off`.
- **Table de routage** : la sortie choisie (annonce valide) reçoit `0.0.0.0/0` dans la table du moteur ET dans ses allowed-IPs (sans quoi le trafic de retour, de source
  Internet, serait rejeté comme usurpé) ; le plus long préfixe gagne : le CIDR du mesh et les sous-réseaux des pairs gardent leur pair. Sans sortie choisie, `0.0.0.0/0` n'est dans aucune table.
- **Route système** (`RouteSink::set_exit(&ExitRouting { default_route, dns, allow_lan })`, appelée seulement sur changement) : `exit::route_wanted` décide.
  Rien de choisi : non. **Kill switch** : oui toujours (sortie perdue ou inconnue : l'Internet est bloqué, le moteur n'a pas de pair joignable). Sans kill switch : oui quand la
  sortie est joignable (annonce valide + tunnel établi), conservé 15 s (`EXIT_GRACE`) après sa disparition, puis **repli direct** ; au démarrage et à chaque changement de sortie
  ou de kill switch, la route ne repart que quand la sortie est joignable.
- **Linux** (`mesh-platform`) : route `default dev mesh0` dans la table 5274 (règle `not fwmark 0x5274 -> table 5274`, après la règle `main` filtrée par
  `suppress_prefixlength 0` : toute route spécifique de `main`, donc le réseau local et les routes connectées, l'emporte -> `allow_lan` y est **toujours** vrai ;
  `--no-lan` n'a pas d'effet sous Linux). IPv6 : route `unreachable default` dans la table 5274 (et règles `-6`), car IPv6 n'est pas porté : sans elle il sortirait en clair.
  Les sockets du démon sont marqués `SO_MARK 0x5274` et ne bouclent pas : UDP (`bind_udp`) et TCP du relais WSS (`mesh_dataplane::set_socket_protect(mesh_platform::protect_socket)`,
  appelé avant `connect`, comme `VpnService.protect` sur Android). Dernières adresses résolues du relais gardées si le DNS échoue (il passe par la sortie).
  Les clients HTTP d'enrôlement (ureq) ne sont pas marqués : ils n'ont lieu qu'avec le moteur arrêté, ou atteignent l'autorité PAR la sortie (aucune boucle : ils ne transportent pas le tunnel).
  **DNS** : si la sortie annonce un résolveur et que `resolvectl` existe : `resolvectl dns mesh0 <ip>`, `domain mesh0 ~.`, `default-route mesh0 yes` ; retrait : `resolvectl revert mesh0`.
  Sans systemd-resolved : avertissement, le résolveur courant est conservé (ses requêtes passent par le tunnel).
  Limites : un nœud qui SERT des connexions publiques (relais WSS, portail) ne doit pas utiliser de sortie (ses réponses partiraient dans le tunnel) ; le DNS par lien n'est pas rétabli après crash du démon.
- **Android** (`mesh-android`, Kotlin) : `nativeConfig` ajoute un bloc `exit` (`include` `0.0.0.0/0`, `exclude` = réseaux locaux RFC 1918/lien local/CGNAT/multicast privés de l'espace du mesh,
  `complement` = routes équivalentes pour Android < 13, `dns`, `blockV6`). `VpnService` : `addRoute(0.0.0.0/0)` + `excludeRoute` (API 33+) ou routes complémentaires, `addRoute(::/0)` (IPv6 bloqué),
  `addDnsServer` (DNS annoncé par la sortie, sinon `1.1.1.1` / `9.9.9.9` joints par le tunnel). `protect()` : socket UDP (Kotlin) ET sockets TCP du relais WSS
  (`nativeSetProtector(service)` mémorise JavaVM + service ; le crochet `set_socket_protect` appelle `VpnService.protect(fd)` par JNI avant chaque `connect`). Changement de sortie ou d'options :
  `nativeExitSet` (écrit `node.toml`) puis `ACTION_RESTART` (VPN reconstruit). Sans kill switch, le service surveille `exit_route_on` (toutes les 3 s, 2 relevés concordants) et reconstruit le
  VPN sans/avec la route par défaut (repli direct / retour) ; il applique aussi le DNS annoncé. `EngineConfig.exit_route_assumed` aligne le moteur sur le VPN construit.
  Les routes de sous-réseaux des pairs ne sont pas exclues du tunnel (déjà une limite d'Android : routes apprises seulement à l'établissement).
- Windows / macOS : choisir une sortie n'est pas pris en charge (`mesh exit use` : « non pris en charge sur cet OS » ; un `exit_node` présent dans `node.toml` est ignoré avec avertissement).

## Sécurité

- Un nœud de sortie voit en CLAIR le trafic Internet de ses clients (comme un fournisseur de VPN) : d'où le rôle accordé par l'autorité (jamais implicite) PLUS l'opt-in local, et un
  choix explicite côté client (rien n'est choisi par défaut ; les annonces d'un nœud sans rôle sont ignorées).
- Aucune connexion entrante depuis Internet n'atteint le client (aucun port ouvert, infra-0004) : seules les réponses de ses flux sortants reviennent (NAT de la sortie, `ip saddr` = IP mesh du client).
- Le trafic entre membres du mesh reste de bout en bout (WireGuard) : le CIDR du mesh et les sous-réseaux des pairs ne passent jamais par la sortie (plus long préfixe).
- Le Hello reste signé, non chiffré : l'annonce (DNS, offre) est visible comme le reste des métadonnées.
- Kill switch : sans lui, une sortie défaillante fait repasser le trafic EN DIRECT (comportement voulu, mais l'IP réelle réapparaît) ; l'activer pour garantir que rien ne sort hors du tunnel.
- Tests : garde de rôle (`exit_annonce_ignoree_sans_role`, `garde_de_role`), table de routage (`exit_route_par_defaut_vers_la_sortie_choisie`, `sortie_par_defaut_et_routes_specifiques`),
  exclusions du réseau local (`exclusions_du_reseau_local`, `complementaire_pour_android_ancien`), kill switch et repli (`kill_switch_et_repli`, `exit_kill_switch_et_repli_direct`),
  persistance (`selection_de_sortie_persistee_et_roles`), compatibilité Hello 0.3.2 (`hello_exit_compatible_0_3_2`), règles nft et commandes `ip` / `resolvectl` (`mesh-platform`).
---

---

# Contrats v13 : quorum en mémoire, contexte du mesh, promotion des votants, FROST (0.5.0)

> Ajouts seulement : un nœud 0.4.x ignore tout ce qui suit (champs `serde(default)`, aucun message nouveau envoyé à un pair qui ne l'annonce pas). État : le quorum en mémoire, le contexte, la promotion et le retrait des votants révoqués sont **branchés** ; FROST est livré sous forme de **bibliothèque testée** (`mesh_crypto::threshold`), pas encore branchée à la signature de l'autorité (voir « Limites »).

## 1. Quorum Raft en mémoire (`MESH_RAFT_STORAGE`)

| Valeur | Effet |
| --- | --- |
| `memory` (défaut avec `MESH_RAFT=on`) | journal, vote et instantanés uniquement en RAM (`mesh_raft::Storage::Memory`, `Store::memory`) ; durabilité = quorum (2 répliques sur 3). Une réplique relancée repart **vide** (même `node_id` ou non) et rattrape le leader par instantané. `MESH_STATE_KEY_FILE` n'est plus exigé. |
| `disk` | comportement 0.4.x : `raft/raft.state`, scellé par `MESH_STATE_KEY_FILE` (obligatoire dès 2 répliques). |

Les fichiers de la machine à états (`authority/ipam.toml`, `revocations.toml`, `authority/invites.toml`, `context.toml`…) restent des fichiers du dossier d'état : en mode mémoire, ce dossier doit lui-même être en RAM (`emptyDir` avec `medium: Memory` en k3s, voir docker/README.md). Un mesh à une réplique est inchangé (mode `memory` ou `disk`, sans clé).
`MESH_INIT_NODE=<nom>` : seul le nœud de ce nom fonde le mesh (pods identiques d'un StatefulSet) ; **si `MESH_INVITE` est aussi fourni, le nœud rejoint au lieu de fonder** (jamais de nouveau mesh après une perte d'état).

## 2. Contexte du mesh signé (`MeshContext`, `SignedContext`)

Corps CBOR signé par l'autorité (contexte de signature `rust-mesh/mesh-context/v1`), `MAX_CONTEXT_BYTES` = 128 Kio :
`mesh` (`MeshParams` : clé d'autorité, CIDR, nom, uuid), `version` (strictement croissante), `issued_at`, `members` (`node_id`, `name`, `mesh_ip`, `identity_key`, `roles`, `serial`), `crl_version` + `crl` (liste de révocation signée embarquée), `voters` (identifiants Raft, 16 hex), `entry_points` (`public_url`, `relay_url`).

- **Production** : chaque réplique reconstruit le contexte de façon déterministe dans `apply_cmd` après `Admit`, `Revoke`, `Renew`, `SetRole`, `SetContext` ; la version n'augmente que si le contenu change (`same_content`). `AuthCmd::SetContext { voters, entry_points, now }` est écrite par le leader (boucle de 2 s) quand les votants ou les points d'entrée changent. Fichiers : `context.toml` (tous les appareils, public), `authority/ctxinfo.toml` (état de l'autorité) ; tous deux dans l'instantané Raft.
- **Gossip** : `Hello.ctx_version: Option<u64>` (absent chez 0.4.x). Un pair qui reçoit un Hello dont la version est plus ancienne que la sienne lui envoie `Message::ContextChunk { version, index, total, data }` (fragments de 900 octets, au plus une fois par 20 s et par pair, jamais à un révoqué ni à un pair sans `ctx_version`). `ContextAssembler` : une version en cours, `total` et taille bornés.
- **Adoption** (`State::adopt_context`) : signature d'autorité, `mesh_id`, clé d'autorité identique, liste embarquée cohérente (`verify_context`), version **strictement** supérieure ; puis persistance (`Persist::save_context`) et application de la liste de révocation embarquée (`apply_crl`) **sans joindre le quorum**. Un contexte forgé, d'un autre mesh ou plus ancien est ignoré.
- `Persist::{load_context, save_context}` ; `mesh_node::{load_context, save_context, context_version, verify_member_in_context}`.
- **Affichage** : `Status.ctx_version` (`mesh status` : « Contexte du mesh : vN »), statut web (`ctx_version`), Android (« Ce nœud · … · contexte vN »).
- `mesh_core::from_cbor` utilise un tampon de travail par fil de `MAX_CONTEXT_BYTES + 4 Kio` (ciborium refusait les chaînes d'octets de plus de 4 Kio : listes de révocation volumineuses comprises).

## 3. Promotion d'un votant par le quorum

`mesh grant <nœud> authority` (`AuthCmd::SetRole`, répliqué) remplace l'invitation `authority`. Le nœud rejoint comme **membre ordinaire**, puis : (1) l'IPAM porte le rôle ; (2) le nœud renouvelle son certificat (demande toutes les 20 s tant qu'il attend, `MESH_RAFT` actif sans rôle) ; (3) dès que son certificat porte `authority`, le moteur redémarre et démarre sa réplique Raft ; (4) le leader, qui le voit en ligne avec le rôle, l'ajoute apprenant puis votant (`membership_loop`) et lui envoie l'état par instantané.
**Retrait** : un votant dont l'identité est révoquée (remplacement d'identité, appareil perdu) est retiré du quorum par le leader. `mesh revoke` accepte désormais une réplique votante ; seule la clé d'autorité elle-même reste irrévocable. Retirer le rôle (`--remove`) ne retire pas encore le votant (révoquer le nœud).

## 4. FROST 2 sur 3 (`mesh_crypto::threshold`, crate `frost-ed25519` 3.0)

- **Compatibilité** : `frost-ed25519` 3.0.0 dépend de `curve25519-dalek` 4.1 ; l'espace de travail utilise `ed25519-dalek` 3 (`curve25519-dalek` 5). Les deux versions coexistent (aucun type partagé : l'échange se fait en octets). Pas de dépendance à `CoreFoundation` : compilation macOS inchangée (`openraft` toujours absent de `mesh-agent` sur macOS).
- Les signatures FROST(Ed25519, SHA-512) **sont des signatures Ed25519 ordinaires** : `verify`, `verify_cert`, `verify_revocations`, `verify_context` ne changent pas. Le message signé est `contexte || message`, comme `DeviceIdentity::sign`.
- API : DKG à trois tours (`dkg_part1/2/3`, aucun dépositaire de confiance), signature à deux tours (`sign_round1`, `signing_package`, `sign_round2`, `aggregate`) coordonnée par le leader, `sign_with` (parts réunies dans un même processus).
- **Parts de secours** (identifiants ≥ 4) : `backup_deltas` → `backup_sigma` → `backup_share` (partage réparable de FROST) : deux détenteurs de parts émettent à un appareil désigné une part du même polynôme sans reconstituer la clé ; `with_backup` ajoute sa part publique au paquet public. Stockage prévu : dossier d'état de l'appareil, `0600`, jamais retransmise.
- **Récupération après perte totale du quorum** : deux parts de secours (ex. PC et téléphone du propriétaire) signent ensemble (`sign_with`) un `MeshContext` de version supérieure listant les nouveaux votants ; tout appareil l'accepte (`verify_context`) car la clé de groupe est la clé d'autorité. Procédure cible : `mesh recover --with-shares` sur un appareil détenteur, qui contacte l'autre détenteur par le mesh ; les nouveaux votants sont promus par `mesh grant … authority` et repartent d'un état reconstruit depuis les membres du contexte.
- Un mesh à un votant (téléphone, CLI) garde une clé simple.

## Limites (0.5.0, à lire avant de s'y fier)

- **FROST n'est pas branché à l'autorité** : les répliques reçoivent encore la clé d'autorité complète dans l'instantané Raft (`authority/authority.key`, en RAM avec un dossier d'état en mémoire). Raison : `apply_cmd` signe les certificats et listes à l'application, de façon déterministe sur chaque réplique ; une signature à seuil est interactive et non déterministe, ce qui impose de signer **avant** de proposer la commande (le leader calcule l'IPAM, obtient la signature, puis propose la commande portant l'objet signé). Reste à faire : cette inversion, le DKG par le mesh (messages entre votants), `mesh frost backup-share <nœud>` et `mesh recover --with-shares` (CLI, IPC, stockage des parts), le rafraîchissement des parts quand un votant est remplacé (`refresh_dkg_*` de `frost-core`).
- Sans dossier d'état en RAM, `MESH_RAFT_STORAGE=memory` n'empêche pas la clé d'autorité et l'IPAM d'être écrits sur disque (fichiers de la machine à états) : la garantie « rien sur disque » est celle du déploiement (tmpfs).
- Un pod fondateur qui perd son état et n'a pas d'invitation fonderait un **nouveau** mesh ; d'où `MESH_INIT_NODE` + `MESH_INVITE`.
- Perte totale du quorum aujourd'hui : l'état est perdu (pas de sauvegarde sur disque en mode mémoire) ; seule la récupération par parts de secours (bibliothèque livrée, procédure à brancher) permettra de réamorcer sans réenrôler.
- Tests : `contexte_signe_suit_les_admissions_et_les_revocations`, `quorum_en_memoire_perte_du_leader_et_replique_relancee_vide` (3 répliques, contexte identique partout), `promotion_d_un_membre_en_votant_par_le_quorum`, `un_votant_revoque_est_retire_du_quorum` (mesh-raft) ; `contexte_propage_de_pair_a_pair_rejette_le_forge_et_applique_les_revocations` (mesh-dataplane) ; `contexte_fragmente_puis_reassemble_et_hello_ancien_sans_champ` (mesh-proto) ; `dkg_puis_signature_2_sur_3_verifiee_par_le_code_existant`, `une_seule_part_ne_signe_pas`, `parts_de_secours_signent_sans_les_votants_apres_perte_du_quorum`, `contexte_signature_mesh_et_liste_embarquee` (mesh-crypto) ; `autorite_unique_importee_sans_cle_comme_avant` (une réplique inchangée).

## Correctif : auto-attribution d'un rôle

`mesh grant <soi> exit|authority` sur l'autorité ré-émet `cert.toml` ; le démon envoie `EngineCmd::ReloadCert(cert)` au moteur, qui vérifie (signature, mêmes clés et IP, série supérieure) et adopte le certificat **sans redémarrage** : l'annonce de sortie devient active tout de suite. Le NAT de l'offre de sortie est posé dès que l'offre locale est activée (le rôle peut arriver à chaud).

# Contrats v14 : admission Kubernetes des pods par jeton de compte de service (0.5.1)

> Ajouts seulement : un nœud 0.5.0 ignore tout ce qui suit (`AdmitSpec.replace_name` est `serde(default)`, aucun message de protocole nouveau). Sans `MESH_K8S_ADMISSION=on`, rien ne change.

Règle du propriétaire : **aucune invitation ni mot de passe stocké** (ni gestionnaire de secrets, ni Secret Kubernetes). Un code n'est généré que pour inviter un appareil et ne vit que sur les appareils ; plus tard, le seul secret protégé viendra de Keycloak. Les pods du StatefulSet s'admettent donc entre eux avec une preuve que Kubernetes seul peut fournir : le jeton projeté de leur compte de service.

## 1. Chemin d'entrée (choix : listener dédié du démon, port 8083)

- `mesh_web::k8s_join` : routes `POST /api/k8s/join` (`{ "token", "join_request" }` -> `{ "bundle" }` : jeton `rmadmit1.`) et `GET /api/k8s/state` (`{ "mesh", "authority" }`, sans donnée sensible), servies par un listener dédié `MESH_K8S_ADMISSION_ADDR` (défaut `0.0.0.0:8083`), démarré avec le démon sur chaque pod, avant même qu'un mesh existe.
- **Pourquoi pas le portail (8081) ni `/api/enroll`** : le portail est exposé à Traefik / oauth2-proxy et son enrôlement repose sur un code et une clé d'autorité transmise dans le lien (`#ak=`), concepts absents ici ; l'enrôlement UDP exige une invitation signée. Un listener séparé n'est référencé par aucun Ingress ni Service public (seulement par le Service headless `rust-mesh-raft`), se protège par NetworkPolicy, refuse toute requête portant un en-tête de proxy (`X-Forwarded-*`, `Forwarded`, `CF-*`, `X-Real-IP`) et est limité en débit (60 requêtes/min par IP). Corps borné à 40 Kio.
- **Fail fast, du moins coûteux au plus coûteux** : en-têtes de proxy, débit, taille, forme JSON, TokenReview, demande signée (`verify_join_request`), nom du nœud, PUIS seulement l'admission. Toute erreur de validation répond 403 (`Rejected`) sans écriture ; une réplique sans clé d'autorité, sans quorum ou une API Kubernetes injoignable répond 503 (`Unavailable`, à réessayer).
- N'importe quelle réplique peut recevoir la demande : `authority::submit` transmet la commande au leader (Contrats v11). Le moteur reçoit la nouvelle liste de révocation (`EngineCmd::Revocations`) si l'admission a remplacé une identité.
- Côté pod (`mesh_daemon::k8s_admission`) : sans `mesh.toml`, génération des clés (`create_join_request`, réutilisées d'une tentative à l'autre), lecture du jeton projeté à CHAQUE tentative (`MESH_K8S_TOKEN_FILE`, le kubelet le renouvelle), `POST` vers chaque autre réplique (`http://<pod>.<Service headless>:8083`, ou `MESH_K8S_ENTRIES`) ; première admission ou premier refus l'emporte, sinon nouvelle tentative toutes les 3 s. Un refus met le pod en erreur (pas de nouvelle tentative, `mesh status` l'affiche). Le bundle est appliqué par `mesh_node::join`, après contrôle optionnel de l'empreinte `MESH_K8S_AUTHORITY_KEY`. `MESH_SEEDS` reste réservé aux points d'entrée UDP WireGuard (pas des URL HTTP).

## 2. Validation du jeton (`mesh_node::k8s`)

`TokenReviewer` (trait, `review(token, audience) -> TokenReview`) : implémenté par `KubeClient` (`POST /apis/authentication.k8s.io/v1/tokenreviews`, `spec.audiences = [audience]`, jeton du compte de service des pods autorité relu à chaque appel) et par des faux dans les tests. `K8sPolicy { audience, namespace, service_account, peers }::verify` exige, dans cet ordre :

1. jeton non vide, au plus 16 Kio ;
2. `status.authenticated` (jeton expiré, signature, audience refusée par l'API : refus) ;
3. l'audience configurée présente dans `status.audiences` ;
4. `user.username == system:serviceaccount:<ns>:<sa>` (espace de noms et compte de service configurés) ;
5. `user.extra["authentication.kubernetes.io/pod-name"]` présent (jeton lié à un pod ; les jetons projetés le sont) ;
6. ce nom de pod figure dans `MESH_RAFT_PEERS` (liste vide : tout est refusé) ;
7. `body.name` de la demande signée == nom du pod authentifié (un pod ne peut pas se faire admettre sous un autre nom).

`admit_pod(dir, policy, reviewer, token, join_request)` enchaîne la validation puis l'admission : rôles `["member", "authority"]` (la promotion en votant est celle de la v13 : le moteur démarre sa réplique Raft, le leader l'ajoute apprenante puis votante, et lui envoie l'état et la clé d'autorité).

## 3. Remplacement d'identité par nom de pod vérifié

`AdmitOptions.replace_name` / `AdmitSpec.replace_name: Option<String>` (dans la commande répliquée `AuthCmd::Admit`, donc appliquée de façon déterministe par chaque réplique). Dans `admit_core`, après les preuves `replaces` de la v10 : toute AUTRE identité de l'IPAM portant ce nom est révoquée (liste signée, version + 1, motif « pod X remplacé par … », écrite avant l'IPAM) et son adresse libérée ; l'adresse reprise est celle de la dernière identité de ce nom (numéro de série le plus élevé), si elle est libre, sinon la première libre. `replace_name` n'est posé que par `admit_pod`, après validation du jeton : un code d'enrôlement ne permet toujours pas d'évincer un nœud.
**Fondateur** : sa clé d'identité EST la clé d'autorité ; son ancienne identité de pod peut quand même être révoquée par ce chemin (la clé d'autorité, elle, reste valable : elle signe les certificats, les listes et le contexte ; seul le `node_id` de l'ancien pod 0 est invalidé). Le leader retire alors son votant du quorum (v13) pendant que le pod relancé, admis avec une nouvelle identité, est ajouté.

## 4. Amorçage et fondateur

- Nouveau cluster : pod 0 (`MESH_INIT_NODE`) fonde ; pods 1 et 2 réessayent jusqu'à ce que pod 0 réponde, sont admis `authority`, démarrent Raft et sont promus : trois votants sans étape humaine.
- Pod sans état, autre que le fondateur : adhésion par jeton (jamais de fondation).
- Fondateur sans état (`founder_decision`) : sonde `GET /api/k8s/state` des autres pods (`MESH_K8S_FOUNDER_WAIT`, 10 s par défaut, une sonde par seconde). Une réplique avec `mesh: true` : il **rejoint** par jeton (jamais de second mesh). Toutes répondent `mesh: false` (installation neuve), ou aucune ne répond à l'issue du délai : il fonde. `MESH_INVITE`, s'il est fourni, garde la priorité (adhésion manuelle de la v13).
- Un redémarrage de conteneur dans le même pod conserve l'état (`emptyDir`) : pas de nouvelle identité. Une suppression de pod en crée une et révoque l'ancienne.

## 5. Variables et RBAC

`MESH_K8S_ADMISSION=on`, `MESH_K8S_TOKEN_FILE` (défaut `/var/run/secrets/rust-mesh/token`), `MESH_K8S_AUDIENCE` (défaut `rust-mesh`), `MESH_K8S_SERVICE_ACCOUNT` (défaut `rust-mesh`), `POD_NAMESPACE` / `POD_NAME`, `MESH_K8S_SERVICE` (défaut `rust-mesh-raft`), `MESH_K8S_ENTRIES`, `MESH_K8S_ADMISSION_ADDR`, `MESH_K8S_FOUNDER_WAIT`, `MESH_K8S_AUTHORITY_KEY` (optionnel), `MESH_RAFT_PEERS` (obligatoire : liste des pods admissibles).
RBAC : `ServiceAccount rust-mesh` ; `ClusterRole` `tokenreviews.authentication.k8s.io` `create` + `ClusterRoleBinding` ; `Role` `pods` `get`/`patch` (label du leader) + `RoleBinding` ; volume `projected` `serviceAccountToken` (`audience: rust-mesh`, `expirationSeconds: 600`, `path: token`). Manifeste : `docker/k8s/rust-mesh.yaml`.

## 6. Limites

- Le transport entre pods est du HTTP clair dans le cluster. Le jeton (10 min, audience dédiée) pourrait être rejoué par un attaquant qui contrôle le DNS ou le réseau du cluster : la NetworkPolicy du manifeste et `MESH_K8S_AUTHORITY_KEY` (qui empêche d'entrer dans un faux mesh) limitent l'exposition ; un TLS interne est à étudier si le modèle de menace l'exige. Un jeton rejoué ne permet qu'à un pod de la liste d'être admis avec ses propres clés fournies par l'attaquant, jusqu'à expiration du jeton.
- ~~Une perte totale (aucun pod porteur d'un mesh) fonde un nouveau mesh~~ : depuis 0.5.3 (v15) le fondateur ne fonde plus s'il existe une ancre publique ; il attend (« quorum perdu : récupération nécessaire »). Une récupération volontaire réenrôle tous les appareils.
- Les pods étrangers au StatefulSet (autre nom) ne peuvent jamais être admis par ce chemin : ils passent par un code d'enrôlement ou `mesh grant`.
- Tests : `mesh-node` (`jeton_valide_admis…`, `refus_sans_aucune_ecriture`, `pod_relance_remplace_son_ancienne_identite`, `le_fondateur_relance_remplace_l_identite_du_fondateur`), `mesh-web` (`admission_http_acceptee_puis_refus_sans_ecriture`), `mesh-daemon` (`le_fondateur_rejoint_s_il_existe_un_quorum_et_fonde_sinon`, `pod_sans_etat_rejoint_par_jeton_et_le_fondateur_relance_rejoint`, `reponse_tokenreview_analysee`), `mesh-raft` (`admission_k8s_trois_votants_sans_etape_humaine_puis_pod_relance`, 3 votants puis pod 0 relancé).


---

# Contrats v15 : ancre publique du mesh, quorum perdu, disponibilité et mise à jour progressive (0.5.3)

> Ajouts seulement. Hors Kubernetes (pas de `MESH_K8S_ADMISSION`), rien ne change. `DaemonStatus` gagne `raft` (`serde(default)`) et un état `recovery` : un client 0.5.2 les ignore ou affiche « erreur ».

**Incident du 2026-11-25 (mise à jour 0.5.1 → 0.5.2 dans k3s)** : avec `podManagementPolicy: Parallel`, `rust-mesh-2` puis `rust-mesh-1` ont été relancés à 3 s d'intervalle, donc 2 votants sur 3 perdus d'un coup : quorum et état en mémoire anéantis. Puis `rust-mesh-0` a paniqué (`btree/search.rs:121`, `BTreeMap::range` avec un début supérieur à la fin, lors de l'ajout d'une réplique), et, relancé, il a **fondé un nouveau mesh** (nouvel UUID) : tous les appareils sont restés sur l'ancien mesh mort, sans aucun signal. Trois correctifs.

## 1. Panique du lecteur de journal (`mesh_raft::store`)

`try_get_log_entries(range)` appelait `BTreeMap::range(range)` tel quel. Openraft produit des bornes dégénérées (début > fin, ou bornes égales et exclues) quand un apprenant nouvellement ajouté réclame des entrées en deçà du dernier index purgé : `range` panique alors (`alloc/src/collections/btree/search.rs:121`). `entries_in` normalise les bornes en `[début, fin]` inclusifs et rend un intervalle vide si `début > fin` ; l'apprenant reçoit l'instantané. Option `loosen-follower-log-revert` d'openraft activée : le journal est en RAM, un suiveur relancé repart vide (journal « reculé » par rapport à ce que le leader croit), ce que l'option autorise (sinon `debug_assert` en test, et en release l'index de concordance du leader reste périmé).

## 2. Ancre publique du mesh (ConfigMap `rust-mesh-ancre`)

Dès qu'un mesh existe, le **leader Raft** écrit (création seule, jamais d'écrasement) le ConfigMap `rust-mesh-ancre` de l'espace de noms : `mesh_id` (hex), `uuid`, `name`, `authority_key` (clé publique, hex), `founded_at`. **Données publiques uniquement, aucun secret** (règle du propriétaire inchangée). Le ConfigMap survit à la perte du quorum, contrairement à l'état en RAM. RBAC : `Role` `configmaps` `get`/`create`/`update`.

- **Le fondateur (`MESH_INIT_NODE`) ne fonde que si l'ancre n'existe pas** (`founder_decision`) :
  - une réplique porte un mesh : il **rejoint** par jeton (inchangé) ;
  - ancre absente, toutes les répliques « sans mesh » ou injoignables à l'issue de `MESH_K8S_FOUNDER_WAIT` : il fonde (première installation) ;
  - **ancre présente (ou illisible : API Kubernetes injoignable) et aucune réplique ne porte de mesh : il ne fonde PAS.** Le démon passe en état `recovery`, message `quorum perdu : récupération nécessaire (ancre rust-mesh-ancre : mesh <uuid>, fondé à <date>)` : visible dans `mesh status`, dans les journaux (niveau erreur) et par la sonde (pod non prêt). Il réessaie toutes les 5 s : si une réplique du mesh réapparaît, il la **rejoint** ; si l'ancre est supprimée, il fonde.
- **Un pod admis par jeton vérifie l'ancre** avant d'adopter le bundle : `mesh_id` ET clé d'autorité doivent correspondre, sinon refus définitif (`le mesh rejoint (…) ne correspond pas à l'ancre`) et rien n'est écrit sur disque. Ancre absente : accepté (première installation, le leader ne l'a pas encore écrite). Ancre illisible : adhésion différée (réessai).
- Une ancre qui ne correspond pas au mesh du leader est signalée dans les journaux (erreur) et jamais écrasée.

## 3. Récupération après perte du quorum

| Voie | Quand | Effet |
| --- | --- | --- |
| **Attendre** | un pod ou le nœud revient | le fondateur rejoint dès qu'une réplique du **même** mesh répond ; rien n'est perdu |
| **Récupération volontaire (0.5.3)** | le quorum est définitivement perdu | `kubectl -n rust-mesh delete configmap rust-mesh-ancre` : le pod 0 le détecte (≤ 5 s) et fonde un nouveau mesh (nouvel UUID) ; **tous les appareils doivent se réenrôler** |
| **Parts de secours FROST (à venir, 0.6)** | idem, sans perdre le mesh | `mesh recover --with-shares` : la clé d'autorité est reconstituée à partir de parts hors cluster, le mesh (mêmes `mesh_id` et clé) renaît ; l'ancre reste valable |

## 4. Disponibilité (`mesh ready`) et mise à jour progressive

- `mesh ready` (sonde `readinessProbe`) : code 0 seulement si le démon est `running` et, pour une réplique Raft, si elle est **leader** ou **votante avec un leader connu ayant appliqué tout le journal reçu** (`last_applied >= last_log_index`). Sinon code 1 et la raison sur stderr : `pas encore votant du quorum Raft`, `aucun leader connu`, `état de l'autorité pas encore reçu du leader`, `rattrapage du leader en cours (appliqué X sur Y)`, `démon « recovery » : quorum perdu…`. Les données viennent de `DaemonStatus.raft` (`mesh_ipc::RaftInfo`, calculé depuis les métriques Raft par `mesh_raft::position_from`).
- Manifeste : `podManagementPolicy: OrderedReady` (un pod à la fois), `updateStrategy: RollingUpdate` (un pod à la fois ; `maxUnavailable` non écrit, effacé par l'API sans la feature gate `MaxUnavailableStatefulSet`), `minReadySeconds: 20`, `PodDisruptionBudget` `minAvailable: 2` (`app=rust-mesh`), `readinessProbe` `mesh ready` (toutes les 5 s). Un pod n'est remplacé que 20 s après que le précédent est revenu dans le quorum et à jour ; le quorum 2 sur 3 tient donc à chaque étape. Conséquence : tant que le pod 0 est en `recovery`, les pods 1 et 2 ne sont pas lancés par OrderedReady (normal : il n'y a rien à rejoindre).

## 5. Limites

- La disponibilité d'un suiveur est jugée sur son propre journal reçu (openraft 0.9 n'expose pas l'index de commit du leader aux suiveurs) : un suiveur très en retard qui n'a pas encore reçu les dernières entrées peut se déclarer prêt ; `minReadySeconds` couvre cette fenêtre.
- Une perte volontaire de l'ancre (suppression du ConfigMap) est irréversible pour les appareils déjà enrôlés. Toute personne ayant `delete configmaps` dans l'espace de noms peut la déclencher : à restreindre.
- Les pods 1 et 2, relancés seuls alors que le fondateur est en `recovery`, attendent aussi (aucune réplique ne porte de mesh).
- Tests : `mesh-raft` (`store::tests::intervalles_degeneres_sans_panique`, `lecteur_du_magasin_apres_purge_sans_panique`, `node::tests::metriques_simulees_vers_position`, `mise_a_jour_progressive_une_replique_a_la_fois_garde_le_meme_mesh` : 3 répliques relancées une à une, même `mesh_id`, état et contexte conservés), `mesh-daemon` (`le_fondateur_ne_fonde_jamais_quand_l_ancre_existe_sans_replique`, `sans_ancre_le_fondateur_fonde_puis_le_leader_ecrit_l_ancre`, `un_pod_refuse_un_mesh_qui_ne_correspond_pas_a_l_ancre`, `k8s_anchor::tests`), `mesh-ipc` (`pret_seulement_une_fois_rattrape`, `la_disponibilite_suit_l_etat_du_demon_et_du_quorum`).

# Contrats v16 : rôles par défaut du réseau et renouvellement Android (0.5.5, 0.5.6)

- **Politique du réseau** : `MESH_DEFAULT_ROLES` sur les répliques d'autorité (liste séparée par des virgules), tenue dans le manifeste GitOps du mesh, donc propre à chaque réseau. Seuls `member` et `invite` sont acceptés (autres valeurs ignorées avec un avertissement) : `exit` et `authority` s'accordent un par un (`mesh grant`). Mesh `homelab` : `member,invite` (tout appareil enrôlé peut inviter).
- Rôles d'un appareil enrôlé par code (portail, `mesh invite --qr`, bouton « Inviter » d'Android) : `member`, plus `invite` si le code le donne (`--can-invite`, administrateurs) **ou** si la politique du réseau le donne. Le CLI `mesh admit` et l'admission des pods k8s ne sont pas concernés.
- Les appareils déjà enrôlés ne changent pas : `mesh grant <nœud> invite`, pris en compte au renouvellement.
- **Android** (0.5.5) : le moteur demande un renouvellement du certificat (`EngineCmd::RenewNow`) à chaque démarrage du VPN ; le certificat renouvelé est enregistré (`persist`). Un rôle accordé après l'enrôlement arrive donc à la reconnexion suivante.
- Plus tard : étiquettes (tags) par appareil dans les réglages du réseau, rôles par étiquette.

# Contrats v17 : console d'administration réservée au réseau local (0.6.0)

- **Où** : chaque réplique d'autorité sert la console sur `MESH_CONSOLE_ADDR` (k8s : `$(POD_IP):8084`). Une adresse générique (`0.0.0.0`, `[::]`) est refusée au démarrage : la console serait joignable par l'IP mesh, donc par n'importe quel pair, y compris en 4G. L'état de l'autorité est résolu à chaque requête (une réplique admise après le démarrage la sert aussi ; avant, 503).
- **Publication** : Traefik, nom interne seulement (`https://mesh.priv.example.internal/`, routes `/` et `/api/console/`), jamais par le tunnel Cloudflare. NetworkPolicy : port 8084 ouvert à Traefik seulement.
- **Accès** : pas de compte ; l'accès au réseau local fait foi (comme les autres consoles `*.priv` du homelab). Refus (403) si la requête porte `Cf-Connecting-Ip` (venue du tunnel) ou si la source est dans le CIDR du mesh. Écritures : en-tête `X-Requested-With: mesh-console` (anti-CSRF).
- **API** :
  - `GET /` : page (carte du mesh, nœuds, sorties Internet, invitations) ; rafraîchie toutes les 5 s.
  - `GET /api/console/overview` : `{mesh:{name,uuid,fingerprint,public_url,private_url}, status:<StatusDto de la réplique ou null>, nodes:[{node_id,name,mesh_ip,serial,expires_at,revoked,owner,roles,is_self,online,path,rtt_ms,last_handshake_secs,endpoint,rx_bytes,tx_bytes}], codes:[…]}`. `online` : handshake de moins de 180 s vu par la réplique.
  - `POST /api/console/codes` `{ttl_secs (60 à 604800), max_uses, note (≤ 80), can_invite}` → code + `url` + `qr_svg` ; propriétaire `console`. `DELETE /api/console/codes/{id}`.
  - `POST /api/console/nodes/{nœud}/role` `{role: "invite"|"exit", grant}` (répliqué par Raft, pris en compte au renouvellement du certificat du nœud). `authority` reste en ligne de commande.
  - `POST /api/console/nodes/{nœud}/revoke` `{reason}` : révocation répliquée puis diffusée au moteur (liste poussée aux pairs). Une réplique d'autorité ne se révoque pas depuis la console.

# Contrats v18 : réessai d'enrôlement idempotent (0.6.3)

- **Problème** : la réponse de `POST /api/enroll` perdue (coupure 4G, délai dépassé, entrée suivante du lien essayée) laissait le code consommé ; l'appareil, pourtant admis, ne pouvait plus réessayer avec le même code.
- **Ordre du fail fast** (complète v8) : débit IP, taille, forme, débit par code, code utilisable (lecture seule : actif, **ou** réessai encore possible), **puis vérification de la demande signée** (`mesh_node::join_request_node_id`), puis consommation. Une demande invalide est refusée (403 générique) sans toucher au code (avant : 400 après consommation puis remboursement).
- **Codes** : `CodeEntry.redeemed_by: Vec<String>` (`node_id` admis, `serde(default)`, omis si vide). `CodeOp::Redeem { code, now, node: Option<String> }` et `CodeOp::Refund { id, node }` (champs `serde(default)` : une réplique ancienne les ignore). Si `node` figure déjà dans `redeemed_by`, que le code n'est pas révoqué et que `now < expires_at + RETRY_GRACE` (600 s) : `Redeemed { retry: true, … }` sans décrément. Sinon décrément et ajout de `node`. Le remboursement retire `node`.
- **Admission** : un réessai repasse par l'admission normale (`admit_portal`) ; l'IPAM rend la même adresse au même `node_id`, un nouveau certificat (numéro de série suivant) est émis. Un échec d'admission sur un réessai ne rembourse rien.
- **API Rust** (mesh-web) : `CodeStore::may_redeem`, `redeem_for(code, node, now)`, `refund_for(id, node)` ; `redeem` / `refund` gardés (sans appareil). mesh-node : `join_request_node_id(token) -> Result<String>`.
- **Mise à jour progressive** : pendant qu'une réplique ancienne applique encore le journal Raft, un réessai y décrémente le code ; sans effet sur l'admission (décidée par le meneur), seul le compteur d'usages de cette réplique diffère jusqu'à sa mise à jour.

# Contrats v19 : appairage Bluetooth LE (Android, 0.7.0)

- **But** : remettre le lien d'enrôlement d'un appareil à l'autre sans QR ni message : l'un invite, l'autre scanne, et la fenêtre « Rejoindre le mesh » s'ouvre.
- **Service GATT** `7f3a1c52-4b8e-4d61-9a2f-6d0e5b1c8a01`, caractéristique `…8a02` en lecture : le lien d'enrôlement complet (`https://…/j/<code>#ak=…[&lan=…|&pub=…][&sp=…]`, UTF-8, ≤ 1024 octets, lecture longue par décalage).
- **Annonce** (écran « Inviter un appareil », bouton « Partager par Bluetooth ») : UUID du service seul, **sans nom d'appareil** ; connectable ; arrêt après la première lecture complète (le code est à usage unique), au bout de 120 s, à l'expiration du code ou à la fermeture de l'écran.
- **Recherche** (écran principal, VPN arrêté, bouton « Rejoindre par Bluetooth ») : filtre sur l'UUID du service, premier appareil trouvé, MTU 517, lecture de la caractéristique, 30 s maximum. La réponse doit avoir la forme d'un lien d'enrôlement avec `#ak=` ; elle préremplit la fenêtre de jonction, que l'utilisateur confirme.
- **Code de vérification** : 4 chiffres = (3 premiers octets du SHA-256 du lien) mod 10000, affichés des deux côtés. Différents : un autre appareil a répondu (annonce usurpée), l'utilisateur annule. L'autorité reste vérifiée à l'enrôlement par l'empreinte `ak`.
- **Limites acceptées** : la lecture GATT n'est pas chiffrée ; un appareil à portée pendant l'annonce peut lire le code. Atténuation : annonce à la demande, courte, arrêtée à la première lecture, code à usage unique, et l'invitant voit le résultat (« lien transmis ») et peut révoquer en fermant l'écran.
- **Permissions** : Android 12+ `BLUETOOTH_SCAN` (`neverForLocation`), `BLUETOOTH_CONNECT`, `BLUETOOTH_ADVERTISE` ; Android ≤ 11 `ACCESS_FINE_LOCATION` (exigée par le système pour scanner), `BLUETOOTH`, `BLUETOOTH_ADMIN`. Bluetooth LE facultatif (`required=false`).

# Contrats v20 : DNS du mesh (0.7.0)

- **But** : depuis n'importe quel appareil, `ping latitude7330.homelab.mesh` (`<nom-du-nœud>.<suffixe>`) donne l'IP mesh du nœud. Compatible 0.6.x : tous les champs ajoutés sont `serde(default)`, un nœud ancien les ignore (et ne résout rien).
- **Résolveur dans le moteur, sans socket au port 53** : `mesh_core::dns::dns_ip(address_space)` = dernière adresse hôte de l'espace du mesh (`10.73.255.254` pour `10.73.0.0/16` ; `None` sous 4 adresses). Elle est **réservée** : `admit_core` ne l'attribue jamais (allocation automatique) et refuse de la donner (`--ip`). Le moteur intercepte sur la TUN les paquets UDP/IPv4 vers `<IP magique>:53` AVANT la table de routage (la route `0.0.0.0/0` d'une sortie les avalerait) et réécrit la réponse dans la TUN (IPv4 + UDP, sommes de contrôle calculées). Chemin portable : `State::on_tun` ; chemin rapide Linux : le thread `mesh-tx` reconnaît le paquet et le transmet au contrôle (`Event::Dns`). Code : `mesh_dataplane::dns` (encodage DNS maison, ~150 lignes, pas de dépendance), `DnsConfig` dans `EngineConfig.dns`.
- **Noms** : nom du certificat de chaque nœud connu (soi-même, pairs, membres du contexte signé, révoqués exclus), normalisé par `mesh_core::dns::normalize_label` (minuscules, `[a-z0-9-]`, autre caractère -> `-`, 63 caractères, `noeud` si vide), suffixe `<nom-du-mesh normalisé>.mesh` par défaut. Doublon de nom : la série de certificat la plus haute gagne (égalité : le plus petit `node_id`). Réponses : A -> IP mesh (TTL 30 s) ; AAAA et autres types d'un nom connu -> NOERROR vide (point d'extension IPv6) ; nom inconnu sous le suffixe -> NXDOMAIN ; opcode autre que QUERY -> NOTIMP ; requête malformée, réponse, question compressée ou multiple -> ignorée sans réponse. Hors suffixe : REFUSED, sauf relais (ci-dessous).
- **Relais hors suffixe** (Android : le DNS du VPN reçoit tout) : `DnsConfig.relay = true` ; résolveurs amont par ordre : DNS du réseau sous-jacent fournis par l'application (`LinkProperties` du réseau actif hors VPN, relevés avant `establish()`), puis 1.1.1.1 ; socket protégé (`mesh_dataplane::set_socket_protect`, donc `VpnService.protect` par JNI comme les sockets du relais WSS), 3 s au total, pas de cache. **Avec une sortie Internet active** (route par défaut sur le tunnel) : la requête va à la DNS annoncée par la sortie (sinon 1.1.1.1), socket NON protégé, donc à travers le tunnel (écart assumé avec l'ordre « réseau d'abord » : la DNS suit la sortie, sinon elle fuiterait hors du tunnel).
- **Activation** : niveau mesh : `MESH_DNS=on|off` (défaut `on`) et `MESH_DNS_SUFFIX` sur l'autorité -> `MeshContext.dns: DnsPolicy { off, suffix }` (`serde(default)`, dans le contexte signé v13, donc propagé aux appareils ; relu à chaque reconstruction du contexte : prochain changement de membres, renouvellement ou révocation, pas au simple redémarrage). Niveau appareil : `node.toml` `dns = true|false` (défaut true) et `dns_suffix` ; `mesh dns on [--suffix S]|off|status` (IPC `Dns { on, suffix }`, redémarre le moteur) ; Android : interrupteur « DNS du mesh » (`Settings.dnsEnabled`, persistant). Effectif = mesh ET appareil ; suffixe : appareil, sinon mesh, sinon défaut. Lu **au démarrage** (`Node::dns_config`) : un changement de politique du mesh est pris en compte au démarrage suivant de l'appareil. Statut (`Status`, `status.json`, `/api/status`, `mesh status`) : `dns_enabled`, `dns_suffix`, `dns_ip`.
- **Linux** (systemd-resolved, `mesh_platform::dns::resolvectl_cmds`) : `resolvectl dns <if> <IP magique>`, `domain <if> ~<suffixe>`, `default-route <if> no` ; retiré au Drop (`revert`). `resolvectl` absent : avertissement, pas d'échec. **Avec la DNS d'une sortie** : le seul serveur du lien reste l'IP magique (un lien ne route pas par domaine entre deux serveurs), `domain <if> ~. ~<suffixe>`, `default-route <if> yes` ; le moteur répond au suffixe et relaie le reste vers la DNS de la sortie par le tunnel. Sans DNS du mesh : comportement v12 inchangé.
- **Windows** : règle NRPT `Add-DnsClientNrptRule -Namespace '.<suffixe>' -NameServers '<IP magique>' -Comment 'rust-mesh'` (PowerShell), retirée à l'arrêt et avant chaque pose (idempotent). **macOS** : fichier `/etc/resolver/<suffixe>` (`nameserver <IP magique>`, marque `# rust-mesh`), supprimé à l'arrêt si la marque est présente. **Android** : `Builder.addDnsServer(<IP magique>)` + `addSearchDomain(<suffixe>)` ; l'IP magique est dans la route du mesh ; JSON `nativeConfig` : bloc `meshDns { enabled, ip, suffix }`, `nativeStart(.., dnsOn, dnsUpstream)` (DNS amont séparés par des virgules).
- **Limites** : IPv4 seulement (AAAA vide, levé par la v21) ; pas de cache ; un nom ne résout que pour les nœuds connus de l'appareil (pairs ou contexte) ; les noms identiques sur deux nœuds ne sont pas signalés ; NRPT et `/etc/resolver` non essayés sur machine réelle ; Windows/macOS : pas de reprise automatique si un autre outil réécrit la configuration DNS en cours de route.
- Tests : encodage et décodage (`dns::tests` : A, AAAA vide, NXDOMAIN, hors suffixe, malformées sans panique, doublons), normalisation (`mesh-core`), interception IPv4/UDP avec sommes IP et UDP vérifiées (`dns::tests`, `dns_du_mesh_intercepte_sur_la_tun`), IP magique exclue de l'IPAM et options (`dns_du_mesh_ip_reservee_et_options`), politique de l'autorité (`politique_dns_de_l_autorite`), commandes Linux/Windows/macOS (`mesh-platform`), config Android (`config_du_dns_du_mesh`), statut CLI (`statut_dns`).

# Contrats v21 : IPv6 dans le mesh (0.7.0)

- **But** : chaque nœud a aussi une adresse IPv6 dans le mesh ; `ping -6 <ip6>` et `ping <nom>.homelab.mesh` (AAAA) marchent entre nœuds sur Linux, Windows, macOS et Android. Aucun changement de format : le certificat (`MemberCert`), le Hello et le contexte sont inchangés, donc un nœud 0.6.x reste compatible (il ignore simplement l'IPv6 : il jette les paquets IPv6 reçus, et ne répond pas aux AAAA).
- **Adresse déduite** (`mesh_core::ipv6`, fonction unique, pure, testée) : préfixe ULA /48 du mesh = `fd` + 40 bits, soit les 5 premiers octets de `SHA-256("rust-mesh/ula-prefix/v1" || mesh_id)` (RFC 4193 : `fc00::/7` avec le bit L à 1 ; la RFC tire les 40 bits d'un SHA-1 d'horodatage et d'EUI-64, ici d'un hachage du `mesh_id`, ce qui rend le préfixe stable et identique pour tous les membres). Adresse d'un nœud = `<préfixe /48>:0:0:0:<IPv4 du nœud sur 32 bits>`, dans le **sous-réseau 0** (le /64 du mesh) : `fdXX:XXXX:XXXX::a49:5` pour `10.73.0.5`. Chaque nœud calcule donc l'IPv6 de tout pair depuis son certificat. `mesh_prefix(mesh_id)`, `mesh_subnet(prefix)` (/64), `node_ip6(prefix, ip4)`, `mesh_ip6(mesh_id, ip4)`, `ip4_of(prefix, ip6)`, `dns_ip6(prefix)`. Changer la chaîne de dérivation change l'adressage de tous les meshes : un test de référence l'interdit.
- **Plan de données** : `EngineConfig.ipv6` (défaut côté nœud : `node.toml` `ipv6`, vrai) ; faux : IPv4 seul (paquets IPv6 ignorés dans les deux sens, `mesh_ip6` absent du statut). Table de routage : une entrée IPv6 par pair (`RouteTable::lookup6`, `DataTable::lookup6`, adresse exacte : il n'y a pas de route IPv6 annoncée, `routes` reste IPv4 ; le client d'une sortie Internet n'a pas de `::/0`, un paquet IPv6 hors mesh est jeté). Sens TUN -> pair : `State::on_tun` lit la version IP (4 ou 6), prend la destination (octets 24..40 en IPv6) et la route. Sens pair -> TUN : boringtun renvoie `WriteToTunnelV6(paquet, source)` ; **anti-usurpation** équivalente à l'IPv4 : la source doit être **exactement** l'IPv6 déduite du certificat du pair (pas d'allowed-IPs IPv6 par plage), sinon `source IPv6 usurpée, paquet rejeté`. Chemin rapide Linux (`pump/linux.rs`, offload/GSO) : il traite l'IPv6 comme l'IPv4 (TSO6/GRO IPv6 de tun-rs, même table, même contrôle de source), sans passer par le chemin général.
- **Interface** (`mesh_platform::ipv6`, générateurs de commandes purs `addr_cmds(os, ifname, if_index, addr)`) : l'adresse est posée avec un **/64** (le sous-réseau du mesh : le système crée la route « sur le lien » du /64, sans route supplémentaire) ; Linux `ip -6 addr replace <a>/64 dev <if> nodad`, Windows `netsh interface ipv6 add address interface=<indice> address=<a>/64 store=active`, macOS `ifconfig <if> inet6 <a> prefixlen 64 alias`. Android : `Builder.addAddress(<a>, 64)` + `addRoute(<préfixe /48>, 48)` (bloc `ipv6 { address, prefix, network, routePrefix }` du JSON `nativeConfig`) ; un échec de `addAddress` est journalisé et le VPN reste en IPv4. Linux : si `net.ipv6.conf.<if>.disable_ipv6 = 1` (ou `all`, ou IPv6 absent du noyau), avertissement et **IPv4 seul** (le démon passe `cfg.ipv6 = false`) ; de même si la commande échoue. L'adresse disparaît avec l'interface (TUN supprimée à l'arrêt), rien à retirer. Avec une sortie Internet sous Linux, la route `unreachable default` en IPv6 (v12) reste : le /64 du mesh est plus spécifique, donc l'IPv6 du mesh passe, l'IPv6 Internet reste bloqué.
- **DNS** (v20) : le résolveur répond aux **AAAA** avec l'IPv6 du nœud (TTL 30 s) ; IPv6 coupé : AAAA vide NOERROR comme avant ; A inchangé. Il accepte aussi les requêtes **reçues en IPv6** sur une IP magique `<préfixe /48>::53` (`mesh_core::ipv6::dns_ip6`, jamais une IPv4 de nœud) : mêmes noms, réponse dans la famille de la requête (UDP/IPv6, somme de contrôle avec pseudo-en-tête IPv6). Les OS continuent de configurer l'IP magique IPv4 comme serveur DNS (resolvectl, NRPT, `/etc/resolver`, `addDnsServer`) : l'IP magique IPv6 sert à `dig -6 @fdXX:XXXX:XXXX::53 <nom> AAAA` ; un AAAA reçu en IPv4 est répondu normalement (la famille du transport et celle de l'enregistrement sont indépendantes).
- **Statut** : `Status.mesh_ip6` et `PeerStatus.mesh_ip6` (`serde(default)`), `Status.dns_ip6` ; `/api/status` (`StatusDto.mesh_ip6`, `PeerDto.mesh_ip6`) et la page web (« IPv6 … ») ; `mesh status` : ligne `IPv6 :` et colonne `IPV6` par pair ; Android : une ligne « IPv6 : … » sur l'écran principal. `node.toml` `ipv6 = true|false` (défaut true) ; pris en compte au démarrage du démon. Pas de commande CLI ni d'interrupteur Android pour l'instant.
- **Limites, « plus tard »** : **IPv6 vers Internet par le nœud de sortie** (NAT66, `::/0` dans la table, `ExitOffer.v6` toujours faux) : non fait ; l'IPv6 Internet reste bloqué quand une sortie est choisie (v12). Routes de sous-réseaux IPv6 annoncées par un pair (`routes` reste IPv4). Une IPv6 par nœud seulement (pas de sous-réseau /64 par nœud). Nœuds en 0.6.x : IPv4 seulement. Essai sur machine réelle (Linux, Windows, macOS, tablette) non fait : les commandes `ip`/`netsh`/`ifconfig` ne sont testées que comme génération de texte.
- Tests : dérivation et RFC 4193 (`mesh-core` `ipv6::tests` : préfixe `fc00::/7`, stabilité, valeur de référence, adresse du nœud, réciproque, IP magique), table de routage (`route_ipv6_par_adresse`), paquet IPv6 routé vers le bon pair dans les deux sens et statut (`ipv6_paquet_route_vers_le_bon_pair`), source usurpée refusée (`ipv6_source_usurpee_refusee`), IPv6 coupé (`ipv6_coupe_reste_en_ipv4_seul`), AAAA et requêtes DNS en IPv6 (`reponse_aaaa`, `aaaa_vide_noerror`, `interception_et_reponse_ipv6`, `dns_aaaa_en_ipv6_sur_la_tun`), commandes d'interface par OS et détection de `disable_ipv6` (`mesh-platform` `ipv6::tests`), JSON Android (`config_ipv6`), statut CLI (`statut_ipv6`).

# Contrats v22 : chemins directs, underlay IPv6 et diagnostic NAT (0.7.1)

- **But** : deux appareils (dont deux Android en 4G ou sur des Wi-Fi différents, même dans un mesh sans lien avec le homelab) passent en direct dès qu'un chemin existe ; le relais WSS reste le repli, et rien n'entre dans le homelab hors tunnel Cloudflare (inchangé : les pods n'exposent que leur LAN). Compatible 0.7.0 : tous les ajouts sont optionnels (`serde(default)`) ; un nœud ancien ignore `nat` et traite un candidat IPv6 comme un endpoint injoignable (envoi en erreur, journal DEBUG), sans rien casser (test `hello_endpoints_v6_et_nat_compatibles`).
- **Underlay IPv6 (levier principal)** : un opérateur 4G/5G ou une box donne souvent une IPv6 publique sans NAT. Choix : **un seul socket double pile** `[::]:port` (`IPV6_V6ONLY=0`, `mesh_platform::bind_udp`, Android `op_create_socket`), avec repli sur `0.0.0.0` si l'IPv6 est indisponible (journal WARN). Le reste du moteur ne voit que des adresses canoniques : `mesh_dataplane::from_wire` redonne l'IPv4 aux adresses IPv4-mappées reçues (boucle moteur et chemin rapide Linux `pump/batch.rs`), `to_wire` les remappe à l'émission (`sendto`, `sendmmsg`) ; les sockets du relais (127.0.0.1) fonctionnent donc sans changement. Android : le fd reste protégé par `VpnService.protect` (famille sans importance) ; aucun rebind n'est nécessaire au changement de réseau (socket lié à `[::]`, le noyau choisit la route), mais le moteur détecte le changement (ci-dessous).
- **Candidats IPv6** : `mesh_dataplane::local_endpoints` ajoute l'adresse source IPv6 de la route vers `2001:4860:4860::8888` (connect UDP, aucun paquet envoyé) **si elle est globale** (`nat::is_global_ip` : 2000::/3 hors documentation ; jamais lien local `fe80::/10`, ULA `fc00::/7` donc ni les adresses du mesh, ni boucle, ni IPv4-mappée). Elle part dans `Hello.local_endpoints` (y compris « à l'intérieur » : une IPv6 globale est joignable sans l'entrée relais), est apprise comme candidat par le pair et sondée **en parallèle** des candidats IPv4 (même mécanisme que les candidats LAN/publics). `MAX_ENDPOINTS` passe de 4 à 6. Socket IPv4 seul : aucune IPv6 publiée (`local_endpoints_for`). Les seeds et liens d'invitation restent IPv4.
- **Choix du chemin** (`nat::path_rank`, `better_path`) : LAN (4) > IPv6 global (3) > IPv4 public (2) > relais (1) > rien (0). Un Hello authentifié reçu en direct par un chemin de meilleur rang remplace l'endpoint courant (journal INFO « meilleur chemin direct ») ; un endpoint muet est remplacé par n'importe quel direct ; le relais ne supplante jamais un direct vivant (v8/v9 inchangés). Le LAN reste devant l'IPv6 : plus court et sans passer par la box.
- **Diagnostic NAT** (`mesh_dataplane::nat`) : l'`observed_addr` de chaque Hello **direct** (hors relais) donne l'adresse sous laquelle ce pair voit notre socket ; seules les IPv4 globales comptent (une adresse LAN ne dit rien du NAT), une observation par pair, oubliée après 10 min. Classe : `aucun` (une adresse locale IPv4 est publique), `independant` (au moins deux pairs distincts voient le même ip:port : « cône », perçage possible), `dependant` (ip:port différents selon le pair : « symétrique »), `inconnu` (moins de deux pairs, ex. un appareil 4G resté sur le relais). Exposé : `Status.nat_type` (`inconnu|aucun|independant|dependant`), `Status.public_endpoints` (IPv4 vues par les pairs ou locale publique, IPv6 globales), `PeerStatus.nat` ; `StatusDto.nat_type`/`public_endpoints`/`PeerDto.nat_type` (`/api/status`), `mesh status` (lignes `NAT :` et `Public :`), page de statut (ligne « NAT … · public … »), console (colonne NAT par nœud, `nat_type` dans `/api/console/overview`). Annoncé aux pairs par `Hello.nat: Option<u8>` (`NAT_UNKNOWN 0`, `NAT_NONE 1`, `NAT_INDEPENDENT 2`, `NAT_DEPENDENT 3`, omis si inconnu).
- **Perçage** : le perçage coordonné (un Hello reçu par le relais révèle les endpoints du pair, les deux côtés envoient presque en même temps, v9) est conservé et testé avec des NAT simulés. Il est désormais **borné** : `Peer.probe` (`nat::ProbeSchedule`) ouvre une fenêtre de sondage de 10 s, puis laisse un écart de 2 s doublé jusqu'à 60 s ; les cibles de perçage durent 12 s (`PUNCH_DURATION`, au lieu de 60 s) et sont réarmées à chaque fenêtre. C'est aussi la **reprise périodique du direct** : un pair resté sur le relais (CGNAT) est resondé indéfiniment mais de plus en plus rarement ; l'écart repart de 2 s quand le direct est retrouvé ou quand le réseau change. Un Hello direct du pair pendant le relais relance le handshake direct (3 s entre deux essais, v8). **Prédiction de port** (`nat::spray_targets`) : seulement si NOUS sommes `aucun`/`independant` et le PAIR `dependant` (annonce `nat`), pair sur le relais, pendant une fenêtre de sondage : une rafale d'au plus 64 ports (`MAX_SPRAY_PORTS`, du port observé − 8 vers le haut, ports > 1023) autour du dernier port public IPv4 connu du pair ; le pair dépendant, lui, envoie normalement vers notre adresse fixe (c'est ce qui ouvre le sens retour). Deux côtés dépendants, ou nous dépendants : aucune prédiction, relais seul, aucune boucle coûteuse.
- **Dedans / dehors et changement de réseau** : `State::set_local_endpoints` est réévalué toutes les **5 s** (60 s avant, adresse locale seulement : sonde sans paquet). Si l'ensemble des adresses locales change (Wi-Fi <-> 4G, retour au LAN), `on_network_change` efface les endpoints observés et les observations NAT, vide les cibles de perçage, remet les pairs directs sur le relais (si disponible, le temps de retrouver un chemin) et relance les sondages à 2 s. Deux appareils sur le même LAN se trouvent par leurs candidats `local_endpoints` (Hello direct ou relayé) et passent en LAN (rang 4, qui supplante un chemin public) ; un appareil qui rentre publie son adresse LAN, les pairs du LAN la sondent, l'inverse efface l'ancien endpoint. « À l'intérieur » (v9) reste calculé sur les seules adresses IPv4.
- **Limites** : le diagnostic NAT ne regarde que l'IPv4 (l'IPv6 n'a normalement pas de NAT ; un pare-feu IPv6 à état est traversé par le perçage ordinaire) ; un appareil qui n'a parlé qu'au relais n'a aucune observation (`inconnu`) tant qu'un premier direct n'a pas eu lieu ; la prédiction suppose des ports voisins croissants (NAT à allocation aléatoire : échec, relais) ; hairpin (deux appareils derrière la même box en passant par l'IP publique) non traité ; aucun UPnP/NAT-PMP/PCP ; l'écran Android n'affiche pas encore le NAT (le JSON `nativeStatus` porte `nat_type` et `public_endpoints`). Essai réel (deux Android en 4G/5G, Wi-Fi différents) **non fait** : `mesh status` (ou `adb logcat -s rust-mesh`) indique `NAT`, `Public` et le chemin par pair (`relay`, `internet`, `lan`) ; une IPv6 publique des deux côtés doit donner un chemin `internet` avec un endpoint `[2…]:51820`.
- Tests (en mémoire, sans réseau réel) : classification NAT, adresses globales/non globales, expiration, prédiction bornée, rangs de chemin, recul exponentiel (`nat::tests`) ; sérialisation d'endpoints IPv6 et compatibilité avec un Hello sans `nat` / un nœud ancien (`mesh-proto` `hello_endpoints_v6_et_nat_compatibles`) ; IPv4-mappées (`wire_tests`) ; moteur : `nat_classe_par_les_pairs_et_annonce`, `ipv6_global_annonce_comme_candidat`, `chemin_direct_ipv6_prefere_a_ipv4`, `reprise_du_direct_apres_une_periode_relais`, `changement_de_reseau_reinitialise_les_endpoints`, `prediction_de_port_bornee_dans_le_moteur`, et le banc à NAT simulés `deux_nat_independants_passent_en_direct` (direct, `connected`, adresses publiques apprises) / `nat_symetrique_sans_prediction_reste_sans_direct` ; `mesh status` (`statut_ipv6`).

# Contrats v24 : URL de relais suivie depuis l'autorité (0.7.1)

- **Avant** (v9) : un nœud ne retenait l'URL de relais annoncée par l'autorité que s'il n'en avait aucune ; or l'enrôlement par lien écrit `relay_url` d'après l'hôte du lien (`wss://mesh.mortier.live/relay` pour les appareils enrôlés par l'alias). Retirer un nom public aurait coupé leur relais.
- **Maintenant** : l'URL annoncée par une réplique d'**autorité** (jamais par un autre pair), si elle est valide et différente, remplace celle enregistrée (`node.toml` réécrit) ; le moteur remplace à chaud le client WSS. L'autorité fait foi pour son nom public.
- **Retrait d'un alias** : publier la version, attendre que chaque appareil ait vu une autorité (`relay_url` passée au nom `<uuid>`, visible dans `mesh status` et les journaux « URL de relais apprise »), puis retirer l'alias du GitOps.
- **Limite** : une `relay_url` choisie à la main est aussi remplacée ; pour un relais particulier, configurer l'URL annoncée côté autorité (`MESH_PUBLIC_URL`).

# Contrats v25 : DNS partagés annoncés par les nœuds (0.7.1)

- **But** : un appareil hors du réseau (téléphone en 4G) résout `*.priv.example.internal` : un nœud du mesh qui voit le DNS interne (AdGuard `192.168.100.200`, dans la route `192.168.100.0/24` qu'il annonce) l'annonce aux autres, qui lui envoient ces requêtes à travers le tunnel. Compatible 0.7.0 : champ `serde(default)`, un nœud ancien ignore l'annonce (et n'en fait pas).
- **Annonce** : `Hello.dns_share: Vec<DnsRoute>` (`mesh_core::dns::DnsRoute { domain, servers }`, omis si vide), au plus 8 domaines de 4 serveurs. `domain` est normalisé (`mesh_core::dns::normalize_domain` : minuscules, sans point en bordure, libellés `[a-z0-9_-]`) ; `.` = « DNS par défaut » (tout ce qui n'est pas du mesh ni d'un autre domaine partagé). Les serveurs sont des **IPv4** (IPv6 : écarté).
- **Sécurité** (`mesh_dataplane::dnsshare::validate`, appliquée à la réception ET à l'émission) : (1) le certificat vérifié de l'émetteur porte le rôle **`dns`** (`ROLE_DNS`, `roles_allow_dns`, `MemberCert::can_dns`), accordé comme `exit` (jamais implicite : `admin`/`authority` ne suffisent pas), via `mesh grant <nœud> dns`, ou la console (boutons de rôle) ; hérité au remplacement d'un pod (`INHERITED_ROLES` de `mesh-node/src/k8s.rs`) ; (2) chaque serveur doit être **joignable par le mesh à travers CE nœud** : son IP mesh, ou une IP contenue dans une route (`cert.routes`) qu'il annonce, jamais `0.0.0.0`, boucle, multicast ni diffusion ; (3) domaine non normalisé, doublon ou domaine sans serveur valable : écarté. Chaque refus donne un avertissement (journal, une fois par changement d'annonce) ; le reste de l'annonce est conservé.
- **Configuration de l'annonceur** : `node.toml` `dns_share = [{ domain = "priv.example.internal", servers = ["192.168.100.200"] }]` (dernier champ du fichier : tableau de tables TOML), ou `MESH_DNS_SHARE="priv.example.internal=192.168.100.200;lab.home=10.0.0.1,10.0.0.2"` (lue par `mesh-node` comme `MESH_EXIT_NODE` ; non vide, elle l'emporte ; invalide, elle est ignorée avec un avertissement, sans repli sur `node.toml`). CLI : `mesh dns share add <domaine> <serveur>…`, `mesh dns share rm <domaine>`, `mesh dns share list` (configuré, et « annoncé » ou « NON annoncé »), persistants, le démon redémarre le moteur (comme `mesh dns on|off`). IPC `Request::DnsShare { op: add|rm|use-on|use-off, domain, servers }`.
- **Utilisation** : `node.toml` `dns_use_shared` (défaut `true`), `mesh dns shared on|off`, Android : interrupteur « Utiliser les DNS partagés du mesh » (`Settings.dnsSharedEnabled`, `nativeStart(.., dnsOn, dnsShared, ..)`). Le résolveur du moteur (v20), pour un nom hors du mesh : (1) zone du mesh d'abord (le suffixe du mesh n'est jamais détourné), (2) **domaine partagé** : plus long suffixe gagnant (`.` en dernier), puis pair connecté, puis plus petit RTT, puis plus petit `node_id` (`dnsshare::ranked`) ; liste de serveurs = ceux du meilleur nœud puis des suivants ; `dns::forward` avec 3 s au total, serveur suivant en cas d'échec (1,5 s chacun) ; (3) relais générique v20 (Android, sortie), sinon `REFUSED`. Les annonces de soi-même ne sont jamais utilisées.
- **Chemin des paquets** (choix : le plus simple et sûr avec le code v20) : le moteur envoie la requête depuis un socket UDP du processus, **non protégé**, vers `<serveur>:53`. Le serveur est dans une route du mesh (IP mesh, ou route annoncée par un pair, installée par `RouteSink::set_routes` sur Linux/Windows/macOS et par le builder du VPN sur Android) : le système l'envoie dans la TUN, `State::on_tun` la route vers le pair qui annonce, qui la transmet (NAT du pod) ; la réponse revient par la TUN au socket. Le moteur réécrit ensuite la réponse en paquet UDP/IP depuis l'IP magique vers le client (comme v20). Aucun changement du chemin rapide Linux ni du filtre anti-usurpation. Conséquence : la route du serveur doit exister sur l'appareil (c'est le cas des routes annoncées, appliquées à tous les pairs) ; c'est aussi le comportement de la DNS d'une sortie (v20).
- **Intégration OS** (`mesh_platform::dns`, `MeshDns.shared`) : `RouteSink::set_dns_domains(&[String])` est appelé par le moteur à chaque changement de l'ensemble des domaines partagés (réception d'une annonce, expiration d'un pair, tick de 1 s) quand l'utilisation est activée et le DNS du mesh actif ; `SystemRoutes` réapplique : **Linux** `resolvectl domain <if> ~<suffixe> ~<domaine>…` (serveur = IP magique ; `.` : `~.` et `default-route yes`, comme la DNS d'une sortie), **Windows** une règle NRPT par domaine (`.<domaine>`, `.` pour le défaut, commentaire `rust-mesh`, règles précédentes retirées d'abord), **macOS** un fichier `/etc/resolver/<domaine>` par domaine (marque `# rust-mesh`, fichiers périmés supprimés ; le DNS par défaut `.` n'y a pas d'équivalent : ignoré avec avertissement), **Android** : rien (le DNS du VPN reçoit tout, les domaines partagés passent avant le relais générique). Retrait à l'arrêt comme v20.
- **Statut** : `Status.dns_use_shared`, `dns_shared: Vec<SharedDnsStatus { domain, node_id, node, servers, used }>` (reçus, `used` = nœud interrogé pour ce domaine), `dns_share_own` (annoncé par soi, validé), `dns_share_cfg` (configuré, avant validation) ; `mesh dns status` (domaine -> nœud (serveurs) : utilisé / non utilisé, annonces locales), `mesh dns share list`, `/api/status` (`dns_shared`, `dns_share_own`, `dns_use_shared`), page de statut (carte « DNS partagés »), console (table « DNS partagés », bouton de rôle `dns` : `ROLES` de `mesh-web/src/console.rs`).
- **Manifeste** : `MESH_DNS_SHARE: "priv.example.internal=192.168.100.200"` dans `docker/k8s/rust-mesh.yaml` (même variable sur les trois pods ; seul `rust-mesh-0` a la route et recevra le rôle : `mesh grant rust-mesh-0 dns`, puis `mesh renew` dans le pod).
- **Limites** : serveurs IPv4 seulement ; un seul port (53, UDP) : pas de TCP, donc une réponse tronquée (TC) n'est pas rejouée en TCP ; pas de cache ; la liste des domaines posée dans l'OS suit les annonces reçues (un nœud hors ligne garde son domaine jusqu'à son oubli par le pair, 1 h) ; aucun essai sur machine réelle (resolvectl, NRPT et `/etc/resolver` ne sont testés que comme génération de commandes) ; un appareil dont la route vers le serveur n'est pas installée (pair non connu) ne résout pas ; un domaine partagé par deux nœuds ayant des zones différentes n'est pas détecté.
- Tests : normalisation, `MESH_DNS_SHARE` (`mesh-core` `domaines_partages`, `analyse_de_mesh_dns_share`), `node.toml` et variable (`mesh-node` `dns_partages_node_toml_et_variable`, `mesh_dns_share_l_emporte_sur_node_toml`, héritage du rôle dans `k8s`, `grant dns`), validation rôle et serveur joignable, bornes (`dnsshare::tests`), choix du nœud : plus long suffixe, connecté, RTT (`plus_long_suffixe_gagne`, `pair_connecte_puis_plus_petit_rtt`), annonce reçue, statut et appel plateforme (`dns_partage_annonce_validee_et_statut`), relais d'une requête vers le serveur annoncé et réponse réécrite dans la TUN, en mémoire avec un serveur UDP local (`dns_partage_relaye_la_requete_et_rend_la_reponse`), commandes resolvectl / NRPT / macOS (`mesh-platform` `linux_domaines_partages`, `windows_nrpt_domaines_partages`, `macos_fichiers_de_resolveur_partages`), Hello ancien (`mesh-proto` `hello_dns_share_compatible`), statut CLI (`statut_dns_partages`), DTO web, Android (`config_du_dns_du_mesh`).

# Contrats v26 : relais entre répliques, sorties multiples, purge des révoqués (0.8.0)

## A. Relais entre répliques d'autorité

- **Constat** : les trois pods d'autorité servent chacun un relais WSS (`/relay`) derrière un même nom ; un appareil en 4G s'accroche à celui d'UNE réplique. Le mécanisme de transmission existait déjà (Hello `relay_clients`, trame `RelayFrame` portée par le lien UDP direct entre répliques, v8/v9) ; le défaut était dans le choix du chemin : un nœud dont le client WSS aboutit (par le répartiteur) sur le relais d'une autre réplique envoyait ses paquets pour C par ce WSS, qui répondait « envoyé » même quand cette réplique n'avait pas C : le porteur correct n'était jamais essayé, C restait en `handshaking`.
- **Ordre de transport** (`State::route_out`) : (1) client accroché à CE relais ; (2) réplique qui détient le client (`carrier_for` : d'abord celle qui l'annonce dans son Hello `relay_clients`, rafraîchi toutes les 2 à 5 s donc suivi d'un client qui change de réplique, puis le porteur appris d'une trame reçue, 120 s) ; (3) relais WSS distant, aussi en repli si la trame au porteur n'a pas pu partir. Un seul saut : la réplique qui reçoit la `RelayFrame` ne remet qu'à ses propres clients WSS (`deliver_local`).
- **Sens inverse** (`forward_from_client`) : un client accroché à la réplique 2 qui écrit à la réplique 0 : le relais 2 transmet au moteur ; si le destinataire est un pair joignable en direct, trame `RelayFrame` ; sinon, si une autre réplique annonce le destinataire, trame vers elle ; sinon rien (jamais de boucle).
- **Garde** : un pair dont l'endpoint est l'adresse virtuelle d'un relais (socket loopback) n'est plus pris pour un chemin UDP direct : une trame envoyée à ce socket reboucle dans le moteur et se perd. La source reste imposée par le certificat du client accroché (un client ne peut pas en usurper un autre), les limites (64 clients annoncés, `MAX_PAYLOAD`, débit par session) sont inchangées.
- **Compatibilité** : aucun changement de format ; une réplique 0.7.x reste compatible mais n'applique pas l'ordre ci-dessus (mettre à jour les trois répliques). Le contournement GitOps (`/relay` vers `rust-mesh-0` seul) peut être retiré une fois les trois pods en 0.8.0.
- Tests (`mesh-dataplane` `state::tests`) : `replique_joint_un_client_accroche_a_une_autre_replique` (trois répliques, C accroché à la 2 : A fait le handshake et échange des paquets avec C, dans les deux sens) et `replique_dont_le_wss_aboutit_sur_une_autre_replique_joint_le_client` (A avec un client WSS qui aboutit sur la réplique 1 : échouait avant la correction).

## B. Sorties Internet : choix par nom, plusieurs sorties, élection et répartition

- **Persistance par nom** : l'identité d'un pod change à chaque redémarrage (`rust-mesh-0` : `c9f04f23` puis `74172819`), son nom non. `node.toml` retient `exit_names` (noms), `exit_all` (toutes) et `exit_mode` (`fixe` par défaut, `auto`, `repartition`) ; `exit_node` (identifiant) reste lu en repli : un ancien choix par id continue de marcher tant que `exit_names` est vide. Le moteur retrouve la sortie par nom à chaque évaluation (`State::exit_candidates`, à chaque tick) ; plusieurs identités du même nom : la plus récente (série la plus haute).
- **Moteur** (`mesh_dataplane::ExitSelection { node, kill_switch, allow_lan, names, all, mode }`, `ExitMode`, `ExitSelection::by_node`, `wanted()`) : `fixe` = la première sortie du choix ; `auto` = `exit::Elector` : sortie en ligne au plus petit RTT (RTT inconnu = pire), l'élue tombe : remplacement immédiat ; une autre ne la remplace que si elle est meilleure de plus de 20 % ET de plus de 10 ms pendant 30 s d'affilée ; `repartition` = toutes les sorties en ligne portent `0.0.0.0/0`, le flux est départagé par hachage de rendez-vous du 5-uplet (`exit::flow_hash`, `pick_flow` : src/dst/protocole/ports ; fragments non initiaux et protocoles sans port : sans ports) : un flux reste sur sa sortie, et quand une sortie tombe seuls SES flux migrent. Le hachage n'est calculé que si la route par défaut a plusieurs porteurs (`RouteTable::lookup_flow`, `DataTable::lookup_flow`, chemin rapide Linux compris).
- **Kill switch** : inchangé, il s'applique dès qu'un choix existe (`wanted()`) : aucune sortie joignable (choisie mais inconnue, ou toutes hors ligne) : l'Internet reste bloqué ; sans kill switch, repli direct après `EXIT_GRACE` (15 s). Sans sortie en ligne, la répartition garde les sorties connues routées (donc bloquées).
- **Statut** : `exit_mode`, `exit_set` (noms choisis), `exit_all`, `exit_elected` (node_id de l'élue ; absent en répartition), `exit_selected` (compatibilité : première sortie active, sinon l'ancien id) ; `ExitNodeStatus.selected` (dans le choix) et `.elected` (porte la route). Mêmes champs dans `/api/status` (`StatusDto`) ; la page de statut marque `●` les actives, `○` les autres sorties du choix.
- **CLI** : `mesh exit use <nom>[,<nom>…]|auto|all` (`auto` = toutes + élection ; `all` = toutes, mode inchangé ; plusieurs noms ou `all` font passer `fixe` en `auto`), `mesh exit mode fixe|auto|repartition`, `mesh exit status [--json]` (choix, mode, élue, RTT de chacune) ; IPC `Request::ExitUse { target }` (syntaxe étendue) et `Request::ExitMode { mode }`. `mesh status` affiche « Sortie : <nom> (auto) ».
- **Android** : Paramètres, « Nœud de sortie » : « Aucun », « Automatique (la plus rapide) », « Répartition de charge (par connexion) » ou une sortie précise ; cases à cocher pour restreindre l'ensemble utilisé par les deux premiers (tout coché = toutes) ; l'écran principal affiche « Sortie : <nom> (auto) ». JNI `nativeExitChoice(stateDir, choice, mode, killSwitch, allowLan)` (`choice` : vide = aucune, `*` = toutes, noms séparés par des virgules) ; `nativeExitState` rend aussi `names`, `all`, `mode`. Le service reconstruit la route d'après `exit_route_on`/`exit_kill_switch` (inchangé) et le DNS de la sortie élue.
- **Limites** : le DNS de la sortie en répartition est celui de la première sortie active ; une connexion peut être coupée quand sa sortie change (aucune migration de session) ; en `auto`, l'élection ne tient compte que du RTT du tunnel (pas du débit) ; le trafic IPv6 n'est pas porté par les sorties (inchangé) ; fragments IP non initiaux hachés sans ports (peuvent atteindre une autre sortie que le premier fragment).
- Tests : `mesh-dataplane` `exit::tests` (`election_avec_hysteresis`, `bascule_immediate_sur_panne`, `hachage_de_flux_stable_et_migration_sur_panne`, `route_par_defaut_repartie_par_flux`), `state::tests` (`sortie_retrouvee_par_nom_apres_changement_d_identite`, `kill_switch_sans_aucune_sortie_joignable`), `mesh-node` `sorties_par_nom_et_mode_persistes`, `mesh-android` `choix_par_nom_pour_android`, `mesh-agent` `statut_des_sorties_multiples`.

## C. Purge des identités révoquées

- **But** : chaque redémarrage d'un pod révoque son ancienne identité (même nom, même IP) ; `ipam.nodes` et la console s'encombraient. La console masque toujours les révoquées par défaut (case « afficher les identités révoquées »).
- **Commande** : `AuthCmd::PruneRevoked { days, now }` (`mesh_node::prune`), répliquée par Raft comme les autres : `days` et `now` viennent de la commande, donc le résultat est identique sur chaque réplique. Une identité révoquée depuis au moins `days` jours est retirée de `ipam.nodes` (et de `ipam.assigned` si une révocation manuelle l'y avait laissée). Une identité active n'est jamais touchée : seule la clé de l'identité purgée est supprimée, et l'IP n'est jamais libérée si une identité active la porte. Les autorités (rôle `authority`, clé d'autorité) ne sont jamais purgées.
- **Liste de révocation** : l'entrée reste tant que le certificat peut être présenté, pour que l'identité purgée ne puisse pas se réadmettre. Si le certificat avait une expiration dépassée (marge d'un jour), l'entrée est retirée (nouvelle version signée) : un certificat expiré est refusé de toute façon. Les certificats sans expiration (pods par défaut) laissent l'entrée ; il n'existe pas d'autre compaction, la liste reste plafonnée à `MAX_CRL_ENTRIES` (200) : utiliser `cert_ttl_secs` pour que les entrées puissent être compactées.
- **Déclenchement** : le leader Raft vérifie toutes les 10 min (`prune_due`) et n'écrit une commande que si quelque chose est à purger. `MESH_PRUNE_REVOKED_DAYS` : jours (défaut 7 ; `0` = immédiat, pour les essais ; `off` = jamais). Lue côté démon seulement.
- Tests (`mesh-node` `prune::tests`) : purge après N jours, trop tôt, IP de l'identité active conservée, entrée de liste conservée sans expiration, retirée avec expiration (version + 1), variable d'environnement.

# Contrats v27 : créer un mesh depuis Android (0.9.0)

## A. Création

- **Autorité locale** : `mesh_node::create::create_mesh(dir, &CreateOptions { mesh_name, node_name, cidr: Option<Ipv4Net>, listen_port, default_roles })` appelle `init_mesh_with_roles` (nouveau ; `init_mesh` garde `authority, admin`). Aucun Raft : Raft n'est pas compilé pour Android, l'autorité est l'autorité unique par fichiers de `mesh init` sans `MESH_RAFT` (la clé d'autorité est `identity.key` de l'appareil, dans le répertoire d'état de l'application). Rôles du certificat du fondateur : `member`, `authority`, `invite` ; le téléphone ne prend jamais `exit` (seul un autre membre le reçoit, par `grant`).
- **Plage** : `mesh init` ne tirait pas au hasard ; `create::pick_range(rand, avoid)` / `random_range` choisissent un `/16` aligné dans `10.64.0.0/10` (10.64 à 10.127, 63 candidats), jamais `10.73.0.0/16` (homelab, `RESERVED_RANGES`). Une plage imposée doit être alignée, d'au plus `/24`, hors du homelab. Nom du réseau et de l'appareil : 1 à 64 caractères.
- **JNI** : `nativeMeshAdmin(stateDir, op, a, b, c)` (`create`, `info`, `default_roles`, `revoke`, `grant`), réponse JSON `{ok, …}`. Une autorité qui quitte son réseau (« Créer un réseau » / « Rejoindre » alors que l'appareil est membre) met aussi `authority/` (membres, codes), `revocations.toml`, `context.toml` et `authority_cert.toml` dans la sauvegarde `backup-<date>/`.

## B. Inviter depuis le téléphone autorité, sans URL publique

- Le téléphone sert les routes PUBLIQUES du portail (`/j/<code>`, `/api/info`, `/api/enroll`) sur son IP Wi-Fi (`mesh_web::serve_public`, port 8099 sinon éphémère) ; jamais les routes privées (identité lue dans des en-têtes). Le code est créé sans HTTP (`PortalState::create_local_code`, `revoke_local_code`) ; aucun relais vers une autre autorité. JNI : `nativePortalStart(stateDir, bindIp, port)`, `nativeLocalInviteCreate(ttl, uses, note)`, `nativeLocalInviteRevoke(id)`, arrêt par `nativeRelayStop`.
- **Format du lien** quand `public_url` est absent : `mesh_node::local_join_link(addr, code, ak, udp_port)` = `http://<ip>:<port>/j/<code>#ak=<empreinte>&lan=<ip>:<port>[&sp=<port UDP si ≠ 51820>]`. `parse_join_url` l'analyse sans changement (base `http://<ip>:<port>`, `lan` renseigné) ; même sans `lan=`, la base locale est essayée (`BasePlan` étape finale). L'empreinte `ak` reste obligatoire (épinglage).
- **Adhésion** (`join_with_url`) : une base `http://<IPv4>:<port>` (`is_lan_base`) n'est pas un relais WSS : `relay_url` n'est PAS défini ; son adresse (avec `sp`, 51820 par défaut) est ajoutée aux seeds, comme une entrée `lan=` ou `pub=`. Le nœud rejoint ensuite l'autorité par UDP sur le Wi-Fi (chemin LAN direct, v22). Le Bluetooth (v19) transporte ce lien tel quel.
- **Limite** : le téléphone autorité ne sert pas encore l'API d'invitation par le mesh (v7, port 8080) : dans un mesh créé sur Android, seule l'autorité invite (un membre avec le droit `invite` ne peut pas encore le faire).

## C. Réglages du mesh (écran « Ce réseau », autorité seulement)

- `mesh_node::create::mesh_summary(dir)` : nom, plage (fixés à la création, lecture seule), membres (`list_nodes`), rôles par défaut.
- **Rôles par défaut des invités** : `NodeConfig.default_roles` (`serde(default)`, `node.toml`), équivalent de `MESH_DEFAULT_ROLES` pour un mesh sans manifeste ; la variable d'environnement l'emporte si elle est définie. Valeurs permises : `member`, `member,invite` (`parse_default_roles` : `exit` et `authority` ne sont jamais donnés par défaut). `create::set_default_roles`.
- **Droits et révocation** : `set_role` (`invite`, `exit`) et `revoke` de mesh-node. La révocation est diffusée aux pairs par `EngineCmd::Revocations` si le VPN tourne (canal de commandes du moteur Android) ; un rôle accordé est pris en compte au prochain démarrage du VPN du membre (renouvellement du certificat, v16).

## D. Sauvegarde

- La clé d'autorité n'existe que sur le téléphone : le perdre = perdre l'administration du réseau (les membres déjà admis continuent de fonctionner, sans nouvelle admission, révocation ni renouvellement). L'application l'écrit dans la boîte de création et dans « Ce réseau ». Aucun export de clé dans cette version ; plus tard : parts de secours FROST (L1).

- Tests : `mesh-node` `create::tests` (`plage_tiree_dans_le_pool_jamais_le_homelab_et_alignee`, `creation_d_un_mesh_autonome_avec_les_roles_attendus`, `plage_choisie_validee_et_noms_controles`, `roles_par_defaut_des_invites_appliques_a_l_admission`, `invitation_locale_revocation_et_droits_accordes`, `lien_sans_url_publique_analyse_et_utilisable`), `mesh-web` `portal::tests::mesh_autonome_adhesion_par_lien_local_sans_url_publique` (second nœud admis par le lien local de bout en bout, usage unique, code révoqué refusé, routes privées absentes), `mesh-android` `telephone_autorite_cree_invite_et_administre`.

# Contrats v28 : capacités et transfert de fichiers (0.9.0)

Les services entre appareils restent DANS le mesh (trafic WireGuard) : jamais d'écoute hors des adresses mesh du nœud. L'identité de l'appelant vient de son IP source mesh (le moteur n'accepte que l'IP du pair : anti-usurpation) -> certificat -> nœud et propriétaire.

## A. F0 : capacités

- **Hello** : `capabilities: Vec<String>` (`serde(default, skip_serializing_if = "Vec::is_empty")`). Un nœud 0.8.0 ignore le champ ; un Hello ancien se décode sans capacité (test `hello_capacites_compatible`). À la réception : `mesh_proto::sanitize_capabilities` (minuscules `[a-z0-9_-]`, 32 caractères, 16 noms, sans doublon) ; l'annonce est informative, c'est le service qui décide de l'accès. Seule capacité définie : `files` (`mesh_proto::CAP_FILES`).
- **Statut** (`mesh_dataplane::Status`, `serde(default)`) : `capabilities`, `owner`, `owner_sub` pour ce nœud ; `PeerStatus.capabilities`, `owner`, `owner_sub` pour chaque pair (issus du certificat vérifié). La page de statut, la console (v17, colonne « Capacités » ; réponse de la console : `nodes[].capabilities`) et `mesh status` (ligne « Capacités offertes », colonne CAPACITÉS) les affichent. DTO de `/api/status` : `capabilities` et `peers[].capabilities`.
- **`node.toml`** : table `[capabilities]` (dernier champ, `serde(default)`, omise si vide) : `files` (défaut `false` partout : serveurs, pods, postes, Android), `files_write` (suppression distante, défaut `false`), `files_allow` (liste de noms de nœuds, `*`), `share_dir`, `files_max_bytes` (défaut 2 Gio). `EngineConfig.capabilities` est décidé par `Node::capabilities()` et lu au démarrage du moteur : tout changement redémarre le moteur (le démon le fait).
- **CLI** : `mesh share on|off [--dir D] [--allow a,b|*] [--write true|false]` (IPC `Request::Share`) ; sans argument, affiche l'état. Le dossier par défaut `~/rust-mesh-partage` est choisi et créé PAR LA CLI (compte de l'utilisateur ; sous `sudo`, celui de `SUDO_USER`) puis transmis au démon, qui tourne souvent sous un autre compte ; sans `--dir` côté démon : `<dossier d'état>/partage`.
- **Politique d'accès** (`mesh_web::files::authorize`) : accepté si l'appelant est ce nœud lui-même, ou du MÊME propriétaire, ou nommé dans `files_allow` (insensible à la casse) ou `*` ; sinon 403. « Même propriétaire » : `owner_sub` identique si les deux certificats en ont un ; sinon `owner` identique si aucun n'a de `sub` ; un nœud sans propriétaire (admis sans OIDC) n'est jamais du même propriétaire qu'un autre.

## B. F1 : serveur de fichiers

- **Écoute** : `mesh_web::start_files` lie `<IPv4 mesh>:8090` et, si l'IPv6 du mesh est active (v21), `[<IPv6 mesh>]:8090` (réessayée 5 s : adresse en validation), JAMAIS `0.0.0.0` ni `::` (`bind_addrs`, testée). Démarré par le démon et par le moteur Android seulement si `capabilities.files`. Arrêté avec le moteur.
- **Routes** (préfixe `/files`) : `GET /files/` et `/files/<dossier>/` -> `{"path":"/x","entries":[{"name","size","modified"(s epoch),"dir"}]}` (dossiers d'abord, 5000 entrées au plus, `.part` et liens sortant du dossier omis) ; `GET /files/<fichier>` -> contenu, `Accept-Ranges: bytes`, `Range` à plage unique (206 + `Content-Range`, 416 hors fichier) ; `PUT /files/<chemin>` -> 201 `{"name","size"}` (dossiers créés au besoin, remplacement d'un fichier existant, 409 si la cible est un dossier ou un lien) ; `DELETE /files/<chemin>` -> 204, seulement si `files_write` (sinon 403).
- **Écritures** : en-tête anti-CSRF `X-Requested-With: mesh-files` obligatoire (`PUT`, `DELETE`), pour qu'une page web ouverte sur l'appareil ne puisse pas écrire (le navigateur envoie l'IP mesh de l'appareil lui-même, acceptée comme « soi-même »).
- **Dépôt atomique** : écriture dans `.<nom>.<pid>.<n>.part` du même dossier, `fsync`, renommage ; le `.part` est supprimé si le client se coupe, dépasse la limite ou si l'écriture échoue. Limite `files_max_bytes` : 413 immédiat si `Content-Length` la dépasse, sinon flux coupé au dépassement (`Transfer-Encoding: chunked`).
- **Chemins** (`clean_rel`, `resolve`) : chemin décodé, sans `\`, NUL, ni `/` initial (absolu), composants `..`, `.`, vides (`//`), lettres de lecteur (`C:`), noms > 255 octets, caractères de contrôle ou `: * ? " < > |`, finissant par espace, point ou `.part`. Le plus profond ancêtre existant est résolu (`canonicalize`) et doit rester sous le dossier partagé : un lien symbolique sortant est refusé (403), y compris à l'écriture ; un lien qui reste dans le dossier est toléré. Limite connue : pas de protection contre une substitution entre la vérification et l'ouverture (TOCTOU) par un processus local qui écrit dans le dossier.
- **Bornes par appelant** (IP) : 600 requêtes par minute (429), 4 transferts simultanés (429), 64 Mio/s par transfert.
- **Client** (`mesh_web::files_client`, ureq) : `list`, `get` (écrit `dest.part` puis renomme), `put`, `delete`, avec progression ; `parse_target("<nœud>[:/chemin]")`. CLI : `mesh files ls <nœud>[:/chemin] [--json]`, `mesh files get <nœud>:<chemin> [dest]`, `mesh files put <fichier> <nœud>[:/chemin/]` (chemin finissant par `/` : garde le nom), `mesh files rm <nœud>:<chemin>`, barre de progression sur stderr. La CLI refuse un pair qui n'annonce pas `files`.
- **Android** : JNI `nativeFilesShare(stateDir, on, shareDir)` (état/activation, dossier `<fichiers externes de l'app>/partage`), `nativeFiles(op, ip, path, local)` (`list|get|put|delete`, bloquant), `nativeFilesProgress()` (`octets/total`). Écran « Fichiers » (`FilesActivity`) : pairs qui annoncent `files`, navigation dans les dossiers, téléchargement vers Téléchargements (MediaStore ; Android 8-9 : dossier Téléchargements de l'app), envoi par `ACTION_OPEN_DOCUMENT`. Paramètres : case « Partager un dossier » (prise en compte au redémarrage du VPN, relancé si actif).
- **Hors périmètre** : pas de reprise d'un téléchargement interrompu côté client (le serveur gère `Range`), pas de chiffrement supplémentaire au repos, pas de quotas par propriétaire, pas de partage de lecture seule par nœud (la liste `files_allow` donne lecture ET dépôt).
- Tests : `mesh-proto` (`hello_capacites_compatible`, `capacites_assainies`), `mesh-dataplane` (`capacites_annoncees_dans_le_statut`), `mesh-node` (capacités de `node.toml`), `mesh-web` `files::tests` (chemins dangereux, lien symbolique sortant, politique d'accès, adresses d'écoute, plages, liste, `Range`, dépôt atomique, limite de taille avec `chunked`, suppression, limite de requêtes, client de bout en bout), `files_client::tests` (analyse `<nœud>:<chemin>`), `status::tests::dto_expose_les_capacites`, `mesh-agent` (CLI), `mesh-android` (`partage_de_fichiers_android`).

# Contrats v29 : capacité SSH (0.9.0)

Se connecter en SSH à un nœud du mesh par son nom, sans gérer de clés d'hôte à la main : la confiance vient de l'identité mesh (le Hello est signé par le certificat du nœud). Le démon ne lance PAS de serveur SSH : il s'appuie sur le `sshd` du système et filtre l'accès dans le moteur.

## A. Annonce

- **Hello** : capacité `ssh` (`mesh_proto::CAP_SSH`, dans `capabilities`), plus `ssh_port: Option<u16>` et `ssh_host_key: Option<String>` (`serde(default, skip_serializing_if = "Option::is_none")`). Un nœud 0.8.0 les ignore ; un Hello ancien se décode sans SSH (test `hello_ssh_compatible`). À la réception (`mesh_proto::ssh`) : port 0 refusé, clé d'hôte réduite à sa forme canonique `ssh-ed25519 <base64>` ou ignorée si invalide.
- **Clé d'hôte** : fichier `.pub` du serveur SSH du système (défaut `/etc/ssh/ssh_host_ed25519_key.pub`, `%ProgramData%\ssh\ssh_host_ed25519_key.pub` sous Windows), PUBLIQUE seulement. `mesh_node::read_ssh_host_key` exige l'extension `.pub`, borne la lecture à 2 Kio et passe par `mesh_proto::ssh::SshHostKey::parse`, qui refuse toute clé privée (`-----BEGIN`, `openssh-key-v1`, `PRIVATE KEY`), tout autre algorithme et tout blob qui n'est pas exactement une clé ed25519 (51 octets). Fichier illisible : la capacité reste annoncée (et filtrée) sans clé ; `mesh ssh` refusera alors ce nœud. On publie la clé complète (nécessaire à `known_hosts`) ; l'empreinte `SHA256:…` (`SshHostKey::fingerprint`, comme `ssh-keygen -l`) est calculée à l'affichage.
- **`node.toml`** `[capabilities]` (champs `serde(default)`) : `ssh` (défaut `false` partout), `ssh_port` (défaut 22, non écrit si 22), `ssh_allow` (noms de nœuds, `*`), `ssh_host_key` (chemin d'un `.pub` à annoncer à la place du défaut). `EngineConfig.ssh: Option<SshConfig {port, host_key, allow}>` ; tout changement redémarre le moteur (le démon le fait).
- **Statut** : `Status.ssh_port`, `Status.ssh_host_key`, `PeerStatus.ssh_port`, `PeerStatus.ssh_host_key` (`serde(default)`). DTO `/api/status` : `ssh_port`, `ssh_fingerprint` (jamais la clé) et `peers[].ssh_port` ; console : `nodes[].ssh_port`. `mesh status` : ligne « SSH  : port N, clé d'hôte SHA256:… » et `ssh:<port>` dans la colonne CAPACITÉS ; page de statut et console : `ssh:<port>`.
- **CLI** : `mesh share ssh on|off [--port N] [--allow a,b|*]` (IPC `Request::ShareSsh`, persistant, redémarre le moteur) ; `mesh share ssh` seul affiche l'état.

## B. Filtrage dans le plan de données

- **Politique** (`mesh_dataplane::ssh::peer_allowed`) : même règle que les fichiers : même propriétaire (`owner_sub` identique si les deux certificats en ont un, sinon `owner` identique si aucun n'a de `sub` ; sans propriétaire : jamais), ou nom dans `ssh_allow` (insensible à la casse) ou `*`. Calculée à chaque `refresh_routes` (changement de pair ou de certificat) dans `Peer.ssh_ok` et `DataPeer.ssh_ok`.
- **Filtre** (`SshGuard`, publié dans `DataTable.ssh`) : un paquet DÉCHIFFRÉ, TCP, de destination une adresse mesh de CE nœud (IPv4 ou IPv6) et de port destination = port SSH annoncé, venant d'un pair non autorisé, est abandonné (journal `debug`). Appliqué aux trois chemins de réception : boucle portable (`state.rs`, `on_wireguard`, IPv4 et IPv6) et chemin rapide Linux (`pump/linux.rs`, `DataTable::ssh_denied`). Rien n'est filtré si la capacité n'est pas annoncée. Les autres ports, UDP, et le trafic routé vers d'autres destinations (sous-réseaux, sortie Internet) ne sont pas touchés. IPv6 : les en-têtes d'extension (hop-by-hop, routage, options, fragment) sont parcourus (8 au plus) pour que leur ajout ne contourne pas le filtre ; IPv4 : options IP (IHL) prises en compte ; un fragment initial est abandonné (donc pas de réassemblage), un fragment non initial n'a pas d'en-tête TCP et passe seul.
- **Limite** : le filtre ne protège que l'interface mesh. Si `sshd` écoute aussi sur d'autres interfaces (cas courant, `0.0.0.0`), il y reste joignable selon la configuration du système (pare-feu, `ListenAddress`) ; la capacité ne l'en empêche pas. Le démon ne configure ni `sshd` ni `authorized_keys` : l'utilisateur garde ses clés.

## C. `mesh ssh`

- `mesh ssh known-hosts` : lignes `<nom>.<suffixe dns>,<ip mesh v4>,<ip v6> ssh-ed25519 AAAA…` (nom en minuscules ; sans suffixe DNS, le nom seul ; `[hôte]:port` pour chaque hôte si le port n'est pas 22) pour ce nœud et les pairs qui annoncent `ssh` avec une clé valide.
- `mesh ssh [utilisateur@]<nœud>[.suffixe] [-- args ssh]` : écrit ces lignes dans un fichier éphémère `<tmp>/mesh-known-hosts-<pid>` (0600, supprimé à la fin) et exécute `ssh -o UserKnownHostsFile=<fichier> -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 [-p port] [utilisateur@]<IP mesh> <args>` ; code de sortie d'`ssh` repris. Refus : nœud inconnu, sans capacité `ssh`, sans clé d'hôte lisible, nom commençant par `-` (pas d'injection d'option).
- **Android** : pas de client SSH. Les pairs qui offrent `ssh` affichent « SSH : ssh [-p port] utilisateur@<IP mesh> » et un bouton « Copier la commande ssh » (`PeerSample.sshPort`). Android n'offre pas SSH.
- Tests : `mesh-proto` (`ssh::tests` : clé valide, clé privée refusée, formats invalides ; `hello_ssh_compatible`), `mesh-dataplane` (`ssh::tests` : filtre IPv4/IPv6, autre port, UDP, destination routée, fragments, en-têtes d'extension, politique ; `state::tests::ssh_filtre_les_pairs_non_autorises` de bout en bout, `ssh_annonce_dans_le_statut`), `mesh-node` (`node.toml`, lecture de la clé publique), `mesh-web` (`dto_expose_les_capacites`), `mesh-agent` (`known_hosts_des_pairs_ssh`, `ssh_arguments_et_refus`, `cli_ssh`).

# Contrats v30 : capacité écran (0.9.0)

Voir et piloter l'écran d'un autre appareil du mesh. rust-mesh ne réimplémente AUCUN protocole de bureau à distance : il annonce, protège et ouvre le serveur VNC ou RDP déjà présent sur le système. Au passage, le filtrage du plan de données de la v29 devient générique (services protégés) ; SSH en est un service parmi d'autres, sans changement de comportement.

## A. Services protégés (refactorisation de la v29)

- **Module** `mesh_dataplane::services` (ancien `ssh`) : `SshConfig`, `ScreenConfig {proto, port, allow}`, `peer_allowed` et `same_owner` (politique inchangée), et `ServiceGuard {ports: [u16; SVC_COUNT], ip4, ip6}` à la place de `SshGuard`. Numéros de service : `SVC_SSH = 0`, `SVC_SCREEN = 1` ; un port à 0 = service non annoncé.
- **Filtre** : `ServiceGuard::targets(pkt) -> u8` renvoie le masque des services visés (TCP, destination une adresse mesh de CE nœud, port destination = port d'un service annoncé ; mêmes règles que la v29 : options IPv4, en-têtes d'extension IPv6, fragments). `denies(ok, pkt)` est vrai si au moins un service visé n'est pas dans le masque `ok` du pair.
- **Politique par pair** : `Peer.svc_ok` / `DataPeer.svc_ok` (un bit par service, remplace `ssh_ok`), recalculé à chaque `refresh_routes` : même propriétaire, ou nom dans `<service>_allow` (insensible à la casse), ou `*`. Chaque service a sa propre liste. Deux services sur le MÊME port exigent les deux droits. `DataTable.services` (remplace `DataTable.ssh`) ; `DataTable::service_denied(pi, pkt)` sur le chemin rapide Linux, même test dans `state.rs` (`on_wireguard`, IPv4 et IPv6). Rien n'est filtré si aucun service n'est annoncé.
- **Compatibilité v29** : le Hello garde `ssh_port` et `ssh_host_key` tels quels ; seuls des champs s'ajoutent. Un nœud 0.9.0 sans la v30 (SSH seul) et un nœud v30 s'entendent dans les deux sens (test `hello_ecran_compatible` : décodage par une structure Hello v29, et Hello v29 relu sans écran).

## B. Annonce de l'écran

- **Hello** : capacité `screen` (`mesh_proto::CAP_SCREEN`), plus `screen_proto: Option<String>` (`vnc` ou `rdp`) et `screen_port: Option<u16>` (`serde(default, skip_serializing_if = "Option::is_none")`). À la réception (`mesh_proto::screen::sanitize_screen`) : protocole inconnu ou absent = annonce ignorée ; port absent ou 0 = défaut du protocole (5900 vnc, 3389 rdp). Un nœud <= v29 ignore ces champs ; un Hello ancien se décode sans écran.
- **`node.toml`** `[capabilities]` (champs `serde(default)`) : `screen` (défaut `false`), `screen_proto` (défaut `vnc`, non écrit si vnc), `screen_port` (défaut 5900 en vnc, 3389 en rdp, non écrit si égal au défaut), `screen_allow`. `EngineConfig.screen: Option<ScreenConfig>` ; tout changement redémarre le moteur (le démon le fait). Changer de protocole sans préciser de port remet le port par défaut du nouveau protocole.
- **Statut** : `Status.screen_proto`, `Status.screen_port`, `PeerStatus.screen_proto`, `PeerStatus.screen_port` (`serde(default)`). DTO `/api/status` : `screen_proto`, `screen_port` et `peers[].screen_proto` / `peers[].screen_port` ; console : `nodes[].screen_proto`. `mesh status` : ligne « Écran: <proto> sur le port N » et `screen:<proto>` dans la colonne CAPACITÉS ; page de statut et console : `screen:<proto>`.
- **CLI** : `mesh share screen on|off [--proto vnc|rdp] [--port N] [--allow a,b|*]` (IPC `Request::ShareScreen`, persistant, redémarre le moteur) ; `mesh share screen` seul affiche l'état. Refus : port 0, protocole inconnu.

## C. Ouvrir un écran

- `mesh screen <nœud>[.suffixe]` : refuse un nœud inconnu, ce nœud lui-même, ou un pair qui n'annonce pas `screen` avec un protocole reconnu. Cherche dans le PATH, dans cet ordre, le premier client du protocole (fonction pure `screen_client(cible, binaires_disponibles)`) :
  - vnc : `vncviewer <ip>::<port>`, `remmina -c vnc://<ip>:<port>`, `xdg-open vnc://<ip>:<port>` ;
  - rdp : `xfreerdp3 /v:<ip>:<port>`, `xfreerdp /v:<ip>:<port>`, `remmina -c rdp://<ip>:<port>`.
  Les adresses IPv6 sont mises entre crochets dans les URL et `/v:`. Aucun client trouvé : le message donne l'URL à ouvrir et un exemple de commande, code de sortie 0. Sinon le code de sortie du client est repris.
- **Android** : pas de client embarqué. Un pair qui offre `screen` affiche « Écran : vnc://<ip>:<port> » et un bouton « Ouvrir l'écran » : `Intent.ACTION_VIEW` sur `vnc://…` ou `rdp://…` (`PeerSample.screenUrl`, calculé par `TrafficMonitor.screenUrl`). Aucune application ne sait ouvrir le lien (`ActivityNotFoundException`) : message proposant d'en installer une (bVNC, RealVNC Viewer pour VNC ; Microsoft Remote Desktop pour RDP). Android n'offre pas son propre écran : la capture d'écran (`MediaProjection`) est hors périmètre.

## D. Recommandations de sécurité

- **Chiffrement** : le trafic VNC ou RDP circule dans le tunnel WireGuard du mesh, donc chiffré et authentifié de bout en bout entre les deux nœuds ; le chiffrement propre au protocole (souvent faible en VNC classique) n'apporte rien de plus. Le mot de passe du serveur reste à configurer sur le système.
- **Faire écouter le serveur VNC/RDP sur l'IP mesh seulement** (par exemple `-interface <ip mesh>` pour x11vnc, `-localhost no` avec liaison à l'adresse mesh, ou la directive équivalente du serveur) **ou laisser le pare-feu système fermer les autres interfaces** : le filtre du moteur ne protège que l'interface mesh. Un serveur qui écoute sur `0.0.0.0` reste joignable depuis le réseau local ou Internet selon le pare-feu ; la capacité ne l'en empêche pas et ne configure aucun serveur.
- **Politique d'accès** : même propriétaire par défaut, `screen_allow` pour élargir (nom de nœud, `*` = tout membre). Un pair non autorisé voit ses paquets abandonnés avant la TUN (le port paraît fermé).

## E. Limites et hors périmètre

- Pas de serveur d'écran dans rust-mesh, pas de relais ni de compression propres, pas d'audio, de presse-papiers ni de transfert de fichiers par ce canal (ceux du protocole choisi, selon le serveur).
- Android n'offre pas son écran (`MediaProjection`, service au premier plan et consentement à chaque session : hors périmètre) ; il ne sait que l'ouvrir via une autre application.
- Le client est choisi par `mesh screen` selon le PATH ; macOS (`open`) et Windows (`mstsc`) ne sont pas essayés.
- Tests : `mesh-proto` (`screen::tests`, `hello_ecran_compatible`), `mesh-dataplane` (`services::tests` dont `plusieurs_services_ports_distincts` ; `state::tests::ssh_et_ecran_filtres_ensemble`, `ecran_annonce_dans_le_statut`, et les tests SSH de la v29 inchangés), `mesh-node` (`node.toml` : défauts, rdp, port, liste, coexistence avec ssh), `mesh-web` (`status::tests::dto_expose_les_capacites`), `mesh-agent` (`ecran_cible`, `ecran_choix_du_client`, `cli_ecran`).

---

# Contrats v31 : multi-mesh sur l'appareil (0.9.0)

Première étape de la fédération ([infra-0040](https://vpn.mortier.live/doc), option 3, F1) : un appareil est membre de plusieurs meshes en même temps, chacun avec sa propre identité et son propre certificat, sans quitter le premier. Aucun changement de protocole sur le fil (Hello, WireGuard, API de l'autorité) : un nœud 0.8 ou 0.9 sans la v31 ne voit rien de différent.

## A. État : un répertoire par mesh

- `<état>/meshes/<mesh_uuid>/` contient ce que contenait l'ancien répertoire mono-mesh : `mesh.toml`, `cert.toml`, `node.toml`, `identity.key`, `wireguard.key`, `daemon.toml` (`want_up`), `revocations.toml`, `context.toml`, `authority/`… `<mesh_uuid>` est `MeshId::uuid()`. Chaque mesh a sa propre identité (`identity.key`, `wireguard.key`) : deux meshes ne partagent aucune clé ni aucun `node_id`. Code : `mesh_node::meshes`.
- **Migration transparente et idempotente** au démarrage du démon (`migrate_legacy`) : si la racine de l'état porte `mesh.toml` + `cert.toml`, tout le contenu (hors `meshes/` et `status.json`) est copié dans `meshes/<uuid>.tmp/`, renommé en `meshes/<uuid>/`, puis l'uuid est ajouté au marqueur `meshes/.migrated`. Un uuid du marqueur n'est jamais re-migré (un mesh quitté ne ressuscite pas) ; un `.tmp` orphelin (arrêt brutal) est refait ; sans mesh à la racine, rien n'est créé.
- **Retour arrière** : les fichiers de la racine sont conservés (copie, pas déplacement). Un démon antérieur à la v31 relit la racine et retrouve la même identité et le même mesh, tels qu'à la migration. Limites : (1) ce que la v31 écrit ensuite (certificats renouvelés, liste de révocation, réglages `mesh dns`/`mesh share`, `want_up`) reste dans `meshes/<uuid>/` et n'est pas vu par le démon ancien, qui reprend l'état figé à la migration (il renouvelle son certificat auprès de l'autorité si besoin, la même identité étant acceptée) ; (2) les meshes ajoutés après la migration n'existent que sous `meshes/` : un démon ancien ne voit que le mesh migré ; (3) `mesh leave` du mesh migré retire `mesh.toml`, `cert.toml` et `revocations.toml` de la racine, pour qu'un retour arrière ne ressuscite pas un mesh quitté (les clés restent) ; (4) les clés existent en double (racine et `meshes/<uuid>/`), avec les mêmes permissions 0600/0700.
- **Mode serveur inchangé** : un démon avec `MESH_RAFT`, `MESH_K8S_*`, `MESH_INIT_MESH_NAME`, `MESH_PORTAL_ADDR`, `MESH_RELAY_ADDR` ou `MESH_CONSOLE_ADDR` (autorité, pods) reste mono-mesh, état à la racine, sans migration : ces déploiements sont pilotés par l'orchestrateur et un seul mesh y est la règle.
- Les adhésions en cours vivent dans `meshes/.join-<n>/` (ignoré par l'énumération, supprimé en cas d'échec ou au redémarrage) et ne sont renommées en `meshes/<uuid>/` qu'une fois acceptées.

## B. Démon : un moteur par mesh, une TUN par mesh

- `mesh_daemon::fleet::Fleet` range un `Daemon` (un moteur, un socket UDP, une TUN, sa page de statut, son serveur de fichiers) par mesh, dans le même processus et derrière le même socket IPC.
- **Décision (écart avec l'ADR)** : l'ADR décrit une TUN unique pour tous les meshes. Cette étape en crée **une par mesh** (`mesh0`, `mesh1`… sous Linux, `rust-mesh`, `rust-mesh-1`… sous Windows, `utunN` attribué par le système sous macOS). Raisons : le moteur existant suppose une TUN, un socket UDP, un plan d'adresses et une table de routage par mesh, et les paquets d'un mesh ne peuvent alors, par construction, jamais atteindre un pair de l'autre (aucune table partagée à protéger) ; routes, DNS fractionné, ULA /64 et NAT de sortie restent ceux de l'interface, sans réécriture du moteur ; chaque mesh s'arrête ou redémarre seul. Coût : une interface et un port UDP de plus par mesh. Une TUN unique reste possible plus tard (F5) ; elle n'est pas nécessaire à F1.
- **Port UDP** : le premier mesh garde son port (51820) ; l'adhésion suivante prend le premier port libre au-dessus (51821…), écrit dans son `node.toml` (`listen_port`). **Interface** : `node.toml` `interface` est renseigné de la même façon si le nom par défaut est pris.
- **Refus des chevauchements** (`check_overlap`, au moment de l'adhésion, avant tout démarrage) : plage IPv4 qui contient ou est contenue dans celle d'un mesh déjà rejoint, préfixe ULA /48 (déduit du `mesh_id`) qui chevauche, ou même `mesh_id` (« déjà membre »). Message : « la plage 10.70.0.0/16 du mesh « a » chevauche la plage … du mesh « b » ». Le répertoire d'adhésion est alors supprimé ; le certificat obtenu auprès de l'autorité reste inutilisé (à révoquer côté autorité). Les plages tirées au hasard dans `10.64.0.0/10` (v27) évitent ce cas en pratique.
- **DNS** : un résolveur par mesh, sur l'adresse magique de son propre mesh (`dns_ip` de sa plage, `<préfixe ULA>::53`), avec le DNS fractionné du système posé sur l'interface du mesh. Chaque mesh garde son suffixe (`<nom>.mesh` par défaut) : `x.maison.mesh` n'est résolu que par la zone de « maison », un nom du suffixe de l'autre mesh y est NXDOMAIN, jamais l'adresse de l'autre. Choisi plutôt qu'un résolveur unique qui répondrait pour tous : pas de table commune, pas de collision de noms entre meshes, et `mesh dns on|off|share` reste par mesh. Deux meshes de même suffixe sont un cas de configuration à éviter (`mesh dns on <suffixe>`).
- **Une seule sortie Internet par appareil, tous meshes confondus** : `mesh exit use` est refusé si un autre mesh a déjà une sortie choisie (« une sortie Internet est déjà active sur le mesh « x » … `mesh exit off --mesh x` d'abord ») ; au démarrage, si deux meshes ont une sortie dans leur `node.toml`, celui qui démarre en second la perd (avertissement dans le journal). `mesh exit off` est toujours permis.
- **Offre de sortie, partage, SSH, écran, fichiers** : par mesh (chaque mesh a son `node.toml`). Deux meshes qui offrent le même port de fichiers (8090) ou la même page de statut (8080) ne se gênent pas : ils écoutent sur des adresses mesh différentes.
- Au démarrage du démon : chaque mesh dont `want_up` est vrai (ou `MESH_AUTO_UP=on`) démarre, l'un après l'autre. `MESH_INVITE` sans mesh rejoint ce mesh.

## C. IPC (`mesh-ipc`)

- `Request::Join { invite, name, replace }` : `replace` (`serde(default)`) ; faux = ajouter un mesh ; vrai = remplacer le mesh unique (`mesh join --replace` : quitte l'ancien puis rejoint ; refusé s'il y en a plusieurs).
- `Request::Meshes` → `Response.meshes: Vec<MeshInfo { name, uuid, range, mesh_ip, interface, state, status }>`.
- `Request::OnMesh { mesh, req }` : exécute `req` sur le mesh désigné (nom exact, uuid ou préfixe d'au moins 4 caractères de l'uuid). `Request::Status` renvoie aussi `Response.meshes` (tous les meshes) ; `Response.status` est celui de l'adhésion en cours, sinon du premier mesh.
- Sans sélection : `Up`, `Down` et `Renew` s'appliquent à tous les meshes ; `Leave` vise le seul mesh ; toute autre requête vise le seul mesh et échoue s'il y en a plusieurs : « plusieurs meshes sur cet appareil (a, b) : précisez --mesh <nom|uuid> ». Un démon mono-mesh (mode serveur) accepte `OnMesh` pour son mesh.

## D. CLI

- `mesh join <lien>` ajoute un mesh (le premier démarre comme avant) ; `--replace` remplace le mesh unique.
- `mesh meshes [--json]` : nom, uuid, plage, IP, interface, état.
- `mesh leave [<nom|uuid>]` (ou `--mesh`) : quitte ce mesh seul, efface son répertoire (identité comprise) sauf s'il porte une clé d'autorité (`authority/`, conservé).
- `--mesh <nom|uuid>` global : `status`, `up`, `down`, `exit`, `dns`, `share`, `files`, `ssh`, `screen`, `invite`, `nodes`, `grant`, `revoke`, `oidc`, `renew`, `show`… Défaut : le seul mesh, sinon erreur claire. `mesh status` sans option affiche tous les meshes (JSON : liste `{name, uuid, status}`).
- `mesh ssh`, `mesh files`, `mesh screen` résolvent un nom de pair dans UN mesh : avec plusieurs meshes, `--mesh` est exigé.
- Hors ligne (`mesh init`, `mesh request`, `mesh admit`, `mesh apply`) : ces commandes écrivent toujours à la racine de l'état (flux d'autorité hors démon) ; une racine nouvelle est migrée au prochain démarrage du démon. `mesh show` suit `--mesh`.

## E. Android et limites

- **Android reste mono-mesh** dans cette étape (une liste de réseaux et « Rejoindre un autre réseau » demandent un `VpnService` à plusieurs interfaces ou une TUN unique, donc F1 côté Android relève de la suite). Rien ne change côté Android : l'application n'utilise pas le démon ni `meshes/`. Le plan d'adresses reste la protection (v27 : plage tirée au hasard).
- Pas de routage entre meshes (c'est F3/F5) : deux meshes d'un appareil sont deux réseaux étanches ; l'appareil ne relaie pas de l'un à l'autre.
- macOS/Windows : le code est le même (nom d'interface par OS), non essayé de bout en bout (pas de TUN réelle dans les tests).
- Tests : `mesh-node` (`meshes::tests` : migration, idempotence, `.tmp` orphelin, `forget_legacy`, chevauchement, adoption avec port et interface distincts, sélection et ambiguïté, une seule sortie) ; `mesh-daemon` (`fleet::tests` : liste, `--mesh`, ambiguïté, refus de la seconde sortie, `leave` ciblé, adoption refusée sur chevauchement, mode serveur) ; `mesh-dataplane` (`state::tests::deux_meshes_sur_un_appareil_ne_se_melangent_pas`, deux moteurs sur le même plan d'adresses sans aucune trame croisée ; `dns::tests::deux_meshes_deux_suffixes`) ; `mesh-agent` (`federation_tests` : `--mesh`, `join --replace`, ambiguïté).

# Contrats v32 : accord de fédération (0.9.0)

Deuxième étape de la fédération ([infra-0040](https://vpn.mortier.live/doc), option 3, F2) : deux meshes concluent un accord signé par leurs deux autorités, créé depuis les consoles locales, sans Keycloak. À cette étape l'accord est **stocké, diffusé et affiché** ; il ne change rien au plan de données (pas de confiance croisée, c'est F3). Aucun changement sur le fil entre nœuds au-delà d'un champ du contexte signé.

- **Format** (`mesh-core::federation`) : `FederationAgreement { serial, a, b, exports_a, exports_b, not_before, not_after, signed_by_a?, signed_by_b? }`, `MeshRef { mesh_id, name, authority_key, ipv4_range, ula_prefix }`, `Exports { roles, nodes, subnets: [IpNet], exits }` (`exports_a` : ce que `a` exporte vers `b`). `a` est le mesh qui a fait l'offre. `signed_by_*` (`Option<String>`, absent de l'encodage quand vide) est réservé à F6 (identité Keycloak de l'approbateur) ; une autorité F2 refuse un accord qui le renseigne.
- **Encodage et signature** : encodage CBOR de la structure (`FederationAgreement::encode`, champs dans l'ordre, déterministe, test de stabilité) ; chaque autorité signe ces octets avec sa clé Ed25519 d'autorité, contexte de domaine `rust-mesh/federation-agreement/v1`. `SignedAgreement { agreement, sig_a, sig_b }` : un côté peut manquer pendant la négociation seulement ; un accord n'est valide (`mesh_crypto::federation::verify_agreement`) qu'avec les deux signatures.
- **Refus** : mesh fédéré avec lui-même, plages IPv4 ou préfixes ULA qui se chevauchent, `not_after` dépassé (à l'enregistrement), période nulle ou de plus de 400 jours, plus de 64 éléments par liste d'exports, signature manquante, falsifiée (accord modifié), faite par une mauvaise clé ou échangée. L'autorité refuse aussi un accord qui ne la nomme pas, qui décrit mal son propre mesh, ou dont le pair chevauche celui d'un autre accord actif.
- **Révocation** : `AgreementRevocation { mesh_id_a, mesh_id_b, serial, revoked_at }`, `SignedAgreementRevocation { revocation, signer, sig }` (contexte `rust-mesh/federation-revoke/v1`) signée par l'autorité de l'un OU l'autre côté ; valide seulement si elle vise un accord connu et si `signer` est une des deux clés de l'accord. Un tiers, un autre numéro de série ou une date modifiée sont refusés. États d'un accord : `active`, `pending` (`not_before` futur), `expired`, `revoked`, `invalid` (`mesh_crypto::federation::agreement_status`, vue `FederationView`).
- **Stockage** : `authority/federation.toml` (`FederationStore { state: FederationState { agreements, revocations }, peer_urls }`) à côté de `revocations.toml`, ajouté aux fichiers d'état de l'autorité (instantané Raft : 8 fichiers). Les écritures sont deux commandes déterministes du journal, `AuthCmd::FedAdd { signed, peer_urls, now }` et `AuthCmd::FedRevoke { rev, now }` (ajoutées en fin d'énumération), appliquées à l'identique par chaque réplique ; une réplique sans la v32 ne sait pas les relire (mettre toutes les répliques à jour avant d'utiliser la fédération). `peer_urls` (URL publique, puis privée, du portail du pair) reste local à l'autorité : il sert à lui notifier une révocation. 64 accords au plus (les expirés et révoqués sont purgés quand la place manque).
- **Diffusion** : `MeshContext.federation: FederationState` (`serde(default)`, compris dans `same_content`) ; l'autorité reconstruit et signe le contexte à chaque `FedAdd`/`FedRevoke`, et les nœuds le reçoivent comme la liste de révocation (pair à pair, relecture du fichier par l'autorité). Un contexte antérieur à la v32 se décode avec une liste vide (test `contexte_ancien_sans_federation`), et un nœud ancien ignore le champ. Le nœud garde la liste en mémoire et l'expose : `Status.federations: [FederationView]` (IPC, page de statut, `mesh federation ls [--json]`). Aucun filtrage ni routage n'en découle.
- **Création sans Keycloak** (modules `mesh-web::federation`, `codes`) : (1) la console de A crée une **offre** (`POST /api/console/federation/offers {exports, duration_days (1 à 400)}`) : code à usage unique de 15 minutes (`codes.kind = "federation"`, `payload` = jeton `rmfoffer1.` portant `FederationOffer { serial, a, exports_a, not_before, not_after }`, jamais listé avec les invitations) et lien `{url publique}/f/{CODE}#ak={empreinte de l'autorité A}[&pu={url privée}]` ; (2) la console de B reçoit le lien (`POST /api/console/federation/preview {link}`) : elle lit l'offre (`GET /api/federation/offer/{code}`, publique, sans consommer le code, limitée par IP et par code) à l'URL publique puis privée du lien, et refuse si l'autorité de l'offre ne porte pas l'empreinte `#ak` ; elle affiche ce que A propose ; (3) B choisit ses exports et accepte (`POST /api/console/federation/accept {link, exports}`) : elle signe `sig_b` avec l'autorité de SON mesh et envoie l'accord à A (`POST /api/federation/accept {code, agreement (jeton rmfagree1.), peer_urls}`) ; (4) A vérifie que l'accord reprend exactement son offre (mesh, exports, dates, numéro), valide `sig_b`, consomme le code (un seul accord par offre, remboursé si la suite échoue), contresigne (`sig_a`), stocke par le journal répliqué et renvoie l'accord ; B vérifie qu'il est identique à ce qu'il a signé, que les deux signatures sont valides, puis le stocke. Erreurs de A : 403 générique (code inconnu, expiré, consommé, annulé), 400 avec message sinon.
- **Révocation** : `POST /api/console/federation/{mesh_id du pair}/{serial}/revoke` signe avec l'autorité locale, stocke, puis notifie le pair au mieux (`POST /api/federation/revoke {revocation (jeton rmfrev1.)}`, publique, limitée par IP, vérifiée contre l'accord stocké). Si le pair est injoignable, la console l'indique (`peer_notified: false`) : l'autre administrateur doit alors révoquer de son côté (il n'y a pas de rejeu automatique à cette étape).
- **Console** (mêmes protections que la v17 : réseau local, refus de `Cf-Connecting-Ip`, `X-Requested-With: mesh-console` en écriture) : onglet « Fédérations » (proposer une offre avec formulaire d'exports et durée, offres en attente avec annulation, coller un lien, voir l'offre et choisir ses exports, tableau des accords : pair, empreinte, exports dans chaque sens, expiration, état, révocation) ; `GET /api/console/federation` → `{federations: [FederationView], offers: [{id, expires_at, exports, not_after, url}]}`. Les routes `/api/federation/*` sont publiques comme `/api/enroll` : à publier (tunnel, Traefik) au même titre.
- **Limites** : accord valable de bout en bout seulement si les deux autorités sont joignables pendant l'acceptation ; les URL du pair sont celles annoncées par le lien et par l'acceptation (pas de découverte) ; pas de renouvellement d'un accord (une nouvelle offre crée un nouvel accord) ; pas de confiance croisée, de filtrage ni de routage (F3), de sorties partagées (F4), de compteurs (F5), ni de connexion Keycloak (F6).

# Contrats v33 : confiance croisée et sorties partagées (0.9.0)

Troisième et quatrième étapes de la fédération ([infra-0040](https://vpn.mortier.live/doc), option 3 point 3, F3 et F4) : un accord actif (v32) ouvre le plan de données entre deux meshes. Chaque appareil applique lui-même le filtrage, des deux côtés ; en cas de doute, le moteur refuse. Un moteur sans accord actif se comporte exactement comme avant (aucun changement pour les pairs du mesh, ni sur le fil entre nœuds d'un même mesh). Code : `mesh-dataplane::fedlink` (logique pure : accords actifs, admission, filtre) et `state` (acceptation, listes de révocation du voisin, Hello réduit, routes), `mesh-proto::open_with`, `mesh-core::federation` (`MeshRef.seeds`, `Exports::covers_*`).

## A. Accords actifs vus par le moteur

- À chaque contexte adopté (et à chaque échéance `not_before`/`not_after` rencontrée par le minuteur, et à chaque renouvellement du certificat local), le moteur recalcule ses « liens » (`fedlink::links`) : seuls les accords **actifs** comptent (deux signatures revérifiées par le moteur, pas seulement celle du contexte ; côté local portant la clé d'autorité de CE mesh ; ni expiré, ni pas encore valide, ni révoqué par l'un OU l'autre côté). Un seul accord par mesh voisin (le plus récent) ; deux voisins qui annoncent la même clé d'autorité : aucun des deux.
- Un lien porte la clé d'autorité du voisin, sa plage IPv4, son préfixe ULA, ses points d'entrée, `exports_in` (ce que le voisin exporte vers nous) et `exports_out` (ce que nous exportons vers lui). Après chaque recalcul, **tout pair étranger est réévalué** : accord révoqué, expiré ou modifié, nœud plus exporté, nœud révoqué par le voisin : le pair est retiré aussitôt, ses routes aussi.

## B. Acceptation d'un pair étranger

- Un Hello dont le certificat porte un autre `mesh_id` est vérifié par `mesh_proto::open_with` avec **la clé d'autorité de l'accord pour ce `mesh_id`** (jamais la clé du mesh local, jamais une clé fournie par le paquet) ; sans accord actif pour ce `mesh_id`, le paquet est rejeté comme avant (mauvais mesh). Mêmes contrôles que pour un pair local : signature de l'enveloppe, horodatage, anti-rejeu, certificat non expiré, émetteur égal au `node_id`.
- Refus (`fedlink::admit`, journal « pair étranger refusé : raison », une ligne par minute et par nœud) : liste de révocation du voisin inconnue (voir C), nœud cité par cette liste, adresse hors de la plage du voisin (dans notre plage ou ailleurs), nœud non exporté. **Exporté** : le nom du nœud est dans `exports_in.nodes` (insensible à la casse), ou un de ses rôles dans `exports_in.roles` (aucun joker : liste vide = rien), ou `exports_in.exits` est vrai et le certificat porte le rôle `exit`. Identité en collision avec un nœud local (même `node_id`), conflit de clé WireGuard ou d'IP : refus. Au plus 256 pairs étrangers.
- Pair accepté : WireGuard comme un pair ordinaire (une session par pair, le moteur de A gère donc les pairs de B même si l'appareil n'est pas membre de B : il n'a besoin que du contexte de SON mesh qui porte l'accord). `allowed IPs` = son adresse `/32` et seulement ses routes contenues dans un sous-réseau exporté (`exports_in.subnets`, jamais une route par défaut ni dans notre plage). Anti-usurpation inchangé : source IPv4 dans les allowed IPs, source IPv6 = ULA déduite de SON IPv4 avec le préfixe ULA de SON mesh.
- **Routes système** : la plage IPv4 du voisin est ajoutée aux routes de la TUN de A tant qu'au moins un de ses nœuds est accepté, avec ses sous-réseaux exportés. Les paquets vers une adresse du voisin non acceptée n'ont pas de route (abandonnés).
- Isolation du reste du moteur : un pair étranger n'apparaît ni dans les hints, ni dans la topologie, ni dans le DNS du mesh (`nom.mesh`), ni dans les cibles de renouvellement ou de relais ; son certificat n'est jamais pris pour celui d'une autorité (`is_authority_cert` exige le même `mesh_id`) ; le statut masque son `owner` et son `owner_sub` (sinon « même propriétaire » pour le partage de fichiers).

## C. Listes de révocation du voisin (choix)

- **Mécanisme** : la liste de révocation signée du voisin est reçue dans un message `Revocations` ordinaire, vérifiée avec la clé d'autorité de l'accord, retenue si sa version est strictement plus récente (mémoire seulement) puis relayée aux pairs du mesh local (une version plus récente n'est relayée qu'une fois : pas de boucle). Chaque nœud envoie la liste de SON mesh à toute adresse étrangère dont il vient de recevoir un Hello valide ou une liste (au plus une fois par 30 s et par version), et la rediffuse à ses pairs, étrangers compris, quand elle change. Une liste dont `mesh_id` n'est pas celui d'un accord actif, ou mal signée, est ignorée.
- **Fermé par défaut** : sans liste du voisin, aucun pair étranger n'est accepté (un nœud révoqué ne peut pas faire valoir « pas de liste »). Justification des alternatives écartées : la joindre au Hello (taille variable, un nœud révoqué peut l'omettre) ; la relayer par l'autorité de A (demande un canal HTTP de plus entre autorités, et l'autorité n'est pas toujours joignable). Le retard maximal est celui de la propagation : une révocation chez B atteint A dès qu'un nœud de B dialogue avec un appareil de A (secondes) ; un nœud révoqué qui est le seul contact de A ne l'annoncera pas, mais il est refusé dès que la liste de B est connue de A par un autre nœud. Après un redémarrage, les listes sont reprises à la première rencontre (quelques secondes).
- **Liste initiale** : une autorité qui enregistre un accord (`FedAdd`) crée une liste signée vide de version 1 si le mesh n'en a jamais eu (`mesh_node::federation::ensure_initial_crl`, mêmes clés que `revoke`), diffusée par le contexte : sans cela un nœud ne pourrait pas prouver « je ne suis pas révoqué ».

## D. Découverte et chemins (choix)

- **Points d'entrée signés** : `MeshRef.seeds` (`hôte:port` UDP, au plus 8, `serde(default)` et absents de l'encodage quand ils sont vides : les accords v32 restent valides) est signé avec l'accord, donc connu des deux côtés et des appareils par le contexte. L'autorité les lit dans `MESH_FEDERATION_SEEDS` (virgules) ou `node.toml` `federation_seeds` au moment de l'offre ou de l'acceptation. Le moteur les résout (tâche à part, relue dès que la liste change puis toutes les 60 s) et leur envoie un Hello réduit. Les points d'entrée d'un accord déjà signé ne changent pas (nouvelle offre pour les modifier).
- **Hello réduit** (`build_hello_foreign`) : pour tout destinataire étranger, jamais le Hello du mesh : pas de liens, de relais, de DNS partagés, de capacités, de version de contexte ni de `crl_version` ; des endpoints de ce nœud ; une sortie seulement si l'accord exporte nos sorties ; et des indications (`hints`) **uniquement** sur les nœuds de CE mesh que l'accord exporte vers ce voisin. Le Hello du mesh n'est jamais envoyé à une adresse étrangère, ni un Hello étranger à un pair du mesh.
- **Autres nœuds exportés** : le récepteur d'un Hello étranger retient les adresses citées (au plus 32, 60 s) comme cibles de Hello réduits ; un nœud qui répond est vérifié et admis comme n'importe quel pair étranger. Une indication n'ouvre rien par elle-même.
- **Chemins** : direct seulement, avec les mécanismes existants (LAN, IPv6, IPv4 publique, perçage et prédiction de port sur les endpoints du Hello, reprise du chemin direct).
- **Pas de relais entre meshes** (limite de la v33, levée par la v35 E) : un pair étranger n'a ni socket relais ni repli WSS ; un lien impossible en direct (NAT symétrique des deux côtés) reste sans chemin sans `relay_url` dans l'accord.

## E. Filtrage (chaque appareil, des deux côtés)

- **Reçu d'un pair étranger** (threads de données Linux et moteur portable : `DataTable::service_denied`, `fedlink::Policy::denies`) : abandonné sauf s'il vise (1) l'adresse mesh de CE nœud, si l'accord l'exporte (`exports_out` par nom ou rôle) ; (2) un sous-réseau annoncé par ce nœud ET exporté ; (3) une destination **publique** (ni privée, ni CGNAT, ni locale, ni multicast), si ce nœud est une sortie (offre locale + rôle `exit`) et si l'accord exporte les sorties. Toute autre destination est abandonnée : autres nœuds du mesh local, réseaux internes de l'exportateur, IPv6 hors de l'adresse du nœud, paquet illisible. L'anti-usurpation de la source s'applique avant (section B).
- **ServiceGuard** (SSH, écran) s'applique aux pairs étrangers en plus. Un pair étranger n'est **jamais** « du même propriétaire » ; seule une entrée explicite `nom@mesh` (insensible à la casse) de `ssh_allow` / `screen_allow` l'autorise ; ni `*` ni un nom nu (qui ne visent que le mesh local).
- **Envoyé** : A n'a de route que vers les pairs étrangers acceptés (`/32` et sous-réseaux exportés) : rien ne part vers un nœud non exporté.
- Un appareil compromis peut ignorer son propre filtrage ; l'appareil de l'autre côté filtre aussi (ADR).

## F. Sorties partagées (F4)

- Si `exports_in.exits` est vrai, un nœud du voisin portant le rôle `exit` et annonçant une offre devient un pair accepté et une sortie : `Status.exit_nodes` et `mesh exit list` la listent sous le nom `nom@mesh` (`ExitNodeStatus.mesh` renseigné), page de statut et console comprises. Le DNS annoncé n'est retenu que s'il est public. Elle se choisit par nom : `mesh exit use nom@mesh` (comme `mesh exit use a,b` ; `--mesh` désigne le mesh qui porte l'accord). **`all` et `auto` n'incluent jamais** une sortie du voisin. Règle v31 inchangée : une seule sortie Internet active par appareil, tous meshes confondus.
- Côté exportateur : la règle `nft` d'une sortie masquerade désormais tout le trafic entré par l'interface du mesh (`iifname "<if>" oifname != "<if>" masquerade`) et non plus la seule plage du mesh, car les clients d'un voisin ont une autre plage ; le moteur ne laisse entrer que des sources légitimes et, pour un étranger, des destinations publiques (section E).

## G. Statut, CLI, console

- `PeerStatus.mesh` / `mesh_uuid` (`serde(default)`) : mesh d'origine d'un pair étranger ; son `name` est `nom@mesh`. Page de statut : « · mesh voisin ». Console, onglet Fédérations : carte « Pairs étrangers vus » (nœud, mesh d'origine, IP, état, chemin, RTT, octets), vue de la réplique qui répond. `mesh status` affiche `nom@mesh`. API JSON `peers[].mesh`, `exit_nodes[].mesh`.
- Configuration : `node.toml` `federation_seeds` ou `MESH_FEDERATION_SEEDS` (autorité).

## H. Compatibilité et limites

- Aucun champ obligatoire nouveau ; `MeshRef.seeds`, `PeerStatus.mesh`, `ExitNodeStatus.mesh`, `NodeConfig.federation_seeds` sont `serde(default)`. Un nœud 0.8/0.9 antérieur à la v33 ignore les Hello étrangers (certificat d'un autre mesh : rejet) et reste un pair ordinaire du mesh ; il ne participe pas à la fédération.
- Accord signé en v32 sans points d'entrée : les appareils n'ont aucun contact initial ; une nouvelle offre avec `federation_seeds`, ou un nœud du voisin qui contacte le nôtre (son adresse est apprise du Hello), est nécessaire.
- Listes de révocation du voisin et adresses apprises : en mémoire (perdues au redémarrage du démon, reprises en quelques secondes).
- Pas de relais entre meshes, pas de compteurs par accord (F5), pas de connexion Keycloak (F6). Android : même moteur, non essayé avec un accord ; macOS et Windows non essayés (pas de TUN réelle dans les tests).
- Tests : `mesh-dataplane` (`fedlink::tests` : accords actifs, admission, filtre, adresses publiques, services ; `state::fed_tests` : pair accepté sous accord et paquets de bout en bout dans les deux sens entre deux moteurs, refus sans accord, expiré, pas encore valide, révoqué par l'un ou l'autre côté, nœud non exporté, par nom, IP hors plage, clé d'autorité différente, sans liste du voisin, nœud révoqué par son mesh puis retiré, liste plus ancienne ou forgée ignorée, destinations non exportées et sources usurpées abandonnées, services protégés, routes exportées, sortie partagée listée et utilisable, sortie non exportée, pair local et pair ancien inchangés, révocation et échéance qui coupent les deux moteurs, indications limitées aux nœuds exportés, Hello réduit) ; `mesh-core`, `mesh-crypto`, `mesh-web` (points d'entrée signés dans l'accord, liste de révocation initiale).

# Contrats v34 : flux par accord et mode Keycloak (0.9.0)

Cinquième et sixième étapes de la fédération ([infra-0040](https://vpn.mortier.live/doc), F5 et F6). Aucun changement sur le fil entre nœuds ; champs nouveaux `serde(default)`. Sans Keycloak ou sans `MESH_FEDERATION_REQUIRE_LOGIN`, le comportement de la v33 est inchangé.

## A. Flux par accord (F5)

- **Compteurs** : chaque pair compte les paquets de données IP échangés (`Shared::count_rx_pkt/count_tx_pkt`, atomiques, dans le moteur portable et dans les threads Linux : reçu = paquet livré à la TUN après filtrage, émis = paquet chiffré envoyé) ; les octets sont ceux du `Tunn` (déjà exposés `peers[].rx_bytes/tx_bytes`). `PeerStatus.rx_packets` / `tx_packets` (`serde(default)`).
- **Par accord** : `FederationView.traffic: FederationTraffic { rx_bytes, tx_bytes, rx_packets, tx_packets, peers_seen, peers_direct, peers_relay, exits_used, peers: [FederationPeerTraffic { name, path, rx_bytes, tx_bytes, rx_packets, tx_packets, exit_used }] }` : somme des pairs étrangers acceptés sous l'accord (`State::federation_views`, rapprochés par `mesh_id`). Chemin : `relay` si l'endpoint est une adresse de relais, sinon direct (`lan`, `internet`) ; `exits_used` : sorties partagées du voisin élues par ce nœud.
- **Portée** : compteurs **depuis le démarrage du démon, par nœud, en mémoire** (aucun stockage durable) ; un pair étranger retiré puis réadmis (accord révoqué, certificat renouvelé du voisin) repart de zéro.
- **CLI** : `mesh federation ls` ajoute la ligne « flux » (octets et paquets entrants/sortants, pairs vus avec direct/relais, sorties partagées utilisées) ; `--json` donne `traffic` complet ; la ligne « approuvé par » apparaît si Keycloak a signé.
- **Console** : onglet Fédérations, carte « Flux par accord ». La console ne dispose que du statut de **sa réplique d'autorité** (`status.json`, moins d'une minute) : elle affiche donc ce que CE nœud voit et le dit (`traffic_node`, `traffic_age_secs` de `GET /api/console/federation`), sans collecte auprès des autres appareils. Statut absent ou ancien : zéros et message.

## B. Mode Keycloak optionnel par mesh (F6)

- **Activation** : Keycloak configuré (`authority/oidc.toml`, `mesh oidc set`, v4 ; les variables d'environnement existantes sont `MESH_OIDC_ALLOW_HTTP` et, côté autorité, le fichier) ET `MESH_FEDERATION_REQUIRE_LOGIN=true` (défaut `false`, `PortalConfig.federation_require_login`). Groupe administrateur : `MESH_OIDC_ADMIN_GROUP`, sinon `MESH_PORTAL_ADMIN_GROUP` (défaut `admins`) ; barre initiale du claim `groups` ignorée. Sinon rien ne change (`PortalState::login_required`).
- **Connexion (module `mesh-web::oidc_login`)** : le portail n'a pas d'URI de redirection, la connexion réutilise le **device flow** de `mesh-oidc` (RFC 8628, client public, aucun secret) : `POST /api/console/login/start` (tâche d'arrière-plan, renvoie `login_id`, `verification_uri[_complete]`, `user_code`) puis `GET /api/console/login/{id}` (`pending`, `ok` avec `identity`, `failed` avec la raison). L'ID token est vérifié comme à l'enrôlement (signature, `iss`, `aud`, `exp`) ; la politique `allowed_groups` de l'enrôlement ne s'applique pas, seul le groupe administrateur compte (« membre hors groupe » : refus avec message). Une connexion réussie est un **jeton à usage unique valable 10 minutes** (au plus 16 connexions suivies).
- **Étapes qui l'exigent** (champ `login_id` du corps) : `POST /api/console/federation/offers` (créer une offre), `POST /api/console/federation/accept` (accepter une offre). Sans connexion valable : 400 « connexion Keycloak d'un administrateur du mesh requise ».
- **Identité signée** : `signed_by_a` / `signed_by_b` = `nom (sub)` (sans caractère de contrôle, au plus 200 caractères), couverts par la signature de l'autorité (le champ fait partie de l'encodage CBOR signé ; l'effacer ou le changer invalide la signature, testé). Contresignature : l'offre porte `FederationOffer.signed_by_a` (identité de l'administrateur de A qui l'a créée, `serde(default)`), que B reprend dans l'accord qu'il signe ; en contresignant, A vérifie que `signed_by_a` est exactement celui de l'offre (et, si A exige la connexion, que l'offre en porte un) : la connexion de l'administrateur de A à la création de l'offre vaut approbation de la contresignature, qui se fait ensuite sans lui (appel public de B). Le refus F2 d'un accord portant `signed_by` est levé : A accepte un `signed_by_b` bien formé même sans Keycloak, l'affiche (`FederationView.signed_by_local` / `signed_by_peer`, console « Approuvé par », `mesh federation ls`). Chaque mesh décide seul d'exiger la connexion de SES administrateurs.
- **Invitations « connexion requise »** : `POST /api/console/codes {…, require_login}` (refusé si la connexion n'est pas exigée) → `CodeEntry.require_login` (`serde(default)`, rejoué à l'identique par Raft). `POST /api/enroll {code, join_request, id_token?}` : pour un tel code sans ID token valable, réponse **401** `{error, login_required: true, oidc_issuer, oidc_client_id}` sans consommer le code ; avec un ID token valable (politique `allowed_groups` de l'enrôlement), le code est consommé et `owner` / `owner_sub` du certificat sont le nom et le `sub` de l'humain (comme l'invitation OIDC v4). Client : `mesh_node::join_with_url_hooks` (le démon l'utilise avec ses `JoinHooks`, donc `mesh status` affiche l'URL et le code d'authentification) lance le device flow sur le 401 puis réessaie ; `join_with_url` garde ses paramètres. Android (`join_with_url`) : prompt sur stderr seulement (pas d'écran dédié).
- **Panne Keycloak** : seules les étapes ci-dessus échouent (`Keycloak injoignable ou connexion impossible : …`, ou `Keycloak ne répond pas` après 20 s) ; aucune connexion OIDC sur le chemin des données, du renouvellement des certificats, ni de l'enrôlement par code ordinaire. Un ID token vérifiable avec le JWKS en cache reste accepté sans joindre Keycloak.
- **Réglages k8s à prévoir** (autorités) : `MESH_FEDERATION_REQUIRE_LOGIN=true`, `MESH_OIDC_ADMIN_GROUP` (si différent de `admins`) ; Keycloak : le client `rust-mesh` doit autoriser le device flow et exposer le claim `groups` ; `mesh oidc set` déjà fait pour l'enrôlement.

## C. Compatibilité, limites, tests

- Un nœud ou une autorité antérieur à la v34 ignore les champs (`traffic`, `signed_by_*` dans l'offre) ; une autorité v33 refuse un accord portant `signed_by` (message « identité Keycloak non prise en charge ») : mettre les deux côtés à jour avant d'activer le réglage.
- Limites : flux de l'autorité seulement dans la console (pas de collecte des autres nœuds) ; compteurs en mémoire ; pas de connexion pour révoquer un accord ni pour créer une invitation ordinaire ; la contresignature n'a pas de seconde connexion (voir B) ; essai réel avec Keycloak non fait.
- Tests : `mesh-dataplane::state::fed_tests` (compteurs par pair étranger sous deux moteurs simulés, statut, paquet filtré non compté, sans accord), `mesh-agent` (texte des flux), `mesh-web::keycloak_tests` avec un fournisseur OIDC simulé sur 127.0.0.1 (découverte, device flow, ID token ES256, JWKS) : offre refusée sans connexion, acceptée avec, membre hors groupe refusé, connexion à usage unique, `signed_by` couvert par la signature (falsification détectée des deux côtés), accord avec `signed_by` accepté par une autorité sans Keycloak, identité d'offrant non conforme refusée, invitation `require_login` (401 puis adhésion complète avec `owner_sub`), comportement inchangé sans réglage ou sans Keycloak, panne Keycloak limitée à la connexion, agrégation de la console.

# Contrats v35 : migration et relais entre meshes (0.9.0)

Septième étape de la fédération ([infra-0040](https://vpn.mortier.live/doc), option 1 « fusion » gardée comme outil, F7). Livrés : la **migration** (partie 1) et le **relais entre meshes** (partie 2, section E). Champs nouveaux `serde(default)` ; un nœud antérieur ignore l'ordre et `relay_url`.

## A. Campagne d'accueil (mesh cible A)

- Console de A, onglet Fédérations : `POST /api/console/migration/campaigns {note, devices (1 à 500), days (1 à 30), can_invite}` crée **un code multi-usage** (`codes.kind = "campaign"`, `CodeStore::create_campaign`) et renvoie le lien `{url}/j/{code}#ak={empreinte}`. Choix : un code borné plutôt que N codes, car la limite de 50 codes actifs par propriétaire ne tient pas N appareils, et l'usage unique par appareil est déjà garanti par `redeemed_by` (v18 : un appareil qui réessaie ne consomme pas un second usage ; le code s'épuise après `devices` appareils distincts). Jamais listée avec les invitations ordinaires ; révocable (`DELETE /api/console/codes/{id}`). `GET /api/console/migration` liste les campagnes actives.
- Rôles : seuls les rôles d'un code existant (`can_invite` = rôle `invite`, rôles par défaut du mesh `MESH_DEFAULT_ROLES`) ; pas de rôles arbitraires par campagne (limite).
- Le lien est un lien d'enrôlement ordinaire (v7) : l'empreinte `#ak=` épingle l'autorité de A.

## B. Ordre de migration (mesh d'origine B)

- `mesh_core::federation::MigrationOrder { serial, to_mesh: MeshRef, join_link, issued_at, deadline, leave_after_join, report_url }`, porté par `FederationState.migration` (donc par `MeshContext.federation`, signé par l'autorité de B et diffusé comme les accords). Écrit par `AuthCmd::MigrationSet { order, now }` (journal répliqué, `authority/federation.toml`, `last_migration_serial` : un numéro n'est jamais réutilisé) ; `None` annule.
- Console de B : `POST /api/console/migration/start {join_link, days (1 à 30), leave_after_join}` (`mesh_node::migration::start`). L'autorité de B refuse si aucun accord **actif** (v32) ne lie B au mesh dont l'autorité porte l'empreinte du lien, si l'échéance dépasse 30 jours, si l'URL publique du portail est absente (elle sert de `report_url`) ou si le lien est invalide. `DELETE /api/console/migration` annule (les appareils déjà passés restent dans A). Les écritures exigent `X-Requested-With: mesh-console` (v17).
- **Vérification par chaque nœud** (`mesh_crypto::federation::verify_migration_order`, rejouée par l'autorité avant d'enregistrer) : contexte signé par l'autorité (déjà vérifié), ordre non échu, `issued_at` plausible, `deadline - issued_at` au plus 30 jours, lien et URL bornés (512 car., sans blanc), mesh cible différent du mesh local, **accord actif** (deux signatures valides, non révoqué, dans sa période) dont l'autre côté est exactement `to_mesh` (même clé d'autorité), **empreinte `#ak=` du lien égale à celle de l'autorité de l'accord**. Toute différence est un refus, rapporté `failed` ; aucune exécution partielle.

## C. Exécution sur l'appareil (`mesh-daemon::fleet`)

- Un passage toutes les 30 s (`migrate_tick`) sur chaque mesh de l'appareil (mode multi-mesh seulement : les démons serveur, mode mono-mesh, n'exécutent jamais d'ordre). Pour un ordre non traité (`migration.toml` : dernier numéro traité) : vérification, état `pending`, `join` du lien en multi-mesh (v31, même nom d'appareil, refus des chevauchements de plages comme toujours), attente d'**au moins un pair connecté** dans le mesh cible (120 s, sinon `failed` et l'ancien mesh est conservé), état `joined`, puis, si `leave_after_join`, rapport `left` signé AVANT le départ (l'identité de l'ancien mesh disparaît avec lui), `leave` de l'ancien mesh, envoi du rapport. On ne quitte jamais l'ancien mesh sans avoir rejoint et connecté le nouveau. Un lien exigeant une connexion OIDC interactive échoue (`failed`). Un ordre échoué n'est pas rejoué (numéro traité) : l'administrateur en émet un nouveau.
- **Consentement** : `node.toml` `allow_migration` ou `MESH_ALLOW_MIGRATION=on|off`. Défaut : **vrai pour un poste** (l'appareil est déjà sous l'autorité de B, qui peut déjà le révoquer ou l'isoler ; l'ordre ne donne à B aucun pouvoir nouveau et A doit avoir accepté l'accord et la campagne), **faux** pour un nœud qui offre une sortie Internet (`exit_offer`, serveur de fait), et **toujours faux** pour une réplique d'autorité. Les pods et déploiements en mode serveur n'ont pas de Fleet. Un refus est rapporté `failed` avec « allow_migration ».

## D. Rapports d'état

- `MigrationReport { mesh_id, serial, node_id, state, detail, at }` (`pending`, `joined`, `failed`, `left` ; détail 200 car. au plus), `SignedMigrationReport { report, cert, sig }` : signature Ed25519 de la clé d'identité du nœud (contexte `rust-mesh/migration-report/v1`) avec son certificat courant. Envoi : `POST {report_url}/api/federation/migration/report {report: "rmmig1.<CBOR>"}` sur le portail public de B (limite par IP, réponse 403 uniforme). L'autorité vérifie le certificat (sa propre clé, non expiré), le nœud (connu, non révoqué), l'ordre en cours (même numéro), la signature, l'état, la date (pas dans le futur, plus récente que le précédent : pas de rejeu) puis enregistre `AuthCmd::MigrationReport` (répliqué, `migration_reports`).
- Console de B : carte « Migration » (ordre, compteurs, tableau appareil / état / détail / date ; `pending` tant qu'aucun rapport). Un rapport n'est que de l'affichage : il n'ouvre aucun droit.

## E. Relais entre meshes (implémenté)

- Lacune v33 comblée : deux nœuds en NAT symétrique des deux côtés, ou sans UDP, joignent le pair du mesh voisin par un relais WSS. Le relais reste **aveugle** (il ne lit jamais les paquets WireGuard chiffrés).
- **`MeshRef.relay_url`** (`serde(default)`, absent de l'encodage quand vide) : URL `wss://hôte/relay` du relais de ce mesh pour l'autre côté, **signée dans l'accord** (réglage : `MESH_FEDERATION_RELAY_URL`, sinon `node.toml` `federation_relay_url`, validée `ws(s)://` 256 car. au plus ; `mesh_node::federation::local_ref`). Le pair ne peut pas être redirigé par un Hello. Un accord v32 à v34 (sans `relay_url`) reste valide et se comporte comme avant : ni client ni relais. Un côté sans URL n'héberge pas de relais ; chaque côté peut en annoncer un.
- **`ClientHello`** (`mesh-proto::relay`) étendu d'un champ facultatif `agreement` (`SignedAgreement`, `serde(default)`, absent pour un membre) ; `build_hello_foreign` signe le défi lié à l'identifiant du mesh **du relais**. `MAX_HELLO_BYTES` passe de 4096 à 8192 (la borne WebSocket du premier message suit ; les trames suivantes restent bornées à 2 Kio). Un client antérieur n'est pas affecté (pas de champ). Un relais antérieur ignore le champ et refuse proprement : le certificat étranger échoue à la vérification locale (`BadCert`, fermeture 1008), le client réessaie avec attente croissante.
- **Admission au relais** (`FedView::admit_relay` + `RelayHub::authenticate`, du moins au plus coûteux) : taille, forme, fraîcheur, puis, pour un pair étranger : vue de fédération présente ; accord présenté dont le côté local porte notre clé d'autorité et dont l'autre côté est un accord **actif connu du relais** (même numéro, même échéance, même `MeshRef`) offrant un relais de notre côté (`NoAccord` sinon : absent, révoqué, expiré, relais non offert) ; deux signatures et période valides (`BadAccord`) ; certificat vérifié avec la **clé d'autorité de l'accord** pour ce `mesh_id`, jamais la clé locale (`BadCert`) ; liste de révocation du voisin **connue** (`NoCrl` : le moindre doute refuse) et ne citant pas le nœud (`Revoked`) ; adresse dans la plage du voisin et nœud exporté vers nous par l'accord (`NotExported`) ; défi signé (`BadSignature`), nonce jamais vu. Un refus ne crée ni session ni nonce.
- **Vue publiée par le moteur** : `RelayOut::set_federation(Arc<FedView>)` (accords actifs revérifiés par `fedlink::links`, listes de révocation voisines, nœuds LOCAUX exportés vers chaque voisin : nœud exporté par nom, rôle, sorties ou sous-réseau), publiée par `State::fed_view` quand elle change (tick de 250 ms) ; le relais ne se fie qu'à elle. Un relais sans moteur (mode relais d'enrôlement seul) n'a pas de vue : il refuse tout pair étranger.
- **Portée** : une session étrangère n'atteint que le Hello d'amorçage (destinataire nul, remis au moteur) et les nœuds du mesh local exportés vers son mesh (`FedView::may_reach`) ; tout autre destinataire est abandonné, y compris un autre pair étranger ; dans l'autre sens, seul un nœud local exporté peut écrire à un pair étranger (`may_send`). Les sessions étrangères sont tenues à part des locales : une identité étrangère qui reprend l'identifiant d'un nœud local est refusée. Le moteur ajoute son filtre habituel (`Policy`) sur les paquets déchiffrés et ne fait jamais de `forward_from_client` vers un pair étranger.
- **Coupure** : à chaque publication de vue, les trames d'un accord révoqué ou expiré, d'un nœud révoqué par son mesh ou retiré de l'export sont refusées tout de suite, et la session est fermée dans la seconde (`FedView::still_admitted`, contrôle chaque seconde) ; le client voisin ferme sa connexion et retire le pair dès que son moteur voit la révocation.
- **Côté moteur** : un client WSS par accord dont le voisin annonce `relay_url` (`State::fed_relay_wants`, `engine::sync_fed_wss` : démarré, remplacé si l'URL, l'accord ou notre certificat change, arrêté quand l'accord disparaît), connecté avec notre certificat et l'accord comme preuve. **Repli seulement** : après `FED_RELAY_AFTER` (8 s) sans aucun pair connecté du mesh voisin, un Hello réduit d'amorçage est envoyé au relais (destinataire nul, toutes les 2 s) ; tant qu'un pair du voisin est connecté, aucun amorçage ; un Hello direct qui répond remplace l'endpoint relais (sondage direct périodique conservé), et un Hello arrivé par le relais ne remplace jamais un direct actif. La liste de révocation se répond aussi par le relais. Un Hello étranger par le relais n'est accepté que si l'accord prévoit un relais et si l'identité imposée par le relais (`src`) est celle du certificat. Les trames vers un pair étranger vont au relais de ce nœud s'il y est accroché, sinon à celui du voisin (`PacketIo::relay_wss_foreign`), jamais au relais du mesh local.
- **Limites** : un seul relais par accord et par côté ; pas de relais entre deux meshes passant par un tiers ; la liste de révocation voisine doit avoir été reçue (donc au moins un échange de Hello par le relais) avant toute admission ; débit par session celui du relais (4 Mio/s) ; pas d'affichage dédié dans la console (le chemin d'un pair étranger apparaît `relay` dans le statut) ; relais d'enrôlement sans moteur : pas de pair étranger. Non essayé en réel (deux meshes, deux ingress).
- Tests : `mesh-web::relay_ws` (admission avec preuve valide ; refus sans vue, sans accord, accord révoqué par l'un ou l'autre côté, accord expiré, accord falsifié ou d'un autre numéro, mauvaise clé d'autorité, certificat du mesh local présenté avec l'accord, défi d'une autre clé, nœud non exporté, liste de révocation inconnue, nœud révoqué, relais non offert ; destination non exportée refusée et exportée remise, sens inverse, amorçage remis au moteur seul, collision d'identité ; de bout en bout par WebSocket avec coupure de la session à la révocation) ; `mesh-dataplane::state::fed_tests` (deux moteurs de meshes différents sans chemin direct : amorçage, échange des listes, handshake et paquets dans les deux sens par un relais simulé filtré par la vue publiée, puis coupure à la révocation ; repli seulement après échec du direct ; accord sans `relay_url` inchangé ; Hello rejoué sous une autre identité refusé) ; `mesh-core`, `mesh-crypto`, `mesh-proto` (encodage inchangé sans URL, URL invalide refusée, `ClientHello` compatible avec un relais antérieur) ; `mesh-web::federation` (URL annoncée et signée dans l'accord).

## F. Compatibilité, limites, tests

- Android reste mono-mesh (v31) : pas d'exécution de l'ordre ni de notification « Votre réseau migre vers X » ; limite assumée. macOS et Windows : même code, non essayés.
- Un nœud antérieur à la v35 ignore l'ordre ; un contexte sans ordre se décode comme avant. Pas d'affichage de l'état de migration dans `mesh meshes` (journal du démon et `migration.toml` seulement).
- Tests : `mesh-crypto` (`verify_migration_order` : échéance, accord absent, révoqué, pas encore valide, empreinte différente, lien sans empreinte, autre clé d'autorité, accord falsifié, mesh lui-même, échéance trop lointaine ; rapports : falsifié, autre clé, autre nœud, mauvaise autorité) ; `mesh-node::migration` (ordre diffusé dans le contexte et vérifié par un nœud, lancement refusé sans accord ou avec une autre empreinte, numéros non réutilisables, refus après révocation ou échéance, `allow_migration`, serveur et autorité, état remonté, rejeu, falsification, nœud révoqué) ; `mesh-daemon::fleet` (rejoint puis quitte, rejoint sans quitter, refus par configuration, adhésion échouée : l'ancien mesh est gardé ; adhésion simulée, sans moteur) ; `mesh-web` (campagne : bornes, usage par appareil, console de A et de B, rapports signés au portail public, refus 403).

# Contrats v36 : IPv6 vers Internet par le nœud de sortie (NAT66), fédération IPv6 et client de sortie Windows/macOS

Lève les limites de la v12 et de la v21 (`L9 suite`) : un nœud de sortie Internet relaie aussi le trafic IPv6 de ses clients (NAT66), y compris en répartition de charge et à travers un accord de fédération ; les préfixes ULA `/64` des meshes voisins fédérés sont routés dans le système ; les clients Windows et macOS peuvent choisir une sortie Internet ; la CLI offre `mesh ipv6 on|off|status`. Aucun changement de format incompatible : `ExitOffer.v6` existait dès la v12 (`serde(default)`), et les nouveaux champs de statut et d'IPC sont `serde(default)`.

## A. Offre et annonce de sortie IPv6 (NAT66)

- **Offre locale** (`mesh_node::LoadedNode::exit_offer`) : quand l'offre de sortie est activée (`exit_offer` / `MESH_EXIT_NODE=on`), `ExitOffer.v6` vaut désormais `true` par défaut dès que l'IPv6 du nœud est actif (`ipv6 = true` dans `node.toml`). Désactivable par `exit_v6 = false` dans `node.toml`, `MESH_EXIT_IPV6=on|off` (prioritaire), ou `mesh exit offer on --no-v6` (`--v6` pour réactiver ; IPC `Request::ExitOffer { on, dns, v6 }`). Si l'IPv6 de l'interface échoue au démarrage du démon (`!ipv6_ok`), le démon force `exit_offer.v6 = false`.
- **Réception** (`mesh_dataplane::exit::accept_offer`) : retient `v6: o.v6` lorsque le certificat vérifié du pair porte le rôle `exit` et `o.v4` est vrai.
- **NAT66 côté sortie (Linux)** (`mesh_platform::linux::enable_subnet_router`) : en mode `exit = true`, active en sus `/proc/sys/net/ipv6/conf/all/forwarding = 1` (tolérant si IPv6 absent ou `/proc/sys` en lecture seule : avertissement sans faire échouer l'IPv4 ; restauré au `Drop` de `ForwardingGuard`). La table nftables `table inet rust_mesh` (`iifname "<if>" oifname != "<if>" masquerade`) étant de famille `inet`, la règle unique assure à la fois le NAT44 et le NAT66 (masquerade de l'adresse ULA du client par l'IPv6 sortante du nœud de sortie).

## B. Table de routage IPv6, répartition de flux et anti-usurpation

- **Moteur (`RouteTable` et `DataTable`)** :
  - Priorité 1 : adresse `/128` exacte d'un pair du mesh ou d'un pair fédéré (`v6: HashMap<Ipv6Addr, _>`).
  - Garde ULA et adresses locales : toute destination appartenant au préfixe ULA `/48` du mesh local ou d'un mesh voisin fédéré (`v6_local`), ou non publique (`!fedlink::is_public_v6`), qui ne correspond pas à un pair `/128` connu est **abandonnée** (`None`), jamais envoyée vers la sortie Internet.
  - Route par défaut `::/0` (`v6_default`) : portée par les sorties actives (`exit_active`) qui annoncent `v6: true` lorsque l'IPv6 local est actif. Avec plusieurs sorties IPv6 actives (`ExitMode::Balance`), `lookup6_flow` / `DataTable::lookup6_flow` (chemin rapide Linux compris) départage par le hachage 5-uplet IPv6 (`exit::flow_hash` + `exit::pick_flow`).
- **Anti-usurpation IPv6 au retour (`WriteToTunnelV6`)** :
  - Pair ordinaire (ou sortie IPv4 seule) : seule source admise `sip == peer_ip6`.
  - Sortie IPv6 active (`v6_exit = true`) : accepte en outre les sources publiques (`fedlink::is_public_v6(sip)`) hors des préfixes ULA `v6_local` (une sortie ne peut jamais usurper l'adresse ULA d'un autre nœud du mesh).

## C. Fédération IPv6 : sorties partagées et routes ULA des voisins

- **Filtre de sortie partagée (`fedlink::Policy::denies`, `is_public_v6`)** : `is_public_v6` n'accepte que `2000::/3` hors documentation `2001:db8::/32`. Sur un nœud exportant ses sorties (`exit_ok` et `own_ip6.is_some()`), un paquet IPv6 d'un pair étranger vers une destination `is_public_v6` est autorisé ; toute destination dans `own_ula` autre que `own_ip6` (ou non publique) reste refusée. Un DNS IPv6 public annoncé par une sortie partagée est conservé.
- **Routes système des meshes voisins (`RouteSink::set_routes6`)** : dès qu'au moins un pair étranger d'un mesh voisin est accepté et que l'IPv6 est actif, le moteur publie le sous-réseau `/64` ULA du voisin (`mesh_core::ipv6::mesh_subnet(&l.peer.ula_prefix)`) via `RouteSink::set_routes6` (`ip -6 route` dans la table 5274 sous Linux, `netsh interface ipv6` sous Windows, `route -n add -inet6` sous macOS), retiré à la coupure de l'accord ou à l'arrêt.

## D. Routes système de sortie IPv6 et client de sortie Windows/macOS

- **`ExitRouting.v6`** : vrai quand `default_route` est actif, l'IPv6 local est actif et au moins une sortie de `exit_active` annonce `v6: true`.
- **Linux (`exit_route_cmds`, `exit_apply`)** : dans la table `5274`, pose `ip -6 route replace default dev <if> table 5274` si `v6` est vrai, ou `ip -6 route replace unreachable default table 5274` si `v6` est faux (bloque l'IPv6 Internet pour éviter toute fuite en clair quand la sortie est IPv4 seule ou en kill switch sans sortie IPv6). Bascule proprement lors d'un changement `prev.v6 != new.v6`.
- **Android (`exit_json_with_v6`, `MeshVpnService.kt`)** : `exit` inclut `includeV6: ["::/0"]` et `excludeV6` (`exit::lan_exclusions6` : `fe80::/10`, `ff00::/8`, et `fc00::/7` scindé autour du `/48` ULA du mesh quand `allow_lan` est vrai, appliqué par `excludeRoute` sur Android 13+).
- **Client de sortie Windows et macOS (`mesh_platform::exit_client_supported`, `ipv6::client_exit_cmds`)** : `mesh exit use` est désormais autorisé sous Windows et macOS (offrir une sortie reste réservé à Linux). Les routes par défaut recouvrent la passerelle sans la supprimer : `0.0.0.0/1` et `128.0.0.0/1` en IPv4, et `::/1` + `8000::/1` en IPv6 quand `v6` est vrai (`netsh interface ipv4/ipv6` avec `metric=0` sous Windows, `route -n add/delete -net/-inet6` sous macOS).

## E. CLI `mesh ipv6` et affichage

- **CLI** : `mesh ipv6 on|off|status [--json]` (IPC `Request::Ipv6 { on }`, persiste `ipv6` dans `node.toml` et redémarre le moteur) ; `mesh exit offer on|off [--dns IP] [--v6|--no-v6]`.
- **Statut** : `Status.exit_offering_v6`, `Status.exit_route_v6`, `ExitNodeStatus.v6` (et `StatusDto` de `/api/status`) ; affichés dans `mesh status`, `mesh exit list`, `mesh exit status`, la page de statut, la console et Android.
- **Tests** : `mesh-dataplane` (`exit::tests::exclusions_ipv6_du_reseau_local`, `routing::tests::sortie_ipv6_par_defaut_et_repartition_par_flux`, `fedlink::tests`, `state::tests::exit_ipv6_route_et_retour_internet`), `mesh-platform` (`linux::tests`, `ipv6::tests::commandes_route6_par_os`, `commandes_sortie_cliente_par_os`), `mesh-node` (`set_ipv6`, `set_exit_offer_v6`), `mesh-agent` (`cli_ipv6_et_exit_offer_v6`), `mesh-android` (`exit_json_with_v6`).

# Contrats v37 : FROST 2 sur 3 branché à l'autorité, récupération par parts de secours, étiquettes par appareil, data plane multi-cœurs et optimisations Android

Lève les limites de la v13 (`L1`), de la v16 (`N10`), de la v28 (`L2 F1`), de la v35 (`L3 F7`) et complète les optimisations Linux (`P1.3`) et Android (`N7`, `L4 S2`).

## A. FROST 2 sur 3 branché à la signature de l'autorité et récupération (`L1`)

- **Signature avant proposition Raft (`AuthCmd::PreSigned`, `mesh_node::frost`)** :
  - Toute écriture d'autorité (`issue_cert`, `revoke_core`, `admit_core`, `renew_core`, `rebuild_context`, `prune_core`, `k8s::replace_by_name`) passe désormais par `frost::sign_*_with` -> `frost::sign_authority`.
  - Lorsqu'un backend répliqué Raft et un signataire FROST (`set_frost_signer`, `authority/frost-share.toml`) sont actifs sans clé d'autorité complète sur disque, `authority::submit` pré-calcule sur le leader les signatures à seuil 2 sur 3 (`presign_cmd`) et propose `AuthCmd::PreSigned { cmd, sigs }` au journal Raft.
  - À l'application (`apply_cmd`), chaque réplique vérifie les signatures pré-calculées contre `mesh.authority_key` et produit de façon déterministe exactement les mêmes `SignedCert`, `SignedRevocationList` et `SignedContext` sans détenir `authority/authority.key`.
  - **Isolation des parts** : `authority/frost-public.toml` (`FrostPublicBundle`) figure dans `STATE_FILES` (instantané Raft), mais `authority/frost-share.toml` (`FrostShareBundle`, mode `0600`) n'y figure **jamais** : aucune réplique ni aucun instantané ne contient la clé d'autorité complète.
- **DKG, parts de secours (RTS) et récupération après perte totale du quorum** :
  - `mesh frost dkg [--out-dir <dossier>]` (`frost::init_frost_quorum`) : exécute un DKG 2 sur 3, écrit `authority/frost-public.toml` et les 3 parts de votants (`1..=3`), et supprime `authority/authority.key`.
  - `mesh frost backup-share --share1 <f1> --share2 <f2> --id <4..> --out <fichier>` (`frost::issue_backup_share`) : émet une part de secours par partage réparable (`backup_deltas` → `backup_sigma` → `backup_share` + `with_backup`) sans jamais reconstituer la clé privée.
  - `mesh frost status` : affiche le mode de signature de l'autorité (`frost` 2 sur 3 ou clé unique).
  - `mesh recover --with-shares <part1.toml> <part2.toml>` (`frost::recover_with_shares`) : après perte totale des répliques en mémoire, reconstruit `authority/ipam.toml`, `revocations.toml`, `authority/federation.toml` et `authority/ctxinfo.toml` à partir du dernier `context.toml` signé porté par un appareil membre, vérifie que la clé de groupe des deux parts de secours correspond à `mesh.authority_key`, et signe un nouveau `SignedContext` de version `v + 1` avec les deux parts de secours seules — **aucun appareil déjà enrôlé n'a besoin de se réenrôler**.

## B. Étiquettes (`tag:<nom>`) par appareil (`N10`)

- **Format et stockage** (`mesh_core::{TAG_PREFIX, is_tag, normalize_tag}`, `MemberCert::{tags, has_tag}`) : portées dans `roles: Vec<String>` sous la forme `tag:<nom>` (`1..=32` caractères `[a-z0-9_-]`, normalisées en minuscules ; 100 % rétrocompatible avec CBOR, `ContextMember` et `Exports`).
- **Attribution et héritage** : `mesh tag <nœud> <tag> [--remove]` (`mesh_node::set_tag`, répliqué par `AuthCmd::SetRole`, pris en compte au renouvellement du certificat) ; lors du remplacement d'un pod Kubernetes relancé (`k8s::replace_by_name`), ses étiquettes `tag:*` sont héritées comme ses rôles.
- **Filtrage des capacités et fédération** : `services::peer_allowed` (SSH v29, écran v30), `mesh_web::files` (`files_allow` v28, pairs du mesh local uniquement) et `Exports::covers_node` (fédération v32/v33) acceptent toute entrée `tag:<nom>` (insensible à la casse).

## C. Data plane Linux multi-cœurs (`P1.3`), reprise de téléchargement (`L2 F1`) et migration dans `mesh meshes` (`L3 F7`)

- **Data plane Linux multi-cœurs (`mesh_dataplane::pump::linux`)** : `worker_count()` (`RUST_MESH_WORKERS` borné à `1..=16`, sinon parallélisme disponible borné à `1..=4`). Un lot mono-pair conserve le chemin direct zéro-copie dans `SendBatch` (aucun surcoût de latence) ; un lot visant au moins 2 pairs distincts avec `workers > 1` est partitionné par pair (`partition_by_peer`, ordre par pair préservé) et chiffré en parallèle par `CryptoPool` (`mesh-tx-w1..`).
- **Reprise de téléchargement (`mesh_web::files_client::get_with_resume`)** : si `<dest>.part` existe (`offset > 0`), `get` envoie `Range: bytes=<offset>-`, reprend en mode `append` sur HTTP `206 Partial Content` (ou repart de 0 sur `200` / `416`), et conserve `<dest>.part` en cas de coupure après écriture (`done > 0`).
- **État de migration dans `mesh meshes`** : `MeshInfo.migration` (`mesh_node::migration_summary`) remonte `"vers <mesh> (<état>)"` et `mesh meshes` affiche `[migration : …]`.

## D. Android : faible latence en veille (`N7`), device flow OIDC (`L4 S2`), interrupteur IPv6 et diagnostic NAT

- **Veille Wi-Fi (`N7`)** : `MeshVpnService` acquiert un `WifiLock` `WIFI_MODE_FULL_LOW_LATENCY` (API 29+, repli `WIFI_MODE_FULL_HIGH_PERF`) tant que le VPN tourne lorsque l'option « Wi-Fi faible latence en veille » (`Settings.wifiLowLatency`, défaut `true`) est activée.
- **Device flow OIDC (`L4 S2`)** : `op_join_url` utilise `join_with_url_hooks` et expose `nativeJoinPrompt()` / `nativeJoinCancel()` ; `MainActivity` ouvre la fenêtre « Connexion Keycloak requise » (code utilisateur, bouton d'ouverture du navigateur, annulation).
- **IPv6 et NAT** : interrupteur « IPv6 dans le mesh » dans les Paramètres (`nativeSetIpv6`) et affichage de `nat_type` / `public_endpoints` sur la carte principale.
- **Protection des sondes d'underlay `local_endpoints`, perçage simultané et `hostNetwork` k3s pour le perçage direct IPv6 (v22 / v37, 0.10.1)** :
  - Dans `mesh_dataplane::local_endpoints(port)`, `probe4` et `probe6` appellent `protect_fd(s.as_raw_fd())` sur le socket UDP éphémère avant `connect()` afin que le système (Android `VpnService.protect` ou Linux avec table de sortie 5274) détermine l'adresse source sur l'interface physique (4G/Wi-Fi/Ethernet) et non sur `tun0`/`mesh0`.
  - Dans `State::handle_hello`, un `Hello` reçu via le relais pendant une fenêtre de sondage (`via_relay && peer.probe.window(now)`) déclenche un envoi UDP immédiat d'un `Hello` vers les `local_endpoints` du pair (perçage simultané des pare-feu IPv6 stateful), et la réception d'un `Hello` direct sur un pair relayé force `format_handshake_initiation(out, true)`.
  - Dans Kubernetes (k3s double pile dont l'overlay Flannel utilise un `cluster-cidr` ULA `fd00:100:60:4200::/56` avec `flannel-ipv6-masq: true`), le `StatefulSet/rust-mesh` s'exécute en `hostNetwork: true` (`dnsPolicy: ClusterFirstWithHostNet`) pour que chaque pod découvre et publie dans `Hello.local_endpoints` l'adresse IPv6 publique GUA SLAAC dynamique (`[2000::/3]:51820`) du nœud k3s sans réécriture de port source par `ip6tables MASQUERADE --random-fully`.
- **Routes de sous-réseaux des pairs sur Android et console Tailscale-like (0.10.1)** :
  - `mesh-android` installe un `RouteSink` (`AndroidRoutes`) qui mémorise et persiste (`peer-routes.txt`) les sous-réseaux annoncés par les pairs (`192.168.100.0/24`…) ; `op_config` les ajoute aux `routes` du `VpnService.Builder` ainsi qu'à `keep` dans `exit_json_with_v6` (non exclus par `allow_lan = true`), et `MeshVpnService` reconstruit automatiquement le VPN quand les routes des pairs changent.
  - Console locale (`GET /api/console/overview` enrichi de `mesh_ip6`, `routes`, `dns_suffix` ; `POST /api/console/nodes/{node}/tag` `{tag, grant}` pour gérer les étiquettes `tag:<nom>`) et UI Android refondues selon l'ergonomie Tailscale (`Machines`, barre supérieure 9 points, onglets `Machines | Trafic & Carte | Fichiers`, bouton bleu `Add device ▾`, recherche + `Filters ▾`, table `MACHINE / ADDRESSES ⓘ / VERSION / •••`, badges `Expiry disabled`, `Subnets`, `Exit Node`, `Authority`, `DNS`, `SSH`, `Files`, `tag:*`, menu de copie d'adresses et menu `•••`).
  - Dans `State` (`filter_underlay_eps`, `is_underlay_endpoint`), toute adresse IPv4 dans `mesh.address_space` ou IPv6 dans `self.ip6` est écartée de `local_eps`, `observed`, `candidates` et `punch` (0.10.2).
  - Sous Linux (`mesh_platform::linux::FWMARK = 0x1274`), la marque `SO_MARK` garde le bit 14 (`0x4000`, `KUBE-MARK-MASQ` de `kube-proxy`) à 0 afin que `KUBE-POSTROUTING` ne réécrive jamais le port source UDP `51820` des pods en `hostNetwork: true` par `MASQUERADE --random-fully`. Tant qu'un pair est sur le relais (`on_relay`), ses candidats IPv6 globaux (`is_global_ip`) sont sondés à chaque `Hello` sans attendre `ProbeSchedule`, et `MeshVpnService` active le résolveur DNS du moteur dès que `dnsEnabled` ou `dnsSharedEnabled` est vrai (0.10.3).
  - `mesh_platform::linux::enable_subnet_router` insère aussi `iptables`/`ip6tables -I FORWARD 1 -i/-o <ifname> -j ACCEPT` (retirés par `drop_guard`) pour traverser une politique `iptables FORWARD DROP` posée par Docker ; `mesh_daemon` attribue `MESH_INIT_ROUTES` à toutes les répliques `MESH_RAFT_PEERS` dans `K8sPolicy.pod_routes`, `State::refresh_routes` préfère les pairs connectés (`p.up`) sur une route de sous-réseau partagée, `AndroidRoutes::set_routes` ignore `set_routes(&[])` de `State::shutdown()` pour ne pas effacer `peer-routes.txt` lors d'une reconstruction du VPN, `AndroidManifest.xml` déclare `android.permission.WAKE_LOCK`, et `MainActivity.kt` / `FilesActivity.kt` réservent une bande `statusBarSpacer` ajustée par `WindowInsets` sous la barre d'état Android (edge-to-edge SDK 35, 0.10.4).

# Contrats v38 : Sidecar Admin GUI, Réseau de Réseaux, Anti-Ransomware Ingress, Strict Mesh Firewall, Audit SIEM et App & Fleet Manager (`0.14.0`)

## A. Sidecar `mesh-admin-gui` et hiérarchie « Réseau de Réseaux » (`group-admin`)

- **Isolation loopback et IPC scopé** : `mesh-admin-gui` écoute uniquement sur `127.0.0.1`, authentifie chaque session par jeton éphémère 256 bits et en-tête anti-CSRF, et ne dispose que des scopes IPC `admin:nodes` et `admin:policy` sans accès aux clés privées WireGuard ou Raft.
- **Cloisonnement des portées (`AdminScope`)** : `group-admin` (`AdminScope::Group`) consolide la vue Groupe → Bâtiments → Sous-réseaux (`tag:*` / `/24`) → Machines ; `admin` (`AdminScope::Mesh`) reste borné à son seul `mesh_id`.
- **Déploiement organique P2P (`ModulesFleetPolicy`, `mesh-modules`)** : activation par portée répliquée via Raft PQ et propagation selon la cascade `LocalCache → MeshPeer → FederatedPeer → TowerPq` (enveloppe ML-KEM-768, vérification Ed25519 + SHA-256).

## B. Micro-segmentation Ingress, profils ACL Santé et `Strict Mesh Firewall`

- **Filtrage Ingress côté récepteur (`IngressPolicy`, `PeerIngressFilter`)** : évaluation avant injection TUN (chemin portable et fast-path Linux), isolement latéral `isolate_endpoints`, profils ACL Santé appliqués dans le dataplane et quarantaine `< 1 s` répliquée via Raft PQ.
- **`Strict Mesh Firewall` (verrouillage LAN indépendant de `ForcedExit`)** : le verrouillage du LAN physique (`nftables` sous Linux, `WFP` sous Windows, `pf` sous macOS) est activable et appliqué **indépendamment de `ForcedExit`**. Même sans sortie Internet forcée, le pare-feu local bloque tout contournement hors tunnel sur le réseau local tout en préservant l'underlay WireGuard PQ et les flux explicitement autorisés.

## C. Journal d'audit SIEM Ed25519, prise en main P2P enrichie et App & Fleet Manager

- **Journal d'audit signé Ed25519 (`JSONL` / `Syslog RFC 5424` / `SIEM CEF`)** : chaque événement de contrôle (consentement de prise en main, curseur/annotations, transfert de fichiers, promotion/révocation, quarantaine, déploiement de paquet) est horodaté et signé Ed25519 ; l'export produit des enregistrements conformes JSONL, Syslog RFC 5424 ou CEF, avec vérification **`fail-closed`** de la signature Ed25519.
- **Prise en main P2P enrichie** : curseur distant et annotations à l'écran, mini-chat et audio/vidéo P2P sur le tunnel, et explorateur/transfert de fichiers soumis au consentement explicite de l'`Endpoint`.
- **App & Fleet Manager natif signé Ed25519 (`fail-closed`)** : tout ordre de déploiement de paquet ou d'exécution de script distribué par Raft PQ exige une signature Ed25519 valide et une correspondance exacte de l'empreinte SHA-256 de l'artefact ; en mode **`fail-closed`**, toute signature absente, invalide ou tout écart SHA-256 entraîne le rejet immédiat sans exécution.

# Contrats v39 : Topologie Multi-Sites Hub & Spoke, Ceinture Egress, Filtrage RPZ et Validation DNSSEC (`0.15.0`)

## A. Topologie Multi-Sites Hub & Spoke (`SiteGatewayConfig`, `evaluate_intersite_flow`)

- **Passerelles de site sans port entrant ouvert** : `SiteGatewayConfig` raccorde les sous-réseaux IPv4/IPv6 d'un site au réseau parent Groupe à travers le tunnel mesh.
- **Évaluation `fail-closed` (`evaluate_intersite_flow`)** : tout flux inter-sites (source, destination, protocole/port sur sous-réseaux IPv4/IPv6) est évalué par `evaluate_intersite_flow` selon une sémantique **`fail-closed`** ; en l'absence d'une ACL inter-sites explicite autorisant le flux, celui-ci est rejeté par défaut.

## B. Ceinture Egress, filtrage RPZ, validation DNSSEC et anti-exfiltration sans MITM TLS

- **`Forced Exit` + `Kill-Switch` verrouillé MDM & anti-bypass DNS** : tout le trafic Internet IPv4/IPv6 des `Endpoint` est contraint vers une passerelle de sortie du Groupe sans fuite directe si le tunnel tombe ; les requêtes directes vers `UDP/TCP 53`, `DoT 853` et les serveurs DoH publics sont bloquées hors résolveur du mesh.
- **Filtrage AdGuard + zones RPZ & validation DNSSEC (`EDNS0 DO` / `AD` / `SERVFAIL`)** : le moteur DNS applique les listes AdGuard et les zones **RPZ** (Response Policy Zones), émet vers l'amont avec le bit **`EDNS0 DO`**, exige le drapeau **`AD`** pour les réponses validées et retourne **`SERVFAIL`** en cas d'échec ou d'absence de validation DNSSEC, en s'appuyant le cas échéant sur le générateur de configuration **Unbound DNSSEC** souverain.
- **Filtrage SNI / IP brutes / ports & presets métiers** : blocage des IP brutes sans résolution DNS et des ports sortants non autorisés, presets **Santé FR** (`*.esante.gouv.fr`, `*.mssante.fr`, `*.ameli.fr`) et **Microsoft 365**, et détection d'exfiltration sur pic d'upload anormal sans MITM TLS.

# Contrats v40 : Messagerie Interne Souveraine P2P (OIDC / WebRTC) et Pack SI Souverain *On-Premise* (`0.16.0`)

## A. Messagerie Interne Souveraine P2P (`mesh-proto::chat`, `mesh chat`, panneau GUI)

- **Liaison d'identité OIDC (`RUST-MESH-OIDC-CHAT-ID-V1`)** : format canonique versionné associant l'identité SSO OIDC vérifiée de l'utilisateur à sa clé publique Ed25519 dans le mesh.
- **Enveloppe de message signée (`RUST-MESH-CHAT-ENVELOPE-V1`)** : chaque message `mesh-proto::chat` est encodé dans l'enveloppe `RUST-MESH-CHAT-ENVELOPE-V1` signée Ed25519 ; le récepteur rejette en mode `fail-closed` toute enveloppe dont la signature ou la liaison `RUST-MESH-OIDC-CHAT-ID-V1` est invalide.
- **Audio/Vidéo/Écran WebRTC P2P (`strict_overlay_only`)** : l'agent ICE WebRTC fonctionne exclusivement en mode `strict_overlay_only` sur les adresses IP overlay WireGuard PQ, **rejetant toute adresse IP publique**, tout candidat `srflx`/`relay` externe et tout serveur STUN/TURN tiers.

## B. Pack SI Souverain *On-Premise* (`mesh si-souverain init`, `rust-mesh/packaging/si-souverain/`)

- **Exposition strictement intra-mesh (`is_valid_mesh_bind_ip`)** : les services générés (`Unbound DNSSEC`, `Keycloak` + `lldap` fédérable Entra ID, `Stalwart` + `Roundcube` OAUTHBEARER, `Nextcloud Hub` + `Talk` + `Collabora` et le profil optionnel `Matrix Synapse` + `Element` E2EE) doivent écouter exclusivement sur l'IP overlay mesh `10.73.x.y` ; la fonction `is_valid_mesh_bind_ip` **refuse `0.0.0.0`, `::` et toute adresse IP non-overlay**.
- **Séparation des domaines MSSanté / Mailiz** : la messagerie administrative interne (`Stalwart` + `Roundcube`) reste strictement cloisonnée vis-à-vis des domaines médicaux externes **MSSanté / Mailiz**, sans routage ou mélange de domaine non autorisé.

# Contrats v41 : Blind Discover Zero-Knowledge, Pod Relais K8s Éphémère Isolé (`scale-to-zero`) et Handover `< 1 s` (`0.16.2`)

## A. Service « Blind Discover » Zero-Knowledge (`vpn.mortier.live/d/<mesh_id>`)

- **Enregistrement signé sans clé privée (`DISCOVER_REGISTER_SIG_CTX`)** : la publication et la mise à jour d'une entrée de découverte sur `vpn.mortier.live/d/<mesh_id>` sont authentifiées par une signature Ed25519 produite sous le contexte canonique `DISCOVER_REGISTER_SIG_CTX` ; le fondateur signe chaque `AdmissionBundle` localement sur son appareil sans jamais transmettre ni confier sa clé privée d'autorité au service de découverte.
- **Relais WSS éphémère aveugle** : pendant la phase de perçage P2P IPv6/UDP entre appareils en 4G/CGNAT (sans Reverse Tunnel à configurer), les trames WireGuard PQ transitent chiffrées de bout en bout par un relais WSS éphémère, puis basculent en direct dès l'ouverture du trajet UDP/IPv6.
- **Conservation à 100 % du Reverse Tunnel / Ancre On-Premise (`<uuid>.domaine`)** : l'option historique auto-hébergée reste intégralement maintenue pour les déploiements *air-gapped* et les SI Souverains autonomes.

## B. Pod Relais Éphémère Isolé par Réseau sur K8s Cloud Externe (`scale-to-zero`)

- **Manifeste dédié (`mesh discover pod-manifest`, `docker/k8s/ephemeral-discover-cloud.yaml`)** : chaque session de découverte/perçage pour un `mesh_id` peut instancier un Pod éphémère isolé (`scale-to-zero`) borné par `activeDeadlineSeconds`, avec quotas stricts **`24Mi` RAM** / **`50m` CPU**, **`NetworkPolicy` deny-all inter-pods** et arrêt automatique `exit(0)` à expiration du TTL.
- **Répondeur STUN UDP `:3478`** : le Pod éphémère expose un répondeur STUN UDP sur le port `:3478` afin d'assister la détection d'endpoints publics/NAT et le perçage P2P direct avant son extinction.

## C. Handover Wi-Fi ↔ 4G Instantané (`< 1 s`) & Support Cellulaire IPv6 Pur (`0.16.1`–`0.16.2`)

- **Reconnexion immédiate (`State::on_relay_connected`)** : dès la reconnexion du relais WSS ou la notification d'un changement d'adresse IP locale (y compris via `setUnderlyingNetworks` sur Android), le moteur appelle `State::on_relay_connected`, émet un `Hello` immédiat et invalide rapidement les endpoints distants devenus obsolètes afin d'achever le handover Wi-Fi ↔ 4G en **`< 1 s`**.
- **Hygiène underlay cellulaire 4G/5G (`0.16.1`)** : exclusion de la plage 464XLAT (`192.0.0.0/24`, RFC 7335) des candidats P2P et résolution DNS A/AAAA protégée hors TUN pour l'accès au relais WSS.

# Contrats v42 : Resynchronisation PSK Post-Quantique ML-KEM-768 au Redémarrage Moteur (`0.16.3`)

- **Identifiant d'instance moteur (`Hello.boot_id`)** : chaque `State::new` génère un `u64` aléatoire non nul (`boot_id`) inclus dans `Hello` (`#[serde(default, skip_serializing_if = "is_zero_u64")]`, absent/`0` chez les nœuds `<= 0.16.2`).
- **Réarmement WireGuard + ML-KEM-768 en 1 RTT (`State::note_peer_boot_id`)** : lorsqu'un pair reçoit un `Hello` authentifié portant un `boot_id != 0` différent du `peer_boot_id` précédemment observé pour ce pair, il recrée atomiquement le `Tunn` WireGuard sans PSK bloquante, efface l'état `pq_active` / `pq_psk` obsolète (et remet `pq_epoch = 0` côté répondeur si l'initiateur a redémarré) et déclenche immédiatement `maybe_send_pq_init` après l'envoi du `Hello` de réponse afin de rétablir une nouvelle PSK ML-KEM-768 en 1 RTT.

# Contrats v43 : Version d'Agent Dynamique, Quorum Raft `SharedMemory` & Enrôlement Linéaire Suiveur, Handover Asymétrique `< 1 s` (`0.16.4`)

## A. Annonce Rétrocompatible de la Version d'Agent (`Hello.agent_version`)

- **Champ optionnel `Hello.agent_version`** : `#[serde(default, skip_serializing_if = "Option::is_none")] pub agent_version: Option<String>`, renseigné à `Some(env!("CARGO_PKG_VERSION").to_string())` dans `State::build_hello` et `State::build_hello_foreign`. Assaini à la réception par `mesh_proto::sanitize_agent_version` (ASCII imprimable `0x20..=0x7E`, non vide après `trim`, `<= 32` octets, sinon `None`).
- **Exposition statut & UI** : `Status.version` (`String`, version locale) et `PeerStatus.version` (`Option<String>`, version annoncée par le pair) sont projetés dans `StatusDto` / `PeerDto`, `/api/console/overview`, la console web (`pages.rs`) et l'application Android (`TrafficMonitor.kt` / `MainActivity.kt` avec repli dynamique sur `PackageInfo.versionName`).

## B. Continuité `Storage::SharedMemory` Raft & Enrôlement Linéaire Multi-Réplicas (`0.16.4`)

- **Persistance intra-processus `mesh_raft::Storage::SharedMemory(Arc<MemStore>)`** : `Daemon` conserve la même instance `Arc<MemStore>` pendant toute la durée de vie du processus (réinitialisée uniquement lors de `Daemon::leave`). Un redémarrage à chaud du moteur (`me.restart` après réception de `authority.key`, renouvellement ou reconfiguration DNS) relance `RaftAuthority` sur son `HardState` (`term`, `vote`), son journal `log` et son `membership` intacts.
- **Consommation linéaire sur suiveur Raft (`CodeStore::is_replicated`, `portal::enroll`)** :
  - `CodeStore::may_redeem`, `is_valid_code` et `requires_login` rechargent `authority/portal-codes.json` si sa date de modification sur disque a évolué.
  - En mode standalone (`!store.is_replicated()`), `portal::enroll` conserve le rejet `403` immédiat sans décodage ni écriture disque si `!may_redeem`.
  - En mode Raft multi-réplicas (`store.is_replicated()`), même si le suiveur n'a pas encore appliqué l'`AppendEntries` localement (`!may_redeem`), `portal::enroll` vérifie localement la signature Ed25519 de la `JoinRequest` (`join_request_node_id`) puis délègue `redeem_for_checked` au leader Raft via `spawn_blocking`. Si le code exige une connexion OIDC (`require_login`) sur le leader, `CodeOp::Redeem { check_login_required: true, .. }` renvoie `CodeError::LoginRequired` sans consommer d'usage afin que le suiveur exige/vérifie l'`id_token` OIDC (`401 login_required`) avant consommation.

## C. Handover Asymétrique `Direct LAN → Relais` `< 1 s` (`0.16.4`)

- **Génération monotone `WssClient.generation` (`watch::Receiver<u64>`)** : incrémentée (`1, 2, 3…`) à chaque poignée de main WebSocket authentifiée (`"OK"`) et remise à `0` hors connexion, avec reconnexion rapide (`50 ms`) à la coupure d'une session établie et délai de grâce `Pong` (`500 ms`) après `WssClient::nudge()`. `Engine::run` surveille `wss_gen_rx.changed()` dans `tokio::select!` (`RelaySyncTracker`) pour exécuter immédiatement `State::on_relay_connected` + `State::flush_handover_hellos` même lors d'une transition `true → false → true` entre deux ticks.
- **Bascule immédiate du pair LAN (`State::handle_hello`)** : tout `Hello` authentifié reçu via le relais (`reply == false` ou `reply == true`) dont `local_endpoints` ne contient plus l'endpoint direct courant `cur` du pair bascule immédiatement `peer.shared.set_endpoint(Some(src))`, efface `last_direct_rx`, réarme `peer.probe.reset()` et émet immédiatement un keepalive WireGuard chiffré (ou une initiation de handshake forcée si aucune session active n'existe) sur le relais.

# Contrats v44 : Synchronisation Multi-Réplicas du Porteur Relais WSS (`0.16.5`)

- **Annonce immédiate (`State::set_my_relay_clients`)** : tout changement de la liste des clients rattachés au hub WSS local arme `handover_hello_pending = true`.
- **Purge immédiate (`State::handle_hello`) & transfert borné à 1 saut (`State::on_relay_frame`)** : lorsqu'un pair `sender` annonce un `relay_clients` ne contenant plus un client dont `carriers` le désignait comme porteur, l'entrée obsolète est purgée immédiatement ; un `RelayFrame` arrivant sur une ancienne réplique porteuse (`carrier == f.src`) est transféré une seule fois vers la nouvelle réplique porteuse ou l'endpoint direct du destinataire.

# Contrats v45 : Qualification E2E Réelle — Egress PQ/HTTP, Shield Stateful & Push `< 1 s`, Transport P2P Chat/Consent, MDM Fleet & Rebind Android (`0.16.6`)

## A. Ceinture Egress : ClientHello TLS 1.3 PQ Segmenté, Inspection HTTP `:80` & DNSSEC Unifié

- **Extraction SNI sur 1er segment TCP (`MTU = 1280` / `MSS = 1228`)** : `parse_tls_client_hello_sni` borne la fenêtre de lecture du record TLS, du `ClientHello` et du bloc d'extensions à `remaining().min(declared_len)` et parcourt séquentiellement chaque extension complète (`4 + ext_len` octets disponibles). Si `TLS_EXT_SERVER_NAME` (`0x0000`) est entière avant la troncature du `key_share` post-quantique `X25519MLKEM768`, le SNI est extrait immédiatement ; toute troncature coupant avant ou dans `server_name` retourne `None` (*fail-closed*).
- **Filtrage HTTP clair (`parse_http_host`)** : sur le 1er segment TCP portant une méthode HTTP (`GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `OPTIONS`, `PATCH`, `CONNECT`) — sans jamais bloquer le `SYN` initial vide — `EgressFilterEngine` extrait `Host:`, bloque en `raw-ip-blocked` si `block_raw_ip_connections` est actif et que `Host:` est absent ou littéral IPv4/IPv6, ou évalue `DomainMatcher` (`whitelist-http`, `blacklist-http`, `doh-http-blocked`).
- **Source de vérité DNSSEC (`EgressFilterPolicy.require_dnssec`)** : `false` par défaut, maintenue synchronisée avec l'alias `dnssec_required` (`set_dnssec` / `sync_dnssec`).

## B. Shield Ingress Stateful L4, Forensic `Admin` en Quarantaine & Push `< 1 s` du `MeshContext`

- **Suivi d'état sortant borné (`OutboundFlowTable`)** : table par pair (`max = 4096`, partagée via `Arc<Shared>` entre `State` et `pump/linux.rs`, conservée lors des rotations PSK ML-KEM-768) enregistrant les flux sortants `(proto, local_port, remote_port)` (TTL `120 s` TCP hors `RST` initial, `30 s` UDP) et `IcmpEcho(is_v6, echo_id)` (TTL `30 s` sur `Echo Request` type `8`/`128`). Autorise en retour les paquets TCP portant `ACK` ou `RST` sans `SYN` pur (`!(syn && !ack)`), les réponses UDP et les `Echo Reply` (`0`/`129`) correspondants.
- **Forensic `Admin` bidirectionnel (`PeerIngressFilter.allow_forensic_return`)** : face à un pair en quarantaine avec `allow_admin_forensic = true`, un nœud `Admin` maintient `drop_all = true` sur toute initiation entrante du poste infecté mais autorise les paquets retour correspondant à sa propre `OutboundFlowTable` ; les nœuds non-`Admin` (ou `allow_admin_forensic = false`) bloquent 100 % des flux sortants et entrants (`blocks_outbound()`).
- **Diffusion immédiate du `MeshContext` (`EngineCmd::SetContext`, `State::push_context_to_peers`)** : toute mutation de politique sur l'autorité (`Quarantine`, `Unquarantine`, `IngressPolicySet`, `EgressPolicySet`, `StrictFirewallSet`, `ModulesFleetPolicySet`, `ModuleToggle`, `Grant`, `Revoke`, ou mise à jour disque scrutée à `500 ms`) pousse immédiatement les `ContextChunk` de la nouvelle version en UDP direct + relais WSS, avec anti-rafale indexé par `(ctx_version, Instant)`.

## C. Transport P2P Direct (`mesh consent` & `P2P Chat/Visio`), MDM `Fleet` & Rebind Android

- **Transport de contrôle dual (`State::send_control_to_peer`) & révocation de consentement** : envoie simultanément sur l'endpoint UDP P2P direct (ou candidats directs hors relais) et via `route_out` (relais WSS / porteur). `State::revoke_consent` émet un `SignedRemoteControlDecision { accepted: false }` vers chaque `Admin` révoqué pour purger immédiatement `remote_grants`.
- **Trame `Message::ChatChunk` (`sig_context::CHAT_PAYLOAD`, `P2pChatWire`) & CIDR dynamiques** : fragmentation bornée (`900` octets, jusqu'à `24` fragments) signée par la clé Ed25519 du pair certifié, remontée au démon via `ChatSink` avec accusé automatique `ChatAck`. Validation ICE/SDP dynamique sur le CIDR IPv4 réel du mesh (`validate_ice_candidate_with_cidr`, `10.0.0.0/8` + `100.64.0.0/10`) et ouverture de `is_valid_mesh_bind_ip` (`mesh si-souverain init --bind-ip|--mesh-ip`) à tout overlay `10.0.0.0/8` et `100.64.0.0/10`.
- **MDM `Fleet::join` & `App & Fleet` sur `Endpoint`** : `MdmPolicy` (`MESH_MDM_POLICY` / `MESH_MDM_POLICY_FILE`) validée en *fail-closed* dès `Fleet::join` et `Fleet::adopt` ; `AppFleetApply` exécutable sur `Endpoint` géré sous signature Ed25519 d'autorité/`Admin`, rejet *fail-closed* si un fichier local avec `sha256_hex` est manquant, et sous-commande `mesh fleet sign`.
- **Android `4G ↔ Wi-Fi` Seamless Socket Rebind (`MeshVpnService.kt`, `versionCode = 42`)** : mémorisation de `lastUnderlyingNetwork` et planification avec debounce (`800 ms`) de `restartEngineForNetworkChange()` lors d'un changement effectif de `Network` sous-jacent afin de recréer et `protect(fd)` immédiatement les sockets UDP et TCP WSS sur la nouvelle interface.






