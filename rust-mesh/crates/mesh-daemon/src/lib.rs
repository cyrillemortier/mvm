//! Démon rust-mesh : possède le cycle de vie du moteur, sert l'IPC, persiste l'état désiré.

use std::path::{Path, PathBuf};
use std::sync::Arc;

pub mod egress_runtime;
pub mod fleet;
pub mod k8s_admission;
pub mod k8s_anchor;
pub mod k8s_leader;
pub mod tower_client;

use anyhow::{Context, Result, bail};
use ipnet::Ipv4Net;
use mesh_dataplane::{Engine, Status};
use mesh_ipc::{AuthPrompt, DaemonStatus, Request, Response};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, watch};
use tracing::{error, info, warn};

const DAEMON_FILE: &str = "daemon.toml";
const DEFAULT_PORT: u16 = 51820;
const DEFAULT_WEB_PORT: u16 = 8080;

#[cfg(not(target_os = "macos"))]
type RaftHandle = mesh_raft::RaftAuthority;
#[cfg(not(target_os = "macos"))]
type RaftMemStore = mesh_raft::MemStore;
/// macOS : aucune réplique Raft n'est jamais démarrée (voir `start_raft`).
#[cfg(target_os = "macos")]
struct RaftHandle;
#[cfg(target_os = "macos")]
struct RaftMemStore;
#[cfg(target_os = "macos")]
impl RaftHandle {
    async fn shutdown(&self) {}
    fn is_leader(&self) -> bool {
        false
    }
}

pub struct DaemonOptions {
    pub state_dir: PathBuf,
    pub endpoint: String,
    pub env: EnvConfig,
}

/// Configuration par variables d'environnement (containers / GitOps).
#[derive(Clone, Debug, Default)]
pub struct EnvConfig {
    pub invite: Option<String>,
    pub node_name: Option<String>,
    pub listen_port: Option<u16>,
    pub extra_seeds: Vec<String>,
    pub auto_up: Option<bool>,
    pub init_mesh_name: Option<String>,
    /// `MESH_INIT_NODE` : seul le nœud de ce nom fonde le mesh (StatefulSet de pods identiques : `rust-mesh-0`). Sans effet si `MESH_INVITE` est fourni :
    /// un nœud qui a une invitation REJOINT (jamais de nouveau mesh après une perte d'état).
    pub init_node: Option<String>,
    pub init_cidr: Option<Ipv4Net>,
    /// Routes de sous-réseau du nœud fondateur (`MESH_INIT_ROUTES`, séparées par des virgules).
    pub init_routes: Vec<Ipv4Net>,
    /// `MESH_WEB=off` : désactive la page de statut (Contrats v5).
    pub web_off: bool,
    /// `MESH_WEB_PORT` (défaut 8080) : port de la page de statut, sur l'IP mesh.
    pub web_port: Option<u16>,
    /// Portail d'enrôlement (autorité) : actif si `MESH_PORTAL_ADDR` est défini.
    pub portal: Option<mesh_web::PortalConfig>,
    /// Relais d'enrôlement (`MESH_RELAY_ADDR`, ex. `0.0.0.0:8081`) : routes publiques relayées à l'autorité par le mesh.
    pub relay_addr: Option<String>,
    /// Console d'administration réservée au réseau local (`MESH_CONSOLE_ADDR`, ex. `$(POD_IP):8084`, Contrats v17) :
    /// réplique d'autorité seulement ; à lier à l'IP du pod, jamais à `0.0.0.0` (l'IP mesh la rendrait joignable des pairs).
    pub console_addr: Option<String>,
    /// `MESH_RELAY_WS=on` : relais WSS (route publique `/relay` du serveur `MESH_RELAY_ADDR`, Contrats v8).
    pub relay_ws: bool,
    /// `MESH_K8S_LEADER_LEASE` : nom du Lease Kubernetes d'élection du pod leader.
    pub k8s_leader_lease: Option<String>,
    /// Autorité répliquée par Raft (Contrats v11) : `MESH_RAFT=on` ou `MESH_RAFT_PEERS` défini.
    pub raft: Option<RaftEnv>,
    /// `MESH_K8S_LEADER_LABEL=on` : le label `leader=true` du pod suit la direction Raft (remplace le Lease).
    pub k8s_leader_label: bool,
    /// `MESH_K8S_ADMISSION=on` : admission des pods du StatefulSet par jeton de compte de service (Contrats v14).
    pub k8s: Option<k8s_admission::K8sEnv>,
}

/// Réglages Raft de l'autorité (`MESH_RAFT_*`).
#[derive(Clone, Debug)]
pub struct RaftEnv {
    /// `MESH_RAFT_ADDR` : écoute du transport Raft (défaut `0.0.0.0:7400`) ; il est annoncé sur l'IP mesh, même port.
    pub listen: String,
    /// `MESH_RAFT_PEERS` : noms des répliques (`rust-mesh-0,rust-mesh-1,rust-mesh-2`), vide = toute réplique d'autorité.
    pub peers: Vec<String>,
    /// Nombre de répliques attendues (`MESH_RAFT_REPLICAS`, sinon la taille de `MESH_RAFT_PEERS`, sinon 1).
    pub replicas: usize,
    /// `MESH_RAFT_STORAGE` : `memory` (défaut, rien sur disque, durabilité = quorum) ou `disk` (magasin scellé par `MESH_STATE_KEY_FILE`).
    pub storage_disk: bool,
}

fn env_str(k: &str) -> Option<String> {
    std::env::var(k)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

impl EnvConfig {
    pub fn from_env() -> Self {
        Self {
            invite: env_str("MESH_INVITE"),
            node_name: env_str("MESH_NODE_NAME"),
            listen_port: env_str("MESH_LISTEN_PORT").and_then(|s| s.parse().ok()),
            extra_seeds: env_str("MESH_SEEDS")
                .map(|s| {
                    s.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            auto_up: env_str("MESH_AUTO_UP")
                .map(|s| matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")),
            init_mesh_name: env_str("MESH_INIT_MESH_NAME"),
            init_node: env_str("MESH_INIT_NODE"),
            init_cidr: env_str("MESH_INIT_CIDR").and_then(|s| s.parse().ok()),
            init_routes: env_str("MESH_INIT_ROUTES")
                .map(|s| s.split(',').filter_map(|x| x.trim().parse().ok()).collect())
                .unwrap_or_default(),
            web_off: env_str("MESH_WEB").is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "off" | "0" | "false" | "no"
                )
            }),
            web_port: env_str("MESH_WEB_PORT").and_then(|s| s.parse().ok()),
            portal: None,
            relay_addr: env_str("MESH_RELAY_ADDR"),
            console_addr: env_str("MESH_CONSOLE_ADDR"),
            k8s_leader_lease: env_str("MESH_K8S_LEADER_LEASE"),
            raft: {
                let peers: Vec<String> = env_str("MESH_RAFT_PEERS")
                    .map(|s| {
                        s.split(',')
                            .map(|x| x.trim().to_string())
                            .filter(|x| !x.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let on = env_str("MESH_RAFT").is_some_and(|s| {
                    matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
                });
                (on || !peers.is_empty()).then(|| RaftEnv {
                    // Vide par défaut : lié à `<mesh_ip>:7400` au démarrage de Raft (jamais `0.0.0.0:7400`).
                    listen: env_str("MESH_RAFT_ADDR").unwrap_or_default(),
                    replicas: env_str("MESH_RAFT_REPLICAS")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(peers.len().max(1)),
                    storage_disk: env_str("MESH_RAFT_STORAGE").is_some_and(|s| {
                        matches!(s.to_ascii_lowercase().as_str(), "disk" | "file")
                    }),
                    peers,
                })
            },
            k8s_leader_label: env_str("MESH_K8S_LEADER_LABEL").is_some_and(|s| {
                matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
            }),
            k8s: k8s_admission::K8sEnv::from_env(),
            relay_ws: env_str("MESH_RELAY_WS").is_some_and(|s| {
                matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
            }),
        }
    }

    /// Complète `portal` depuis l'environnement, pour le dossier d'état donné.
    pub fn with_state_dir(mut self, dir: &Path) -> Self {
        self.portal = mesh_web::PortalConfig::from_env(dir.to_path_buf());
        self
    }
}

pub fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "node".to_string())
}

/// Construit un moteur de filtrage Egress initialisé à partir de la politique Egress répliquée de `dir`.
pub fn build_egress_engine(dir: &Path) -> mesh_egress::EgressFilterEngine {
    let pol = mesh_node::policy::load_egress_policy(dir).unwrap_or_default();
    mesh_egress::EgressFilterEngine::new(pol.filter)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DaemonFile {
    #[serde(default)]
    want_up: bool,
}

enum St {
    Stopped,
    Running,
    /// Ce nœud figure dans la liste de révocation de l'autorité (message explicatif).
    Revoked(String),
    Error(String),
}

struct RunningEngine {
    stop: watch::Sender<bool>,
    done: tokio::task::JoinHandle<()>,
    status: watch::Receiver<Status>,
    cmd: tokio::sync::mpsc::UnboundedSender<mesh_dataplane::EngineCmd>,
}

struct Inner {
    st: St,
    engine: Option<RunningEngine>,
    generation: u64,
    /// Adhésion en ligne en cours (éventuellement en attente d'authentification OIDC).
    joining: Option<Arc<JoinTask>>,
    /// Dernière erreur d'adhésion (affichée tant qu'aucun mesh n'est rejoint).
    join_error: Option<String>,
    /// Quorum perdu (Contrats v15) : l'ancre du mesh existe mais aucune réplique ne le porte ; le fondateur attend au lieu de fonder.
    recovery: Option<String>,
}

/// Adhésion en ligne exécutée en arrière-plan : le device flow OIDC peut durer plusieurs minutes.
struct JoinTask {
    pending: std::sync::Mutex<Option<AuthPrompt>>,
    prompt_notify: Notify,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    done: watch::Sender<Option<std::result::Result<(), String>>>,
}

/// Appelé quand une adhésion en ligne a réussi (Contrats v31) : adopte le répertoire d'adhésion dans `meshes/<uuid>/` et démarre le mesh.
pub(crate) type OnJoined = Arc<
    dyn Fn(Arc<Daemon>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
        + Send
        + Sync,
>;
/// Autre mesh de l'appareil qui a une sortie Internet active (Contrats v31) : `(répertoire de ce mesh, seulement les meshes démarrés)`.
pub(crate) type ExitGuard = Arc<dyn Fn(&Path, bool) -> Option<String> + Send + Sync>;

/// Runtime local P2P de messagerie souveraine et signalisation Audio/Vidéo (`v0.16.0`).
struct ChatRuntime {
    hub: mesh_proto::chat::P2pMessagingHub,
    channels: Vec<mesh_proto::chat::ChatChannelId>,
    call_ids: Vec<String>,
}

impl ChatRuntime {
    fn new() -> Self {
        Self {
            hub: mesh_proto::chat::P2pMessagingHub::new(200, true),
            channels: Vec::new(),
            call_ids: Vec::new(),
        }
    }

    fn track_channel(&mut self, ch: mesh_proto::chat::ChatChannelId) {
        let canon = ch.canonical();
        if !self.channels.contains(&canon) {
            self.channels.push(canon);
        }
    }
}

pub(crate) struct Daemon {
    dir: PathBuf,
    /// Adhésion terminée : adoption par le gestionnaire de meshes ; absent en mode mono-mesh (état à la racine).
    on_joined: Option<OnJoined>,
    exit_guard: Option<ExitGuard>,
    /// Vrai tant que le moteur de ce mesh tourne (lu sans verrou par les autres meshes).
    up: std::sync::atomic::AtomicBool,
    env: EnvConfig,
    inner: Mutex<Inner>,
    /// Sérialise les commandes de changement d'état.
    cmd: Mutex<()>,
    /// État partagé (codes d'enrôlement) du portail HTTP et de l'API d'invitation par le mesh ; autorité seulement.
    portal: std::sync::Mutex<Option<Arc<mesh_web::PortalState>>>,
    relay_hub: std::sync::Mutex<Option<Arc<mesh_web::relay_ws::RelayHub>>>,
    /// Réplique Raft de cette autorité (si `MESH_RAFT`), arrêtée avec le moteur.
    raft: std::sync::Mutex<Option<Arc<RaftHandle>>>,
    /// Magasin Raft en RAM conservé à travers les redémarrages à chaud du moteur (`me.restart`) dans ce processus (`v0.16.4`).
    /// Réinitialisé uniquement lors d'un `leave()`.
    raft_mem: std::sync::Mutex<Option<Arc<RaftMemStore>>>,
    /// Magasin de codes partagé (portail, API d'invitation, commandes répliquées).
    codes: Arc<mesh_web::codes::CodeStore>,
    /// Arrêt de la tâche qui suit la direction Raft pour le label du pod.
    label_stop: std::sync::Mutex<Option<watch::Sender<bool>>>,
    /// Vrai dès qu'une réplique Raft a démarré dans ce processus : à tout redémarrage du moteur qui suit (clé
    /// d'autorité reçue par Raft, `mesh dns on|off`…), le magasin Raft en mémoire est vide mais la réplique NE DOIT PAS
    /// fonder un nouveau cluster : elle rejoint le quorum existant (incident du 2026-11-25 : rust-mesh-0 avait créé
    /// un second cluster à un votant et n'était plus votant).
    joined_quorum: std::sync::atomic::AtomicBool,
    /// Demande de redémarrage du moteur (traitée par `run`).
    restart: tokio::sync::mpsc::UnboundedSender<()>,
    /// Runtime Ceinture Egress (moteur L4/SNI partagé, proxy DNS automatique, Kill-Switch OS, audit JSONL).
    egress: Arc<egress_runtime::EgressRuntime>,
    /// Interface TUN et port WireGuard actifs pour la génération/rechargement du Kill-Switch.
    egress_net: std::sync::Mutex<Option<(String, u16)>>,
    /// Hub P2P local de messagerie souveraine et appels Audio/Vidéo (`v0.16.0`).
    chat: std::sync::Mutex<ChatRuntime>,
}

fn revoked_message(e: &mesh_core::RevokedEntry) -> String {
    let reason = if e.reason.is_empty() {
        "non précisé"
    } else {
        e.reason.as_str()
    };
    format!(
        "ce nœud a été révoqué par l'autorité du mesh (motif : {reason}) : il ne peut plus rejoindre ce mesh. \
         `mesh leave` (efface aussi l'identité locale d'un nœud révoqué) puis une nouvelle invitation pour le réintégrer"
    )
}

fn has_mesh(dir: &Path) -> bool {
    dir.join("mesh.toml").exists() && dir.join("cert.toml").exists()
}

fn read_want_up(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join(DAEMON_FILE))
        .ok()
        .and_then(|s| toml::from_str::<DaemonFile>(&s).ok())
        .map(|d| d.want_up)
        .unwrap_or(false)
}

fn write_want_up(dir: &Path, want_up: bool) {
    let r = toml::to_string(&DaemonFile { want_up })
        .map_err(anyhow::Error::from)
        .and_then(|s| std::fs::write(dir.join(DAEMON_FILE), s).map_err(Into::into));
    if let Err(e) = r {
        warn!(error = %e, "écriture de daemon.toml");
    }
}

impl Daemon {
    /// Crée le démon d'un mesh (répertoire `dir`) et la tâche qui traite ses demandes de redémarrage.
    pub(crate) fn spawn_new(
        dir: PathBuf,
        env: EnvConfig,
        on_joined: Option<OnJoined>,
        exit_guard: Option<ExitGuard>,
    ) -> Arc<Self> {
        let (restart_tx, mut restart_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let ks_dry_run = std::env::var_os("RUST_MESH_KILLSWITCH_DRY_RUN").is_some();
        let ks_applier = Arc::new(if ks_dry_run {
            mesh_egress::KillSwitchApplier::dry_run()
        } else {
            mesh_egress::KillSwitchApplier::system()
        });
        let egress = Arc::new(egress_runtime::EgressRuntime::new(&dir, ks_applier));
        let d = Arc::new(Daemon {
            codes: Arc::new(mesh_web::codes::CodeStore::open_in(&dir)),
            dir,
            on_joined,
            exit_guard,
            up: std::sync::atomic::AtomicBool::new(false),
            env,
            inner: Mutex::new(Inner {
                st: St::Stopped,
                engine: None,
                generation: 0,
                joining: None,
                join_error: None,
                recovery: None,
            }),
            cmd: Mutex::new(()),
            portal: std::sync::Mutex::new(None),
            relay_hub: std::sync::Mutex::new(None),
            raft: std::sync::Mutex::new(None),
            raft_mem: std::sync::Mutex::new(None),
            label_stop: std::sync::Mutex::new(None),
            joined_quorum: std::sync::atomic::AtomicBool::new(false),
            restart: restart_tx,
            egress,
            egress_net: std::sync::Mutex::new(None),
            chat: std::sync::Mutex::new(ChatRuntime::new()),
        });
        let dr = d.clone();
        tokio::spawn(async move {
            while restart_rx.recv().await.is_some() {
                dr.stop().await;
                if let Err(e) = dr.start().await {
                    warn!(error = %e, "redémarrage après réception de la clé d'autorité");
                }
            }
        });
        d
    }

    /// État partagé du portail / de l'API d'invitation ; `None` si ce nœud n'est pas l'autorité.
    /// `mesh_ip` : adresse du serveur mesh (URL de repli des liens quand `MESH_PUBLIC_URL` est absent).
    /// Relais WSS de ce nœud (`MESH_RELAY_WS=on` + `MESH_RELAY_ADDR`), créé une fois le mesh connu.
    fn relay_hub(&self) -> Option<Arc<mesh_web::relay_ws::RelayHub>> {
        if !self.env.relay_ws || self.env.relay_addr.is_none() {
            return None;
        }
        let mut g = self.relay_hub.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            match mesh_node::load(&self.dir) {
                Ok(n) => {
                    let (dir2, mesh2) = (self.dir.clone(), n.mesh.clone());
                    let is_revoked: Arc<dyn Fn(&mesh_core::NodeId) -> bool + Send + Sync> =
                        Arc::new(move |id| {
                            mesh_node::load_revocations(&dir2, &mesh2).0.is_revoked(id)
                        });
                    *g = Some(mesh_web::relay_ws::RelayHub::new(
                        mesh_web::relay_ws::RelayWsConfig::new(
                            n.mesh.authority_key,
                            n.mesh.mesh_id,
                            is_revoked,
                        ),
                    ));
                }
                Err(e) => warn!(error = %e, "MESH_RELAY_WS : aucun mesh, relais WSS non démarré"),
            }
        }
        g.clone()
    }

    fn shared_portal(
        &self,
        mesh_ip: Option<std::net::Ipv4Addr>,
    ) -> Option<Arc<mesh_web::PortalState>> {
        let mut g = self.portal.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            let cfg = match (&self.env.portal, mesh_ip) {
                (Some(c), _) => c.clone(),
                (None, Some(ip)) => mesh_web::PortalConfig::from_env_addr(
                    self.dir.clone(),
                    format!("{ip}:{}", self.env.web_port.unwrap_or(DEFAULT_WEB_PORT)),
                ),
                (None, None) => return None,
            };
            *g = mesh_web::PortalState::with_store(cfg, Some(self.codes.clone())).ok();
        }
        g.clone()
    }

    async fn is_running(&self) -> bool {
        matches!(self.inner.lock().await.st, St::Running)
    }

    async fn status(&self) -> DaemonStatus {
        let inner = self.inner.lock().await;
        let loaded = mesh_node::load(&self.dir).ok();
        let is_authority = loaded
            .as_ref()
            .is_some_and(|n| n.mesh.authority_key == n.identity.public());
        // Révocation persistée (revocations.toml) : état « revoked » même démon arrêté.
        let persisted_revoked = loaded
            .as_ref()
            .and_then(|n| n.revoked.as_ref())
            .map(revoked_message);
        let joining = inner.joining.clone();
        let pending_auth = joining
            .as_ref()
            .and_then(|j| j.pending.lock().unwrap_or_else(|e| e.into_inner()).clone());
        let (state, err) = if joining.is_some() {
            ("joining", None)
        } else if !has_mesh(&self.dir) && inner.recovery.is_some() {
            ("recovery", inner.recovery.clone())
        } else if !has_mesh(&self.dir) {
            ("needs-join", inner.join_error.clone())
        } else {
            match &inner.st {
                St::Revoked(m) => ("revoked", Some(m.clone())),
                _ if persisted_revoked.is_some() => ("revoked", persisted_revoked),
                St::Stopped => ("stopped", None),
                St::Running => ("running", None),
                St::Error(e) => ("error", Some(e.clone())),
            }
        };
        let mut mesh = match (&inner.st, &inner.engine) {
            (St::Running, Some(e)) => Some(e.status.borrow().clone()),
            _ => None,
        };
        if let Some(m) = mesh.as_mut()
            && let Some(eg) = m.egress.as_mut()
        {
            eg.dns_proxy_running = self.egress.dns_proxy_running();
            eg.kill_switch_applied = self.egress.kill_switch_applied();
            let stats = self.egress.engine().stats();
            eg.blocked_packets = stats.denied;
            eg.upload_alerts = stats.alerts;
            eg.stats = stats;
        }
        let raft = self
            .raft
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|r| raft_info(r));
        DaemonStatus {
            state: state.into(),
            pending_auth,
            error: err,
            is_authority,
            mesh,
            raft,
        }
    }

    /// Fiche de ce mesh pour `mesh meshes` (Contrats v31) ; `None` tant que le nœud n'en a pas rejoint.
    pub(crate) async fn mesh_info(&self) -> Option<mesh_ipc::MeshInfo> {
        let e = mesh_node::meshes::MeshEntry::read(&self.dir).ok()?;
        let st = self.status().await;
        Some(mesh_ipc::MeshInfo {
            name: e.params.name.clone(),
            uuid: e.uuid,
            range: e.params.address_space.to_string(),
            mesh_ip: Some(e.mesh_ip),
            interface: e.interface.or_else(mesh_platform::default_interface_name),
            state: st.state.clone(),
            status: Some(st),
            migration: mesh_node::migration_summary(&self.dir),
        })
    }

    /// Prépare TUN/UDP/routes puis lance le moteur. L'appelant tient `cmd`.
    async fn start(self: &Arc<Self>) -> Result<()> {
        if self.is_running().await {
            return Ok(());
        }
        let res = self.start_inner().await;
        if let Err(e) = &res {
            let mut inner = self.inner.lock().await;
            if !matches!(inner.st, St::Revoked(_)) {
                inner.st = St::Error(format!("{e:#}"));
            }
        }
        res
    }

    async fn start_inner(self: &Arc<Self>) -> Result<()> {
        if !has_mesh(&self.dir) {
            bail!("aucun mesh : rejoignez-en un avec `mesh join <invitation>`");
        }
        if !mesh_platform::is_privileged() {
            bail!(
                "le démon nécessite les droits root/administrateur (création de l'interface TUN)"
            );
        }
        mesh_node::add_seeds(&self.dir, &self.env.extra_seeds)?;
        let node = mesh_node::load(&self.dir)?;
        if let Some(e) = &node.revoked {
            let m = revoked_message(e);
            self.inner.lock().await.st = St::Revoked(m.clone());
            bail!("{m}");
        }
        let cert = node.cert_body.clone();
        let name = node
            .config
            .interface
            .clone()
            .or_else(mesh_platform::default_interface_name);
        let tun = mesh_platform::create_tun(&mesh_platform::TunParams {
            name,
            address: cert.mesh_ip,
            prefix_len: node.mesh.address_space.prefix_len(),
            mtu: node.config.mtu,
        })
        .context("création de l'interface TUN")?;
        let ifname = tun.name().context("nom de l'interface")?;
        let if_index = tun.if_index().unwrap_or(0);
        info!("interface {ifname}, IP {}", cert.mesh_ip);
        // IPv6 du mesh (Contrats v21) : adresse ULA /64 sur l'interface ; IPv6 désactivé sur la machine ou commande en échec :
        // avertissement et IPv4 seul (le moteur ne route alors pas l'IPv6).
        let ipv6_ok = match node.mesh_ip6() {
            Some(a) => {
                let ok = mesh_platform::ipv6::configure(&ifname, if_index, a);
                if ok {
                    info!("IPv6 {a}/{}", mesh_platform::ipv6::PREFIX_LEN);
                }
                ok
            }
            None => false,
        };
        let std_udp = mesh_platform::bind_udp(node.config.listen_port)
            .with_context(|| format!("ouverture du port UDP {}", node.config.listen_port))?;
        let udp = tokio::net::UdpSocket::from_std(std_udp)?;
        // DNS du mesh (Contrats v20) : DNS fractionné du système vers le résolveur du moteur ; échec non fatal.
        let dns_cfg = node.dns_config();
        let mesh_dns = dns_cfg.active_ip().map(|ip| mesh_platform::MeshDns {
            ip,
            suffix: dns_cfg.suffix.clone(),
            shared: Vec::new(),
        });
        let routes = Arc::new(
            mesh_platform::SystemRoutes::new(ifname.clone(), if_index).with_mesh_dns(mesh_dns),
        );
        // Offre de sortie : opt-in local ET rôle `exit` du certificat (l'annonce est de toute façon gardée par le moteur).
        // Le NAT est posé dès que l'offre est activée en local (le rôle `exit` peut arriver à chaud, sans redémarrage).
        let exit_offer = node.exit_offer();
        if exit_offer.is_some() && !mesh_platform::exit_supported() {
            warn!("offre de sortie ignorée : non prise en charge sur cet OS (Linux seulement)");
        }
        let mut exit_offer = exit_offer.filter(|_| mesh_platform::exit_supported());
        if !ipv6_ok && let Some(o) = exit_offer.as_mut() {
            o.v6 = false;
        }
        let fwd = if cert.routes.is_empty() && exit_offer.is_none() {
            None
        } else {
            Some(mesh_platform::enable_subnet_router(
                &ifname,
                node.mesh.address_space,
                &cert.routes,
                exit_offer.is_some(),
            )?)
        };
        let mut cfg = node.engine_config(Some(mesh_node::status_file(&self.dir)));
        cfg.ipv6 = ipv6_ok;
        cfg.exit_offer = exit_offer.clone();
        self.egress.start_audit_writer(self.dir.clone()).await;
        cfg.egress_filter = Some(self.egress.engine());
        *self.egress_net.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((ifname.clone(), node.config.listen_port));
        if cfg.exit.node.is_some() && !mesh_platform::exit_client_supported() {
            warn!("sortie Internet choisie mais non prise en charge sur cet OS : ignorée");
            cfg.exit.node = None;
        }
        // Une seule sortie Internet sur l'appareil, tous meshes confondus (Contrats v31) : le mesh qui démarre en second la perd.
        if (cfg.exit.node.is_some() || cfg.exit.all || !cfg.exit.names.is_empty())
            && let Some(g) = &self.exit_guard
            && let Some(other) = g(&self.dir, true)
        {
            warn!(mesh = %other, "sortie Internet ignorée : déjà active sur un autre mesh de l'appareil (une seule sortie par appareil)");
            cfg.exit.node = None;
            cfg.exit.all = false;
            cfg.exit.names.clear();
        }
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        cfg.commands = Some(cmd_rx);
        if let Some(hub) = self.relay_hub() {
            let tx = cmd_tx.clone();
            hub.set_forward(Arc::new(move |dest, src, payload| {
                tx.send(mesh_dataplane::EngineCmd::RelayFromClient { src, dest, payload })
                    .is_ok()
            }));
            cfg.relay_out = Some(Arc::new(HubOut(hub)));
        }
        let (status_tx, status_rx) = watch::channel(Status::default());
        let (stop_tx, stop_rx) = watch::channel(false);
        // Autorité répliquée : le journal Raft doit être prêt avant que le moteur ne traite une admission.
        if let Some(rc) = self.env.raft.clone()
            && cert.roles.iter().any(|r| r == "authority")
        {
            self.start_raft(&node, &rc, cert.mesh_ip, status_rx.clone())
                .await?;
        }

        // Membre ordinaire d'un mesh à quorum Raft (`MESH_RAFT`) : en attente de promotion. Dès que le certificat renouvelé
        // porte le rôle `authority` (`mesh grant <nœud> authority`), le moteur redémarre et la réplique Raft démarre.
        if self.env.raft.is_some() && !cert.roles.iter().any(|r| r == "authority") {
            let (me, tx) = (self.clone(), cmd_tx.clone());
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                    if !me.is_running().await {
                        return;
                    }
                    if mesh_node::load(&me.dir)
                        .is_ok_and(|n| n.cert_body.roles.iter().any(|r| r == "authority"))
                    {
                        info!(
                            "rôle `authority` reçu : redémarrage du moteur pour rejoindre le quorum Raft"
                        );
                        let _ = me.restart.send(());
                        return;
                    }
                    // Demande périodique de renouvellement : la promotion arrive avec le prochain certificat.
                    let _ = tx.send(mesh_dataplane::EngineCmd::RenewNow);
                }
            });
        }

        // Page de statut sur l'IP mesh (lecture seule, clients du mesh uniquement), liée au moteur.
        let (web_tx, web_rx) = watch::channel(false);
        if !self.env.web_off {
            let port = self.env.web_port.unwrap_or(DEFAULT_WEB_PORT);
            // Autorité : l'API d'invitation par le mesh et les routes publiques d'enrôlement sont servies ici aussi.
            let api = if node.is_authority() {
                self.shared_portal(Some(cert.mesh_ip))
            } else {
                None
            };
            if let Some(a) = &api {
                let tx = cmd_tx.clone();
                a.set_crl_sink(Arc::new(move |crl| {
                    let _ = tx.send(mesh_dataplane::EngineCmd::Revocations(crl));
                }));
            }
            // Partage de fichiers (Contrats v28) : uniquement sur les adresses mesh de ce nœud, si `[capabilities] files = true`.
            if node.config.capabilities.files {
                let c = &node.config.capabilities;
                let cfg = mesh_web::FilesConfig::new(
                    node.share_dir(),
                    c.files_allow.clone(),
                    c.files_write,
                    c.files_max_bytes,
                );
                let ip6 = if ipv6_ok { node.mesh_ip6() } else { None };
                match mesh_web::start_files(
                    cert.mesh_ip,
                    ip6,
                    mesh_web::FILES_PORT,
                    cfg,
                    status_rx.clone(),
                    web_rx.clone(),
                )
                .await
                {
                    Ok(()) => {}
                    Err(e) => warn!(error = %e, "partage de fichiers indisponible"),
                }
            }
            match mesh_web::start_status(
                cert.mesh_ip,
                port,
                node.mesh.address_space,
                status_rx.clone(),
                web_rx,
                api,
            )
            .await
            {
                Ok(_) => info!("page de statut : http://{}:{port}/", cert.mesh_ip),
                Err(e) => warn!(error = %e, "page de statut indisponible"),
            }
        }

        let mut inner = self.inner.lock().await;
        inner.generation += 1;
        let generation = inner.generation;
        if mesh_node::is_authority(&self.dir) {
            tower_client::spawn(self.dir.clone(), cmd_tx.clone(), stop_tx.subscribe());
        }
        if let Ok(Some(mdm)) = mesh_node::mdm::load_mdm_policy() {
            let _ = cmd_tx.send(mesh_dataplane::EngineCmd::SetUnattended(mdm.unattended));
        }
        {
            let me = self.clone();
            let tx = cmd_tx.clone();
            let sink: mesh_dataplane::ChatSink = Arc::new(move |sender, sender_key, bytes| {
                if let Some(ack_payload) = me.on_incoming_chat_wire(sender, sender_key, &bytes) {
                    let _ = tx.send(mesh_dataplane::EngineCmd::SendChatWire {
                        target: Some(sender),
                        payload: ack_payload,
                    });
                }
            });
            let _ = cmd_tx.send(mesh_dataplane::EngineCmd::SetChatSink(sink));
        }
        // Réconciliation initiale de la Ceinture Egress (EgressDnsProxy + Kill-Switch)
        // et suivi à chaud des changements de `NetworkPolicy.egress` répliqués par Raft.
        self.reconcile_egress().await;
        {
            let me = self.clone();
            let tx = cmd_tx.clone();
            let mut eg_stop = stop_tx.subscribe();
            tokio::spawn(async move {
                let mut last_pol = mesh_node::policy::load_egress_policy(&me.dir);
                let mut last_strict = mesh_node::policy::load_ingress_policy(&me.dir)
                    .is_some_and(|p| p.strict_lan_lock);
                loop {
                    tokio::select! {
                        _ = eg_stop.changed() => {
                            if *eg_stop.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
                            let cur_pol = mesh_node::policy::load_egress_policy(&me.dir);
                            let cur_strict = mesh_node::policy::load_ingress_policy(&me.dir)
                                .is_some_and(|p| p.strict_lan_lock);
                            if cur_pol != last_pol || cur_strict != last_strict {
                                let egress_changed = cur_pol != last_pol;
                                last_pol = cur_pol.clone();
                                last_strict = cur_strict;
                                me.reconcile_egress().await;
                                if egress_changed && let Ok(n) = mesh_node::load(&me.dir) {
                                    let mdm_locked = mesh_node::mdm::load_mdm_policy()
                                        .ok()
                                        .flatten()
                                        .is_some_and(|m| m.is_kill_switch_locked());
                                    let eff = mesh_dataplane::exit::effective_exit_selection(
                                        &n.exit_selection(),
                                        cur_pol.as_ref(),
                                        mdm_locked,
                                    );
                                    let _ = tx.send(mesh_dataplane::EngineCmd::SetExit(eff));
                                    let _ = tx.send(mesh_dataplane::EngineCmd::SetEgressPolicy(cur_pol));
                                }
                            }
                        }
                    }
                }
            });
        }
        let me = self.clone();
        let done = tokio::spawn(async move {
            let res = Engine::run(cfg, tun, udp, routes.clone(), status_tx, stop_rx).await;
            let _ = web_tx.send(true);
            drop(routes);
            drop(fwd);
            let mut inner = me.inner.lock().await;
            if inner.generation == generation {
                match res {
                    Ok(()) => {
                        if matches!(inner.st, St::Running) {
                            inner.st = St::Stopped;
                            me.up.store(false, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    Err(e) if e.downcast_ref::<mesh_dataplane::Revoked>().is_some() => {
                        error!("{e}");
                        inner.st = St::Revoked(e.to_string());
                    }
                    Err(e) => {
                        error!(error = %e, "le moteur s'est arrêté");
                        inner.st = St::Error(format!("{e:#}"));
                    }
                }
            }
        });
        inner.engine = Some(RunningEngine {
            stop: stop_tx,
            done,
            status: status_rx,
            cmd: cmd_tx,
        });
        inner.st = St::Running;
        self.up.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// macOS : pas d'autorité répliquée (voir Cargo.toml) ; un nœud macOS n'est jamais votant.
    #[cfg(target_os = "macos")]
    async fn start_raft(
        self: &Arc<Self>,
        _node: &mesh_node::LoadedNode,
        _rc: &RaftEnv,
        _mesh_ip: std::net::Ipv4Addr,
        _status: watch::Receiver<Status>,
    ) -> Result<()> {
        anyhow::bail!("autorité répliquée (MESH_RAFT) non prise en charge sur macOS")
    }

    /// Démarre la réplique Raft de cette autorité (refuse de démarrer sans clé d'état dès qu'il y a plusieurs répliques).
    #[cfg(not(target_os = "macos"))]
    async fn start_raft(
        self: &Arc<Self>,
        node: &mesh_node::LoadedNode,
        rc: &RaftEnv,
        mesh_ip: std::net::Ipv4Addr,
        status: watch::Receiver<Status>,
    ) -> Result<()> {
        let key = mesh_crypto::StateKey::from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
        let listen: std::net::SocketAddr = if rc.listen.trim().is_empty() {
            std::net::SocketAddr::from((mesh_ip, 7400))
        } else {
            rc.listen
                .parse()
                .with_context(|| format!("MESH_RAFT_ADDR invalide : {}", rc.listen))?
        };
        let port = listen.port();
        let (dir2, mesh2) = (self.dir.clone(), node.mesh.clone());
        let filter = rc.peers.clone();
        let discover = move || -> Vec<mesh_raft::PeerAddr> {
            status
                .borrow()
                .peers
                .iter()
                .filter(|p| {
                    !p.offline
                        && p.roles.iter().any(|r| r == "authority")
                        && (filter.is_empty() || filter.contains(&p.name))
                })
                .filter_map(|p| {
                    Some(mesh_raft::PeerAddr {
                        node_id: p.node_id.parse().ok()?,
                        addr: format!("{}:{port}", p.mesh_ip?),
                    })
                })
                .collect()
        };
        // Les commandes « codes » répliquées sont appliquées au magasin partagé du portail.
        mesh_node::authority::set_ext_applier(
            &self.dir,
            Some(Arc::new(mesh_web::codes::CodeApplier(self.codes.clone()))),
        );
        self.codes.reload();
        let storage = if rc.storage_disk {
            mesh_raft::Storage::Disk
        } else {
            let mut g = self.raft_mem.lock().unwrap_or_else(|e| e.into_inner());
            let mem = g
                .get_or_insert_with(|| Arc::new(mesh_raft::MemStore::memory(&self.dir)))
                .clone();
            mesh_raft::Storage::SharedMemory(mem)
        };
        let settings = mesh_raft::RaftSettings {
            storage,
            dir: self.dir.clone(),
            node_id: node.config.node_id,
            listen,
            advertise: format!("{mesh_ip}:{port}"),
            identity: node.identity.clone(),
            cert: node.cert.clone(),
            mesh: node.mesh.clone(),
            key,
            replicas: rc.replicas,
            // Détenteur de la clé d'autorité (fondateur, ou état importé) et magasin vide : crée le cluster et importe l'état.
            // Jamais après avoir rejoint un quorum existant (voir `joined_quorum`).
            bootstrap: node.is_authority()
                && !self.joined_quorum.load(std::sync::atomic::Ordering::SeqCst),
            is_revoked: Arc::new(move |id| {
                mesh_node::load_revocations(&dir2, &mesh2).0.is_revoked(id)
            }),
            discover: Arc::new(discover),
            heartbeat_ms: 0,
            election_min_ms: 0,
            election_max_ms: 0,
            snapshot_every: 0,
            entry_points: mesh_core::EntryPoints {
                public_url: env_str("MESH_PUBLIC_URL").map(|s| s.trim_end_matches('/').to_string()),
                relay_url: node
                    .config
                    .relay_url
                    .clone()
                    .or_else(|| env_str("MESH_RELAY_URL")),
            },
        }
        .with_default_timing();
        let r = mesh_raft::RaftAuthority::start(settings).await?;
        info!(replicas = rc.replicas, addr = %rc.listen, "autorité répliquée (Raft) démarrée");
        self.joined_quorum
            .store(true, std::sync::atomic::Ordering::SeqCst);
        *self.raft.lock().unwrap_or_else(|e| e.into_inner()) = Some(r.clone());

        // Contrats v26 : le leader purge périodiquement les identités révoquées depuis assez longtemps.
        if let Some(days) =
            mesh_node::prune::parse_prune_days(env_str("MESH_PRUNE_REVOKED_DAYS").as_deref())
        {
            let (r2, dir) = (r.clone(), self.dir.clone());
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                    if !r2.is_leader() {
                        continue;
                    }
                    let d = dir.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        mesh_node::prune::prune_due(&d, days, mesh_core::now_secs())
                            .then(|| mesh_node::prune::prune_revoked(&d, days))
                    })
                    .await;
                    match res {
                        Ok(Some(Ok(rep))) => info!(
                            identites = rep.nodes.len(),
                            entrees_crl = rep.crl_entries,
                            "identités révoquées purgées"
                        ),
                        Ok(Some(Err(e))) => {
                            warn!(error = %format!("{e:#}"), "purge des identités révoquées")
                        }
                        _ => {}
                    }
                }
            });
        }

        // Label du pod leader suivant la direction Raft (remplace le Lease Kubernetes pour le point d'entrée).
        if self.env.k8s_leader_label {
            match k8s_leader::KubeClient::from_env("") {
                Ok(kube) => {
                    let (tx, rx) = watch::channel(false);
                    *self.label_stop.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
                    let lw = r.leader_watch();
                    tokio::task::spawn_blocking(move || {
                        k8s_leader::run_raft_label_blocking(&kube, &lw, &rx)
                    });
                }
                Err(e) => warn!(error = %e, "MESH_K8S_LEADER_LABEL : label non géré"),
            }
        }

        // Réplique sans clé d'autorité : elle la reçoit par Raft (instantané) puis redémarre une fois pour servir le portail.
        if !node.is_authority() {
            let me = self.clone();
            tokio::spawn(async move {
                for _ in 0..300 {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    if mesh_node::is_authority(&me.dir) {
                        info!(
                            "clé d'autorité reçue par Raft : redémarrage du moteur pour servir le portail"
                        );
                        let _ = me.restart.send(());
                        return;
                    }
                }
            });
        }
        Ok(())
    }

    /// Réconcilie le runtime Ceinture Egress (`EgressDnsProxy`, moteur L4/SNI, Kill-Switch OS) avec la politique active.
    async fn reconcile_egress(&self) {
        let Ok(node) = mesh_node::load(&self.dir) else {
            return;
        };
        let policy = mesh_node::policy::load_egress_policy(&self.dir).unwrap_or_default();
        let mdm_kill_switch_locked = mesh_node::mdm::load_mdm_policy()
            .ok()
            .flatten()
            .is_some_and(|m| m.is_kill_switch_locked());
        let (tunnel_interface, wg_port) = self
            .egress_net
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| {
                (
                    node.config
                        .interface
                        .clone()
                        .or_else(mesh_platform::default_interface_name)
                        .unwrap_or_else(|| "mesh0".into()),
                    node.config.listen_port,
                )
            });
        let strict_lan_lock =
            mesh_node::policy::load_ingress_policy(&self.dir).is_some_and(|p| p.strict_lan_lock);
        let ctx = egress_runtime::EgressReconcileContext {
            policy,
            is_egress_gateway: mesh_core::roles_allow_egress_gateway(&node.cert_body.roles),
            mesh_ip: node.cert_body.mesh_ip,
            tunnel_interface,
            wg_port,
            mdm_kill_switch_locked,
            strict_lan_lock,
            os: mesh_egress::TargetOs::current(),
        };
        self.egress.reconcile(&ctx).await;
    }

    async fn stop(&self) {
        self.up.store(false, std::sync::atomic::Ordering::Relaxed);
        let eng = {
            let mut inner = self.inner.lock().await;
            let e = inner.engine.take();
            if e.is_some() || matches!(inner.st, St::Error(_)) {
                inner.st = St::Stopped;
            }
            e
        };
        if let Some(tx) = self
            .label_stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = tx.send(true);
        }
        let raft = self.raft.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(r) = raft {
            r.shutdown().await;
        }
        if let Some(e) = eng {
            let _ = e.stop.send(true);
            if tokio::time::timeout(std::time::Duration::from_secs(10), e.done)
                .await
                .is_err()
            {
                warn!("arrêt du moteur trop long");
            }
        }
        let mdm_locked = mesh_node::mdm::load_mdm_policy()
            .ok()
            .flatten()
            .is_some_and(|m| m.is_kill_switch_locked());
        self.egress.shutdown(mdm_locked).await;
    }

    /// Démarre l'adhésion en ligne en arrière-plan. L'appelant tient `cmd`.
    /// Admission du pod par jeton Kubernetes (Contrats v14), en arrière-plan : attend une réplique jusqu'au succès ou au premier refus.
    async fn begin_k8s_join(
        self: &Arc<Self>,
        k: k8s_admission::K8sEnv,
        name: String,
    ) -> Result<Arc<JoinTask>> {
        let task = self.new_join_task().await?;
        let (me, t) = (self.clone(), task.clone());
        tokio::spawn(async move {
            let peers = me
                .env
                .raft
                .as_ref()
                .map(|r| r.peers.clone())
                .unwrap_or_default();
            let urls = k.entry_urls(&name, &peers);
            let port = me.env.listen_port.unwrap_or(DEFAULT_PORT);
            let res = k8s_admission::join_loop(
                &me.dir,
                &k,
                urls,
                &name,
                port,
                &t.cancel,
                std::time::Duration::from_secs(3),
                kube_anchor_fn(),
            )
            .await;
            me.finish_join(t, res).await;
        });
        Ok(task)
    }

    /// Fonde un nouveau mesh d'après `MESH_INIT_*` (jamais appelée quand une ancre existe sans réplique : voir `founder_decision`).
    fn found_mesh(&self, name: &str, port: u16) -> Result<()> {
        let mesh_name = self
            .env
            .init_mesh_name
            .clone()
            .context("MESH_INIT_MESH_NAME absent")?;
        let cidr = self
            .env
            .init_cidr
            .unwrap_or_else(|| "10.73.0.0/16".parse().expect("cidr"));
        let c = mesh_node::init_mesh(
            &self.dir,
            &mesh_node::InitOptions {
                mesh_name: mesh_name.clone(),
                cidr,
                node_name: name.to_string(),
                listen_port: port,
                routes: self.env.init_routes.clone(),
            },
        )?;
        info!("mesh « {mesh_name} » créé, IP {}", c.mesh_ip);
        Ok(())
    }

    /// Quorum perdu (Contrats v15) : tant que l'ancre existe sans réplique portant le mesh, ne rien fonder. Réessaie : une réplique
    /// qui réapparaît avec le mesh est REJOINTE ; si l'ancre est supprimée volontairement, le fondateur fonde un nouveau mesh.
    async fn recovery_loop(self: Arc<Self>, k: k8s_admission::K8sEnv, name: String, port: u16) {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            if has_mesh(&self.dir) {
                self.inner.lock().await.recovery = None;
                return;
            }
            let peers = self
                .env
                .raft
                .as_ref()
                .map(|r| r.peers.clone())
                .unwrap_or_default();
            let urls = k.entry_urls(&name, &peers);
            let boot = tokio::task::spawn_blocking(move || {
                let anchor = kube_anchor_fn();
                k8s_admission::founder_decision(
                    &urls,
                    std::time::Duration::ZERO,
                    std::time::Duration::from_secs(1),
                    &k8s_admission::probe,
                    &*anchor,
                )
            })
            .await;
            match boot {
                Ok(k8s_admission::Boot::Join) => {
                    info!("une réplique du mesh est de retour : adhésion par jeton");
                    self.inner.lock().await.recovery = None;
                    if let Err(e) = self.begin_k8s_join(k.clone(), name.clone()).await {
                        error!(error = %e, "admission Kubernetes");
                        self.inner.lock().await.st = St::Error(format!("join : {e:#}"));
                    }
                    return;
                }
                Ok(k8s_admission::Boot::Found) => {
                    warn!(
                        "ancre du mesh supprimée : récupération volontaire, fondation d'un NOUVEAU mesh (tous les appareils devront se réenrôler)"
                    );
                    self.inner.lock().await.recovery = None;
                    let _g = self.cmd.lock().await;
                    match self.found_mesh(&name, port) {
                        Ok(()) => {
                            write_want_up(&self.dir, self.env.auto_up != Some(false));
                            if self.env.auto_up != Some(false)
                                && let Err(e) = self.start().await
                            {
                                error!(error = %e, "démarrage du mesh");
                            }
                        }
                        Err(e) => self.inner.lock().await.st = St::Error(format!("init : {e:#}")),
                    }
                    return;
                }
                Ok(k8s_admission::Boot::Recover(m)) => {
                    let mut inner = self.inner.lock().await;
                    if inner.recovery.as_deref() != Some(m.as_str()) {
                        warn!("{m}");
                    }
                    inner.recovery = Some(m);
                }
                Err(e) => warn!(error = %e, "récupération : tâche interrompue"),
            }
        }
    }

    /// Le leader Raft inscrit l'ancre publique du mesh (ConfigMap) ; une ancre divergente est signalée, jamais écrasée.
    async fn anchor_loop(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut last_err = String::new();
        while !*stop.borrow() {
            let leader = self
                .raft
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|r| r.is_leader());
            if leader && let Ok(n) = mesh_node::load(&self.dir) {
                let mesh = n.mesh.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let kube = k8s_leader::KubeClient::from_env("")?;
                    k8s_anchor::ensure(&kube, &mesh, mesh_core::now_secs())
                })
                .await;
                match res {
                    Ok(Ok(k8s_anchor::Ensure::Created)) => info!(
                        "ancre publique du mesh écrite (ConfigMap {})",
                        k8s_anchor::ANCHOR_NAME
                    ),
                    Ok(Ok(k8s_anchor::Ensure::Unchanged)) => last_err.clear(),
                    Ok(Err(e)) => {
                        let m = format!("{e:#}");
                        if m != last_err {
                            error!(erreur = %m, "ancre publique du mesh");
                            last_err = m;
                        }
                    }
                    Err(e) => warn!(error = %e, "ancre : tâche interrompue"),
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                _ = stop.changed() => {}
            }
        }
    }

    async fn begin_join(
        self: &Arc<Self>,
        invite: String,
        name: Option<String>,
    ) -> Result<Arc<JoinTask>> {
        let task = self.new_join_task().await?;
        let me = self.clone();
        let t = task.clone();
        tokio::spawn(async move { me.run_join(t, invite, name).await });
        Ok(task)
    }

    async fn new_join_task(self: &Arc<Self>) -> Result<Arc<JoinTask>> {
        if self.is_running().await {
            bail!(
                "le nœud est actif : `mesh down` puis `mesh leave` avant de rejoindre un autre mesh"
            );
        }
        if has_mesh(&self.dir) {
            bail!("ce nœud appartient déjà à un mesh : `mesh leave` d'abord");
        }
        let (done, _) = watch::channel(None);
        let task = Arc::new(JoinTask {
            pending: std::sync::Mutex::new(None),
            prompt_notify: Notify::new(),
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            done,
        });
        {
            let mut inner = self.inner.lock().await;
            if inner.joining.is_some() {
                bail!("une adhésion est déjà en cours (`mesh status`)");
            }
            inner.joining = Some(task.clone());
            inner.join_error = None;
        }
        Ok(task)
    }

    async fn run_join(self: Arc<Self>, task: Arc<JoinTask>, invite: String, name: Option<String>) {
        let name = name
            .or_else(|| self.env.node_name.clone())
            .unwrap_or_else(hostname);
        let port = self.env.listen_port.unwrap_or(DEFAULT_PORT);
        let t = task.clone();
        let hooks = mesh_node::JoinHooks {
            on_prompt: Arc::new(move |p| {
                warn!(
                    "authentification requise : ouvrez {} (code {})",
                    p.best_url(),
                    p.user_code
                );
                *t.pending.lock().unwrap_or_else(|e| e.into_inner()) = Some(AuthPrompt {
                    verification_uri: p.verification_uri.clone(),
                    verification_uri_complete: p.verification_uri_complete.clone(),
                    user_code: p.user_code.clone(),
                    expires_in: p.expires_in,
                });
                t.prompt_notify.notify_one();
            }),
            cancel: task.cancel.clone(),
        };
        if mesh_node::is_join_url(&invite) {
            // Lien d'enrôlement HTTPS (QR / portail) : pas d'UDP ; le code fait foi, et une connexion OIDC n'est demandée
            // que si le code l'exige (Contrats v34).
            let res = mesh_node::join_with_url_hooks(
                &self.dir,
                &invite,
                &name,
                port,
                &self.env.extra_seeds,
                hooks,
            )
            .await;
            return self.finish_join(task, res).await;
        }
        let res = mesh_node::join_with_invite_hooks(
            &self.dir,
            &invite,
            &name,
            port,
            &self.env.extra_seeds,
            hooks,
        )
        .await;
        self.finish_join(task, res).await;
    }

    async fn finish_join(self: Arc<Self>, task: Arc<JoinTask>, res: Result<mesh_core::MemberCert>) {
        let out: std::result::Result<(), String> = match res {
            Ok(cert) => {
                info!("mesh rejoint : {} -> {}", cert.name, cert.mesh_ip);
                if let Some(h) = self.on_joined.clone() {
                    // Plusieurs meshes (Contrats v31) : adoption dans meshes/<uuid>/ (refus des chevauchements), puis démarrage.
                    h(self.clone()).await.map_err(|e| format!("{e:#}"))
                } else {
                    let _g = self.cmd.lock().await;
                    write_want_up(&self.dir, true);
                    self.start().await.map_err(|e| format!("{e:#}"))
                }
            }
            Err(e) => Err(format!("{e:#}")),
        };
        {
            let mut inner = self.inner.lock().await;
            inner.joining = None;
            inner.join_error = out.as_ref().err().cloned();
        }
        if let Err(e) = &out {
            error!(error = %e, "adhésion par invitation");
        }
        let _ = task.done.send(Some(out));
    }

    /// Attend la fin de l'adhésion ou l'apparition du prompt d'authentification.
    async fn wait_join(&self, task: &Arc<JoinTask>) -> Result<Response> {
        let mut done = task.done.subscribe();
        loop {
            let finished = done.borrow().clone();
            if let Some(res) = finished {
                return match res {
                    Ok(()) => Ok(Response {
                        ok: true,
                        status: Some(self.status().await),
                        ..Default::default()
                    }),
                    Err(e) => Err(anyhow::anyhow!("{e}")),
                };
            }
            let prompt = task
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if prompt.is_some() {
                return Ok(Response {
                    ok: true,
                    status: Some(self.status().await),
                    prompt,
                    ..Default::default()
                });
            }
            tokio::select! {
                _ = task.prompt_notify.notified() => {}
                _ = done.changed() => {}
            }
        }
    }

    async fn leave(&self) -> Result<()> {
        self.stop().await;
        *self.raft_mem.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.joined_quorum
            .store(false, std::sync::atomic::Ordering::SeqCst);
        write_want_up(&self.dir, false);
        // Un nœud révoqué ne peut pas se réinscrire avec le même NodeId : on efface son identité.
        let revoked = mesh_node::load(&self.dir).is_ok_and(|n| n.revoked.is_some());
        let mut files = vec!["mesh.toml", "cert.toml", "status.json", "revocations.toml"];
        if revoked {
            files.extend(["node.toml", "identity.key", "wireguard.key"]);
        }
        for f in files {
            match std::fs::remove_file(self.dir.join(f)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => bail!("suppression de {f} : {e}"),
            }
        }
        self.inner.lock().await.st = St::Stopped;
        Ok(())
    }

    /// Envoie une commande au moteur s'il tourne (sinon : sans effet, la configuration persistée suffit).
    async fn send_cmd(&self, c: mesh_dataplane::EngineCmd) {
        if let Some(e) = &self.inner.lock().await.engine {
            let _ = e.cmd.send(c);
        }
    }

    /// Résout un choix de sorties (Contrats v26) : noms séparés par des virgules (nom, node_id ou préfixe : retenus par NOM),
    /// `auto` (toutes, élection) ou `all` (toutes). Rend (noms, toutes, mode imposé).
    async fn resolve_exit_choice(
        &self,
        target: &str,
    ) -> Result<(Vec<String>, bool, Option<mesh_dataplane::ExitMode>)> {
        match target.trim().to_ascii_lowercase().as_str() {
            "auto" => return Ok((Vec::new(), true, Some(mesh_dataplane::ExitMode::Auto))),
            "all" | "toutes" => return Ok((Vec::new(), true, None)),
            _ => {}
        }
        let st = self.status().await.mesh.ok_or_else(|| {
            anyhow::anyhow!("le nœud n'est pas actif (`mesh up`) : liste des sorties inconnue")
        })?;
        let mut names = Vec::new();
        for t in target.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let n = pick_exit_name(&st.exit_nodes, t)?;
            if !names.contains(&n) {
                names.push(n);
            }
        }
        if names.is_empty() {
            bail!("aucune sortie indiquée");
        }
        Ok((names, false, None))
    }

    async fn handle(self: Arc<Self>, req: Request) -> Response {
        // Status et Join (qui attend l'humain) ne tiennent pas le verrou de commande.
        let _g = if matches!(
            req,
            Request::Status | Request::Join { .. } | Request::Meshes | Request::OnMesh { .. }
        ) {
            None
        } else {
            Some(self.cmd.lock().await)
        };
        let r: Result<Response> = async {
            match req {
                Request::Status => Ok(Response { ok: true, status: Some(self.status().await), meshes: self.mesh_info().await.map(|m| vec![m]), ..Default::default() }),
                Request::Meshes => Ok(Response { ok: true, meshes: Some(self.mesh_info().await.into_iter().collect()), ..Default::default() }),
                Request::OnMesh { mesh, req } => {
                    // Mode mono-mesh : le seul mesh est celui de ce démon ; un autre nom est une erreur claire.
                    match self.mesh_info().await {
                        Some(m) if m.name == mesh || m.uuid == mesh.to_ascii_lowercase() || (mesh.len() >= 4 && m.uuid.starts_with(&mesh.to_ascii_lowercase())) => {
                            Ok(Box::pin(self.clone().handle(*req)).await)
                        }
                        Some(m) => bail!("aucun mesh « {mesh} » sur cet appareil (mesh : {})", m.name),
                        None => bail!("aucun mesh : rejoignez-en un avec `mesh join <lien>`"),
                    }
                }
                Request::Up => {
                    self.start().await?;
                    write_want_up(&self.dir, true);
                    Ok(Response::ok())
                }
                Request::Down => {
                    self.stop().await;
                    write_want_up(&self.dir, false);
                    Ok(Response::ok())
                }
                Request::Join { invite, name, .. } => {
                    // Verrouillage MDM (v0.13.0) : impossible de rejoindre un autre réseau/ancre quand mdm-policy.toml est présent.
                    if let Some(mdm) = mesh_node::mdm::load_mdm_policy()? {
                        mdm.validate_join_invite(&invite)?;
                    }
                    let task = {
                        let _g = self.cmd.lock().await;
                        self.begin_join(invite, name).await?
                    };
                    self.wait_join(&task).await
                }
                Request::Leave => {
                    let joining = self.inner.lock().await.joining.clone();
                    if let Some(j) = joining {
                        j.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    self.leave().await?;
                    Ok(Response::ok())
                }
                Request::InviteCreate { ttl_secs, max_uses, routes, roles, cert_ttl_secs, require_oidc } => {
                    let token = mesh_node::create_invite(
                        &self.dir,
                        &mesh_node::InviteOptions { ttl_secs, max_uses, roles, routes, seeds: vec![], cert_ttl_secs, require_oidc },
                    )?;
                    Ok(Response { ok: true, token: Some(token), ..Default::default() })
                }
                Request::OidcSet { issuer, client_id, groups, emails } => {
                    mesh_node::set_oidc(
                        &self.dir,
                        &mesh_node::OidcConfig { issuer, client_id, allowed_groups: groups, allowed_emails: emails },
                    )?;
                    Ok(Response::ok())
                }
                Request::OidcShow => {
                    let oidc = mesh_node::load_oidc(&self.dir)?.map(|c| mesh_ipc::OidcInfo {
                        issuer: c.issuer,
                        client_id: c.client_id,
                        groups: c.allowed_groups,
                        emails: c.allowed_emails,
                    });
                    Ok(Response { ok: true, oidc, ..Default::default() })
                }
                Request::OidcClear => {
                    mesh_node::clear_oidc(&self.dir)?;
                    Ok(Response::ok())
                }
                Request::Revoke { target, reason } => {
                    let reason = reason.unwrap_or_default();
                    let (entry, signed) = mesh_node::revoke(&self.dir, &target, &reason)?;
                    info!(node = %entry.node_id.short(), %reason, "nœud révoqué");
                    // Moteur actif : application immédiate + poussée de la liste et du contexte à tous les pairs.
                    if let Some(e) = &self.inner.lock().await.engine {
                        let _ = e.cmd.send(mesh_dataplane::EngineCmd::Revocations(signed));
                    }
                    self.push_latest_context().await;
                    Ok(Response::ok())
                }
                Request::ExitUse { target } => {
                    if !mesh_platform::exit_client_supported() {
                        bail!("choisir une sortie Internet n'est pas pris en charge sur cet OS");
                    }
                    let off = matches!(target.trim().to_ascii_lowercase().as_str(), "off" | "none" | "aucune");
                    if !off && let Some(g) = &self.exit_guard && let Some(other) = g(&self.dir, false) {
                        bail!("une sortie Internet est déjà active sur le mesh « {other} » : au plus une sortie par appareil, tous meshes confondus (`mesh exit off --mesh {other}` d'abord)");
                    }
                    let (names, all, mode) = self.resolve_exit_choice(&target).await?;
                    let sel = mesh_node::set_exit_choice(&self.dir, names, all, mode)?;
                    self.send_cmd(mesh_dataplane::EngineCmd::SetExit(sel)).await;
                    Ok(Response::ok())
                }
                Request::ExitMode { mode } => {
                    let m = mesh_dataplane::ExitMode::parse(&mode).ok_or_else(|| anyhow::anyhow!("mode « {mode} » inconnu (fixe, auto, repartition)"))?;
                    let sel = mesh_node::set_exit_mode(&self.dir, m)?;
                    self.send_cmd(mesh_dataplane::EngineCmd::SetExit(sel)).await;
                    Ok(Response::ok())
                }
                Request::ExitOff => {
                    let egress_pol = mesh_node::policy::load_egress_policy(&self.dir);
                    let mdm_locked = mesh_node::mdm::load_mdm_policy()
                        .ok()
                        .flatten()
                        .is_some_and(|m| m.is_kill_switch_locked());
                    if mdm_locked
                        || egress_pol
                            .as_ref()
                            .is_some_and(|e| e.is_forced_exit() || e.kill_switch_locked)
                    {
                        bail!("sortie centralisée verrouillée par la politique Egress / MDM (impossible de repasser en direct)");
                    }
                    let sel = mesh_node::set_exit_choice(&self.dir, Vec::new(), false, None).and_then(|_| mesh_node::set_exit_selection(&self.dir, None, None, None))?;
                    self.send_cmd(mesh_dataplane::EngineCmd::SetExit(sel)).await;
                    Ok(Response::ok())
                }
                Request::ExitOptions { kill_switch, allow_lan } => {
                    if kill_switch == Some(false) {
                        let egress_locked = mesh_node::policy::load_egress_policy(&self.dir)
                            .is_some_and(|e| e.kill_switch_locked || e.is_forced_exit());
                        let mdm_locked = mesh_node::mdm::load_mdm_policy()
                            .ok()
                            .flatten()
                            .is_some_and(|m| m.is_kill_switch_locked());
                        if egress_locked || mdm_locked {
                            bail!("le Kill-Switch est verrouillé par la politique Egress / MDM");
                        }
                    }
                    let sel = mesh_node::set_exit_options(&self.dir, kill_switch, allow_lan)?;
                    let eff = mesh_dataplane::exit::effective_exit_selection(
                        &sel,
                        mesh_node::policy::load_egress_policy(&self.dir).as_ref(),
                        mesh_node::mdm::load_mdm_policy().ok().flatten().is_some_and(|m| m.is_kill_switch_locked()),
                    );
                    self.send_cmd(mesh_dataplane::EngineCmd::SetExit(eff)).await;
                    Ok(Response::ok())
                }
                Request::ExitOffer { on, dns, v6 } => {
                    if on {
                        if !mesh_platform::exit_supported() {
                            bail!("offrir une sortie Internet n'est pas pris en charge sur cet OS (Linux seulement)");
                        }
                        let node = mesh_node::load(&self.dir)?;
                        if !node.cert_body.can_exit() {
                            bail!("ce nœud n'a pas le rôle `exit` : l'autorité doit l'accorder (`mesh grant <nœud> exit`), puis `mesh renew` ici");
                        }
                    }
                    let dns = match dns.as_deref().map(str::trim) {
                        None => None,
                        Some("") => Some(None),
                        Some(s) => Some(Some(s.parse::<std::net::IpAddr>().map_err(|_| anyhow::anyhow!("adresse DNS invalide : {s}"))?)),
                    };
                    mesh_node::set_exit_offer(&self.dir, on, dns)?;
                    if let Some(v6) = v6 {
                        mesh_node::set_exit_offer_v6(&self.dir, v6)?;
                    }
                    // Le NAT et ip_forward sont posés au démarrage du moteur : on le redémarre s'il tourne.
                    if self.is_running().await {
                        self.stop().await;
                        self.start().await?;
                    }
                    Ok(Response::ok())
                }
                Request::Ipv6 { on } => {
                    mesh_node::set_ipv6(&self.dir, on)?;
                    if self.is_running().await {
                        self.stop().await;
                        self.start().await?;
                    }
                    Ok(Response::ok())
                }
                Request::Share { on, dir, allow, write } => {
                    let allow = allow.map(|v| v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect());
                    let c = mesh_node::set_files_share(&self.dir, on, dir, allow, write)?;
                    if on && let Err(e) = std::fs::create_dir_all(c.share_dir.as_deref().map(std::path::PathBuf::from).unwrap_or_else(|| self.dir.join("partage"))) {
                        warn!(error = %e, "création du dossier partagé impossible");
                    }
                    // Le serveur de fichiers et l'annonce de capacité sont posés au démarrage du moteur.
                    if self.is_running().await {
                        self.stop().await;
                        self.start().await?;
                    }
                    Ok(Response::ok())
                }
                Request::ShareSsh { on, port, allow } => {
                    let allow = allow.map(|v| v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect());
                    mesh_node::set_ssh_share(&self.dir, on, port, allow)?;
                    // Le filtre SSH et l'annonce de capacité sont posés au démarrage du moteur.
                    if self.is_running().await {
                        self.stop().await;
                        self.start().await?;
                    }
                    Ok(Response::ok())
                }
                Request::ShareScreen { on, proto, port, allow } => {
                    let allow = allow.map(|v| v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect());
                    mesh_node::set_screen_share(&self.dir, on, proto.as_deref(), port, allow)?;
                    // Le filtre d'écran (Contrats v30) et l'annonce de capacité sont posés au démarrage du moteur.
                    if self.is_running().await {
                        self.stop().await;
                        self.start().await?;
                    }
                    Ok(Response::ok())
                }
                Request::Dns { on, suffix } => {
                    let suffix = match suffix.as_deref().map(str::trim) {
                        None => None,
                        Some("") => Some(None),
                        Some(s) => Some(Some(s.to_string())),
                    };
                    mesh_node::set_dns(&self.dir, on, suffix)?;
                    // L'intégration système (resolvectl, NRPT, /etc/resolver) est posée au démarrage du moteur.
                    if self.is_running().await {
                        self.stop().await;
                        self.start().await?;
                    }
                    Ok(Response::ok())
                }
                Request::DnsShare { op, domain, servers } => {
                    let need = || domain.as_deref().ok_or_else(|| anyhow::anyhow!("domaine manquant"));
                    match op.as_str() {
                        "add" => mesh_node::add_dns_share(&self.dir, need()?, &servers)?,
                        "rm" => {
                            if !mesh_node::remove_dns_share(&self.dir, need()?)? {
                                bail!("aucun DNS partagé pour ce domaine (`mesh dns share list`)");
                            }
                        }
                        "use-on" => mesh_node::set_dns_use_shared(&self.dir, true)?,
                        "use-off" => mesh_node::set_dns_use_shared(&self.dir, false)?,
                        other => bail!("opération DNS partagé inconnue : « {other} »"),
                    }
                    // Annonce et utilisation sont lues au démarrage du moteur (comme `mesh dns on|off`).
                    if self.is_running().await {
                        self.stop().await;
                        self.start().await?;
                    }
                    Ok(Response::ok())
                }
                Request::Grant { target, role, remove } => {
                    let role = if mesh_core::is_tag(&role) {
                        mesh_core::normalize_tag(&role)
                            .ok_or_else(|| anyhow::anyhow!("étiquette invalide : « {role} » (1..=32 caractères parmi [a-z0-9_-])"))?
                    } else {
                        role
                    };
                    let rec = mesh_node::set_role(&self.dir, &target, &role, !remove)?;
                    info!(node = %rec.node_id.short(), %role, remove, "rôle modifié");
                    // Auto-attribution : le certificat local vient d'être ré-émis, le moteur le recharge tout de suite.
                    if let Ok(own) = mesh_node::load(&self.dir)
                        && own.config.node_id == rec.node_id
                    {
                        self.send_cmd(mesh_dataplane::EngineCmd::ReloadCert(own.cert.clone())).await;
                    }
                    self.push_latest_context().await;
                    let nodes = vec![mesh_ipc::NodeInfo {
                        name: rec.name,
                        node_id: rec.node_id.to_string(),
                        mesh_ip: rec.mesh_ip,
                        serial: rec.serial,
                        expires_at: rec.expires_at,
                        revoked: rec.revoked,
                        owner: rec.owner,
                        roles: rec.roles,
                    }];
                    Ok(Response { ok: true, nodes: Some(nodes), ..Default::default() })
                }
                Request::Renew => {
                    if !self.is_running().await {
                        bail!("le nœud n'est pas actif (`mesh up`)");
                    }
                    self.send_cmd(mesh_dataplane::EngineCmd::RenewNow).await;
                    Ok(Response::ok())
                }
                Request::Nodes => {
                    let nodes = mesh_node::list_nodes(&self.dir)?
                        .into_iter()
                        .map(|n| mesh_ipc::NodeInfo {
                            name: n.name,
                            node_id: n.node_id.to_string(),
                            mesh_ip: n.mesh_ip,
                            serial: n.serial,
                            expires_at: n.expires_at,
                            revoked: n.revoked,
                            owner: n.owner,
                            roles: n.roles,
                        })
                        .collect();
                    Ok(Response { ok: true, nodes: Some(nodes), ..Default::default() })
                }
                Request::ConsentList => {
                    let st = self.status().await;
                    let snap = st.mesh.map(|m| m.consents).unwrap_or_default();
                    Ok(Response { ok: true, consents: Some(snap), ..Default::default() })
                }
                Request::ConsentAccept { id, ttl_secs } => {
                    if !self.is_running().await {
                        bail!("le nœud n'est pas actif (`mesh up`)");
                    }
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    self.send_cmd(mesh_dataplane::EngineCmd::ConsentAccept { id: id.clone(), ttl_secs, reply: tx }).await;
                    let snap = rx
                        .await
                        .map_err(|_| anyhow::anyhow!("moteur indisponible"))?
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    if let Some(active) = snap.active.iter().find(|a| a.request_id == id) {
                        let actor = mesh_node::load(&self.dir)
                            .map(|n| n.cert_body.node_id.short())
                            .unwrap_or_else(|_| "endpoint".into());
                        let _ = mesh_node::policy::append_signed_audit(
                            &self.dir,
                            &actor,
                            &active.admin_name,
                            mesh_audit::AuditEventKind::RemoteControlAccepted {
                                session_id: active.request_id.clone(),
                                kind: active.kind,
                                granted_ttl_secs: active.expires_at.saturating_sub(active.granted_at),
                                file_transfer_consented: false,
                            },
                            mesh_core::now_secs(),
                        );
                    }
                    Ok(Response { ok: true, consents: Some(snap), ..Default::default() })
                }
                Request::ConsentDeny { id } => {
                    if !self.is_running().await {
                        bail!("le nœud n'est pas actif (`mesh up`)");
                    }
                    let pending_info = self
                        .status()
                        .await
                        .mesh
                        .and_then(|m| m.consents.pending.into_iter().find(|p| p.request_id == id));
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    self.send_cmd(mesh_dataplane::EngineCmd::ConsentDeny { id: id.clone(), reply: tx }).await;
                    let snap = rx
                        .await
                        .map_err(|_| anyhow::anyhow!("moteur indisponible"))?
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    let actor = mesh_node::load(&self.dir)
                        .map(|n| n.cert_body.node_id.short())
                        .unwrap_or_else(|_| "endpoint".into());
                    let (target, kind) = pending_info
                        .map(|p| (p.admin_name, p.kind))
                        .unwrap_or_else(|| (id.clone(), mesh_core::RemoteControlKind::Screen));
                    let _ = mesh_node::policy::append_signed_audit(
                        &self.dir,
                        &actor,
                        &target,
                        mesh_audit::AuditEventKind::RemoteControlDenied {
                            session_id: id,
                            kind,
                            reason: Some("refus utilisateur".into()),
                        },
                        mesh_core::now_secs(),
                    );
                    Ok(Response { ok: true, consents: Some(snap), ..Default::default() })
                }
                Request::ConsentRevoke { id } => {
                    if !self.is_running().await {
                        bail!("le nœud n'est pas actif (`mesh up`)");
                    }
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    self.send_cmd(mesh_dataplane::EngineCmd::ConsentRevoke { id, reply: tx }).await;
                    let count = rx
                        .await
                        .map_err(|_| anyhow::anyhow!("moteur indisponible"))?
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    Ok(Response { ok: true, token: Some(count.to_string()), ..Default::default() })
                }
                Request::ConsentRequest { target, kind, ttl_secs } => {
                    if !self.is_running().await {
                        bail!("le nœud n'est pas actif (`mesh up`)");
                    }
                    let kind: mesh_core::RemoteControlKind = kind.parse().map_err(|e: String| anyhow::anyhow!("{e}"))?;
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    self.send_cmd(mesh_dataplane::EngineCmd::ConsentRequest {
                        target,
                        kind,
                        ttl_secs: ttl_secs.unwrap_or(mesh_dataplane::consent::DEFAULT_CONSENT_TTL_SECS),
                        reply: tx,
                    })
                    .await;
                    let req_id = rx
                        .await
                        .map_err(|_| anyhow::anyhow!("moteur indisponible"))?
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    Ok(Response { ok: true, token: Some(req_id), ..Default::default() })
                }
                Request::EgressStatus => {
                    let pol = mesh_node::policy::load_egress_policy(&self.dir).unwrap_or_default();
                    let st = self.status().await;
                    let active_gateway = st
                        .mesh
                        .as_ref()
                        .and_then(|m| m.exit_elected.clone())
                        .or_else(|| pol.egress_gateways.first().cloned());
                    let mdm_locked = mesh_node::mdm::load_mdm_policy()
                        .ok()
                        .flatten()
                        .is_some_and(|m| m.is_kill_switch_locked());
                    let mut stats = self.egress.engine().stats();
                    if stats.allowed == 0 && stats.denied == 0 && stats.alerts == 0 {
                        let events = mesh_node::policy::read_egress_events(&self.dir, 1000);
                        for ev in &events {
                            match ev.action {
                                mesh_core::EgressAction::Allow => stats.allowed += 1,
                                mesh_core::EgressAction::Deny => stats.denied += 1,
                                mesh_core::EgressAction::Alert => stats.alerts += 1,
                            }
                        }
                    }
                    let snap = mesh_core::EgressStatusSnapshot {
                        mode: pol.mode,
                        kill_switch_locked: pol.kill_switch_locked || mdm_locked,
                        active_gateway,
                        filter_enabled: pol.filter.enabled,
                        site_gateways_count: pol.site_gateways.len(),
                        dns_proxy_running: self.egress.dns_proxy_running(),
                        kill_switch_applied: self.egress.kill_switch_applied(),
                        blocked_packets: stats.denied,
                        upload_alerts: stats.alerts,
                        stats,
                    };
                    Ok(Response {
                        ok: true,
                        egress_status: Some(snap),
                        egress_policy: Some(pol),
                        ..Default::default()
                    })
                }
                Request::EgressPolicyShow => {
                    let pol = mesh_node::policy::load_egress_policy(&self.dir).unwrap_or_default();
                    Ok(Response { ok: true, egress_policy: Some(pol), ..Default::default() })
                }
                Request::EgressPolicySet { policy } => {
                    let node = mesh_node::load(&self.dir)?;
                    if !node.cert_body.node_role().is_admin() {
                        bail!("accès refusé : la configuration de la politique Egress est réservée aux administrateurs (Admin)");
                    }
                    mesh_node::policy::set_egress_policy(
                        &self.dir,
                        policy.clone(),
                        node.mesh.mesh_id,
                        Some(node.cert_body.node_id),
                    )?;
                    // Application à chaud du mode ForcedExit / Kill-Switch / EgressDnsProxy si le moteur tourne
                    let mdm_locked = mesh_node::mdm::load_mdm_policy()
                        .ok()
                        .flatten()
                        .is_some_and(|m| m.is_kill_switch_locked());
                    let eff = mesh_dataplane::exit::effective_exit_selection(
                        &node.exit_selection(),
                        Some(&policy),
                        mdm_locked,
                    );
                    self.send_cmd(mesh_dataplane::EngineCmd::SetExit(eff)).await;
                    self.send_cmd(mesh_dataplane::EngineCmd::SetEgressPolicy(Some(policy.clone()))).await;
                    self.push_latest_context().await;
                    self.reconcile_egress().await;
                    Ok(Response { ok: true, egress_policy: Some(policy), ..Default::default() })
                }
                Request::EgressEvents { limit } => {
                    let events = mesh_node::policy::read_egress_events(&self.dir, limit.unwrap_or(50));
                    Ok(Response { ok: true, egress_events: Some(events), ..Default::default() })
                }
                Request::ModulesList => {
                    let snap = load_modules_snapshot(&self.dir, false);
                    Ok(Response { ok: true, modules_status: Some(snap), ..Default::default() })
                }
                Request::ModulesVerify => {
                    let snap = load_modules_snapshot(&self.dir, true);
                    Ok(Response { ok: true, modules_status: Some(snap), ..Default::default() })
                }
                Request::IngressPolicyShow => {
                    let pol = mesh_node::policy::load_ingress_policy(&self.dir).unwrap_or_default();
                    Ok(Response { ok: true, ingress_policy: Some(pol), ..Default::default() })
                }
                Request::IngressPolicySet { policy } => {
                    let node = mesh_node::load(&self.dir)?;
                    if !node.cert_body.node_role().is_admin() {
                        bail!("accès refusé : la configuration de la politique Ingress est réservée aux administrateurs (Admin)");
                    }
                    mesh_node::policy::set_ingress_policy(
                        &self.dir,
                        policy.clone(),
                        node.mesh.mesh_id,
                        Some(node.cert_body.node_id),
                    )?;
                    self.send_cmd(mesh_dataplane::EngineCmd::SetIngressPolicy(Some(policy.clone()))).await;
                    self.push_latest_context().await;
                    self.reconcile_egress().await;
                    Ok(Response { ok: true, ingress_policy: Some(policy), ..Default::default() })
                }
                Request::Quarantine { target, reason, allow_admin_forensic } => {
                    let node = mesh_node::load(&self.dir)?;
                    if !node.cert_body.node_role().is_admin() {
                        bail!("accès refusé : la mise en quarantaine est réservée aux administrateurs (Admin)");
                    }
                    let target_id = resolve_target_node_id(&self.dir, &target)?;
                    let reason_text = reason.unwrap_or_else(|| "Quarantaine administrateur".into());
                    let mut pol = mesh_node::policy::load_ingress_policy(&self.dir).unwrap_or_default();
                    pol.quarantine_node(mesh_core::QuarantineEntry {
                        node_id: target_id,
                        reason: reason_text.clone(),
                        quarantined_by: Some(node.cert_body.node_id),
                        quarantined_at: mesh_core::now_secs(),
                        allow_admin_forensic: allow_admin_forensic.unwrap_or(true),
                    });
                    mesh_node::policy::set_ingress_policy(
                        &self.dir,
                        pol.clone(),
                        node.mesh.mesh_id,
                        Some(node.cert_body.node_id),
                    )?;
                    let ver = mesh_node::policy::load_network_policy(&self.dir).map(|p| p.version).unwrap_or(1);
                    let _ = mesh_node::policy::append_signed_audit(
                        &self.dir,
                        &node.cert_body.node_id.short(),
                        &target_id.to_string(),
                        mesh_audit::AuditEventKind::NetworkPolicyUpdated {
                            policy_version: ver,
                            summary: format!("quarantine target={target_id} reason={reason_text}"),
                        },
                        mesh_core::now_secs(),
                    );
                    self.send_cmd(mesh_dataplane::EngineCmd::SetIngressPolicy(Some(pol.clone()))).await;
                    self.push_latest_context().await;
                    self.reconcile_egress().await;
                    Ok(Response { ok: true, ingress_policy: Some(pol), ..Default::default() })
                }
                Request::Unquarantine { target } => {
                    let node = mesh_node::load(&self.dir)?;
                    if !node.cert_body.node_role().is_admin() {
                        bail!("accès refusé : la levée de quarantaine est réservée aux administrateurs (Admin)");
                    }
                    let target_id = resolve_target_node_id(&self.dir, &target)?;
                    let mut pol = mesh_node::policy::load_ingress_policy(&self.dir).unwrap_or_default();
                    pol.unquarantine_node(&target_id);
                    mesh_node::policy::set_ingress_policy(
                        &self.dir,
                        pol.clone(),
                        node.mesh.mesh_id,
                        Some(node.cert_body.node_id),
                    )?;
                    let ver = mesh_node::policy::load_network_policy(&self.dir).map(|p| p.version).unwrap_or(1);
                    let _ = mesh_node::policy::append_signed_audit(
                        &self.dir,
                        &node.cert_body.node_id.short(),
                        &target_id.to_string(),
                        mesh_audit::AuditEventKind::NetworkPolicyUpdated {
                            policy_version: ver,
                            summary: format!("unquarantine target={target_id}"),
                        },
                        mesh_core::now_secs(),
                    );
                    self.send_cmd(mesh_dataplane::EngineCmd::SetIngressPolicy(Some(pol.clone()))).await;
                    self.push_latest_context().await;
                    self.reconcile_egress().await;
                    Ok(Response { ok: true, ingress_policy: Some(pol), ..Default::default() })
                }
                Request::ModulesFleetPolicyShow => {
                    let pol = mesh_node::policy::load_modules_fleet_policy(&self.dir).unwrap_or_default();
                    Ok(Response { ok: true, modules_fleet_policy: Some(pol), ..Default::default() })
                }
                Request::ModulesFleetPolicySet { policy } => {
                    let node = mesh_node::load(&self.dir)?;
                    if !node.cert_body.node_role().is_admin() {
                        bail!("accès refusé : le déploiement des sidecars sur la flotte est réservé aux administrateurs (Admin / GroupAdmin)");
                    }
                    mesh_node::policy::set_modules_fleet_policy(
                        &self.dir,
                        policy.clone(),
                        node.mesh.mesh_id,
                        Some(node.cert_body.node_id),
                    )?;
                    self.push_latest_context().await;
                    Ok(Response { ok: true, modules_fleet_policy: Some(policy), ..Default::default() })
                }
                Request::ModuleToggle { module_id, scope, enabled, propagation } => {
                    let node = mesh_node::load(&self.dir)?;
                    if !node.cert_body.node_role().is_admin() {
                        bail!("accès refusé : l'activation de sidecars est réservée aux administrateurs (Admin / GroupAdmin)");
                    }
                    // Validation de l'identifiant de module
                    let _ = mesh_core::ModuleId::parse(&module_id)?;
                    let mut pol = mesh_node::policy::load_modules_fleet_policy(&self.dir).unwrap_or_default();
                    let prop = propagation.unwrap_or(pol.default_propagation);
                    pol.upsert_rule(mesh_core::ModuleRolloutRule {
                        module_id,
                        scope,
                        enabled,
                        propagation: prop,
                        updated_by: Some(node.cert_body.node_id),
                        updated_at: mesh_core::now_secs(),
                    });
                    mesh_node::policy::set_modules_fleet_policy(
                        &self.dir,
                        pol.clone(),
                        node.mesh.mesh_id,
                        Some(node.cert_body.node_id),
                    )?;
                    self.push_latest_context().await;
                    Ok(Response { ok: true, modules_fleet_policy: Some(pol), ..Default::default() })
                }
                Request::StrictFirewallSet { enabled } => {
                    let node = mesh_node::load(&self.dir)?;
                    if !node.cert_body.node_role().is_admin() {
                        bail!("accès refusé : le pare-feu strict est réservé aux administrateurs (Admin)");
                    }
                    let mut pol = mesh_node::policy::load_ingress_policy(&self.dir).unwrap_or_default();
                    pol.strict_lan_lock = enabled;
                    mesh_node::policy::set_ingress_policy(
                        &self.dir,
                        pol.clone(),
                        node.mesh.mesh_id,
                        Some(node.cert_body.node_id),
                    )?;
                    self.send_cmd(mesh_dataplane::EngineCmd::SetIngressPolicy(Some(pol.clone()))).await;
                    self.push_latest_context().await;
                    self.reconcile_egress().await;
                    let ver = mesh_node::policy::load_network_policy(&self.dir).map(|p| p.version).unwrap_or(1);
                    let _ = mesh_node::policy::append_signed_audit(
                        &self.dir,
                        &node.cert_body.node_id.short(),
                        "strict-firewall",
                        mesh_audit::AuditEventKind::NetworkPolicyUpdated {
                            policy_version: ver,
                            summary: format!("strict_lan_lock={enabled}"),
                        },
                        mesh_core::now_secs(),
                    );
                    Ok(Response { ok: true, ingress_policy: Some(pol), ..Default::default() })
                }
                Request::AuditExportCef => {
                    let cef = mesh_node::policy::export_signed_audit_cef(&self.dir, env!("CARGO_PKG_VERSION"))?;
                    Ok(Response { ok: true, audit_export: Some(cef), ..Default::default() })
                }
                Request::AuditForwardSiem { sink } => {
                    let parsed = mesh_node::policy::parse_siem_sink(&sink)?;
                    let host = mesh_node::load(&self.dir)
                        .map(|n| n.config.name)
                        .unwrap_or_else(|_| "rust-mesh".into());
                    let sent = mesh_node::policy::forward_latest_audit_siem(&self.dir, &parsed, &host)?;
                    Ok(Response {
                        ok: true,
                        token: Some(if sent { "forwarded" } else { "empty" }.into()),
                        ..Default::default()
                    })
                }
                Request::AppFleetInventory => {
                    let node = mesh_node::load(&self.dir)?;
                    let inv = mesh_modules::app_fleet_runner::collect_node_inventory(
                        node.cert_body.node_id,
                        env!("CARGO_PKG_VERSION"),
                        &self.dir.join("fleet"),
                    );
                    let pol = mesh_node::policy::load_app_fleet_policy(&self.dir);
                    Ok(Response {
                        ok: true,
                        app_fleet_inventory: Some(inv),
                        app_fleet_policy: Some(pol),
                        ..Default::default()
                    })
                }
                Request::AppFleetApply { dry_run } => {
                    let node = mesh_node::load(&self.dir)?;
                    // Un Endpoint géré applique localement la politique App & Fleet dès lors que chaque
                    // paquet/script est signé Ed25519 par l'autorité ou un Admin vérifié du mesh (fail-closed).
                    let mut trusted_keys = vec![node.mesh.authority_key];
                    if let Some(ref sc) = node.engine_config(None).authority_cert
                        && let Ok(ac) = mesh_crypto::verify_cert(
                            &node.mesh.authority_key,
                            &node.mesh.mesh_id,
                            sc,
                            mesh_core::now_secs(),
                        )
                        && !trusted_keys.contains(&ac.identity_key)
                    {
                        trusted_keys.push(ac.identity_key);
                    }
                    if let Some((ctx, _)) = mesh_node::load_context(&self.dir) {
                        for m in &ctx.members {
                            if (m.node_role().is_admin() || m.roles.iter().any(|r| r == "authority"))
                                && !trusted_keys.contains(&m.identity_key)
                            {
                                trusted_keys.push(m.identity_key);
                            }
                        }
                    }
                    if node.cert_body.node_role().is_admin() && !trusted_keys.contains(&node.cert_body.identity_key) {
                        trusted_keys.push(node.cert_body.identity_key);
                    }
                    let tags: Vec<String> = node
                        .cert_body
                        .roles
                        .iter()
                        .filter(|r| r.starts_with("tag:"))
                        .cloned()
                        .collect();
                    let pol = mesh_node::policy::load_app_fleet_policy(&self.dir);
                    let runner = mesh_modules::app_fleet_runner::AppFleetRunner::new(
                        node.mesh.mesh_id,
                        node.cert_body.node_id,
                        tags,
                        trusted_keys,
                        self.dir.join("fleet"),
                        dry_run,
                    );
                    let sum = runner.apply_policy(&pol)?;
                    let summary = mesh_ipc::AppFleetApplySummary {
                        executed_actions: sum.executed_actions,
                        skipped_idempotent: sum.skipped_idempotent,
                        rejected_untrusted: sum.rejected_untrusted,
                        rejected_reasons: sum.rejected_reasons.clone(),
                        dry_run: sum.dry_run,
                        planned_targets: sum.planned_actions.iter().map(|a| a.target_id.clone()).collect(),
                    };
                    let _ = mesh_node::policy::append_signed_audit(
                        &self.dir,
                        &node.cert_body.node_id.short(),
                        "app-fleet",
                        mesh_audit::AuditEventKind::NetworkPolicyUpdated {
                            policy_version: pol.revision,
                            summary: format!(
                                "app_fleet_apply dry_run={dry_run} executed={} skipped={} rejected={}",
                                summary.executed_actions,
                                summary.skipped_idempotent,
                                summary.rejected_untrusted
                            ),
                        },
                        mesh_core::now_secs(),
                    );
                    Ok(Response {
                        ok: true,
                        app_fleet_policy: Some(pol),
                        app_fleet_apply: Some(summary),
                        ..Default::default()
                    })
                }
                Request::ChatSend { channel, body } => {
                    let msgs = self.handle_chat_send(&channel, &body).await?;
                    Ok(Response { ok: true, chat_messages: Some(msgs), ..Default::default() })
                }
                Request::ChatHistory { channel } => {
                    let msgs = self.handle_chat_history(&channel).await?;
                    Ok(Response { ok: true, chat_messages: Some(msgs), ..Default::default() })
                }
                Request::CallAction { kind, target, audio, video, screen } => {
                    let (token, calls) = self.handle_call_action(&kind, &target, audio, video, screen).await?;
                    Ok(Response {
                        ok: true,
                        token,
                        chat_calls: Some(calls),
                        ..Default::default()
                    })
                }
                Request::RemoteSupportPing { peer, kind, payload } => {
                    if !self.is_running().await {
                        bail!("le nœud n'est pas actif (`mesh up`)");
                    }
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    self.send_cmd(mesh_dataplane::EngineCmd::RemoteSupportPingCheck { peer, reply: tx }).await;
                    rx.await
                        .map_err(|_| anyhow::anyhow!("moteur indisponible"))?
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    let node = mesh_node::load(&self.dir)?;
                    let (msg, kind_rc) = build_and_validate_remote_ping(
                        node.cert_body.node_id,
                        &node.cert_body.name,
                        peer,
                        &kind,
                        &payload,
                    )?;
                    let _ = mesh_node::policy::append_signed_audit(
                        &self.dir,
                        &node.cert_body.node_id.short(),
                        &peer.to_string(),
                        mesh_audit::AuditEventKind::RemoteControlRequested {
                            session_id: format!("remote-support:{}:{kind}", msg.session_id()),
                            kind: kind_rc,
                            requested_ttl_secs: 0,
                        },
                        mesh_core::now_secs(),
                    );
                    Ok(Response {
                        ok: true,
                        token: Some(format!("remote:{kind}:{peer}")),
                        ..Default::default()
                    })
                }
            }
        }
        .await;
        r.unwrap_or_else(|e| Response::err(format!("{e:#}")))
    }

    async fn push_latest_context(&self) {
        if let Some((_, signed)) = mesh_node::load_context(&self.dir) {
            self.send_cmd(mesh_dataplane::EngineCmd::SetContext(signed))
                .await;
        }
    }

    fn sync_chat_peers(
        &self,
        chat: &mut ChatRuntime,
    ) -> Result<(mesh_core::NodeId, String, Option<String>, Option<String>)> {
        let node = mesh_node::load(&self.dir)?;
        chat.hub.set_overlay_v4_cidr(Some((
            node.mesh.address_space.network(),
            node.mesh.address_space.prefix_len(),
        )));
        chat.hub
            .register_peer(node.cert_body.node_id, node.identity.public());
        if let Some((ctx, _)) = mesh_node::load_context(&self.dir) {
            for m in &ctx.members {
                chat.hub.register_peer(m.node_id, m.identity_key);
            }
        }
        Ok((
            node.cert_body.node_id,
            node.cert_body.name.clone(),
            node.cert_body.owner.clone(),
            node.cert_body.owner_sub.clone(),
        ))
    }

    /// Traite une trame `P2pChatWire` reçue du dataplane depuis `sender` (clé Ed25519 certifiée `sender_key`).
    /// Retourne `Some(ack_cbor)` lorsqu'un `ChatAck` doit être renvoyé à l'émetteur.
    fn on_incoming_chat_wire(
        &self,
        sender: mesh_core::NodeId,
        sender_key: mesh_core::Key32,
        bytes: &[u8],
    ) -> Option<Vec<u8>> {
        let Ok(wire) = mesh_core::from_cbor::<mesh_proto::chat::P2pChatWire>(bytes) else {
            return None;
        };
        let now_s = mesh_core::now_secs();
        let now_ms = mesh_core::now_millis();
        let mut chat = self.chat.lock().unwrap_or_else(|e| e.into_inner());
        let (own_id, _, _, _) = self.sync_chat_peers(&mut chat).ok()?;
        chat.hub.register_peer(sender, sender_key);
        match wire {
            mesh_proto::chat::P2pChatWire::Envelope(env) => {
                if env.sender_node != sender {
                    warn!(peer = %sender.short(), claimed = %env.sender_node.short(), "P2pChatEnvelope rejetée : sender_node incohérent");
                    return None;
                }
                let channel = env.channel.clone().canonical();
                match chat.hub.receive_message(own_id, env, now_s, now_ms) {
                    Ok(Some(ack)) => {
                        chat.track_channel(channel);
                        mesh_core::to_cbor(&mesh_proto::chat::P2pChatWire::Ack(ack)).ok()
                    }
                    Ok(None) => None,
                    Err(e) => {
                        warn!(peer = %sender.short(), error = %e, "P2pChatEnvelope rejetée");
                        None
                    }
                }
            }
            mesh_proto::chat::P2pChatWire::Ack(ack) => {
                if ack.ack_by == sender {
                    chat.hub.record_ack(ack);
                }
                None
            }
            mesh_proto::chat::P2pChatWire::CallSignal(sig) => {
                if let mesh_proto::chat::P2pCallSignal::CallRing {
                    ref caller,
                    ref call_id,
                    ..
                } = sig
                {
                    if *caller != sender {
                        warn!(peer = %sender.short(), "CallRing rejeté : caller != sender");
                        return None;
                    }
                    if chat.hub.call_state(call_id).is_some() {
                        return None; // doublon UDP + relais WSS idempotent
                    }
                }
                let cid = sig.call_id().to_string();
                if let Err(e) = chat.hub.handle_call_signal(&sig, now_s) {
                    warn!(peer = %sender.short(), error = %e, "P2pCallSignal rejeté");
                    return None;
                }
                if !chat.call_ids.iter().any(|c| c == &cid) {
                    chat.call_ids.push(cid);
                }
                None
            }
        }
    }

    fn local_oidc_chat_identity(
        &self,
        node_id: mesh_core::NodeId,
        name: &str,
        owner: Option<String>,
        owner_sub: Option<String>,
        now_s: u64,
    ) -> Option<mesh_proto::chat::OidcPeerIdentity> {
        let sub = owner_sub.or_else(|| owner.clone())?;
        let identity = mesh_node::load(&self.dir).ok()?.identity;
        let issuer = mesh_node::policy::load_network_policy(&self.dir)
            .and_then(|p| p.sso.map(|s| s.issuer))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "https://sso.rust-mesh.internal".into());
        let mut oidc = mesh_proto::chat::OidcPeerIdentity {
            node_id,
            oidc_issuer: issuer,
            oidc_sub: sub,
            email: owner.clone().filter(|o| o.contains('@')),
            display_name: owner.unwrap_or_else(|| name.to_string()),
            groups: Vec::new(),
            issued_at_unix: now_s,
            expires_at_unix: now_s.saturating_add(3600),
            node_ed25519_pubkey_hex: String::new(),
            signature_hex: String::new(),
        };
        oidc.sign_identity(&identity).ok()?;
        Some(oidc)
    }

    async fn resolve_live_chat_peer(&self, target: &str) -> Option<mesh_core::NodeId> {
        if let Some(id) = resolve_chat_peer_id(&self.dir, target) {
            return Some(id);
        }
        let t = target.trim();
        if t.is_empty() {
            return None;
        }
        let lower = t.to_ascii_lowercase();
        let st = self.status().await;
        let peers = st.mesh?.peers;
        let hits: Vec<mesh_core::NodeId> = peers
            .into_iter()
            .filter(|p| {
                p.name.eq_ignore_ascii_case(t)
                    || p.node_id == lower
                    || (lower.len() >= 4 && p.node_id.starts_with(&lower))
            })
            .filter_map(|p| p.node_id.parse().ok())
            .collect();
        match hits.as_slice() {
            [one] => Some(*one),
            _ => None,
        }
    }

    async fn resolve_chat_channel(
        &self,
        own_id: mesh_core::NodeId,
        raw: &str,
    ) -> mesh_proto::chat::ChatChannelId {
        let trimmed = raw.trim();
        if let Some(sess) = trimmed.strip_prefix("support:") {
            return mesh_proto::chat::ChatChannelId::RemoteSupport {
                session_id: sess.to_string(),
            };
        }
        if !trimmed.starts_with('#')
            && let Some(peer_id) = self.resolve_live_chat_peer(trimmed).await
            && peer_id != own_id
        {
            return mesh_proto::chat::ChatChannelId::direct(own_id, peer_id);
        }
        let room = trimmed.trim_start_matches('#');
        let name = if room.is_empty() { "general" } else { room };
        mesh_proto::chat::ChatChannelId::Room(name.to_string())
    }

    async fn handle_chat_send(
        &self,
        channel_raw: &str,
        body: &str,
    ) -> Result<Vec<mesh_proto::chat::P2pChatEnvelope>> {
        let identity = mesh_node::load(&self.dir)?.identity;
        let now_s = mesh_core::now_secs();
        let now_ms = mesh_core::now_millis();
        let own_id = mesh_node::load(&self.dir)?.cert_body.node_id;
        let channel = self.resolve_chat_channel(own_id, channel_raw).await;
        channel.validate().map_err(|e| anyhow::anyhow!("{e}"))?;

        let (wire_target, wire_bytes, out_msgs) = {
            let mut chat = self.chat.lock().unwrap_or_else(|e| e.into_inner());
            let (own_id, name, owner, owner_sub) = self.sync_chat_peers(&mut chat)?;
            let sender_identity =
                self.local_oidc_chat_identity(own_id, &name, owner, owner_sub, now_s);
            let msg_id =
                mesh_proto::chat::P2pChatEnvelope::compute_msg_id(&channel, own_id, now_ms, body)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            let mut env = mesh_proto::chat::P2pChatEnvelope {
                msg_id,
                channel: channel.clone(),
                sender_node: own_id,
                sender_identity,
                body: body.to_string(),
                reply_to: None,
                sent_at_unix_ms: now_ms,
                signature_hex: String::new(),
            };
            env.sign(&identity).map_err(|e| anyhow::anyhow!("{e}"))?;
            let wire_bytes =
                mesh_core::to_cbor(&mesh_proto::chat::P2pChatWire::Envelope(env.clone()))?;
            let _ = chat
                .hub
                .receive_message(own_id, env, now_s, now_ms)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            chat.track_channel(channel.clone());
            let wire_target = match &channel {
                mesh_proto::chat::ChatChannelId::Direct { peer_a, peer_b } => {
                    Some(if *peer_a == own_id { *peer_b } else { *peer_a })
                }
                _ => None,
            };
            let out_msgs: Vec<_> = chat.hub.messages(&channel).into_iter().cloned().collect();
            (wire_target, wire_bytes, out_msgs)
        };

        self.send_cmd(mesh_dataplane::EngineCmd::SendChatWire {
            target: wire_target,
            payload: wire_bytes,
        })
        .await;
        Ok(out_msgs)
    }

    async fn handle_chat_history(
        &self,
        channel_raw: &str,
    ) -> Result<Vec<mesh_proto::chat::P2pChatEnvelope>> {
        let own_id = mesh_node::load(&self.dir)?.cert_body.node_id;
        let resolved_ch = if channel_raw.trim().is_empty() {
            None
        } else {
            Some(self.resolve_chat_channel(own_id, channel_raw).await)
        };
        let mut chat = self.chat.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.sync_chat_peers(&mut chat)?;
        let Some(ch) = resolved_ch else {
            let mut all = Vec::new();
            for ch in &chat.channels {
                all.extend(chat.hub.messages(ch).into_iter().cloned());
            }
            all.sort_by_key(|m| m.sent_at_unix_ms);
            return Ok(all);
        };
        Ok(chat.hub.messages(&ch).into_iter().cloned().collect())
    }

    async fn handle_call_action(
        &self,
        kind: &str,
        target: &str,
        audio: bool,
        video: bool,
        screen: bool,
    ) -> Result<(Option<String>, Vec<mesh_ipc::CallInfo>)> {
        let now_s = mesh_core::now_secs();
        let action = kind.trim().to_ascii_lowercase();
        let resolved_callee =
            if matches!(action.as_str(), "call" | "ring" | "start") {
                Some(self.resolve_live_chat_peer(target).await.ok_or_else(|| {
                    anyhow::anyhow!("pair introuvable pour appel P2P : « {target} »")
                })?)
            } else {
                None
            };

        let (token, calls, outbound_wire) = {
            let mut chat = self.chat.lock().unwrap_or_else(|e| e.into_inner());
            let (own_id, name, owner, owner_sub) = self.sync_chat_peers(&mut chat)?;
            let mut token = None;
            let mut outbound_wire: Option<(Option<mesh_core::NodeId>, Vec<u8>)> = None;
            match action.as_str() {
                "call" | "ring" | "start" => {
                    let callee = resolved_callee.expect("callee résolu");
                    let rand = mesh_core::random_bytes::<6>()?;
                    let call_id = format!("call-{}", hex::encode(rand));
                    let audio_eff = audio || (!video && !screen);
                    let oidc_caller =
                        self.local_oidc_chat_identity(own_id, &name, owner, owner_sub, now_s);
                    let sig = mesh_proto::chat::P2pCallSignal::CallRing {
                        call_id: call_id.clone(),
                        caller: own_id,
                        callee,
                        audio: audio_eff,
                        video,
                        screen_share: screen,
                        oidc_caller,
                    };
                    chat.hub
                        .handle_call_signal(&sig, now_s)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    let raw = mesh_core::to_cbor(&mesh_proto::chat::P2pChatWire::CallSignal(sig))?;
                    outbound_wire = Some((Some(callee), raw));
                    chat.call_ids.push(call_id.clone());
                    token = Some(call_id);
                }
                "hangup" | "end" => {
                    let cid = target.trim().to_string();
                    let remote_peer = chat.hub.call_state(&cid).map(|c| {
                        if c.caller == own_id {
                            c.callee
                        } else {
                            c.caller
                        }
                    });
                    let sig = mesh_proto::chat::P2pCallSignal::CallHangup {
                        call_id: cid.clone(),
                        reason: "user_hangup".into(),
                    };
                    chat.hub
                        .handle_call_signal(&sig, now_s)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    let raw = mesh_core::to_cbor(&mesh_proto::chat::P2pChatWire::CallSignal(sig))?;
                    outbound_wire = Some((remote_peer, raw));
                    token = Some(cid);
                }
                "list" => {}
                other => {
                    bail!("action d'appel inconnue « {other} » (attendu : call, hangup, list)")
                }
            }
            let calls = chat
                .call_ids
                .iter()
                .filter_map(|id| chat.hub.call_state(id))
                .map(|c| mesh_ipc::CallInfo {
                    call_id: c.call_id.clone(),
                    caller: c.caller,
                    callee: c.callee,
                    audio: c.audio,
                    video: c.video,
                    screen_share: c.screen_share,
                    phase: match &c.phase {
                        mesh_proto::chat::CallPhase::Ringing => "ringing".into(),
                        mesh_proto::chat::CallPhase::Offered => "offered".into(),
                        mesh_proto::chat::CallPhase::Active => "active".into(),
                        mesh_proto::chat::CallPhase::Ended(r) => format!("ended:{r}"),
                    },
                })
                .collect();
            (token, calls, outbound_wire)
        };

        if let Some((target_peer, payload)) = outbound_wire {
            self.send_cmd(mesh_dataplane::EngineCmd::SendChatWire {
                target: target_peer,
                payload,
            })
            .await;
        }
        Ok((token, calls))
    }
}

fn resolve_chat_peer_id(dir: &Path, target: &str) -> Option<mesh_core::NodeId> {
    let t = target.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(id) = t.parse::<mesh_core::NodeId>() {
        return Some(id);
    }
    let lower = t.to_ascii_lowercase();
    if let Some((ctx, _)) = mesh_node::load_context(dir) {
        let hits: Vec<mesh_core::NodeId> = ctx
            .members
            .into_iter()
            .filter(|m| {
                let id_s = m.node_id.to_string();
                m.name.eq_ignore_ascii_case(t)
                    || id_s == lower
                    || (lower.len() >= 4 && id_s.starts_with(&lower))
            })
            .map(|m| m.node_id)
            .collect();
        if let [one] = hits.as_slice() {
            return Some(*one);
        }
    }
    resolve_target_node_id(dir, t).ok()
}

fn build_and_validate_remote_ping(
    own_id: mesh_core::NodeId,
    own_name: &str,
    peer: mesh_core::NodeId,
    kind: &str,
    payload: &str,
) -> Result<(
    mesh_proto::remote_support::RemoteSupportMessage,
    mesh_core::RemoteControlKind,
)> {
    use mesh_proto::remote_support::{
        AnnotationKind, FsListReq, RemoteAnnotation, RemoteCursorMove, RemoteSupportMessage,
        SupportChatMessage, sanitize_rel_path,
    };
    let session_id = format!("sess-{}", peer.short());
    let now_ms = mesh_core::now_millis();
    let (msg, rc_kind) = match kind.trim().to_ascii_lowercase().as_str() {
        "cursor" => {
            let (x_s, y_s) = payload.split_once(',').ok_or_else(|| {
                anyhow::anyhow!("coordonnées curseur attendues sous forme `x,y` (ex. `0.5,0.5`)")
            })?;
            let x: f32 = x_s
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("x invalide"))?;
            let y: f32 = y_s
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("y invalide"))?;
            (
                RemoteSupportMessage::RemoteCursorMove(RemoteCursorMove {
                    session_id,
                    x,
                    y,
                    visible: true,
                    label: Some(own_name.to_string()),
                    timestamp_ms: now_ms,
                }),
                mesh_core::RemoteControlKind::Screen,
            )
        }
        "annotate" => {
            let parts: Vec<&str> = payload.split(',').collect();
            let (x, y) = if parts.len() >= 2 {
                (
                    parts[0].trim().parse::<f32>().unwrap_or(0.5),
                    parts[1].trim().parse::<f32>().unwrap_or(0.5),
                )
            } else {
                (0.5, 0.5)
            };
            let color = parts
                .get(2)
                .map(|s| s.trim().to_string())
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| "#ef4444".to_string());
            (
                RemoteSupportMessage::RemoteAnnotation(RemoteAnnotation {
                    session_id,
                    annotation_id: format!("ann-{now_ms}"),
                    kind: AnnotationKind::Pointer,
                    x,
                    y,
                    end_x: None,
                    end_y: None,
                    color,
                    ttl_ms: 5000,
                    timestamp_ms: now_ms,
                }),
                mesh_core::RemoteControlKind::Screen,
            )
        }
        "chat" => (
            RemoteSupportMessage::SupportChatMessage(SupportChatMessage {
                session_id,
                message_id: format!("msg-{now_ms}"),
                sender_node_id: own_id,
                sender_name: own_name.to_string(),
                text: payload.to_string(),
                timestamp_ms: now_ms,
            }),
            mesh_core::RemoteControlKind::Screen,
        ),
        "ls" | "fs-list" => {
            let clean = sanitize_rel_path(payload).map_err(|e| anyhow::anyhow!("{e}"))?;
            (
                RemoteSupportMessage::FsListReq(FsListReq {
                    session_id,
                    path: clean.to_string_lossy().into_owned(),
                }),
                mesh_core::RemoteControlKind::Ssh,
            )
        }
        other => bail!(
            "action support distant inconnue « {other} » (attendu : cursor, annotate, chat, ls)"
        ),
    };
    msg.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok((msg, rc_kind))
}

/// Charge l'instantané des modules sidecars depuis `<state_dir>/modules/modules-status.json`
/// (enrichi avec les `enabled_modules` de la licence effective) et vérifie optionnellement
/// l'intégrité SHA-256 des binaires présents dans le `ModuleStore`.
fn load_modules_snapshot(dir: &Path, verify_binaries: bool) -> mesh_core::ModulesStatusSnapshot {
    let modules_dir = dir.join("modules");
    let status_path = modules_dir.join("modules-status.json");
    let mut snap = std::fs::read(&status_path)
        .ok()
        .and_then(|raw| serde_json::from_slice::<mesh_core::ModulesStatusSnapshot>(&raw).ok())
        .unwrap_or_default();

    if let Some(pol) = mesh_node::license::effective_license(dir, None, mesh_core::now_secs()) {
        for m in pol.enabled_modules {
            if !snap.enabled_modules.contains(&m) {
                snap.enabled_modules.push(m);
            }
        }
    }

    if verify_binaries && let Ok(store) = mesh_modules::ModuleStore::open(modules_dir) {
        for entry in &mut snap.modules {
            if entry.sha256.len() == 64
                && let Ok(bytes) = hex::decode(&entry.sha256)
                && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
            {
                let ok = store
                    .has_verified_artifact(&entry.id, &entry.version, &entry.target, &arr)
                    .ok()
                    .flatten()
                    .is_some();
                entry.verified = ok;
                if !ok {
                    entry.last_error = Some("binaire absent ou empreinte SHA-256 invalide".into());
                }
            }
        }
    }
    snap
}

/// Résout un identifiant de nœud cible (nom exact, `node_id` complet ou préfixe >= 4 hex).
fn resolve_target_node_id(dir: &Path, target: &str) -> Result<mesh_core::NodeId> {
    let t = target.trim();
    if t.is_empty() {
        bail!("cible vide : spécifiez un nom de nœud ou son node_id");
    }
    if let Ok(id) = t.parse::<mesh_core::NodeId>() {
        return Ok(id);
    }
    let lower = t.to_ascii_lowercase();
    let nodes = mesh_node::list_nodes(dir)?;
    let hits: Vec<mesh_core::NodeId> = nodes
        .into_iter()
        .filter(|n| {
            let id_s = n.node_id.to_string();
            n.name.eq_ignore_ascii_case(t)
                || id_s == lower
                || (lower.len() >= 4 && id_s.starts_with(&lower))
        })
        .map(|n| n.node_id)
        .collect();
    match hits.as_slice() {
        [] => bail!("nœud introuvable : « {t} »"),
        [one] => Ok(*one),
        _ => bail!("cible ambiguë : « {t} » correspond à plusieurs nœuds"),
    }
}

/// Choisit un nœud de sortie : node_id exact, préfixe (>= 4 caractères) ou nom ; erreur si absent ou ambigu.
pub fn pick_exit(
    list: &[mesh_dataplane::ExitNodeStatus],
    target: &str,
) -> Result<mesh_core::NodeId> {
    let t = target.trim();
    let lower = t.to_ascii_lowercase();
    let hits: Vec<&mesh_dataplane::ExitNodeStatus> = list
        .iter()
        .filter(|n| {
            n.name == t || n.node_id == lower || (lower.len() >= 4 && n.node_id.starts_with(&lower))
        })
        .collect();
    match hits.as_slice() {
        [] => bail!("« {t} » n'est pas un nœud de sortie connu (`mesh exit list`)"),
        [n] => n
            .node_id
            .parse()
            .map_err(|e| anyhow::anyhow!("node_id invalide : {e}")),
        _ => bail!("« {t} » est ambigu : utilisez le node_id"),
    }
}

/// Nom du nœud de sortie désigné par `target` (nom, node_id exact ou préfixe) : le choix est retenu par nom.
pub fn pick_exit_name(list: &[mesh_dataplane::ExitNodeStatus], target: &str) -> Result<String> {
    let t = target.trim();
    let lower = t.to_ascii_lowercase();
    let mut names: Vec<&str> = list
        .iter()
        .filter(|n| {
            n.name == t || n.node_id == lower || (lower.len() >= 4 && n.node_id.starts_with(&lower))
        })
        .map(|n| n.name.as_str())
        .collect();
    names.sort();
    names.dedup();
    match names.as_slice() {
        [] => bail!("« {t} » n'est pas un nœud de sortie connu (`mesh exit list`)"),
        [n] => Ok((*n).to_string()),
        _ => bail!("« {t} » est ambigu : utilisez le nom exact"),
    }
}

/// Adresse HTTP de l'autorité d'après le fichier de statut du moteur (frais : moins de 60 s).
fn authority_from_status_file(path: &Path, port: u16) -> Option<std::net::SocketAddr> {
    let st: Status = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    if mesh_core::now_secs().saturating_sub(st.updated_at) > 60 {
        return None;
    }
    st.authority_ip
        .map(|ip| std::net::SocketAddr::from((ip, port)))
}

/// Exécute le démon jusqu'à ce que `shutdown` passe à `true`.
pub async fn run(opts: DaemonOptions, shutdown: watch::Receiver<bool>) -> Result<()> {
    if fleet::single_mesh_mode(&opts.env) {
        run_single(opts, shutdown).await
    } else {
        fleet::run_multi(opts, shutdown).await
    }
}

/// Mode mono-mesh (état à la racine du répertoire d'état) : déploiements serveur (autorité, Raft, Kubernetes, portail, relais,
/// console, fondation par variables d'environnement), qui restent à un seul mesh (Contrats v31).
async fn run_single(opts: DaemonOptions, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    // Les sockets TCP sortants du démon (relais WSS) contournent le tunnel : sinon ils y bouclent quand une sortie est active.
    #[cfg(unix)]
    mesh_dataplane::set_socket_protect(Arc::new(mesh_platform::protect_socket));
    let dir = opts.state_dir;
    let env = opts.env.with_state_dir(&dir);
    std::fs::create_dir_all(&dir).with_context(|| format!("création de {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let d = Daemon::spawn_new(dir.clone(), env.clone(), None, None);

    // IPC d'abord : les clients peuvent interroger l'état pendant l'amorçage.
    let (ipc_stop_tx, ipc_stop_rx) = watch::channel(false);
    let dd = d.clone();
    let endpoint = opts.endpoint.clone();
    let mut ipc = tokio::spawn(async move {
        mesh_ipc::serve(
            &endpoint,
            move |req| {
                let d = dd.clone();
                Box::pin(d.handle(req))
            },
            ipc_stop_rx,
        )
        .await
    });

    // Amorçage (init / join en ligne), puis restauration de l'état désiré.
    let mut want_up = read_want_up(&dir) || env.auto_up == Some(true);
    {
        let _g = d.cmd.lock().await;
        if !has_mesh(&dir) {
            let name = env.node_name.clone().unwrap_or_else(hostname);
            let port = env.listen_port.unwrap_or(DEFAULT_PORT);
            let may_found = env.init_node.as_deref().is_none_or(|n| n == name)
                && (env.init_node.is_none() || env.invite.is_none());
            // Contrats v14 : admission par jeton Kubernetes. Un pod sans état rejoint ; le fondateur ne fonde que si aucune
            // réplique ne porte un mesh (jamais de second mesh quand le quorum survit à son redémarrage).
            let mut recover: Option<(k8s_admission::K8sEnv, String)> = None;
            let k8s_join = match env.k8s.clone().filter(|_| env.invite.is_none()) {
                None => None,
                Some(k) => {
                    let peers = env
                        .raft
                        .as_ref()
                        .map(|r| r.peers.clone())
                        .unwrap_or_default();
                    if may_found && env.init_mesh_name.is_some() {
                        let urls = k.entry_urls(&name, &peers);
                        let wait = std::time::Duration::from_secs(k.founder_wait);
                        info!(
                            replicas = urls.len(),
                            "fondateur : recherche d'un quorum existant et de l'ancre du mesh avant de fonder"
                        );
                        let boot = tokio::task::spawn_blocking(move || {
                            let anchor = kube_anchor_fn();
                            k8s_admission::founder_decision(
                                &urls,
                                wait,
                                std::time::Duration::from_secs(1),
                                &k8s_admission::probe,
                                &*anchor,
                            )
                        })
                        .await
                        .unwrap_or_else(|e| {
                            k8s_admission::Boot::Recover(format!(
                                "{}: {e}",
                                k8s_anchor::RECOVERY_MESSAGE
                            ))
                        });
                        match boot {
                            k8s_admission::Boot::Join => Some(k),
                            k8s_admission::Boot::Found => None,
                            k8s_admission::Boot::Recover(m) => {
                                recover = Some((k, m));
                                None
                            }
                        }
                    } else {
                        Some(k)
                    }
                }
            };
            if let Some(k) = k8s_join {
                if env.raft.as_ref().is_none_or(|r| r.peers.is_empty()) {
                    d.inner.lock().await.st = St::Error(
                        "MESH_K8S_ADMISSION exige MESH_RAFT_PEERS (liste des pods autorisés)"
                            .into(),
                    );
                } else if let Err(e) = d.begin_k8s_join(k, name.clone()).await {
                    error!(error = %e, "admission Kubernetes");
                    d.inner.lock().await.st = St::Error(format!("join : {e:#}"));
                }
            } else if let Some((k, msg)) = recover {
                // Quorum perdu : on ne fonde PAS. Le démon reste en état « recovery » (visible, non prêt) et réessaie.
                error!("{msg}");
                d.inner.lock().await.recovery = Some(msg);
                tokio::spawn(d.clone().recovery_loop(k, name.clone(), port));
            } else if env.init_mesh_name.is_some() && may_found {
                match d.found_mesh(&name, port) {
                    Ok(()) => want_up = env.auto_up != Some(false),
                    Err(e) => d.inner.lock().await.st = St::Error(format!("init : {e:#}")),
                }
            } else if let Some(inv) = &env.invite {
                // En arrière-plan : l'authentification humaine (OIDC) peut prendre du temps ;
                // l'adhésion démarre le mesh elle-même une fois terminée.
                if let Err(e) = d.begin_join(inv.clone(), None).await {
                    error!(error = %e, "adhésion par invitation");
                    d.inner.lock().await.st = St::Error(format!("join : {e:#}"));
                }
            }
        }
        if want_up && has_mesh(&dir) {
            write_want_up(&dir, true);
            if let Err(e) = d.start().await {
                error!(error = %e, "démarrage du mesh");
            }
        }
    }

    // Portail d'enrôlement (autorité seulement, Contrats v5), partageant les codes avec l'API mesh.
    let (portal_stop_tx, portal_stop_rx) = watch::channel(false);
    if env.portal.is_some() {
        match has_mesh(&dir).then(|| d.shared_portal(None)).flatten() {
            Some(st) => {
                tokio::spawn(async move {
                    if let Err(e) = mesh_web::run_portal_with(st, portal_stop_rx).await {
                        error!(error = %e, "portail d'enrôlement");
                    }
                });
            }
            None if has_mesh(&dir) => warn!(
                "MESH_PORTAL_ADDR défini mais ce nœud n'est pas l'autorité : portail non démarré"
            ),
            None => warn!("MESH_PORTAL_ADDR défini mais aucun mesh : portail non démarré"),
        }
    }

    // Relais d'enrôlement (Contrats v7) : n'importe quel nœud ; l'autorité est découverte via le statut.
    let (relay_stop_tx, relay_stop_rx) = watch::channel(false);
    if let Some(addr) = env.relay_addr.clone() {
        let status_path = mesh_node::status_file(&dir);
        let port = env.web_port.unwrap_or(DEFAULT_WEB_PORT);
        let authority: mesh_web::relay::AuthorityAddr =
            Arc::new(move || authority_from_status_file(&status_path, port));
        // Contrats v14 : hub et portail résolus à chaque requête, pour qu'un pod admis après le démarrage (jeton) serve /relay et les
        // routes publiques comme le fondateur ; une réplique d'autorité les traite localement, un membre simple relaie.
        let (dh, dl) = (d.clone(), d.clone());
        let hub: Option<mesh_web::relay_ws::HubProvider> =
            env.relay_ws.then(|| Arc::new(move || dh.relay_hub()) as _);
        let local: mesh_web::relay::LocalPortal = Arc::new(move || dl.shared_portal(None));
        match tokio::net::TcpListener::bind(&addr).await {
            Ok(l) => {
                tokio::spawn(async move {
                    if let Err(e) = mesh_web::serve_relay_with_ws(
                        l,
                        mesh_web::RelayConfig {
                            authority,
                            local: Some(local),
                            hub,
                        },
                        None,
                        relay_stop_rx,
                    )
                    .await
                    {
                        error!(error = %e, "relais d'enrôlement");
                    }
                });
            }
            Err(e) => warn!(error = %e, %addr, "MESH_RELAY_ADDR : relais non démarré"),
        }
    }

    // Console réservée au réseau local (Contrats v17) : servie dès que cette réplique a le mesh (état résolu à chaque requête).
    let (console_stop_tx, console_stop_rx) = watch::channel(false);
    if let Some(addr) = env.console_addr.clone() {
        if addr.starts_with("0.0.0.0") || addr.starts_with("[::]") {
            warn!(%addr, "MESH_CONSOLE_ADDR : adresse générique refusée (la console serait joignable par l'IP mesh) ; utiliser l'IP du pod");
        } else {
            let dc = d.clone();
            let local: mesh_web::relay::LocalPortal = Arc::new(move || dc.shared_portal(None));
            match tokio::net::TcpListener::bind(&addr).await {
                Ok(l) => {
                    info!(%addr, "console d'administration (réseau local)");
                    tokio::spawn(async move {
                        if let Err(e) = mesh_web::serve_console(l, local, console_stop_rx).await {
                            error!(error = %e, "console d'administration");
                        }
                    });
                }
                Err(e) => warn!(error = %e, %addr, "MESH_CONSOLE_ADDR : console non démarrée"),
            }
        }
    }

    // Élection du pod leader (Lease Kubernetes) : tâche bloquante, arrêtée avec le démon.
    let (leader_stop_tx, leader_stop_rx) = watch::channel(false);
    if let Some(lease) = env.k8s_leader_lease.clone() {
        match k8s_leader::KubeClient::from_env(&lease) {
            Ok(kube) => {
                let me = kube.pod_name().to_string();
                info!(%lease, pod = %me, "élection du leader par Lease Kubernetes");
                tokio::task::spawn_blocking(move || {
                    k8s_leader::run_blocking(&kube, &me, &leader_stop_rx)
                });
            }
            Err(e) => warn!(error = %e, "MESH_K8S_LEADER_LEASE : élection non démarrée"),
        }
    }

    // Admission Kubernetes (Contrats v14) : serveur réservé au cluster, actif dès le démarrage (il répond « sans mesh » tant que ce
    // pod n'en a pas, ce qui permet au fondateur de distinguer une première installation d'un quorum existant).
    let (k8s_stop_tx, k8s_stop_rx) = watch::channel(false);
    if env.k8s.is_some() {
        tokio::spawn(d.clone().anchor_loop(k8s_stop_rx.clone()));
    }
    if let Some(k) = env.k8s.clone() {
        let peers = env
            .raft
            .as_ref()
            .map(|r| r.peers.clone())
            .unwrap_or_default();
        match (k.namespace.clone(), peers.is_empty()) {
            (_, true) => {
                error!("MESH_K8S_ADMISSION exige MESH_RAFT_PEERS : serveur d'admission non démarré")
            }
            (None, _) => error!(
                "MESH_K8S_ADMISSION : espace de noms inconnu (POD_NAMESPACE) : serveur d'admission non démarré"
            ),
            (Some(ns), false) => match k8s_leader::KubeClient::from_env("") {
                Ok(kube) => {
                    let pod_routes = if env.init_routes.is_empty() {
                        Vec::new()
                    } else {
                        let mut v: Vec<(String, Vec<Ipv4Net>)> = peers
                            .iter()
                            .map(|p| (p.clone(), env.init_routes.clone()))
                            .collect();
                        if let Some(n) = &env.init_node
                            && !v.iter().any(|(p, _)| p == n)
                        {
                            v.push((n.clone(), env.init_routes.clone()));
                        }
                        v
                    };
                    let policy = mesh_node::k8s::K8sPolicy {
                        audience: k.audience.clone(),
                        namespace: ns,
                        service_account: k.service_account.clone(),
                        peers,
                        pod_routes,
                    };
                    let dd = d.clone();
                    let sink: mesh_web::k8s_join::CrlSink = Arc::new(move |crl| {
                        let dd = dd.clone();
                        tokio::spawn(async move {
                            dd.send_cmd(mesh_dataplane::EngineCmd::Revocations(crl))
                                .await
                        });
                    });
                    let st = mesh_web::K8sJoinState::new(dir.clone(), policy, Arc::new(kube), sink);
                    match tokio::net::TcpListener::bind(&k.listen).await {
                        Ok(l) => {
                            info!(addr = %k.listen, "admission des pods par jeton Kubernetes (réservée au cluster)");
                            tokio::spawn(async move {
                                if let Err(e) = mesh_web::serve_k8s_join(l, st, k8s_stop_rx).await {
                                    error!(error = %e, "serveur d'admission Kubernetes");
                                }
                            });
                        }
                        Err(e) => {
                            error!(error = %e, addr = %k.listen, "MESH_K8S_ADMISSION_ADDR : serveur d'admission non démarré")
                        }
                    }
                }
                Err(e) => {
                    error!(error = %e, "MESH_K8S_ADMISSION : API Kubernetes inaccessible, serveur d'admission non démarré")
                }
            },
        }
    }

    let res = tokio::select! {
        r = &mut ipc => match r {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(anyhow::anyhow!("tâche IPC : {e}")),
        },
        _ = async { while !*shutdown.borrow() { if shutdown.changed().await.is_err() { break; } } } => Ok(()),
    };
    info!("arrêt du démon");
    let _ = ipc_stop_tx.send(true);
    let _ = portal_stop_tx.send(true);
    let _ = relay_stop_tx.send(true);
    let _ = console_stop_tx.send(true);
    let _ = leader_stop_tx.send(true);
    let _ = k8s_stop_tx.send(true);
    d.stop().await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), ipc).await;
    res
}

/// Position de la réplique dans le quorum, pour le statut (`mesh ready`).
#[cfg(not(target_os = "macos"))]
fn raft_info(r: &RaftHandle) -> mesh_ipc::RaftInfo {
    let p = r.position();
    mesh_ipc::RaftInfo {
        voter: p.voter,
        leader: p.leader,
        leader_known: p.leader_known,
        last_applied: p.last_applied,
        last_log: p.last_log,
        voters: p.voters,
    }
}

#[cfg(target_os = "macos")]
fn raft_info(_: &RaftHandle) -> mesh_ipc::RaftInfo {
    mesh_ipc::RaftInfo::default()
}

/// Lecture de l'ancre publique du mesh (ConfigMap) ; `Unknown` si l'API Kubernetes est inaccessible : dans le doute, ne rien fonder.
fn kube_anchor_fn() -> k8s_anchor::AnchorFn {
    Arc::new(|| match k8s_leader::KubeClient::from_env("") {
        Ok(kube) => k8s_anchor::lookup(&kube),
        Err(e) => k8s_anchor::AnchorLookup::Unknown(format!("{e:#}")),
    })
}

/// Pont entre le relais WSS de ce nœud et le moteur.
struct HubOut(Arc<mesh_web::relay_ws::RelayHub>);

impl mesh_dataplane::RelayOut for HubOut {
    fn deliver(&self, dest: mesh_core::NodeId, src: mesh_core::NodeId, payload: &[u8]) -> bool {
        self.0.deliver_local(dest, src, payload)
    }
    fn attached(&self) -> Vec<mesh_core::NodeId> {
        self.0.attached_nodes()
    }
    fn set_federation(&self, view: Arc<mesh_dataplane::fedlink::FedView>) {
        self.0.set_federation(view);
    }
}

#[cfg(test)]
mod exit_tests {
    use super::*;

    fn n(name: &str, id: &str) -> mesh_dataplane::ExitNodeStatus {
        mesh_dataplane::ExitNodeStatus {
            node_id: id.into(),
            name: name.into(),
            ..Default::default()
        }
    }

    #[test]
    fn resolution_d_une_sortie() {
        let a = "aa".repeat(16);
        let b = "ab".repeat(16);
        let l = vec![n("paris", &a), n("tokyo", &b)];
        assert_eq!(pick_exit(&l, "paris").unwrap().to_string(), a);
        assert_eq!(pick_exit(&l, &b).unwrap().to_string(), b);
        assert_eq!(pick_exit(&l, "abab").unwrap().to_string(), b);
        assert!(pick_exit(&l, "aa").is_err(), "préfixe trop court");
        assert!(pick_exit(&l, "inconnu").is_err());
        let dup = vec![n("x", &a), n("x", &b)];
        assert!(pick_exit(&dup, "x").is_err(), "nom ambigu");
    }

    #[tokio::test]
    async fn ipc_v016_strict_firewall_audit_fleet_et_chat() {
        let dir = std::env::temp_dir().join(format!(
            "rm-daemon-v016-{}",
            mesh_core::NodeId::random().unwrap().short()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let admin_cert = mesh_node::init_mesh(
            &dir,
            &mesh_node::InitOptions {
                mesh_name: "clinique".into(),
                node_name: "admin-1".into(),
                cidr: "10.73.0.0/16".parse().unwrap(),
                listen_port: 51820,
                routes: vec![],
            },
        )
        .unwrap();
        let ep_dir = dir.join("ep-tmp");
        std::fs::create_dir_all(&ep_dir).unwrap();
        let req_tok = mesh_node::create_join_request(&ep_dir, "poste-soins", 51821).unwrap();
        let (ep_cert, _) = mesh_node::admit(
            &dir,
            &req_tok,
            &mesh_node::AdmitOptions {
                roles: vec!["endpoint".into()],
                ..Default::default()
            },
        )
        .unwrap();

        unsafe {
            std::env::set_var("RUST_MESH_KILLSWITCH_DRY_RUN", "1");
        }
        let d = Daemon::spawn_new(dir.clone(), EnvConfig::default(), None, None);

        // 1. StrictFirewallSet + AuditExportCef + AuditForwardSiem (fichier JSONL)
        let r_fw = d
            .clone()
            .handle(Request::StrictFirewallSet { enabled: true })
            .await;
        assert!(r_fw.ok, "StrictFirewallSet: {:?}", r_fw.error);
        assert!(r_fw.ingress_policy.as_ref().unwrap().strict_lan_lock);
        assert!(d.egress.strict_lan_applied());

        let r_cef = d.clone().handle(Request::AuditExportCef).await;
        assert!(r_cef.ok, "AuditExportCef: {:?}", r_cef.error);
        let cef = r_cef.audit_export.unwrap();
        assert!(
            cef.contains("CEF:0|Mortier|MVM|"),
            "export CEF attendu: {cef}"
        );
        assert!(cef.contains("strict_lan_lock=true"));

        let siem_file = dir.join("siem-forward.jsonl");
        let r_fwd = d
            .clone()
            .handle(Request::AuditForwardSiem {
                sink: format!("file://{}", siem_file.display()),
            })
            .await;
        assert!(r_fwd.ok, "AuditForwardSiem: {:?}", r_fwd.error);
        assert!(siem_file.exists());

        // 2. Quarantine & Unquarantine → entrées signées ciblant le pair
        let r_q = d
            .clone()
            .handle(Request::Quarantine {
                target: "poste-soins".into(),
                reason: Some("test-audit".into()),
                allow_admin_forensic: Some(true),
            })
            .await;
        assert!(r_q.ok);
        let r_uq = d
            .clone()
            .handle(Request::Unquarantine {
                target: "poste-soins".into(),
            })
            .await;
        assert!(r_uq.ok);
        let cef2 = d
            .clone()
            .handle(Request::AuditExportCef)
            .await
            .audit_export
            .unwrap();
        assert!(cef2.contains(&ep_cert.node_id.to_string()));

        // 3. AppFleetInventory & AppFleetApply --dry-run
        let r_inv = d.clone().handle(Request::AppFleetInventory).await;
        assert!(r_inv.ok, "AppFleetInventory: {:?}", r_inv.error);
        assert_eq!(
            r_inv.app_fleet_inventory.unwrap().node_id,
            admin_cert.node_id
        );

        let r_app = d
            .clone()
            .handle(Request::AppFleetApply { dry_run: true })
            .await;
        assert!(r_app.ok, "AppFleetApply: {:?}", r_app.error);
        assert!(r_app.app_fleet_apply.unwrap().dry_run);

        // 4. ChatSend, ChatHistory, CallAction
        let r_chat = d
            .clone()
            .handle(Request::ChatSend {
                channel: "general".into(),
                body: "Bonjour équipe".into(),
            })
            .await;
        assert!(r_chat.ok, "ChatSend: {:?}", r_chat.error);
        assert_eq!(r_chat.chat_messages.as_ref().unwrap().len(), 1);

        let r_hist = d
            .clone()
            .handle(Request::ChatHistory { channel: "".into() })
            .await;
        assert!(r_hist.ok);
        assert_eq!(r_hist.chat_messages.unwrap().len(), 1);

        let r_call = d
            .clone()
            .handle(Request::CallAction {
                kind: "call".into(),
                target: "poste-soins".into(),
                audio: true,
                video: true,
                screen: false,
            })
            .await;
        assert!(r_call.ok, "CallAction call: {:?}", r_call.error);
        let call_id = r_call.token.unwrap();
        let r_hang = d
            .clone()
            .handle(Request::CallAction {
                kind: "hangup".into(),
                target: call_id,
                audio: false,
                video: false,
                screen: false,
            })
            .await;
        assert!(r_hang.ok, "CallAction hangup: {:?}", r_hang.error);

        // 5. RemoteSupportPing sans moteur actif / sans consentement -> refusé
        let r_ping = d
            .clone()
            .handle(Request::RemoteSupportPing {
                peer: ep_cert.node_id,
                kind: "cursor".into(),
                payload: "0.5,0.5".into(),
            })
            .await;
        assert!(!r_ping.ok);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn endpoint_app_fleet_apply_et_chat_wire_cidr_personnalise() {
        let dir = std::env::temp_dir().join(format!(
            "rm-daemon-ep-v0166-{}",
            mesh_core::NodeId::random().unwrap().short()
        ));
        let auth_dir = dir.join("auth");
        let ep_dir = dir.join("ep");
        std::fs::create_dir_all(&auth_dir).unwrap();
        std::fs::create_dir_all(&ep_dir).unwrap();

        let _auth_cert = mesh_node::init_mesh(
            &auth_dir,
            &mesh_node::InitOptions {
                mesh_name: "clinique-99".into(),
                node_name: "admin-root".into(),
                cidr: "10.99.0.0/16".parse().unwrap(),
                listen_port: 51820,
                routes: vec![],
            },
        )
        .unwrap();
        let req_tok = mesh_node::create_join_request(&ep_dir, "poste-soignant", 51821).unwrap();
        let (_, bundle) = mesh_node::admit(
            &auth_dir,
            &req_tok,
            &mesh_node::AdmitOptions {
                roles: vec!["endpoint".into()],
                ..Default::default()
            },
        )
        .unwrap();
        mesh_node::join(&ep_dir, &bundle).unwrap();

        // L'Admin signe un script App & Fleet et publie la NetworkPolicy + MeshContext à l'Endpoint
        let auth_node = mesh_node::load(&auth_dir).unwrap();
        let marker = ep_dir.join("endpoint-applied.txt");
        let mut script = mesh_core::SignedAdminScript {
            script_id: "ep-script-1".into(),
            name: "Marqueur Endpoint".into(),
            os_filter: Some(std::env::consts::OS.to_string()),
            interpreter: "sh".into(),
            body: format!("printf 'applied\\n' > '{}'", marker.display()),
            timeout_secs: 10,
            target: mesh_core::FleetTargetScope::Group,
            created_at_unix: mesh_core::now_secs(),
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        };
        mesh_modules::app_fleet_runner::sign_admin_script(&auth_node.identity, &mut script);

        let mut pol = mesh_core::NetworkPolicy::default();
        pol.app_fleet.add_script(script);
        mesh_node::policy::set_network_policy(&auth_dir, pol, auth_node.mesh.mesh_id).unwrap();
        let (_, signed_ctx) = mesh_node::load_context(&auth_dir).unwrap();
        mesh_node::save_context(&ep_dir, &signed_ctx).unwrap();

        let ep_daemon = Daemon::spawn_new(ep_dir.clone(), EnvConfig::default(), None, None);

        // 1. BUG-04 corrigé : l'Endpoint géré applique AppFleetApply (dry_run = false) avec vérification Ed25519 !
        let r_apply = ep_daemon
            .clone()
            .handle(Request::AppFleetApply { dry_run: false })
            .await;
        assert!(
            r_apply.ok,
            "AppFleetApply sur Endpoint: {:?}",
            r_apply.error
        );
        let sum = r_apply.app_fleet_apply.unwrap();
        assert_eq!(sum.executed_actions, 1);
        assert_eq!(sum.rejected_untrusted, 0);
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "applied\n");

        // 2. BUG-10 + BUG-11 : réception P2pChatWire + CallOffer sur CIDR 10.99.0.0/16 côté Endpoint
        let ep_loaded = mesh_node::load(&ep_dir).unwrap();
        let ch = mesh_proto::chat::ChatChannelId::direct(
            auth_node.cert_body.node_id,
            ep_loaded.cert_body.node_id,
        );
        let now_ms = mesh_core::now_millis();
        let msg_id = mesh_proto::chat::P2pChatEnvelope::compute_msg_id(
            &ch,
            auth_node.cert_body.node_id,
            now_ms,
            "Message Admin -> Endpoint",
        )
        .unwrap();
        let mut env = mesh_proto::chat::P2pChatEnvelope {
            msg_id,
            channel: ch,
            sender_node: auth_node.cert_body.node_id,
            sender_identity: None,
            body: "Message Admin -> Endpoint".into(),
            reply_to: None,
            sent_at_unix_ms: now_ms,
            signature_hex: String::new(),
        };
        env.sign(&auth_node.identity).unwrap();
        let raw_env = mesh_core::to_cbor(&mesh_proto::chat::P2pChatWire::Envelope(env)).unwrap();
        let ack_raw = ep_daemon
            .on_incoming_chat_wire(
                auth_node.cert_body.node_id,
                auth_node.identity.public(),
                &raw_env,
            )
            .expect("ChatAck généré");
        let ack_wire: mesh_proto::chat::P2pChatWire = mesh_core::from_cbor(&ack_raw).unwrap();
        assert!(matches!(ack_wire, mesh_proto::chat::P2pChatWire::Ack(_)));

        let r_hist = ep_daemon
            .clone()
            .handle(Request::ChatHistory {
                channel: "admin-root".into(),
            })
            .await;
        assert_eq!(r_hist.chat_messages.unwrap().len(), 1);

        // Appel entrant suivi d'un SDP Offer en 10.99.0.1 (accepté grâce au CIDR dynamique 10.99.0.0/16)
        let ring = mesh_proto::chat::P2pCallSignal::CallRing {
            call_id: "call-cidr-99".into(),
            caller: auth_node.cert_body.node_id,
            callee: ep_loaded.cert_body.node_id,
            audio: true,
            video: false,
            screen_share: false,
            oidc_caller: None,
        };
        ep_daemon.on_incoming_chat_wire(
            auth_node.cert_body.node_id,
            auth_node.identity.public(),
            &mesh_core::to_cbor(&mesh_proto::chat::P2pChatWire::CallSignal(ring)).unwrap(),
        );
        let offer = mesh_proto::chat::P2pCallSignal::CallOffer {
            call_id: "call-cidr-99".into(),
            sdp: "v=0\r\nc=IN IP4 10.99.0.1\r\na=candidate:1 1 UDP 2122252543 10.99.0.1 51820 typ host\r\n".into(),
        };
        ep_daemon.on_incoming_chat_wire(
            auth_node.cert_body.node_id,
            auth_node.identity.public(),
            &mesh_core::to_cbor(&mesh_proto::chat::P2pChatWire::CallSignal(offer)).unwrap(),
        );
        let r_calls = ep_daemon
            .clone()
            .handle(Request::CallAction {
                kind: "list".into(),
                target: "".into(),
                audio: false,
                video: false,
                screen: false,
            })
            .await;
        let calls = r_calls.chat_calls.unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].phase, "offered");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
