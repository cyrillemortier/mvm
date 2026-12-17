//! Réplique d'autorité : démarrage, amorçage, membership, écritures.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use mesh_core::{MemberCert, MeshParams, NodeId, SignedCert};
use mesh_crypto::{DeviceIdentity, StateKey};
use mesh_node::authority::{AuthCmd, AuthReply, AuthorityBackend};
use openraft::error::{ClientWriteError, RaftError};
use openraft::{BasicNode, Config, Raft, ServerState, SnapshotPolicy};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::net::{read_encrypted_frame, write_encrypted_frame, Auth, Client, NetFactory, Req, Resp, MAX_FRAME};
use crate::store::Store;
use crate::TC;

/// Identifiant Raft d'un nœud : 8 premiers octets de son `node_id`.
pub fn raft_id(n: &NodeId) -> u64 {
    u64::from_be_bytes(n.0[..8].try_into().expect("8 octets"))
}

/// Réplique d'autorité découverte (par le démon, d'après les pairs portant le rôle `authority`).
#[derive(Clone, Debug)]
pub struct PeerAddr {
    pub node_id: NodeId,
    /// `ip:port` du transport Raft.
    pub addr: String,
}

/// Où vivent le journal, le vote et les instantanés Raft.
#[derive(Clone, Default)]
pub enum Storage {
    /// Uniquement en RAM : la durabilité est celle du quorum (2 répliques sur 3). Une réplique relancée repart vide.
    #[default]
    Memory,
    /// Magasin en RAM partagé pendant toute la vie du processus démon (`v0.16.4`) : survit aux redémarrages à chaud du moteur (`me.restart`).
    SharedMemory(Arc<crate::store::MemStore>),
    /// Fichier `raft/raft.state` (scellé si une clé d'état est fournie ; clé obligatoire au-delà d'une réplique).
    Disk,
}

impl std::fmt::Debug for Storage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Memory => f.write_str("Memory"),
            Self::SharedMemory(_) => f.write_str("SharedMemory(..)"),
            Self::Disk => f.write_str("Disk"),
        }
    }
}

impl PartialEq for Storage {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Memory, Self::Memory) | (Self::Disk, Self::Disk) => true,
            (Self::SharedMemory(a), Self::SharedMemory(b)) => Arc::ptr_eq(a, b) || a.ptr_eq(b),
            _ => false,
        }
    }
}

impl Eq for Storage {}

impl Storage {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "memory" | "mem" | "ram" => Some(Self::Memory),
            "disk" | "file" => Some(Self::Disk),
            _ => None,
        }
    }
}

pub struct RaftSettings {
    pub storage: Storage,
    pub dir: PathBuf,
    pub node_id: NodeId,
    pub listen: SocketAddr,
    /// Adresse annoncée aux autres répliques (`ip:port`).
    pub advertise: String,
    pub identity: Arc<DeviceIdentity>,
    pub cert: SignedCert,
    pub mesh: MeshParams,
    pub key: Option<StateKey>,
    /// Nombre de répliques attendues ; au-dessus de 1, la clé d'état est obligatoire.
    pub replicas: usize,
    /// Ce nœud crée le cluster à un seul votant (fondateur, ou import d'une autorité unique existante) si le magasin est vide.
    pub bootstrap: bool,
    pub is_revoked: Arc<dyn Fn(&NodeId) -> bool + Send + Sync>,
    /// Répliques d'autorité joignables, interrogées par le leader pour compléter le membership.
    pub discover: Arc<dyn Fn() -> Vec<PeerAddr> + Send + Sync>,
    pub heartbeat_ms: u64,
    pub election_min_ms: u64,
    pub election_max_ms: u64,
    pub snapshot_every: u64,
    /// Points d'entrée publics à inscrire dans le contexte du mesh (Contrats v13).
    pub entry_points: mesh_core::EntryPoints,
}

impl RaftSettings {
    /// Délais par défaut adaptés à un tunnel WireGuard entre pods.
    pub fn with_default_timing(mut self) -> Self {
        self.heartbeat_ms = 300;
        self.election_min_ms = 1500;
        self.election_max_ms = 3000;
        self.snapshot_every = 200;
        self
    }
}

/// Position de la réplique dans le quorum (Contrats v15), d'après les métriques Raft : de quoi décider si elle est « prête ».
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Position {
    pub voter: bool,
    pub leader: bool,
    pub leader_known: bool,
    pub last_applied: Option<u64>,
    /// Dernier index du journal reçu du leader : une réplique rattrapée a tout appliqué.
    pub last_log: Option<u64>,
    pub voters: usize,
}

/// Métriques Raft -> [`Position`] (pure : testable avec des métriques simulées).
pub fn position_from(m: &openraft::RaftMetrics<u64, BasicNode>) -> Position {
    let voters: Vec<u64> = m.membership_config.membership().voter_ids().collect();
    Position {
        voter: voters.contains(&m.id),
        leader: m.state == ServerState::Leader,
        leader_known: m.current_leader.is_some(),
        last_applied: m.last_applied.map(|l| l.index),
        last_log: m.last_log_index,
        voters: voters.len(),
    }
}

pub struct RaftAuthority {
    raft: Raft<TC>,
    auth: Arc<Auth>,
    me: u64,
    dir: PathBuf,
    advertise: String,
    handle: tokio::runtime::Handle,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    leader_tx: watch::Sender<bool>,
}

impl RaftAuthority {
    pub async fn start(s: RaftSettings) -> Result<Arc<Self>> {
        let store = match s.storage {
            Storage::Memory => Store::memory(&s.dir),
            Storage::SharedMemory(mem) => {
                mem.set_dir(&s.dir);
                (*mem).clone()
            }
            Storage::Disk => {
                if s.replicas > 1 && s.key.is_none() {
                    bail!("MESH_STATE_KEY_FILE est obligatoire avec plusieurs répliques d'autorité en stockage disque : le journal Raft ne doit jamais être écrit en clair");
                }
                Store::open(&s.dir, s.key.clone()).map_err(|e| anyhow!("{e}"))?
            }
        };
        let fresh = store.is_empty();
        let me = raft_id(&s.node_id);
        let cfg = Config {
            heartbeat_interval: s.heartbeat_ms,
            election_timeout_min: s.election_min_ms,
            election_timeout_max: s.election_max_ms,
            snapshot_policy: SnapshotPolicy::LogsSinceLast(s.snapshot_every.max(2)),
            max_in_snapshot_log_to_keep: 20,
            ..Default::default()
        };
        let cfg = Arc::new(cfg.validate().map_err(|e| anyhow!("configuration Raft : {e}"))?);
        let auth = Arc::new(Auth { identity: s.identity.clone(), cert: s.cert.clone(), authority_key: s.mesh.authority_key, mesh_id: s.mesh.mesh_id, is_revoked: s.is_revoked.clone() });
        let (log, sm) = openraft::storage::Adaptor::new(store);
        let raft = Raft::new(me, cfg, NetFactory { auth: auth.clone() }, log, sm).await.map_err(|e| anyhow!("démarrage Raft : {e}"))?;
        let listener = TcpListener::bind(s.listen).await.with_context(|| format!("écoute Raft {}", s.listen))?;
        let (leader_tx, _) = watch::channel(false);
        let this = Arc::new(Self { raft, auth, me, dir: s.dir.clone(), advertise: s.advertise.clone(), handle: tokio::runtime::Handle::current(), tasks: Mutex::new(Vec::new()), leader_tx });

        let t_srv = tokio::spawn(this.clone().serve(listener));
        let t_lead = tokio::spawn(this.clone().watch_leader());
        let t_mem = tokio::spawn(this.clone().membership_loop(s.discover.clone()));
        let t_ctx = tokio::spawn(this.clone().context_loop(s.entry_points.clone()));
        this.tasks.lock().unwrap_or_else(|e| e.into_inner()).extend([t_srv, t_lead, t_mem, t_ctx]);

        if fresh && s.bootstrap {
            let mut nodes = BTreeMap::new();
            nodes.insert(me, BasicNode { addr: s.advertise.clone() });
            this.raft.initialize(nodes).await.map_err(|e| anyhow!("initialisation Raft : {e}"))?;
            info!(replicas = s.replicas, "cluster Raft créé (un votant) : import de l'état de l'autorité");
            // Import : l'état local (IPAM, révocations, invitations, clé d'autorité) devient la première entrée du journal,
            // donc l'état répliqué sur toutes les répliques qui rejoindront.
            let files = mesh_node::authority::snapshot_files(&s.dir)?;
            let r = this.write(AuthCmd::Files { files }).await.map_err(|e| anyhow!("import de l'état : {e}"))?;
            if let Some(e) = r.error {
                bail!("import de l'état : {e}");
            }
        }
        mesh_node::authority::set_backend(&s.dir, Some(Arc::new(Backend(this.clone()))));
        Ok(this)
    }

    pub fn id(&self) -> u64 {
        self.me
    }

    pub fn is_leader(&self) -> bool {
        self.raft.metrics().borrow().state == ServerState::Leader
    }

    pub fn current_leader(&self) -> Option<u64> {
        self.raft.metrics().borrow().current_leader
    }

    /// `true` tant que cette réplique est leader (remplace le Lease Kubernetes pour le point d'entrée).
    pub fn leader_watch(&self) -> watch::Receiver<bool> {
        self.leader_tx.subscribe()
    }

    /// Votants du membership courant.
    pub fn voters(&self) -> Vec<u64> {
        self.raft.metrics().borrow().membership_config.membership().voter_ids().collect()
    }

    /// Position courante dans le quorum (`mesh ready`).
    pub fn position(&self) -> Position {
        position_from(&self.raft.metrics().borrow())
    }

    pub fn last_applied_index(&self) -> Option<u64> {
        self.raft.metrics().borrow().last_applied.map(|l| l.index)
    }

    pub async fn shutdown(&self) {
        mesh_node::authority::set_backend(&self.dir, None);
        for t in self.tasks.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            t.abort();
        }
        let _ = self.raft.shutdown().await;
    }

    pub fn backend(self: &Arc<Self>) -> Arc<dyn AuthorityBackend> {
        Arc::new(Backend(self.clone()))
    }

    // ---------------------------------------------------------------- écritures

    /// Écrit sur le leader local, sans transmission. `Err` si cette réplique n'est pas leader.
    async fn write_local(&self, cmd: AuthCmd) -> Result<AuthReply, WriteErr> {
        match self.raft.client_write(cmd).await {
            Ok(r) => Ok(r.data),
            Err(RaftError::APIError(ClientWriteError::ForwardToLeader(f))) => Err(WriteErr::Forward(f.leader_node)),
            Err(e) => Err(WriteErr::Other(e.to_string())),
        }
    }

    /// Écrit une commande : sur le leader, ou transmise au leader depuis un suiveur (nouvel essai pendant une élection).
    pub async fn write(&self, cmd: AuthCmd) -> Result<AuthReply, String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        let mut last: String;
        loop {
            match self.write_local(cmd.clone()).await {
                Ok(r) => return Ok(r),
                Err(WriteErr::Forward(Some(node))) => {
                    let mut c = Client::new(self.auth.clone(), node.addr.clone());
                    match c.call(&Req::Forward(cmd.clone())).await {
                        Ok(Resp::Forward(r)) => return Ok(r),
                        Ok(_) => last = "réponse inattendue du leader".into(),
                        Err(e) => last = e,
                    }
                }
                Err(WriteErr::Forward(None)) => last = "aucun leader élu (quorum indisponible ?)".into(),
                Err(WriteErr::Other(e)) => last = e,
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("écriture impossible : {last}"));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    // ---------------------------------------------------------------- serveur

    async fn serve(self: Arc<Self>, l: TcpListener) {
        let sem = Arc::new(tokio::sync::Semaphore::new(64));
        loop {
            let Ok(permit) = sem.clone().acquire_owned().await else { return };
            let (mut s, peer) = match l.accept().await {
                Ok(v) => v,
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let me = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = s.set_nodelay(true);
                let (cert, cipher) = match me.auth.accept(&mut s).await {
                    Ok(v) => v,
                    Err(e) => {
                        debug!(%peer, error = %e, "connexion Raft refusée");
                        return;
                    }
                };
                debug!(%peer, node = %cert.node_id.short(), "pair Raft authentifié (AEAD hybride PQ)");
                me.session(s, cert, cipher).await;
            });
        }
    }

    async fn session(&self, mut s: TcpStream, cert: MemberCert, mut cipher: mesh_crypto::pq::SessionCipher) {
        const SESSION_IDLE: Duration = Duration::from_secs(60);
        loop {
            let req: Req = match tokio::time::timeout(SESSION_IDLE, read_encrypted_frame(&mut s, &mut cipher, MAX_FRAME)).await {
                Ok(Ok(r)) => r,
                _ => return,
            };
            // Revérification continue de la révocation et de l'expiration sur les sessions persistantes.
            if (self.auth.is_revoked)(&cert.node_id)
                || cert.expires_at.is_some_and(|exp| mesh_core::now_secs() >= exp)
            {
                let _ = write_encrypted_frame(&mut s, &mut cipher, &Resp::Err("pair révoqué ou expiré".into())).await;
                return;
            }
            let resp = match req {
                Req::Append(r) => match self.raft.append_entries(r).await {
                    Ok(x) => Resp::Append(x),
                    Err(e) => Resp::Err(e.to_string()),
                },
                Req::Snapshot(r) => match self.raft.install_snapshot(r).await {
                    Ok(x) => Resp::Snapshot(x),
                    Err(e) => Resp::Err(e.to_string()),
                },
                Req::Vote(r) => match self.raft.vote(r).await {
                    Ok(x) => Resp::Vote(x),
                    Err(e) => Resp::Err(e.to_string()),
                },
                Req::Forward(cmd) => match self.write_local(cmd).await {
                    Ok(r) => Resp::Forward(r),
                    Err(WriteErr::Forward(_)) => Resp::Err("ce nœud n'est plus leader".into()),
                    Err(WriteErr::Other(e)) => Resp::Err(e),
                },
            };
            let failed = matches!(resp, Resp::Err(_));
            if write_encrypted_frame(&mut s, &mut cipher, &resp).await.is_err() || failed {
                return; // erreur (dont arrêt du moteur Raft) : on ferme, le client se reconnectera
            }
        }
    }

    // ---------------------------------------------------------------- élection et membership

    async fn watch_leader(self: Arc<Self>) {
        let mut rx = self.raft.metrics();
        loop {
            let leader = rx.borrow().state == ServerState::Leader;
            self.leader_tx.send_if_modified(|v| {
                let ch = *v != leader;
                *v = leader;
                ch
            });
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// Le leader complète le membership : toute réplique d'autorité découverte devient apprenante puis votante.
    async fn membership_loop(self: Arc<Self>, discover: Arc<dyn Fn() -> Vec<PeerAddr> + Send + Sync>) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if !self.is_leader() {
                continue;
            }
            let voters: BTreeSet<u64> = self.voters().into_iter().collect();
            // Un votant révoqué (identité remplacée, appareil perdu) quitte le quorum, pour ne pas peser sur la majorité.
            if let Ok(mesh) = mesh_node::mesh_params(&self.dir) {
                let (crl, _) = mesh_node::load_revocations(&self.dir, &mesh);
                let dead: BTreeSet<u64> = crl.entries.iter().map(|e| raft_id(&e.node_id)).filter(|id| voters.contains(id) && *id != self.me).collect();
                if !dead.is_empty() && voters.len() > dead.len() {
                    let next: BTreeSet<u64> = voters.difference(&dead).copied().collect();
                    info!(removed = dead.len(), "retrait de votants révoqués du cluster Raft");
                    if let Err(e) = self.raft.change_membership(next, false).await {
                        warn!(error = %e, "retrait de votants révoqués");
                    }
                    continue;
                }
            }
            for p in discover() {
                let id = raft_id(&p.node_id);
                if id == self.me || voters.contains(&id) {
                    continue;
                }
                info!(replica = %p.node_id.short(), addr = %p.addr, "ajout d'une réplique d'autorité au cluster Raft");
                if let Err(e) = self.raft.add_learner(id, BasicNode { addr: p.addr.clone() }, true).await {
                    warn!(error = %e, "ajout de l'apprenante");
                    continue;
                }
                let mut next = voters.clone();
                next.insert(id);
                if let Err(e) = self.raft.change_membership(next, false).await {
                    warn!(error = %e, "changement de membership");
                }
                break; // une réplique à la fois ; les autres au tour suivant
            }
        }
    }

    /// Le leader inscrit les votants et les points d'entrée dans l'état répliqué (donc dans le contexte signé du mesh).
    async fn context_loop(self: Arc<Self>, entry_points: mesh_core::EntryPoints) {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if !self.is_leader() {
                continue;
            }
            let mut voters: Vec<String> = self.voters().into_iter().map(|v| format!("{v:016x}")).collect();
            voters.sort();
            let want = mesh_node::ContextInfo {
                voters: voters.clone(),
                entry_points: entry_points.clone(),
                dns: mesh_node::load_context_info(&self.dir).dns,
            };
            if mesh_node::context::load_context_info(&self.dir) == want {
                continue;
            }
            let cmd = AuthCmd::SetContext { voters, entry_points: entry_points.clone(), now: mesh_core::now_secs() };
            if let Err(e) = self.write(cmd).await {
                warn!(error = %e, "contexte du mesh : écriture des votants impossible");
            }
        }
    }

    pub fn advertise(&self) -> &str {
        &self.advertise
    }
}

enum WriteErr {
    Forward(Option<BasicNode>),
    Other(String),
}

struct Backend(Arc<RaftAuthority>);

impl AuthorityBackend for Backend {
    fn submit(&self, cmd: AuthCmd) -> Result<AuthReply, String> {
        let me = self.0.clone();
        let h = me.handle.clone();
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| h.block_on(me.write(cmd)))
        } else {
            h.block_on(me.write(cmd))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openraft::{LeaderId, LogId, RaftMetrics, StoredMembership};

    fn lid(i: u64) -> LogId<u64> {
        LogId { leader_id: LeaderId { term: 1, node_id: 1 }, index: i }
    }

    fn metrics(id: u64, voters: &[u64]) -> RaftMetrics<u64, BasicNode> {
        let mut m = RaftMetrics::new_initial(id);
        let nodes = voters.iter().map(|v| (*v, BasicNode { addr: format!("10.0.0.{v}:7400") })).collect::<BTreeMap<_, _>>();
        let mem = openraft::Membership::new(vec![voters.iter().copied().collect()], nodes);
        m.membership_config = Arc::new(StoredMembership::new(Some(lid(1)), mem));
        m
    }

    #[test]
    fn metriques_simulees_vers_position() {
        // Réplique relancée vide : ni votante, ni leader connu, rien d'appliqué.
        let p = position_from(&RaftMetrics::new_initial(7));
        assert_eq!(p, Position::default());
        // Admise comme votante, mais pas encore d'état ni de leader.
        let m = metrics(7, &[1, 2, 7]);
        let p = position_from(&m);
        assert!(p.voter && !p.leader && !p.leader_known && p.last_applied.is_none() && p.voters == 3);
        // En rattrapage : leader connu, journal reçu en avance sur l'appliqué.
        let mut m = metrics(7, &[1, 2, 7]);
        m.current_leader = Some(1);
        m.last_log_index = Some(40);
        m.last_applied = Some(lid(12));
        let p = position_from(&m);
        assert!(p.leader_known && p.last_applied == Some(12) && p.last_log == Some(40));
        // Leader.
        let mut m = metrics(1, &[1, 2, 7]);
        m.state = ServerState::Leader;
        m.current_leader = Some(1);
        assert!(position_from(&m).leader);
        // Membership qui ne contient pas la réplique : non votante.
        assert!(!position_from(&metrics(9, &[1, 2, 7])).voter);
    }
}
