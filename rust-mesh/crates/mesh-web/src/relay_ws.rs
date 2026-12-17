//! Relais WSS de type DERP (Contrats v8) : route publique `/relay` (WebSocket) pour les clients qui ne
//! peuvent pas monter de tunnel UDP (4G / CGNAT, derrière un tunnel HTTP(S) seul).
//!
//! # Fail fast
//! Le premier message (dans les 2 s, sinon fermeture) est un `ClientHello` CBOR : certificat de membre + défi
//! signé Ed25519 (horodatage ± 30 s, nonce). Vérifications de la moins coûteuse à la plus coûteuse :
//! limite par IP (avant l'upgrade) -> taille -> décodage -> fraîcheur de l'horodatage -> certificat signé par
//! l'autorité (signature, mesh, expiration) -> liste de révocation -> signature du défi -> nonce jamais vu.
//! Tout échec ferme la connexion tout de suite (code 1008) : aucune session, aucun tampon, aucune écriture.
//! Le nonce n'est mémorisé qu'APRÈS la signature valide (un attaquant ne peut pas remplir le cache).
//!
//! # Trames
//! Après l'accueil (`OK`), chaque message binaire client -> relais est `[node_id destinataire: 16][charge]`
//! et est livré tel quel au destinataire sous la forme `[node_id source: 16][charge]` (la source est
//! imposée par le relais : elle vient du certificat). La charge est opaque (paquets WireGuard chiffrés).
//! Destinataire absent de ce relais : crochet `forward` (relais par l'UDP du mesh), sinon trame perdue.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::{Mutex, RwLock};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use mesh_core::{Key32, MemberCert, MeshId, NodeId};
use mesh_dataplane::fedlink::{FedView, RelayRefusal as FedRefusal};
use tokio::sync::mpsc;
use tracing::{debug, info};

use crate::portal::{client_ip, now};
use crate::ratelimit::RateLimiter;

pub use mesh_proto::relay::{
    ClientHello, FRESHNESS_SECS, HELLO_TIMEOUT, IDLE_TIMEOUT, MAX_HELLO_BYTES, MAX_PAYLOAD, NODE_ID_LEN, RELAY_CTX, build_hello, challenge_bytes,
};
const MAX_NONCES: usize = 8192;
const QUEUE_LEN: usize = 64;
const MAX_PENDING: usize = 256;
const CLOSE_POLICY: u16 = 1008;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    TooLarge,
    Malformed,
    Stale,
    BadCert,
    Revoked,
    BadSignature,
    Replay,
    CacheFull,
    /// Pair d'un autre mesh : pas d'accord actif qui offre ce relais.
    NoAccord,
    /// Pair d'un autre mesh : accord présenté invalide ou différent de l'accord actif.
    BadAccord,
    /// Pair d'un autre mesh : liste de révocation de son mesh inconnue (refus : on ne peut pas prouver qu'il n'est pas révoqué).
    NoCrl,
    /// Pair d'un autre mesh : nœud que l'accord n'exporte pas.
    NotExported,
}

impl From<FedRefusal> for Reject {
    fn from(r: FedRefusal) -> Self {
        match r {
            FedRefusal::NoAgreement => Reject::NoAccord,
            FedRefusal::BadAgreement => Reject::BadAccord,
            FedRefusal::BadCert => Reject::BadCert,
            FedRefusal::NoCrl => Reject::NoCrl,
            FedRefusal::Revoked => Reject::Revoked,
            FedRefusal::NotExported => Reject::NotExported,
        }
    }
}

/// Résultat d'une admission : le certificat vérifié, et pour un pair d'un autre mesh son mesh et le numéro de l'accord.
#[derive(Clone, Debug)]
pub struct Admission {
    pub cert: MemberCert,
    pub foreign: Option<(MeshId, u64)>,
}

/// Paramètres de vérification et quotas.
#[derive(Clone)]
pub struct RelayWsConfig {
    pub authority_key: Key32,
    pub mesh_id: MeshId,
    /// Vrai si le nœud est dans la liste de révocation courante.
    pub is_revoked: Arc<dyn Fn(&NodeId) -> bool + Send + Sync>,
    /// Sessions simultanées par nœud.
    pub max_sessions_per_node: usize,
    pub max_sessions_total: usize,
    /// Connexions par IP cliente et par fenêtre de 10 s.
    pub ip_burst: usize,
    /// Débit maximal par session (octets/s).
    pub bytes_per_sec: f64,
}

impl RelayWsConfig {
    pub fn new(authority_key: Key32, mesh_id: MeshId, is_revoked: Arc<dyn Fn(&NodeId) -> bool + Send + Sync>) -> Self {
        Self { authority_key, mesh_id, is_revoked, max_sessions_per_node: 2, max_sessions_total: 1024, ip_burst: 20, bytes_per_sec: 4.0 * 1024.0 * 1024.0 }
    }
}

/// Crochet de relais vers le mesh (UDP) pour un destinataire absent de ce relais : `(destinataire, source, charge)`.
pub type Forward = Arc<dyn Fn(NodeId, NodeId, Vec<u8>) -> bool + Send + Sync>;

type Sessions = HashMap<NodeId, Vec<(u64, mpsc::Sender<Vec<u8>>)>>;
/// Sessions de pairs d'AUTRES meshes (Contrats v35 E) : séparées des locales pour qu'une identité étrangère ne puisse jamais
/// masquer ni détourner un nœud du mesh local ; chaque session porte son mesh.
type ForeignSessions = HashMap<NodeId, Vec<(u64, MeshId, mpsc::Sender<Vec<u8>>)>>;
/// Destinataire spécial « n'importe quel nœud du relais » (amorçage : le Hello est remis au moteur).
const RELAY_ANY: NodeId = NodeId([0; 16]);

pub struct RelayHub {
    cfg: RelayWsConfig,
    nonces: Mutex<HashMap<[u8; 16], u64>>,
    sessions: Mutex<Sessions>,
    fsessions: Mutex<ForeignSessions>,
    /// Vue de la fédération publiée par le moteur (Contrats v35 E) ; absente : aucun pair étranger n'est admis.
    fed: RwLock<Option<Arc<FedView>>>,
    next_id: AtomicUsize,
    pending: AtomicUsize,
    ip_rl: RateLimiter,
    forward: Mutex<Option<Forward>>,
}

impl RelayHub {
    pub fn new(cfg: RelayWsConfig) -> Arc<Self> {
        let ip_rl = RateLimiter::new(cfg.ip_burst, 10);
        Arc::new(Self {
            cfg,
            nonces: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            fsessions: Mutex::new(HashMap::new()),
            fed: RwLock::new(None),
            next_id: AtomicUsize::new(1),
            pending: AtomicUsize::new(0),
            ip_rl,
            forward: Mutex::new(None),
        })
    }

    /// Vue de la fédération (accords actifs, listes de révocation voisines, nœuds exportés) : remplace la précédente. Les
    /// sessions étrangères qui ne passent plus l'admission sont coupées à la seconde suivante, leurs trames refusées tout de suite.
    pub fn set_federation(&self, v: Arc<FedView>) {
        *self.fed.write().unwrap_or_else(|e| e.into_inner()) = Some(v);
    }

    fn federation(&self) -> Option<Arc<FedView>> {
        self.fed.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_forward(&self, f: Forward) {
        *self.forward.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    /// Nombre de sessions ouvertes (tests, statut).
    pub fn session_count(&self) -> usize {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).values().map(Vec::len).sum::<usize>()
            + self.fsessions.lock().unwrap_or_else(|e| e.into_inner()).values().map(Vec::len).sum::<usize>()
    }

    /// Nœuds actuellement accrochés à ce relais.
    pub fn attached_nodes(&self) -> Vec<NodeId> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).keys().copied().collect()
    }

    /// Vérifie le premier message ; ne modifie aucun état tant que tout n'est pas valide (sauf le nonce, en dernier).
    /// Un premier message qui porte un accord (Contrats v35 E) est celui d'un pair d'un AUTRE mesh : voir `FedView::admit_relay`.
    pub fn authenticate(&self, raw: &[u8], now_secs: u64) -> Result<Admission, Reject> {
        if raw.len() > MAX_HELLO_BYTES {
            return Err(Reject::TooLarge);
        }
        let hello = mesh_proto::relay::decode_hello(raw).map_err(|_| Reject::Malformed)?;
        if hello.nonce.0.len() != 16 {
            return Err(Reject::Malformed);
        }
        if hello.ts.abs_diff(now_secs) > FRESHNESS_SECS {
            return Err(Reject::Stale);
        }
        let (cert, foreign) = match &hello.agreement {
            None => {
                let cert = mesh_crypto::verify_cert(&self.cfg.authority_key, &self.cfg.mesh_id, &hello.cert, now_secs).map_err(|_| Reject::BadCert)?;
                if (self.cfg.is_revoked)(&cert.node_id) {
                    return Err(Reject::Revoked);
                }
                (cert, None)
            }
            Some(ag) => {
                let view = self.federation().ok_or(Reject::NoAccord)?;
                let cert = view.admit_relay(ag, &hello.cert, now_secs).map_err(Reject::from)?;
                let mesh = cert.mesh_id;
                (cert, Some((mesh, ag.agreement.serial)))
            }
        };
        // Le défi est lié au mesh du RELAIS (celui de ce hub), que le client soit membre ou pair étranger.
        mesh_crypto::verify(&cert.identity_key, RELAY_CTX, &challenge_bytes(&self.cfg.mesh_id, hello.ts, &hello.nonce.0), &hello.sig)
            .map_err(|_| Reject::BadSignature)?;
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&hello.nonce.0);
        let mut n = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
        if n.len() >= MAX_NONCES {
            n.retain(|_, ts| ts.abs_diff(now_secs) <= 2 * FRESHNESS_SECS);
            if n.len() >= MAX_NONCES {
                return Err(Reject::CacheFull);
            }
        }
        if n.insert(nonce, hello.ts).is_some() {
            return Err(Reject::Replay);
        }
        Ok(Admission { cert, foreign })
    }

    fn register_foreign(&self, node: NodeId, mesh: MeshId) -> Option<(u64, mpsc::Receiver<Vec<u8>>)> {
        if self.sessions.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&node) {
            return None; // identité en collision avec un nœud local : refusée
        }
        let mut s = self.fsessions.lock().unwrap_or_else(|e| e.into_inner());
        if s.values().map(Vec::len).sum::<usize>() >= self.cfg.max_sessions_total {
            return None;
        }
        let list = s.entry(node).or_default();
        if list.len() >= self.cfg.max_sessions_per_node || list.iter().any(|(_, m, _)| *m != mesh) {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) as u64;
        let (tx, rx) = mpsc::channel(QUEUE_LEN);
        list.push((id, mesh, tx));
        Some((id, rx))
    }

    fn unregister_foreign(&self, node: &NodeId, id: u64) {
        let mut s = self.fsessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(l) = s.get_mut(node) {
            l.retain(|(i, _, _)| *i != id);
            if l.is_empty() {
                s.remove(node);
            }
        }
    }

    /// Trame d'un pair du mesh `mesh` : seuls le Hello d'amorçage (`RELAY_ANY`, remis au moteur) et les nœuds LOCAUX exportés
    /// vers ce mesh sont atteignables ; tout autre destinataire est abandonné (relais aveugle : la charge n'est jamais lue).
    pub fn deliver_from_foreign(&self, mesh: &MeshId, dest: NodeId, src: NodeId, payload: &[u8]) -> bool {
        let Some(view) = self.federation() else { return false };
        if dest != RELAY_ANY && !view.may_reach(mesh, &dest) {
            return false;
        }
        if dest != RELAY_ANY && self.deliver_session(dest, src, payload) {
            return true;
        }
        let fwd = self.forward.lock().unwrap_or_else(|e| e.into_inner()).clone();
        fwd.is_some_and(|f| f(dest, src, payload.to_vec()))
    }

    /// La session étrangère de `node` est-elle toujours admise (accord actif, nœud ni révoqué ni retiré de l'export) ?
    fn foreign_still_admitted(&self, mesh: &MeshId, cert: &MemberCert, serial: u64) -> bool {
        self.federation().is_some_and(|v| v.still_admitted(mesh, cert, serial))
    }

    fn register(&self, node: NodeId) -> Option<(u64, mpsc::Receiver<Vec<u8>>)> {
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if s.values().map(Vec::len).sum::<usize>() >= self.cfg.max_sessions_total {
            return None;
        }
        let list = s.entry(node).or_default();
        if list.len() >= self.cfg.max_sessions_per_node {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) as u64;
        let (tx, rx) = mpsc::channel(QUEUE_LEN);
        list.push((id, tx));
        Some((id, rx))
    }

    fn unregister(&self, node: &NodeId, id: u64) {
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(l) = s.get_mut(node) {
            l.retain(|(i, _)| *i != id);
            if l.is_empty() {
                s.remove(node);
            }
        }
    }

    /// Un client est-il accroché à CE relais sous cet identifiant ?
    pub fn has_local(&self, dest: &NodeId) -> bool {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).contains_key(dest)
    }

    /// Livre une trame à un client MEMBRE accroché à CE relais (jamais de crochet, jamais un pair étranger).
    fn deliver_session(&self, dest: NodeId, src: NodeId, payload: &[u8]) -> bool {
        let local = {
            let s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            s.get(&dest).and_then(|l| l.first().map(|(_, tx)| tx.clone()))
        };
        let Some(tx) = local else { return false };
        Self::push(&tx, src, payload)
    }

    fn push(tx: &mpsc::Sender<Vec<u8>>, src: NodeId, payload: &[u8]) -> bool {
        let mut f = Vec::with_capacity(NODE_ID_LEN + payload.len());
        f.extend_from_slice(&src.0);
        f.extend_from_slice(payload);
        tx.try_send(f).is_ok() // file pleine : trame perdue (le transport sous-jacent est non fiable)
    }

    /// Livre une trame à un pair d'un autre mesh accroché ici, seulement si l'émetteur local `src` est exporté vers son mesh.
    fn deliver_to_foreign(&self, dest: NodeId, src: NodeId, payload: &[u8]) -> bool {
        let target = {
            let s = self.fsessions.lock().unwrap_or_else(|e| e.into_inner());
            s.get(&dest).and_then(|l| l.first().map(|(_, m, tx)| (*m, tx.clone())))
        };
        let Some((mesh, tx)) = target else { return false };
        if !self.federation().is_some_and(|v| v.may_send(&mesh, &src)) {
            return false;
        }
        Self::push(&tx, src, payload)
    }

    /// Livre une trame à un client accroché à CE relais seulement (jamais de crochet : évite les boucles avec le moteur) :
    /// un membre, ou un pair d'un autre mesh si l'émetteur est exporté vers lui (Contrats v35 E).
    pub fn deliver_local(&self, dest: NodeId, src: NodeId, payload: &[u8]) -> bool {
        self.deliver_session(dest, src, payload) || self.deliver_to_foreign(dest, src, payload)
    }

    /// Livre une trame `[src][charge]` : à un client de ce relais, sinon au crochet `forward` (moteur / mesh).
    pub fn deliver(&self, dest: NodeId, src: NodeId, payload: &[u8]) -> bool {
        if self.deliver_local(dest, src, payload) {
            return true;
        }
        let fwd = self.forward.lock().unwrap_or_else(|e| e.into_inner()).clone();
        fwd.is_some_and(|f| f(dest, src, payload.to_vec()))
    }
}

struct Bucket {
    tokens: f64,
    cap: f64,
    rate: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: f64) -> Self {
        Self { tokens: rate, cap: rate, rate, last: Instant::now() }
    }
    fn take(&mut self, n: usize) -> bool {
        let t = Instant::now();
        self.tokens = (self.tokens + t.duration_since(self.last).as_secs_f64() * self.rate).min(self.cap);
        self.last = t;
        if self.tokens < n as f64 {
            return false;
        }
        self.tokens -= n as f64;
        true
    }
}

async fn reject(mut sock: WebSocket) {
    let _ = sock.send(Message::Close(Some(CloseFrame { code: CLOSE_POLICY, reason: "".into() }))).await;
}

async fn session(hub: Arc<RelayHub>, mut sock: WebSocket, ip: String) {
    let first = tokio::time::timeout(HELLO_TIMEOUT, sock.recv()).await;
    hub.pending.fetch_sub(1, Ordering::Relaxed);
    let raw = match first {
        Ok(Some(Ok(Message::Binary(b)))) => b,
        _ => {
            debug!(%ip, "relais WSS : pas de défi valide à temps");
            return reject(sock).await;
        }
    };
    let adm = match hub.authenticate(&raw, now()) {
        Ok(a) => a,
        Err(r) => {
            debug!(%ip, ?r, "relais WSS : rejeté");
            return reject(sock).await;
        }
    };
    let (cert, foreign) = (adm.cert, adm.foreign);
    let me = cert.node_id;
    let registered = match &foreign {
        None => hub.register(me),
        Some((mesh, _)) => hub.register_foreign(me, *mesh),
    };
    let unreg = |hub: &RelayHub, sid: u64| match &foreign {
        None => hub.unregister(&me, sid),
        Some(_) => hub.unregister_foreign(&me, sid),
    };
    let Some((sid, mut rx)) = registered else {
        debug!(%ip, "relais WSS : quota de sessions atteint");
        return reject(sock).await;
    };
    if sock.send(Message::Binary(b"OK"[..].into())).await.is_err() {
        unreg(&hub, sid);
        return;
    }
    match &foreign {
        None => info!(node = %me.short(), name = %cert.name, %ip, "relais WSS : client authentifié"),
        Some((mesh, serial)) => {
            info!(node = %me.short(), name = %cert.name, mesh = %mesh.uuid(), serial, %ip, "relais WSS : pair d'un mesh fédéré authentifié")
        }
    }
    let mut forward_logged = false;
    let mut bucket = Bucket::new(hub.cfg.bytes_per_sec);
    let mut recheck = tokio::time::interval(Duration::from_secs(1));
    let idle = tokio::time::sleep(IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => break, // inactivité dépassée (y compris pour les sessions fédérées)
            _ = recheck.tick(), if foreign.is_some() => {
                // Accord révoqué ou expiré, nœud révoqué par son mesh ou retiré de l'export : la session est coupée.
                if let Some((mesh, serial)) = &foreign
                    && !hub.foreign_still_admitted(mesh, &cert, *serial)
                {
                    info!(node = %me.short(), "relais WSS : pair étranger plus admis, session coupée");
                    let _ = sock.send(Message::Close(Some(CloseFrame { code: CLOSE_POLICY, reason: "".into() }))).await;
                    break;
                }
            }
            out = rx.recv() => match out {
                Some(f) => if sock.send(Message::Binary(f.into())).await.is_err() { break },
                None => break,
            },
            inc = sock.recv() => match inc {
                Some(Ok(Message::Binary(b))) => {
                    idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMEOUT);
                    if b.len() <= NODE_ID_LEN || b.len() > NODE_ID_LEN + MAX_PAYLOAD || !bucket.take(b.len()) {
                        let _ = sock.send(Message::Close(Some(CloseFrame { code: CLOSE_POLICY, reason: "".into() }))).await;
                        break;
                    }
                    let mut d = [0u8; NODE_ID_LEN];
                    d.copy_from_slice(&b[..NODE_ID_LEN]);
                    let dest = NodeId(d);
                    if let Some((mesh, _)) = &foreign {
                        hub.deliver_from_foreign(mesh, dest, me, &b[NODE_ID_LEN..]);
                        continue;
                    }
                    if !forward_logged && !hub.has_local(&dest) {
                        forward_logged = true;
                        info!(node = %me.short(), dest = %dest.short(), "relais WSS : trame transmise à un autre nœud du mesh (hors de ce pod)");
                    }
                    hub.deliver(dest, me, &b[NODE_ID_LEN..]);
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                    idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMEOUT);
                }
                _ => break, // fermeture, erreur ou texte inattendu
            },
        }
    }
    info!(node = %me.short(), "relais WSS : client déconnecté");
    unreg(&hub, sid);
}

async fn ws_route(State(hub): State<Arc<RelayHub>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let ip = client_ip(&h, peer);
    if !hub.ip_rl.check(&ip, now()) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if hub.pending.fetch_add(1, Ordering::Relaxed) >= MAX_PENDING {
        hub.pending.fetch_sub(1, Ordering::Relaxed);
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    // Le premier message d'un pair étranger porte un accord : la borne est celle du `ClientHello`, les trames suivantes sont
    // contrôlées une à une par la session.
    ws.max_message_size(MAX_HELLO_BYTES.max(NODE_ID_LEN + MAX_PAYLOAD + 64))
        .max_frame_size(MAX_HELLO_BYTES.max(NODE_ID_LEN + MAX_PAYLOAD + 64))
        .on_upgrade(move |s| session(hub, s, ip))
}

/// Fournit le hub WSS du moment (créé quand le mesh existe : un pod admis après le démarrage du relais en reçoit un tardivement).
pub type HubProvider = Arc<dyn Fn() -> Option<Arc<RelayHub>> + Send + Sync>;

async fn ws_route_dyn(State(p): State<HubProvider>, ci: ConnectInfo<SocketAddr>, h: HeaderMap, ws: WebSocketUpgrade) -> Response {
    match p() {
        Some(hub) => ws_route(State(hub), ci, h, ws).await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Route `/relay` dont le hub est résolu à chaque requête (404 tant que le mesh n'existe pas).
pub fn relay_ws_dyn_router(p: HubProvider) -> Router {
    Router::new().route("/relay", get(ws_route_dyn)).with_state(p)
}

/// Route publique `/relay` (à fusionner dans le routeur public du relais).
pub fn relay_ws_router(hub: Arc<RelayHub>) -> Router {
    Router::new().route("/relay", get(ws_route)).with_state(hub)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use mesh_core::SignedCert;
    use mesh_crypto::DeviceIdentity;
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::Message as Wm;

    struct Fx {
        authority: DeviceIdentity,
        mesh_id: MeshId,
    }

    impl Fx {
        fn new() -> Self {
            Self { authority: DeviceIdentity::generate().unwrap(), mesh_id: MeshId([7; 16]) }
        }
        fn member(&self, expires: Option<u64>) -> (DeviceIdentity, SignedCert, NodeId) {
            let id = DeviceIdentity::generate().unwrap();
            let node_id = NodeId::random().unwrap();
            let cert = MemberCert {
                version: 1,
                mesh_id: self.mesh_id,
                node_id,
                name: "n".into(),
                identity_key: id.public(),
                wg_key: Key32([1; 32]),
                mesh_ip: "10.73.0.9".parse().unwrap(),
                routes: vec![],
                roles: vec!["member".into()],
                serial: 1,
                issued_at: now(),
                expires_at: expires,
                owner: None,
                owner_sub: None,
            };
            let signed = mesh_crypto::sign_cert(&self.authority, &cert).unwrap();
            (id, signed, node_id)
        }
        fn hub(&self, revoked: Vec<NodeId>) -> Arc<RelayHub> {
            RelayHub::new(RelayWsConfig::new(self.authority.public(), self.mesh_id, Arc::new(move |n| revoked.contains(n))))
        }
    }

    #[test]
    fn chaque_rejet_et_aucune_session_creee() {
        let fx = Fx::new();
        let (id, cert, node) = fx.member(None);
        let hub = fx.hub(vec![]);
        let n = now();
        let good = build_hello(&id, &cert, &fx.mesh_id, n).unwrap();
        // taille
        assert_eq!(hub.authenticate(&vec![0u8; MAX_HELLO_BYTES + 1], n).unwrap_err(), Reject::TooLarge);
        // décodage
        assert_eq!(hub.authenticate(b"\xff\xff garbage", n).unwrap_err(), Reject::Malformed);
        // horodatage périmé et futur
        let old = build_hello(&id, &cert, &fx.mesh_id, n - 31).unwrap();
        assert_eq!(hub.authenticate(&old, n).unwrap_err(), Reject::Stale);
        let fut = build_hello(&id, &cert, &fx.mesh_id, n + 31).unwrap();
        assert_eq!(hub.authenticate(&fut, n).unwrap_err(), Reject::Stale);
        // certificat d'une autre autorité
        let other = Fx::new();
        let (oid, ocert, _) = other.member(None);
        let h = build_hello(&oid, &ocert, &other.mesh_id, n).unwrap();
        assert_eq!(hub.authenticate(&h, n).unwrap_err(), Reject::BadCert);
        // certificat expiré
        let (eid, ecert, _) = fx.member(Some(n - 1));
        let h = build_hello(&eid, &ecert, &fx.mesh_id, n).unwrap();
        assert_eq!(hub.authenticate(&h, n).unwrap_err(), Reject::BadCert);
        // révoqué
        let rhub = fx.hub(vec![node]);
        assert_eq!(rhub.authenticate(&good, n).unwrap_err(), Reject::Revoked);
        // défi signé par une autre clé que celle du certificat
        let thief = DeviceIdentity::generate().unwrap();
        let h = build_hello(&thief, &cert, &fx.mesh_id, n).unwrap();
        assert_eq!(hub.authenticate(&h, n).unwrap_err(), Reject::BadSignature);
        // aucun rejet n'a mémorisé de nonce ni créé de session
        assert!(hub.nonces.lock().unwrap().is_empty());
        assert_eq!(hub.session_count(), 0);
        // succès puis rejeu
        assert_eq!(hub.authenticate(&good, n).unwrap().cert.node_id, node);
        assert_eq!(hub.authenticate(&good, n).unwrap_err(), Reject::Replay);
    }

    #[test]
    fn rejet_mesure_sous_la_milliseconde_par_defaut() {
        let fx = Fx::new();
        let hub = fx.hub(vec![]);
        let junk = vec![0xAAu8; 3000];
        let t = Instant::now();
        for _ in 0..1000 {
            assert!(hub.authenticate(&junk, now()).is_err());
        }
        assert!(t.elapsed() < Duration::from_millis(100), "1000 rejets en {:?}", t.elapsed());
    }

    #[test]
    fn quotas_de_sessions_et_trames_opaques() {
        let fx = Fx::new();
        let hub = fx.hub(vec![]);
        let (a, b) = (NodeId([1; 16]), NodeId([2; 16]));
        let (_s1, _r1) = hub.register(a).unwrap();
        let (_s2, _r2) = hub.register(a).unwrap();
        assert!(hub.register(a).is_none(), "2 sessions max par nœud");
        let (_sb, mut rb) = hub.register(b).unwrap();
        assert!(hub.deliver(b, a, b"\x00opaque\xff"));
        let f = rb.try_recv().unwrap();
        assert_eq!(&f[..16], &a.0);
        assert_eq!(&f[16..], b"\x00opaque\xff", "charge inchangée");
        assert!(!hub.deliver(NodeId([9; 16]), a, b"x"), "destinataire inconnu, pas de crochet : perdue");
        for _ in 0..QUEUE_LEN {
            hub.deliver(b, a, b"x");
        }
        assert!(!hub.deliver(b, a, b"x"), "file bornée");
    }

    async fn serve(hub: Arc<RelayHub>) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(l, relay_ws_router(hub).into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ws_de_bout_en_bout_et_rejets_immediats() {
        let fx = Fx::new();
        let hub = fx.hub(vec![]);
        let addr = serve(hub.clone()).await;
        let url = format!("ws://{addr}/relay");
        let connect = |hello: Vec<u8>| {
            let url = url.clone();
            async move {
                let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
                ws.send(Wm::Binary(hello.into())).await.unwrap();
                ws
            }
        };
        let (ia, ca, na) = fx.member(None);
        let (ib, cb, nb) = fx.member(None);
        let mut wa = connect(build_hello(&ia, &ca, &fx.mesh_id, now()).unwrap()).await;
        let mut wb = connect(build_hello(&ib, &cb, &fx.mesh_id, now()).unwrap()).await;
        assert_eq!(wa.next().await.unwrap().unwrap(), Wm::Binary(b"OK"[..].into()));
        assert_eq!(wb.next().await.unwrap().unwrap(), Wm::Binary(b"OK"[..].into()));
        let mut frame = nb.0.to_vec();
        frame.extend_from_slice(b"paquet-wg");
        wa.send(Wm::Binary(frame.into())).await.unwrap();
        match wb.next().await.unwrap().unwrap() {
            Wm::Binary(b) => {
                assert_eq!(&b[..16], &na.0);
                assert_eq!(&b[16..], b"paquet-wg");
            }
            m => panic!("inattendu : {m:?}"),
        }
        assert_eq!(hub.session_count(), 2);

        // Client sans certificat valide : fermeture immédiate, aucune session créée. Borne à 1 s (bien
        // sous HELLO_TIMEOUT) : 100 ms échouait sous charge (tests en parallèle, machine chargée).
        let thief = DeviceIdentity::generate().unwrap();
        let bad = build_hello(&thief, &ca, &fx.mesh_id, now()).unwrap();
        let t = Instant::now();
        let mut w = connect(bad).await;
        let r = w.next().await;
        assert!(matches!(r, Some(Ok(Wm::Close(_))) | None | Some(Err(_))), "{r:?}");
        assert!(t.elapsed() < Duration::from_secs(1), "rejet en {:?}", t.elapsed());
        assert_eq!(hub.session_count(), 2, "aucune session créée");

        // Silence : fermé après ~2 s.
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let t = Instant::now();
        let r = ws.next().await;
        assert!(matches!(r, Some(Ok(Wm::Close(_))) | None | Some(Err(_))));
        assert!(t.elapsed() >= Duration::from_millis(1500) && t.elapsed() < Duration::from_secs(4));
        assert_eq!(hub.session_count(), 2);
        assert_eq!(hub.pending.load(Ordering::Relaxed), 0);
    }

    // ------------------------------------------------------------ pairs d'un autre mesh (Contrats v35 E)

    use mesh_core::federation::{Exports, FederationAgreement, FederationState, MeshRef, SignedAgreement};
    use mesh_core::{RevocationList, RevokedEntry};
    use mesh_crypto::federation::{sign_agreement, sign_agreement_revocation};
    use mesh_dataplane::fedlink::{self, FedView, Link};

    const RELAY_URL: &str = "wss://relais.local.example/relay";

    /// Mesh local `L` (héberge le relais) et mesh voisin `F` : deux autorités, un accord signé des deux côtés.
    struct Fed {
        l: Fx,
        f: DeviceIdentity,
        f_id: MeshId,
        ag: SignedAgreement,
    }

    fn roles(r: &[&str]) -> Exports {
        Exports { roles: r.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    impl Fed {
        fn new() -> Self {
            Self::with(Some(RELAY_URL), now() - 100, now() + 3600)
        }
        fn with(relay: Option<&str>, not_before: u64, not_after: u64) -> Self {
            let l = Fx::new();
            let f = DeviceIdentity::from_seed([9; 32]);
            let f_id = MeshId([8; 16]);
            let mref = |id: MeshId, name: &str, key: Key32, range: &str, relay_url: String| MeshRef {
                mesh_id: id,
                name: name.into(),
                authority_key: key,
                ipv4_range: range.parse().unwrap(),
                ula_prefix: mesh_core::ipv6::mesh_prefix(&id),
                seeds: vec![],
                relay_url,
            };
            let a = mref(l.mesh_id, "local", l.authority.public(), "10.73.0.0/16", relay.unwrap_or("").to_string());
            let b = mref(f_id, "voisin", f.public(), "10.74.0.0/16", String::new());
            let ag = FederationAgreement {
                serial: 1,
                a,
                b,
                // local exporte les nœuds « srv » ; le voisin exporte « member »
                exports_a: roles(&["srv"]),
                exports_b: roles(&["member"]),
                not_before,
                not_after,
                signed_by_a: None,
                signed_by_b: None,
            };
            let ag = SignedAgreement::from_parts(ag.clone(), Some(sign_agreement(&l.authority, &ag).unwrap()), Some(sign_agreement(&f, &ag).unwrap())).unwrap();
            Self { l, f, f_id, ag }
        }
        fn crl(&self, entries: &[NodeId]) -> RevocationList {
            RevocationList {
                mesh_id: self.f_id,
                version: 1,
                entries: entries.iter().map(|n| RevokedEntry { node_id: *n, reason: "t".into(), revoked_at: 1 }).collect(),
                issued_at: 1,
            }
        }
        /// Vue publiée par le moteur du mesh local : accords actifs (`links`), liste du voisin, nœuds locaux exportés.
        fn view(&self, state: &FederationState, crl: Option<RevocationList>, exported: &[NodeId]) -> Arc<FedView> {
            let links = fedlink::links(state, &self.l.mesh_id, &self.l.authority.public(), now());
            let mut v = FedView { own_mesh: Some(self.l.mesh_id), own_key: Some(self.l.authority.public()), links, ..Default::default() };
            if let Some(c) = crl {
                v.crls.push((self.f_id, c));
            }
            v.exported.push((self.f_id, exported.iter().copied().collect()));
            Arc::new(v)
        }
        fn state(&self) -> FederationState {
            FederationState { agreements: vec![self.ag.clone()], revocations: vec![], ..Default::default() }
        }
        /// Membre du mesh voisin : certificat signé par `signer` (par défaut l'autorité du voisin).
        fn peer(&self, roles: &[&str], signer: Option<&DeviceIdentity>) -> (DeviceIdentity, SignedCert, NodeId) {
            let id = DeviceIdentity::generate().unwrap();
            let node_id = NodeId::random().unwrap();
            let cert = MemberCert {
                version: 1,
                mesh_id: self.f_id,
                node_id,
                name: "pf".into(),
                identity_key: id.public(),
                wg_key: Key32([2; 32]),
                mesh_ip: "10.74.0.5".parse().unwrap(),
                routes: vec![],
                roles: roles.iter().map(|r| r.to_string()).collect(),
                serial: 1,
                issued_at: now(),
                expires_at: None,
                owner: None,
                owner_sub: None,
            };
            (id, mesh_crypto::sign_cert(signer.unwrap_or(&self.f), &cert).unwrap(), node_id)
        }
        fn hello(&self, id: &DeviceIdentity, cert: &SignedCert, ag: &SignedAgreement) -> Vec<u8> {
            mesh_proto::relay::build_hello_foreign(id, cert, &self.l.mesh_id, now(), ag).unwrap()
        }
    }

    fn hub_with(fed: &Fed, view: Option<Arc<FedView>>) -> Arc<RelayHub> {
        let hub = fed.l.hub(vec![]);
        if let Some(v) = view {
            hub.set_federation(v);
        }
        hub
    }

    #[test]
    fn pair_etranger_admis_avec_une_preuve_valide() {
        let fed = Fed::new();
        let hub = hub_with(&fed, Some(fed.view(&fed.state(), Some(fed.crl(&[])), &[])));
        let (id, cert, node) = fed.peer(&["member"], None);
        let adm = hub.authenticate(&fed.hello(&id, &cert, &fed.ag), now()).unwrap();
        assert_eq!((adm.cert.node_id, adm.foreign), (node, Some((fed.f_id, 1))));
        // un membre du mesh local passe toujours par le chemin ordinaire, sans accord
        let (mid, mcert, mnode) = fed.l.member(None);
        let ok = hub.authenticate(&build_hello(&mid, &mcert, &fed.l.mesh_id, now()).unwrap(), now()).unwrap();
        assert_eq!((ok.cert.node_id, ok.foreign), (mnode, None));
    }

    #[test]
    fn refus_sans_accord_revoque_expire_mauvaise_cle_ou_noeud_non_exporte() {
        let fed = Fed::new();
        let good_view = || fed.view(&fed.state(), Some(fed.crl(&[])), &[]);
        let (id, cert, node) = fed.peer(&["member"], None);
        let hello = fed.hello(&id, &cert, &fed.ag);
        let check = |hub: &RelayHub, h: &[u8], want: Reject| {
            assert_eq!(hub.authenticate(h, now()).unwrap_err(), want);
            assert!(hub.nonces.lock().unwrap().is_empty(), "un refus ne mémorise aucun nonce");
            assert_eq!(hub.session_count(), 0);
        };
        // pas de vue de fédération (relais sans moteur, ou sans accord) : refus
        check(&hub_with(&fed, None), &hello, Reject::NoAccord);
        // accord absent de la vue
        check(&hub_with(&fed, Some(fed.view(&FederationState::default(), Some(fed.crl(&[])), &[]))), &hello, Reject::NoAccord);
        // accord révoqué (par l'un ou l'autre côté) : le moteur ne le compte plus parmi les accords actifs
        for who in [&fed.f, &fed.l.authority] {
            let rev = sign_agreement_revocation(who, &fed.ag.agreement, now()).unwrap();
            let st = FederationState { agreements: vec![fed.ag.clone()], revocations: vec![rev], ..Default::default() };
            check(&hub_with(&fed, Some(fed.view(&st, Some(fed.crl(&[])), &[]))), &hello, Reject::NoAccord);
        }
        // accord expiré : absent de la vue ; et un accord expiré présenté contre une vue qui le croirait actif est refusé
        let old = Fed::with(Some(RELAY_URL), now() - 7200, now() - 3600);
        let (oid, ocert, _) = old.peer(&["member"], None);
        check(&hub_with(&old, Some(old.view(&old.state(), Some(old.crl(&[])), &[]))), &old.hello(&oid, &ocert, &old.ag), Reject::NoAccord);
        let mut stale = (*good_view()).clone();
        stale.links = vec![Link {
            peer: old.ag.agreement.b.clone(),
            serial: 1,
            not_after: old.ag.agreement.not_after,
            exports_in: roles(&["member"]),
            exports_out: roles(&["srv"]),
            own_relay_url: RELAY_URL.into(),
        }];
        stale.own_mesh = Some(old.l.mesh_id);
        stale.own_key = Some(old.l.authority.public());
        check(&hub_with(&old, Some(Arc::new(stale))), &old.hello(&oid, &ocert, &old.ag), Reject::BadAccord);
        // accord présenté falsifié (exports élargis, signatures inchangées)
        let mut forged = fed.ag.clone();
        forged.agreement.exports_b = roles(&["member", "admin"]);
        check(&hub_with(&fed, Some(good_view())), &fed.hello(&id, &cert, &forged), Reject::BadAccord);
        // accord d'un autre numéro que l'accord actif
        let mut other = fed.ag.clone();
        other.agreement.serial = 2;
        check(&hub_with(&fed, Some(good_view())), &fed.hello(&id, &cert, &other), Reject::BadAccord);
        // mauvaise clé : certificat signé par une autre autorité que celle de l'accord
        let third = DeviceIdentity::from_seed([5; 32]);
        let (tid, tcert, _) = fed.peer(&["member"], Some(&third));
        check(&hub_with(&fed, Some(good_view())), &fed.hello(&tid, &tcert, &fed.ag), Reject::BadCert);
        // certificat du MESH LOCAL (clé locale) présenté avec l'accord : la clé locale n'est jamais utilisée pour un étranger
        let (lid, lcert, _) = fed.l.member(None);
        check(&hub_with(&fed, Some(good_view())), &fed.hello(&lid, &lcert, &fed.ag), Reject::BadCert);
        // défi signé par une autre clé que celle du certificat
        let thief = DeviceIdentity::generate().unwrap();
        check(&hub_with(&fed, Some(good_view())), &fed.hello(&thief, &cert, &fed.ag), Reject::BadSignature);
        // nœud que l'accord n'exporte pas (rôle absent de la liste)
        let (xid, xcert, _) = fed.peer(&["other"], None);
        check(&hub_with(&fed, Some(good_view())), &fed.hello(&xid, &xcert, &fed.ag), Reject::NotExported);
        // liste de révocation du voisin inconnue : refus (on ne peut pas prouver que le nœud n'est pas révoqué)
        check(&hub_with(&fed, Some(fed.view(&fed.state(), None, &[]))), &hello, Reject::NoCrl);
        // nœud révoqué par son mesh
        check(&hub_with(&fed, Some(fed.view(&fed.state(), Some(fed.crl(&[node])), &[]))), &hello, Reject::Revoked);
        // l'accord n'offre pas de relais de notre côté
        let norelay = Fed::with(None, now() - 100, now() + 3600);
        let (nid, ncert, _) = norelay.peer(&["member"], None);
        check(&hub_with(&norelay, Some(norelay.view(&norelay.state(), Some(norelay.crl(&[])), &[]))), &norelay.hello(&nid, &ncert, &norelay.ag), Reject::NoAccord);
        // et la preuve valide passe bien, puis le rejeu est refusé
        let hub = hub_with(&fed, Some(good_view()));
        assert!(hub.authenticate(&hello, now()).is_ok());
        assert_eq!(hub.authenticate(&hello, now()).unwrap_err(), Reject::Replay);
    }

    #[test]
    fn destination_non_exportee_refusee_par_le_relais() {
        let fed = Fed::new();
        let (srv, other) = (NodeId([0x11; 16]), NodeId([0x22; 16]));
        let view = fed.view(&fed.state(), Some(fed.crl(&[])), &[srv]); // seul `srv` est exporté vers le voisin
        let hub = hub_with(&fed, Some(view));
        let (_s1, mut r_srv) = hub.register(srv).unwrap();
        let (_s2, mut r_other) = hub.register(other).unwrap();
        let fwd: Arc<Mutex<Vec<(NodeId, NodeId)>>> = Arc::default();
        let f2 = fwd.clone();
        hub.set_forward(Arc::new(move |d, s, _| {
            f2.lock().unwrap().push((d, s));
            true
        }));
        let peer = NodeId([0x33; 16]);
        // nœud exporté : atteint, la source imposée est celle du pair
        assert!(hub.deliver_from_foreign(&fed.f_id, srv, peer, b"paquet-wg"));
        let f = r_srv.try_recv().unwrap();
        assert_eq!((&f[..16], &f[16..]), (&peer.0[..], &b"paquet-wg"[..]));
        // nœud non exporté : refusé, rien n'arrive (ni au client ni au crochet)
        assert!(!hub.deliver_from_foreign(&fed.f_id, other, peer, b"x"));
        assert!(r_other.try_recv().is_err() && fwd.lock().unwrap().is_empty());
        // destinataire inconnu du relais et non exporté (autre nœud du mesh, hors accord) : refusé aussi
        assert!(!hub.deliver_from_foreign(&fed.f_id, NodeId([0x44; 16]), peer, b"x"));
        // un autre mesh que celui de l'accord n'atteint rien
        assert!(!hub.deliver_from_foreign(&MeshId([0x77; 16]), srv, peer, b"x"));
        assert!(r_srv.try_recv().is_err());
        // l'amorçage (Hello) est remis au moteur uniquement
        assert!(hub.deliver_from_foreign(&fed.f_id, RELAY_ANY, peer, b"hello"));
        assert_eq!(fwd.lock().unwrap().as_slice(), &[(RELAY_ANY, peer)]);
        // sens inverse : seul un nœud exporté peut écrire à un pair étranger accroché
        let (sid, mut r_peer) = hub.register_foreign(peer, fed.f_id).unwrap();
        assert!(hub.deliver_local(peer, srv, b"retour"));
        assert!(!hub.deliver_local(peer, other, b"interdit"));
        let f = r_peer.try_recv().unwrap();
        assert_eq!(&f[..16], &srv.0);
        assert!(r_peer.try_recv().is_err());
        // une identité étrangère ne masque jamais un nœud local
        assert!(hub.register_foreign(srv, fed.f_id).is_none());
        hub.unregister_foreign(&peer, sid);
        // accord révoqué : la vue ne dessert plus personne, immédiatement
        hub.set_federation(fed.view(&FederationState::default(), Some(fed.crl(&[])), &[]));
        assert!(!hub.deliver_from_foreign(&fed.f_id, srv, peer, b"x"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pair_etranger_par_websocket_puis_coupure_a_la_revocation() {
        let fed = Fed::new();
        let (srv, other) = (NodeId([0x11; 16]), NodeId([0x22; 16]));
        let hub = hub_with(&fed, Some(fed.view(&fed.state(), Some(fed.crl(&[])), &[srv])));
        let addr = serve(hub.clone()).await;
        let url = format!("ws://{addr}/relay");
        let (_s1, mut r_srv) = hub.register(srv).unwrap();
        let (_s2, mut r_other) = hub.register(other).unwrap();
        let (id, cert, node) = fed.peer(&["member"], None);
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws.send(Wm::Binary(fed.hello(&id, &cert, &fed.ag).into())).await.unwrap();
        assert_eq!(ws.next().await.unwrap().unwrap(), Wm::Binary(b"OK"[..].into()), "preuve valide : accueil");
        // vers un nœud exporté : remis ; vers un nœud non exporté : abandonné par le relais
        let frame = |d: NodeId| [d.0.as_slice(), b"paquet-wg"].concat();
        ws.send(Wm::Binary(frame(other).into())).await.unwrap();
        ws.send(Wm::Binary(frame(srv).into())).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), r_srv.recv()).await.unwrap().unwrap();
        assert_eq!((&got[..16], &got[16..]), (&node.0[..], &b"paquet-wg"[..]));
        assert!(r_other.try_recv().is_err(), "le nœud non exporté ne reçoit rien");
        // retour : un nœud exporté écrit au pair étranger
        assert!(hub.deliver_local(node, srv, b"retour"));
        match ws.next().await.unwrap().unwrap() {
            Wm::Binary(b) => assert_eq!((&b[..16], &b[16..]), (&srv.0[..], &b"retour"[..])),
            m => panic!("inattendu : {m:?}"),
        }
        // un client sans preuve valide (accord révoqué dans la vue) est refusé dès l'accueil
        let rev = sign_agreement_revocation(&fed.f, &fed.ag.agreement, now()).unwrap();
        let st = FederationState { agreements: vec![fed.ag.clone()], revocations: vec![rev], ..Default::default() };
        hub.set_federation(fed.view(&st, Some(fed.crl(&[])), &[srv]));
        // la session ouverte est coupée dans la seconde qui suit
        let end = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                match ws.next().await {
                    Some(Ok(Wm::Close(_))) | None | Some(Err(_)) => return,
                    Some(Ok(_)) => {}
                }
            }
        })
        .await;
        assert!(end.is_ok(), "session étrangère non coupée après la révocation");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(hub.session_count(), 2, "seules les deux sessions locales restent");
        let (id2, cert2, _) = fed.peer(&["member"], None);
        let (mut ws2, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws2.send(Wm::Binary(fed.hello(&id2, &cert2, &fed.ag).into())).await.unwrap();
        let r = ws2.next().await;
        assert!(matches!(r, Some(Ok(Wm::Close(_))) | None | Some(Err(_))), "{r:?}");
    }
}
