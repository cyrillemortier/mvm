//! Hub « Blind Discover » Zero-Knowledge, portail compatible `/d/{mesh_id}/...`,
//! relais WebSocket éphémère isolé par `mesh_id` et répondeur STUN UDP (`MVM-STUN-V1`).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use mesh_core::discover::{
    DISCOVER_REGISTER_SIG_CTX, DiscoverCompleteReq, DiscoverPendingEnrollment, DiscoverRegisterReq,
    DiscoverRegisterResp, EphemeralRelayPodSpec,
};
use mesh_core::{
    ADMISSION_PREFIX, AdmissionBundle, JOIN_REQUEST_PREFIX, JoinRequest, Key32, MemberCert, MeshId,
    NodeId, decode_token, encode_token, now_secs, random_bytes,
};
use mesh_proto::relay::{
    FRESHNESS_SECS, HELLO_TIMEOUT, IDLE_TIMEOUT, MAX_HELLO_BYTES, MAX_PAYLOAD, NODE_ID_LEN,
    RELAY_CTX, challenge_bytes, decode_hello,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::{SimpleRl, TowerState, json_err, json_ok, pages};

/// Nombre maximal de salons éphémères actifs simultanément en RAM.
pub const MAX_DISCOVER_ROOMS: usize = 1024;
/// Durée de vie maximale d'un salon créé via `POST /api/v1/discover/register` (15 minutes).
pub const MAX_DISCOVER_TTL_SECS: u64 = 900;
/// Fenêtre maximale de fraîcheur des signatures Discover (secondes).
pub const DISCOVER_SIGNATURE_WINDOW_SECS: u64 = 300;
/// Délai maximal d'attente de la décision du fondateur lors d'un `enroll`.
pub const ENROLL_WAIT_TIMEOUT: Duration = Duration::from_secs(20);
/// Taille maximale du corps JSON pour `/d/{mesh_id}/api/enroll`.
pub const ENROLL_MAX_BODY: usize = 16 * 1024;
/// Nombre maximal de sessions WebSocket simultanées par salon.
pub const MAX_ROOM_RELAY_SESSIONS: usize = 16;
/// Nombre maximal de sessions WebSocket simultanées pour un même nœud dans un salon.
pub const MAX_SESSIONS_PER_NODE: usize = 2;
/// Capacité maximale de la file d'attente d'enrôlements par salon.
const MAX_PENDING_PER_ROOM: usize = 64;
/// Nombre maximal de codes d'invitation mémorisés par salon.
const MAX_INVITE_CODES_PER_ROOM: usize = 32;
/// Nombre maximal de nonces anti-rejeu mémorisés par salon.
const MAX_ROOM_NONCES: usize = 2048;
/// Nombre maximal de handshakes WS en attente par salon.
const MAX_ROOM_PENDING_WS: usize = 32;
/// Taille de la file sortante par session WS.
const WS_QUEUE_LEN: usize = 64;
/// Code de fermeture WebSocket RFC 6455 (Policy Violation).
const CLOSE_POLICY: u16 = 1008;
/// Débit par défaut d'une session relais éphémère (4 Mio/s).
const DEFAULT_RELAY_BYTES_PER_SEC: f64 = 4.0 * 1024.0 * 1024.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayReject {
    Expired,
    TooLarge,
    Malformed,
    Stale,
    BadCert,
    BadSignature,
    Replay,
    CacheFull,
}

struct TokenBucket {
    tokens: f64,
    cap: f64,
    rate: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate: f64) -> Self {
        Self { tokens: rate, cap: rate, rate, last: Instant::now() }
    }

    fn take(&mut self, n: usize) -> bool {
        let now = Instant::now();
        self.tokens =
            (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate).min(self.cap);
        self.last = now;
        if self.tokens < n as f64 {
            return false;
        }
        self.tokens -= n as f64;
        true
    }
}

type RelaySessions = HashMap<NodeId, Vec<(u64, mpsc::Sender<Vec<u8>>)>>;

/// Relais WebSocket éphémère strictement isolé à un seul `mesh_id`.
pub struct RoomRelay {
    mesh_id: MeshId,
    authority_key: Key32,
    expires_at: AtomicU64,
    bytes_per_sec: f64,
    nonces: Mutex<HashMap<[u8; 16], u64>>,
    sessions: Mutex<RelaySessions>,
    next_id: AtomicUsize,
    pending_ws: AtomicUsize,
}

impl RoomRelay {
    fn new(mesh_id: MeshId, authority_key: Key32, expires_at: u64, bytes_per_sec: f64) -> Arc<Self> {
        Arc::new(Self {
            mesh_id,
            authority_key,
            expires_at: AtomicU64::new(expires_at),
            bytes_per_sec,
            nonces: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicUsize::new(1),
            pending_ws: AtomicUsize::new(0),
        })
    }

    fn expires_at(&self) -> u64 {
        self.expires_at.load(Ordering::Relaxed)
    }

    fn set_expires_at(&self, ts: u64) {
        self.expires_at.store(ts, Ordering::Relaxed);
    }

    fn authenticate(&self, raw: &[u8], now: u64) -> Result<MemberCert, RelayReject> {
        if now > self.expires_at() {
            return Err(RelayReject::Expired);
        }
        if raw.len() > MAX_HELLO_BYTES {
            return Err(RelayReject::TooLarge);
        }
        let hello = decode_hello(raw).map_err(|_| RelayReject::Malformed)?;
        if hello.nonce.0.len() != 16 {
            return Err(RelayReject::Malformed);
        }
        if hello.ts.abs_diff(now) > FRESHNESS_SECS {
            return Err(RelayReject::Stale);
        }
        if hello.agreement.is_some() {
            return Err(RelayReject::BadCert);
        }
        let cert = mesh_crypto::verify_cert(&self.authority_key, &self.mesh_id, &hello.cert, now)
            .map_err(|_| RelayReject::BadCert)?;
        mesh_crypto::verify(
            &cert.identity_key,
            RELAY_CTX,
            &challenge_bytes(&self.mesh_id, hello.ts, &hello.nonce.0),
            &hello.sig,
        )
        .map_err(|_| RelayReject::BadSignature)?;

        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&hello.nonce.0);
        let mut guard = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_ROOM_NONCES {
            guard.retain(|_, ts| ts.abs_diff(now) <= 2 * FRESHNESS_SECS);
            if guard.len() >= MAX_ROOM_NONCES {
                return Err(RelayReject::CacheFull);
            }
        }
        if guard.insert(nonce, hello.ts).is_some() {
            return Err(RelayReject::Replay);
        }
        Ok(cert)
    }

    fn register(&self, node: NodeId) -> Option<(u64, mpsc::Receiver<Vec<u8>>)> {
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let total: usize = s.values().map(Vec::len).sum();
        if total >= MAX_ROOM_RELAY_SESSIONS {
            return None;
        }
        let list = s.entry(node).or_default();
        if list.len() >= MAX_SESSIONS_PER_NODE {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) as u64;
        let (tx, rx) = mpsc::channel(WS_QUEUE_LEN);
        list.push((id, tx));
        Some((id, rx))
    }

    fn unregister(&self, node: &NodeId, sid: u64) {
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = s.get_mut(node) {
            list.retain(|(id, _)| *id != sid);
            if list.is_empty() {
                s.remove(node);
            }
        }
    }

    fn deliver(&self, dest: NodeId, src: NodeId, payload: &[u8]) -> bool {
        let tx = {
            let s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            s.get(&dest).and_then(|list| list.first().map(|(_, tx)| tx.clone()))
        };
        let Some(tx) = tx else {
            return false;
        };
        let mut frame = Vec::with_capacity(NODE_ID_LEN + payload.len());
        frame.extend_from_slice(&src.0);
        frame.extend_from_slice(payload);
        tx.try_send(frame).is_ok()
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).values().map(Vec::len).sum()
    }
}

struct DiscoverRoom {
    mesh_name: String,
    authority_key: Key32,
    invite_codes: Vec<String>,
    expires_at: u64,
    pending_queue: VecDeque<DiscoverPendingEnrollment>,
    awaiting_completion: HashMap<String, oneshot::Sender<Result<AdmissionBundle, String>>>,
    relay: Arc<RoomRelay>,
}

/// Hub en mémoire vive pour le service souverain « Blind Discover » et le mode Pod K8s éphémère.
pub struct DiscoverHub {
    public_base_url: String,
    ephemeral_only_mesh_id: Option<MeshId>,
    bytes_per_sec: f64,
    rooms: Mutex<HashMap<MeshId, DiscoverRoom>>,
    enroll_ip_rl: SimpleRl,
    relay_ip_rl: SimpleRl,
}

impl DiscoverHub {
    pub fn new(public_base_url: impl Into<String>) -> Arc<Self> {
        let base = public_base_url.into().trim().trim_end_matches('/').to_string();
        Arc::new(Self {
            public_base_url: base,
            ephemeral_only_mesh_id: None,
            bytes_per_sec: DEFAULT_RELAY_BYTES_PER_SEC,
            rooms: Mutex::new(HashMap::new()),
            enroll_ip_rl: SimpleRl::new(30, 60),
            relay_ip_rl: SimpleRl::new(30, 10),
        })
    }

    /// Crée un hub dédié à un seul `mesh_id` (mode Pod K8s éphémère isolé par réseau).
    pub fn new_ephemeral(
        public_base_url: impl Into<String>,
        mesh_id: MeshId,
        authority_key: Key32,
        ttl_secs: u64,
        max_kbps: Option<u32>,
    ) -> Arc<Self> {
        let base = public_base_url.into().trim().trim_end_matches('/').to_string();
        let bps = max_kbps
            .map(|k| (k.max(64) as f64) * 1000.0 / 8.0)
            .unwrap_or(DEFAULT_RELAY_BYTES_PER_SEC);
        let ttl = ttl_secs.clamp(1, 3600);
        let expires_at = now_secs().saturating_add(ttl);
        let hex_id = mesh_id.to_string();
        let short = &hex_id[..12.min(hex_id.len())];
        let relay = RoomRelay::new(mesh_id, authority_key, expires_at, bps);
        let mut rooms = HashMap::new();
        rooms.insert(
            mesh_id,
            DiscoverRoom {
                mesh_name: format!("mesh-{short}"),
                authority_key,
                invite_codes: Vec::new(),
                expires_at,
                pending_queue: VecDeque::new(),
                awaiting_completion: HashMap::new(),
                relay,
            },
        );
        Arc::new(Self {
            public_base_url: base,
            ephemeral_only_mesh_id: Some(mesh_id),
            bytes_per_sec: bps,
            rooms: Mutex::new(rooms),
            enroll_ip_rl: SimpleRl::new(30, 60),
            relay_ip_rl: SimpleRl::new(30, 10),
        })
    }

    pub fn ephemeral_only_mesh_id(&self) -> Option<MeshId> {
        self.ephemeral_only_mesh_id
    }

    pub fn public_base_url(&self) -> &str {
        &self.public_base_url
    }

    pub fn active_room_count(&self) -> usize {
        let now = now_secs();
        let mut g = self.rooms.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired(&mut g, now);
        g.len()
    }

    fn wss_base(&self) -> String {
        if let Some(rest) = self.public_base_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.public_base_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            self.public_base_url.clone()
        }
    }
}

fn purge_expired(rooms: &mut HashMap<MeshId, DiscoverRoom>, now: u64) {
    rooms.retain(|_, room| now <= room.expires_at);
}

fn parse_mesh_id(raw: &str) -> Option<MeshId> {
    let s = raw.trim();
    let bytes = hex::decode(s).ok()?;
    let arr: [u8; 16] = bytes.try_into().ok()?;
    Some(MeshId(arr))
}

fn valid_code_token(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        Some(s.to_string())
    } else {
        None
    }
}

fn is_trusted_proxy(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn client_ip(h: &HeaderMap, peer: SocketAddr) -> String {
    if !is_trusted_proxy(peer.ip()) {
        return peer.ip().to_string();
    }
    let from = |name: &str| {
        h.get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
    };
    from("cf-connecting-ip")
        .or_else(|| from("x-forwarded-for"))
        .unwrap_or(peer.ip())
        .to_string()
}

// ---------------------------------------------------------------------------
// API Fondateur : register / pending / complete / pod-manifest
// ---------------------------------------------------------------------------

pub async fn register(State(st): State<Arc<TowerState>>, body: Bytes) -> Response {
    let Ok(req) = serde_json::from_slice::<DiscoverRegisterReq>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "payload DiscoverRegisterReq invalide");
    };
    if let Some(only) = st.discover.ephemeral_only_mesh_id
        && req.mesh_id != only
    {
        return json_err(StatusCode::FORBIDDEN, "Pod éphémère isolé à un autre mesh_id");
    }
    let Some(invite_code) = valid_code_token(&req.invite_code) else {
        return json_err(StatusCode::BAD_REQUEST, "code d'invitation invalide");
    };
    let mesh_name = req.mesh_name.trim().chars().take(128).collect::<String>();
    if mesh_name.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "nom du réseau requis");
    }

    let now = now_secs();
    if req.timestamp.abs_diff(now) > DISCOVER_SIGNATURE_WINDOW_SECS {
        return json_err(StatusCode::UNAUTHORIZED, "horodatage expiré");
    }
    let payload = DiscoverRegisterReq::signing_payload(
        &req.mesh_id,
        &req.authority_key,
        &req.invite_code,
        req.timestamp,
        req.ttl_secs,
    );
    if mesh_crypto::verify(&req.authority_key, DISCOVER_REGISTER_SIG_CTX, &payload, &req.signature)
        .is_err()
    {
        return json_err(StatusCode::UNAUTHORIZED, "signature Ed25519 invalide");
    }

    let ttl = req.ttl_secs.clamp(1, MAX_DISCOVER_TTL_SECS);
    let expires_at = now.saturating_add(ttl);
    let bps = st.discover.bytes_per_sec;

    {
        let mut rooms = st.discover.rooms.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired(&mut rooms, now);
        if let Some(room) = rooms.get_mut(&req.mesh_id) {
            if room.authority_key != req.authority_key {
                return json_err(StatusCode::FORBIDDEN, "clé d'autorité non concordante");
            }
            room.mesh_name = mesh_name;
            room.expires_at = expires_at;
            room.relay.set_expires_at(expires_at);
            if !room.invite_codes.iter().any(|c| c.eq_ignore_ascii_case(&invite_code)) {
                if room.invite_codes.len() >= MAX_INVITE_CODES_PER_ROOM {
                    room.invite_codes.remove(0);
                }
                room.invite_codes.push(invite_code.clone());
            }
        } else {
            if rooms.len() >= MAX_DISCOVER_ROOMS {
                return json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "capacité maximale de salons atteinte",
                );
            }
            let relay = RoomRelay::new(req.mesh_id, req.authority_key, expires_at, bps);
            rooms.insert(
                req.mesh_id,
                DiscoverRoom {
                    mesh_name,
                    authority_key: req.authority_key,
                    invite_codes: vec![invite_code.clone()],
                    expires_at,
                    pending_queue: VecDeque::new(),
                    awaiting_completion: HashMap::new(),
                    relay,
                },
            );
        }
    }

    let mesh_id_hex = req.mesh_id.to_string();
    let ak_fp = mesh_core::authority_fingerprint(&req.authority_key);
    let base = st.discover.public_base_url();
    let wss_base = st.discover.wss_base();
    let resp = DiscoverRegisterResp {
        mesh_discover_base: format!("{base}/d/{mesh_id_hex}"),
        join_url: format!("{base}/d/{mesh_id_hex}/j/{invite_code}#ak={ak_fp}"),
        ephemeral_relay_wss: format!("{wss_base}/d/{mesh_id_hex}/relay"),
        expires_at,
    };
    json_ok(json!(resp))
}

pub async fn pending(State(st): State<Arc<TowerState>>, Path(mesh_id_raw): Path<String>) -> Response {
    let Some(mesh_id) = parse_mesh_id(&mesh_id_raw) else {
        return json_err(StatusCode::BAD_REQUEST, "mesh_id invalide");
    };
    let now = now_secs();
    let drained: Vec<DiscoverPendingEnrollment> = {
        let mut rooms = st.discover.rooms.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired(&mut rooms, now);
        let Some(room) = rooms.get_mut(&mesh_id) else {
            return json_err(StatusCode::NOT_FOUND, "salon inconnu ou expiré");
        };
        room.pending_queue.drain(..).collect()
    };
    json_ok(json!(drained))
}

pub async fn complete(
    State(st): State<Arc<TowerState>>,
    Path(mesh_id_raw): Path<String>,
    body: Bytes,
) -> Response {
    let Some(mesh_id) = parse_mesh_id(&mesh_id_raw) else {
        return json_err(StatusCode::BAD_REQUEST, "mesh_id invalide");
    };
    let Ok(req) = serde_json::from_slice::<DiscoverCompleteReq>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "payload DiscoverCompleteReq invalide");
    };
    let now = now_secs();
    if req.timestamp.abs_diff(now) > DISCOVER_SIGNATURE_WINDOW_SECS {
        return json_err(StatusCode::UNAUTHORIZED, "horodatage expiré");
    }

    let sender = {
        let mut rooms = st.discover.rooms.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired(&mut rooms, now);
        let Some(room) = rooms.get_mut(&mesh_id) else {
            return json_err(StatusCode::NOT_FOUND, "salon inconnu ou expiré");
        };
        let payload = DiscoverCompleteReq::signing_payload(&mesh_id, &req.request_id, req.timestamp);
        if mesh_crypto::verify(
            &room.authority_key,
            DISCOVER_REGISTER_SIG_CTX,
            &payload,
            &req.signature,
        )
        .is_err()
        {
            return json_err(StatusCode::UNAUTHORIZED, "signature Ed25519 invalide");
        }
        room.awaiting_completion.remove(&req.request_id)
    };

    let Some(tx) = sender else {
        return json_err(StatusCode::NOT_FOUND, "requête introuvable ou expirée");
    };
    let _ = tx.send(req.outcome);
    json_ok(json!({ "ok": true }))
}

pub async fn pod_manifest(
    State(st): State<Arc<TowerState>>,
    Path(mesh_id_raw): Path<String>,
) -> Response {
    let Some(mesh_id) = parse_mesh_id(&mesh_id_raw) else {
        return json_err(StatusCode::BAD_REQUEST, "mesh_id invalide");
    };
    let now = now_secs();
    let authority_key = {
        let mut rooms = st.discover.rooms.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired(&mut rooms, now);
        let Some(room) = rooms.get(&mesh_id) else {
            return json_err(StatusCode::NOT_FOUND, "salon inconnu ou expiré");
        };
        room.authority_key
    };
    let spec = EphemeralRelayPodSpec::new(
        mesh_id,
        authority_key,
        "mvm-discover-cloud",
        "discover.mortier.live",
    );
    let yaml = spec.render_k8s_yaml();
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/yaml; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        yaml,
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Portail compatible standard sous /d/{mesh_id}/...
// ---------------------------------------------------------------------------

pub async fn portal_info(
    State(st): State<Arc<TowerState>>,
    Path(mesh_id_raw): Path<String>,
) -> Response {
    let Some(mesh_id) = parse_mesh_id(&mesh_id_raw) else {
        return json_err(StatusCode::BAD_REQUEST, "mesh_id invalide");
    };
    let now = now_secs();
    let (mesh_name, authority_key) = {
        let mut rooms = st.discover.rooms.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired(&mut rooms, now);
        let Some(room) = rooms.get(&mesh_id) else {
            return json_err(StatusCode::NOT_FOUND, "salon inconnu ou expiré");
        };
        (room.mesh_name.clone(), room.authority_key)
    };
    let mesh_id_hex = mesh_id.to_string();
    let fp = mesh_core::authority_fingerprint(&authority_key);
    let public_url = format!("{}/d/{mesh_id_hex}", st.discover.public_base_url());
    json_ok(json!({
        "name": mesh_name,
        "mesh_id": mesh_id_hex,
        "mesh_uuid": mesh_id.uuid(),
        "authority_fingerprint": fp,
        "public_url": public_url,
        "private_url": Value::Null,
    }))
}

pub async fn portal_landing(
    State(st): State<Arc<TowerState>>,
    Path((mesh_id_raw, code_raw)): Path<(String, String)>,
) -> Response {
    let Some(mesh_id) = parse_mesh_id(&mesh_id_raw) else {
        return (StatusCode::BAD_REQUEST, "mesh_id invalide\n").into_response();
    };
    let Some(code) = valid_code_token(&code_raw) else {
        return (StatusCode::BAD_REQUEST, "code invalide\n").into_response();
    };
    let now = now_secs();
    let (mesh_name, ak_fp) = {
        let mut rooms = st.discover.rooms.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired(&mut rooms, now);
        let Some(room) = rooms.get(&mesh_id) else {
            return (StatusCode::NOT_FOUND, "Salon Discover introuvable ou expiré\n").into_response();
        };
        (room.mesh_name.clone(), mesh_core::authority_fingerprint(&room.authority_key))
    };
    let mesh_id_hex = mesh_id.to_string();
    let full_url = format!(
        "{}/d/{mesh_id_hex}/j/{code}#ak={ak_fp}",
        st.discover.public_base_url()
    );
    let body = pages::discover_join_page(&mesh_name, &mesh_id_hex, &code, &ak_fp, &full_url);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

#[derive(Deserialize)]
struct EnrollReq {
    code: String,
    join_request: String,
    #[serde(default)]
    id_token: Option<String>,
}

pub async fn portal_enroll(
    State(st): State<Arc<TowerState>>,
    Path(mesh_id_raw): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let ip = client_ip(&headers, peer);
    let now = now_secs();
    if !st.discover.enroll_ip_rl.check(&ip, now) {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "demande refusée");
    }
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > ENROLL_MAX_BODY) {
        return json_err(StatusCode::FORBIDDEN, "demande refusée");
    }
    let Ok(raw) = axum::body::to_bytes(body, ENROLL_MAX_BODY).await else {
        return json_err(StatusCode::FORBIDDEN, "demande refusée");
    };
    let Ok(req) = serde_json::from_slice::<EnrollReq>(&raw) else {
        return json_err(StatusCode::FORBIDDEN, "demande refusée");
    };
    let _ = &req.id_token;
    let Some(code) = valid_code_token(&req.code) else {
        return json_err(StatusCode::FORBIDDEN, "demande refusée");
    };
    let Some(mesh_id) = parse_mesh_id(&mesh_id_raw) else {
        return json_err(StatusCode::BAD_REQUEST, "mesh_id invalide");
    };
    let Ok(join_request) = decode_token::<JoinRequest>(JOIN_REQUEST_PREFIX, &req.join_request)
    else {
        return json_err(StatusCode::FORBIDDEN, "demande refusée");
    };
    let Ok(rnd) = random_bytes::<16>() else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "erreur interne");
    };
    let request_id = hex::encode(rnd);
    let (tx, rx) = oneshot::channel();

    {
        let mut rooms = st.discover.rooms.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired(&mut rooms, now);
        let Some(room) = rooms.get_mut(&mesh_id) else {
            return json_err(StatusCode::NOT_FOUND, "salon inconnu ou expiré");
        };
        if !room.invite_codes.iter().any(|c| c.eq_ignore_ascii_case(&code)) {
            return json_err(StatusCode::FORBIDDEN, "demande refusée");
        }
        if room.pending_queue.len() >= MAX_PENDING_PER_ROOM
            || room.awaiting_completion.len() >= MAX_PENDING_PER_ROOM
        {
            return json_err(StatusCode::TOO_MANY_REQUESTS, "file d'attente saturée");
        }
        room.pending_queue.push_back(DiscoverPendingEnrollment {
            request_id: request_id.clone(),
            invite_code: code,
            join_request,
            observed_peer_ip: Some(ip),
        });
        room.awaiting_completion.insert(request_id.clone(), tx);
    }

    match tokio::time::timeout(ENROLL_WAIT_TIMEOUT, rx).await {
        Ok(Ok(Ok(bundle))) => {
            match encode_token(ADMISSION_PREFIX, &bundle) {
                Ok(tok) => json_ok(json!({ "bundle": tok })),
                Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "encodage du bundle impossible"),
            }
        }
        Ok(Ok(Err(reason))) => json_err(StatusCode::FORBIDDEN, &reason),
        Ok(Err(_)) | Err(_) => {
            let mut rooms = st.discover.rooms.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(room) = rooms.get_mut(&mesh_id) {
                room.awaiting_completion.remove(&request_id);
                room.pending_queue.retain(|p| p.request_id != request_id);
            }
            json_err(StatusCode::GATEWAY_TIMEOUT, "délai d'attente du fondateur expiré")
        }
    }
}

// ---------------------------------------------------------------------------
// Relais WebSocket Éphémère isolé par mesh_id
// ---------------------------------------------------------------------------

async fn reject_ws(mut sock: WebSocket) {
    let _ = sock
        .send(Message::Close(Some(CloseFrame { code: CLOSE_POLICY, reason: "".into() })))
        .await;
}

async fn relay_session(relay: Arc<RoomRelay>, mut sock: WebSocket, ip: String) {
    let first = tokio::time::timeout(HELLO_TIMEOUT, sock.recv()).await;
    relay.pending_ws.fetch_sub(1, Ordering::Relaxed);
    let raw = match first {
        Ok(Some(Ok(Message::Binary(b)))) => b,
        _ => {
            debug!(%ip, mesh = %relay.mesh_id.uuid(), "relais discover : pas de défi valide à temps");
            return reject_ws(sock).await;
        }
    };
    let cert = match relay.authenticate(&raw, now_secs()) {
        Ok(c) => c,
        Err(reason) => {
            debug!(%ip, ?reason, mesh = %relay.mesh_id.uuid(), "relais discover : authentification rejetée");
            return reject_ws(sock).await;
        }
    };
    let me = cert.node_id;
    let Some((sid, mut rx)) = relay.register(me) else {
        debug!(%ip, mesh = %relay.mesh_id.uuid(), "relais discover : quota de sessions atteint (max 16)");
        return reject_ws(sock).await;
    };
    if sock.send(Message::Binary(b"OK"[..].into())).await.is_err() {
        relay.unregister(&me, sid);
        return;
    }
    info!(node = %me.short(), mesh = %relay.mesh_id.uuid(), %ip, "relais discover WSS : pair connecté");

    let mut bucket = TokenBucket::new(relay.bytes_per_sec);
    let mut expiry_check = tokio::time::interval(Duration::from_secs(1));
    let idle = tokio::time::sleep(IDLE_TIMEOUT);
    tokio::pin!(idle);

    loop {
        tokio::select! {
            _ = &mut idle => break,
            _ = expiry_check.tick() => {
                if now_secs() > relay.expires_at() {
                    let _ = sock.send(Message::Close(Some(CloseFrame { code: CLOSE_POLICY, reason: "salon expiré".into() }))).await;
                    break;
                }
            }
            out = rx.recv() => match out {
                Some(frame) => {
                    if sock.send(Message::Binary(frame.into())).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            inc = sock.recv() => match inc {
                Some(Ok(Message::Binary(b))) => {
                    if now_secs() > relay.expires_at() {
                        let _ = sock.send(Message::Close(Some(CloseFrame { code: CLOSE_POLICY, reason: "salon expiré".into() }))).await;
                        break;
                    }
                    idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMEOUT);
                    if b.len() <= NODE_ID_LEN
                        || b.len() > NODE_ID_LEN + MAX_PAYLOAD
                        || !bucket.take(b.len())
                    {
                        let _ = sock.send(Message::Close(Some(CloseFrame { code: CLOSE_POLICY, reason: "".into() }))).await;
                        break;
                    }
                    let mut dest_bytes = [0u8; NODE_ID_LEN];
                    dest_bytes.copy_from_slice(&b[..NODE_ID_LEN]);
                    let dest = NodeId(dest_bytes);
                    relay.deliver(dest, me, &b[NODE_ID_LEN..]);
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                    idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMEOUT);
                }
                _ => break,
            }
        }
    }

    info!(node = %me.short(), mesh = %relay.mesh_id.uuid(), "relais discover WSS : pair déconnecté");
    relay.unregister(&me, sid);
}

fn upgrade_relay(
    st: &TowerState,
    mesh_id: MeshId,
    peer: SocketAddr,
    headers: &HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let ip = client_ip(headers, peer);
    let now = now_secs();
    if !st.discover.relay_ip_rl.check(&ip, now) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let relay = {
        let mut rooms = st.discover.rooms.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired(&mut rooms, now);
        let Some(room) = rooms.get(&mesh_id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        room.relay.clone()
    };
    if relay.pending_ws.fetch_add(1, Ordering::Relaxed) >= MAX_ROOM_PENDING_WS {
        relay.pending_ws.fetch_sub(1, Ordering::Relaxed);
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let max_frame = MAX_HELLO_BYTES.max(NODE_ID_LEN + MAX_PAYLOAD + 64);
    ws.max_message_size(max_frame)
        .max_frame_size(max_frame)
        .on_upgrade(move |sock| relay_session(relay, sock, ip))
}

pub async fn relay_ws_mesh(
    State(st): State<Arc<TowerState>>,
    Path(mesh_id_raw): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(mesh_id) = parse_mesh_id(&mesh_id_raw) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    upgrade_relay(&st, mesh_id, peer, &headers, ws)
}

pub async fn relay_ws_ephemeral_root(
    State(st): State<Arc<TowerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(only_mesh_id) = st.discover.ephemeral_only_mesh_id() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    upgrade_relay(&st, only_mesh_id, peer, &headers, ws)
}

// ---------------------------------------------------------------------------
// Répondeur UDP STUN léger (`MVM-STUN-V1`) pour Pod K8s éphémère
// ---------------------------------------------------------------------------

pub async fn run_stun_responder(sock: UdpSocket) {
    let mut buf = [0u8; 256];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, peer)) => {
                let pkt = &buf[..n];
                if pkt == b"MVM-STUN-V1" || pkt == b"MVM-STUN-V1\n" {
                    let reply = format!("OBSERVED {peer}\n");
                    let _ = sock.send_to(reply.as_bytes(), peer).await;
                }
            }
            Err(e) => {
                warn!(error = %e, "erreur réception STUN UDP");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules_cache::{DEFAULT_CACHE_MEM_BYTES, ModulesCache};
    use crate::public_router;
    use crate::store::TowerStore;
    use mesh_core::{ByteBuf, MeshParams, Sig64, SignedCert};
    use mesh_crypto::{DeviceIdentity, sign_cert};
    use mesh_proto::relay::build_hello;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct TestWs {
        stream: TcpStream,
        buf: Vec<u8>,
    }

    impl TestWs {
        async fn connect(addr: SocketAddr, path: &str) -> Result<Self, String> {
            let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let header_end = loop {
                let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("EOF handshake".into());
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let hdr = String::from_utf8_lossy(&buf[..header_end]);
            if !hdr.starts_with("HTTP/1.1 101") {
                return Err(hdr.lines().next().unwrap_or("bad status").to_string());
            }
            buf.drain(..header_end);
            Ok(Self { stream, buf })
        }

        async fn read_exact_buf(&mut self, n: usize) -> std::io::Result<Vec<u8>> {
            while self.buf.len() < n {
                let mut tmp = [0u8; 2048];
                let r = self.stream.read(&mut tmp).await?;
                if r == 0 {
                    return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"));
                }
                self.buf.extend_from_slice(&tmp[..r]);
            }
            Ok(self.buf.drain(..n).collect())
        }

        async fn send_binary(&mut self, data: &[u8]) -> std::io::Result<()> {
            let mut frame = Vec::with_capacity(data.len() + 14);
            frame.push(0x82);
            let len = data.len();
            if len < 126 {
                frame.push(0x80 | (len as u8));
            } else if len <= 65535 {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                frame.push(0x80 | 127);
                frame.extend_from_slice(&(len as u64).to_be_bytes());
            }
            let mask = [0x37u8, 0xfa, 0x21, 0x3d];
            frame.extend_from_slice(&mask);
            for (i, b) in data.iter().enumerate() {
                frame.push(b ^ mask[i % 4]);
            }
            self.stream.write_all(&frame).await
        }

        async fn recv_frame(&mut self) -> Option<(u8, Vec<u8>)> {
            let h = self.read_exact_buf(2).await.ok()?;
            let opcode = h[0] & 0x0f;
            let masked = (h[1] & 0x80) != 0;
            let len7 = h[1] & 0x7f;
            let len = match len7 {
                126 => {
                    let b = self.read_exact_buf(2).await.ok()?;
                    u16::from_be_bytes([b[0], b[1]]) as usize
                }
                127 => {
                    let b = self.read_exact_buf(8).await.ok()?;
                    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) as usize
                }
                n => n as usize,
            };
            let mask = if masked {
                let m = self.read_exact_buf(4).await.ok()?;
                Some([m[0], m[1], m[2], m[3]])
            } else {
                None
            };
            let mut payload = self.read_exact_buf(len).await.ok()?;
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }
            Some((opcode, payload))
        }
    }

    fn make_cert(
        authority: &DeviceIdentity,
        mesh_id: MeshId,
        peer: &DeviceIdentity,
        node_id: NodeId,
        ip: &str,
    ) -> SignedCert {
        let cert = MemberCert {
            version: 1,
            mesh_id,
            node_id,
            name: "peer".into(),
            identity_key: peer.public(),
            wg_key: Key32([7; 32]),
            mesh_ip: ip.parse().unwrap(),
            routes: vec![],
            roles: vec!["member".into()],
            serial: 1,
            issued_at: now_secs(),
            expires_at: None,
            owner: Some("cyrille".into()),
            owner_sub: None,
        };
        sign_cert(authority, &cert).unwrap()
    }

    async fn spawn_tower(discover: Arc<DiscoverHub>) -> SocketAddr {
        let store = Arc::new(TowerStore::ephemeral().unwrap());
        let cache = Arc::new(ModulesCache::ephemeral(DEFAULT_CACHE_MEM_BYTES));
        let state = TowerState::with_discover(store, cache, discover, None, None, None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = public_router(state).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn e2e_discover_register_enroll_et_relais_ws_isole() {
        let authority = DeviceIdentity::generate().unwrap();
        let mesh_id = MeshId([0x42; 16]);
        let mesh_hex = mesh_id.to_string();
        let invite_code = "INV-HOMELAB-01";

        let discover = DiscoverHub::new("https://vpn.mortier.live");
        let addr = spawn_tower(discover).await;

        let ts = now_secs();
        let reg_payload = DiscoverRegisterReq::signing_payload(
            &mesh_id,
            &authority.public(),
            invite_code,
            ts,
            1800, // sera plafonné à 900 s
        );
        let reg_req = DiscoverRegisterReq {
            mesh_id,
            mesh_name: "Homelab Blind".into(),
            authority_key: authority.public(),
            invite_code: invite_code.into(),
            timestamp: ts,
            ttl_secs: 1800,
            signature: authority.sign(DISCOVER_REGISTER_SIG_CTX, &reg_payload),
        };

        // 1. POST /api/v1/discover/register
        let reg_url = format!("http://{addr}/api/v1/discover/register");
        let reg_body = serde_json::to_string(&reg_req).unwrap();
        let reg_resp: DiscoverRegisterResp = tokio::task::spawn_blocking(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder().build().into();
            let mut r = ag
                .post(&reg_url)
                .header("Content-Type", "application/json")
                .send(reg_body.as_bytes())
                .unwrap();
            assert_eq!(r.status().as_u16(), 200);
            serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap()
        })
        .await
        .unwrap();

        let ak_fp = mesh_core::authority_fingerprint(&authority.public());
        assert_eq!(reg_resp.mesh_discover_base, format!("https://vpn.mortier.live/d/{mesh_hex}"));
        assert_eq!(
            reg_resp.join_url,
            format!("https://vpn.mortier.live/d/{mesh_hex}/j/{invite_code}#ak={ak_fp}")
        );
        assert_eq!(
            reg_resp.ephemeral_relay_wss,
            format!("wss://vpn.mortier.live/d/{mesh_hex}/relay")
        );
        assert!(reg_resp.expires_at <= ts + MAX_DISCOVER_TTL_SECS + 1);

        // 2. GET /d/{mesh_id}/api/info & GET /d/{mesh_id}/j/{code} & pod-manifest
        let mesh_hex_c = mesh_hex.clone();
        let ak_fp_c = ak_fp.clone();
        tokio::task::spawn_blocking(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder().build().into();
            let mut r_info = ag.get(&format!("http://{addr}/d/{mesh_hex_c}/api/info")).call().unwrap();
            assert_eq!(r_info.status().as_u16(), 200);
            let info: Value = serde_json::from_str(&r_info.body_mut().read_to_string().unwrap()).unwrap();
            assert_eq!(info["name"], "Homelab Blind");
            assert_eq!(info["mesh_id"], mesh_hex_c);
            assert_eq!(info["authority_fingerprint"], ak_fp_c);
            assert_eq!(info["public_url"], format!("https://vpn.mortier.live/d/{mesh_hex_c}"));

            let mut r_html = ag
                .get(&format!("http://{addr}/d/{mesh_hex_c}/j/{invite_code}"))
                .call()
                .unwrap();
            assert_eq!(r_html.status().as_u16(), 200);
            let html = r_html.body_mut().read_to_string().unwrap();
            assert!(html.contains("Rejoindre le réseau MVM via Discover Souverain"));
            assert!(html.contains("rustmesh://join?"));
            assert!(html.contains(&ak_fp_c));

            let mut r_yaml = ag
                .get(&format!("http://{addr}/api/v1/discover/pod-manifest/{mesh_hex_c}"))
                .call()
                .unwrap();
            assert_eq!(r_yaml.status().as_u16(), 200);
            assert!(r_yaml.headers().get("content-type").unwrap().to_str().unwrap().contains("text/yaml"));
            let yaml = r_yaml.body_mut().read_to_string().unwrap();
            assert!(yaml.contains("namespace: mvm-discover-cloud"));
            assert!(yaml.contains("egress: []"));
        })
        .await
        .unwrap();

        // 3. Cycle complet /d/{mesh_id}/api/enroll <-> pending + complete en parallèle
        let peer_a = DeviceIdentity::generate().unwrap();
        let node_a = NodeId([0xaa; 16]);
        let join_req = JoinRequest {
            body: ByteBuf(b"join-request-cbor-opaque".to_vec()),
            signature: Sig64([0x55; 64]),
        };
        let join_tok = encode_token(JOIN_REQUEST_PREFIX, &join_req).unwrap();

        let cert_a = make_cert(&authority, mesh_id, &peer_a, node_a, "10.77.0.2");
        let auth_cert = make_cert(&authority, mesh_id, &authority, NodeId([1; 16]), "10.77.0.1");
        let bundle = AdmissionBundle {
            version: 1,
            mesh: MeshParams {
                version: 1,
                mesh_id,
                name: "Homelab Blind".into(),
                epoch: 1,
                address_space: "10.77.0.0/16".parse().unwrap(),
                authority_key: authority.public(),
                created_at: ts,
            },
            cert: cert_a.clone(),
            seeds: vec![],
            authority_cert: Some(auth_cert),
        };

        let mesh_hex_enroll = mesh_hex.clone();
        let enroll_task = tokio::task::spawn_blocking(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder().build().into();
            let mut r = ag
                .post(&format!("http://{addr}/d/{mesh_hex_enroll}/api/enroll"))
                .header("Content-Type", "application/json")
                .send(
                    json!({ "code": invite_code.to_lowercase(), "join_request": join_tok })
                        .to_string()
                        .as_bytes(),
                )
                .unwrap();
            assert_eq!(r.status().as_u16(), 200);
            let v: Value = serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap();
            v["bundle"].as_str().unwrap().to_string()
        });

        // Fondateur poll pending/{mesh_id} jusqu'à voir la demande
        let pending_list: Vec<DiscoverPendingEnrollment> = loop {
            let mh = mesh_hex.clone();
            let list: Vec<DiscoverPendingEnrollment> = tokio::task::spawn_blocking(move || {
                let ag: ureq::Agent = ureq::Agent::config_builder().build().into();
                let mut r = ag.get(&format!("http://{addr}/api/v1/discover/pending/{mh}")).call().unwrap();
                assert_eq!(r.status().as_u16(), 200);
                serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap()
            })
            .await
            .unwrap();
            if !list.is_empty() {
                break list;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert_eq!(pending_list.len(), 1);
        assert_eq!(pending_list[0].join_request.body.0, b"join-request-cbor-opaque");
        assert!(pending_list[0].observed_peer_ip.is_some());

        // Un 2e appel pending/{mesh_id} ne doit pas renvoyer la demande déjà récupérée
        let mh2 = mesh_hex.clone();
        let second_poll: Vec<DiscoverPendingEnrollment> = tokio::task::spawn_blocking(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder().build().into();
            let mut r = ag.get(&format!("http://{addr}/api/v1/discover/pending/{mh2}")).call().unwrap();
            serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap()
        })
        .await
        .unwrap();
        assert!(second_poll.is_empty());

        // Fondateur signe DiscoverCompleteReq
        let comp_ts = now_secs();
        let comp_payload =
            DiscoverCompleteReq::signing_payload(&mesh_id, &pending_list[0].request_id, comp_ts);
        let comp_req = DiscoverCompleteReq {
            request_id: pending_list[0].request_id.clone(),
            timestamp: comp_ts,
            outcome: Ok(bundle),
            signature: authority.sign(DISCOVER_REGISTER_SIG_CTX, &comp_payload),
        };
        let comp_body = serde_json::to_string(&comp_req).unwrap();
        let mh3 = mesh_hex.clone();
        tokio::task::spawn_blocking(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder().build().into();
            let r = ag
                .post(&format!("http://{addr}/api/v1/discover/complete/{mh3}"))
                .header("Content-Type", "application/json")
                .send(comp_body.as_bytes())
                .unwrap();
            assert_eq!(r.status().as_u16(), 200);
        })
        .await
        .unwrap();

        let bundle_tok = enroll_task.await.unwrap();
        let decoded: AdmissionBundle = decode_token(ADMISSION_PREFIX, &bundle_tok).unwrap();
        assert_eq!(decoded.mesh.mesh_id, mesh_id);
        assert_eq!(decoded.cert.decode_unverified().unwrap().node_id, node_a);

        // 4. Relais WebSocket /d/{mesh_id}/relay : 2 pairs du même mesh échangent une trame
        let peer_b = DeviceIdentity::generate().unwrap();
        let node_b = NodeId([0xbb; 16]);
        let cert_b = make_cert(&authority, mesh_id, &peer_b, node_b, "10.77.0.3");
        let relay_path = format!("/d/{mesh_hex}/relay");

        let mut ws_a = TestWs::connect(addr, &relay_path).await.unwrap();
        let mut ws_b = TestWs::connect(addr, &relay_path).await.unwrap();
        ws_a.send_binary(&build_hello(&peer_a, &cert_a, &mesh_id, now_secs()).unwrap())
            .await
            .unwrap();
        ws_b.send_binary(&build_hello(&peer_b, &cert_b, &mesh_id, now_secs()).unwrap())
            .await
            .unwrap();
        assert_eq!(ws_a.recv_frame().await.unwrap(), (2, b"OK".to_vec()));
        assert_eq!(ws_b.recv_frame().await.unwrap(), (2, b"OK".to_vec()));

        let mut frame = node_b.0.to_vec();
        frame.extend_from_slice(b"wg-handshake-opaque");
        ws_a.send_binary(&frame).await.unwrap();

        let (op, recv_b) = ws_b.recv_frame().await.unwrap();
        assert_eq!(op, 2);
        assert_eq!(&recv_b[..16], &node_a.0);
        assert_eq!(&recv_b[16..], b"wg-handshake-opaque");

        // 5. Un certificat d'un AUTRE mesh_id est refusé immédiatement (close 1008 / fermeture)
        let other_auth = DeviceIdentity::generate().unwrap();
        let other_mesh = MeshId([0x99; 16]);
        let other_peer = DeviceIdentity::generate().unwrap();
        let other_cert = make_cert(&other_auth, other_mesh, &other_peer, NodeId([0xcc; 16]), "10.88.0.2");
        let mut ws_bad = TestWs::connect(addr, &relay_path).await.unwrap();
        ws_bad
            .send_binary(&build_hello(&other_peer, &other_cert, &other_mesh, now_secs()).unwrap())
            .await
            .unwrap();
        let bad_res = tokio::time::timeout(Duration::from_secs(2), ws_bad.recv_frame())
            .await
            .unwrap();
        assert!(matches!(bad_res, None | Some((8, _))));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn mode_pod_ephemere_relay_racine_quota_16_expiration_et_stun() {
        let authority = DeviceIdentity::generate().unwrap();
        let mesh_id = MeshId([0x77; 16]);
        let discover = DiscoverHub::new_ephemeral(
            "https://discover.mortier.live",
            mesh_id,
            authority.public(),
            2, // TTL très court (2 s) pour vérifier la coupure auto à expiration
            Some(4096),
        );
        let addr = spawn_tower(discover.clone()).await;

        // Enregistrement d'un autre mesh_id refusé en mode Pod isolé
        let other = DeviceIdentity::generate().unwrap();
        let other_id = MeshId([0x88; 16]);
        let ts = now_secs();
        let p = DiscoverRegisterReq::signing_payload(&other_id, &other.public(), "CODE", ts, 60);
        let req = DiscoverRegisterReq {
            mesh_id: other_id,
            mesh_name: "Autre".into(),
            authority_key: other.public(),
            invite_code: "CODE".into(),
            timestamp: ts,
            ttl_secs: 60,
            signature: other.sign(DISCOVER_REGISTER_SIG_CTX, &p),
        };
        let body = serde_json::to_string(&req).unwrap();
        tokio::task::spawn_blocking(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
            let r = ag
                .post(&format!("http://{addr}/api/v1/discover/register"))
                .header("Content-Type", "application/json")
                .send(body.as_bytes())
                .unwrap();
            assert_eq!(r.status().as_u16(), 403);
        })
        .await
        .unwrap();

        // /relay fonctionne à la racine en mode Pod éphémère, plafonné à 16 sessions, puis coupé après TTL
        let mut conns = Vec::new();
        for i in 0..16u8 {
            let peer = DeviceIdentity::generate().unwrap();
            let nid = NodeId([i + 1; 16]);
            let cert = make_cert(&authority, mesh_id, &peer, nid, "10.77.1.10");
            let mut ws = TestWs::connect(addr, "/relay").await.unwrap();
            ws.send_binary(&build_hello(&peer, &cert, &mesh_id, now_secs()).unwrap())
                .await
                .unwrap();
            assert_eq!(ws.recv_frame().await.unwrap(), (2, b"OK".to_vec()));
            conns.push(ws);
        }

        // La 17e session est refusée
        let peer17 = DeviceIdentity::generate().unwrap();
        let cert17 = make_cert(&authority, mesh_id, &peer17, NodeId([99; 16]), "10.77.1.99");
        let mut ws17 = TestWs::connect(addr, "/relay").await.unwrap();
        ws17.send_binary(&build_hello(&peer17, &cert17, &mesh_id, now_secs()).unwrap())
            .await
            .unwrap();
        let r17 = tokio::time::timeout(Duration::from_secs(2), ws17.recv_frame())
            .await
            .unwrap();
        assert!(matches!(r17, None | Some((8, _))));

        // À expiration du salon (now > expires_at), les sessions ouvertes sont coupées automatiquement
        let closed = tokio::time::timeout(Duration::from_secs(5), conns[0].recv_frame())
            .await
            .unwrap();
        assert!(matches!(closed, None | Some((8, _))));

        // Répondeur UDP STUN léger MVM-STUN-V1
        let stun_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_addr = stun_sock.local_addr().unwrap();
        let task = tokio::spawn(run_stun_responder(stun_sock));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        client.send_to(b"MVM-STUN-V1", stun_addr).await.unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let reply = String::from_utf8_lossy(&buf[..n]);
        assert_eq!(reply, format!("OBSERVED {client_addr}\n"));
        task.abort();
    }
}
