//! Tour de Contrôle `mesh-tower` : serveur public (activation, heartbeat anonyme, push SSE temps réel,
//! page billing, webhook HMAC-SHA256) + serveur admin privé (dashboard KPIs & gestion des contrats).

pub mod discover_hub;
pub mod modules_cache;
pub mod pages;
pub mod store;

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use mesh_core::discover::DEFAULT_DISCOVER_BASE_URL;
use mesh_core::{ModuleId, now_secs, to_cbor};
use mesh_crypto::license::{LicenseLease, LicensePlan, LicenseStatus, THROTTLED_KBPS};
use mesh_crypto::seal_artifact_pq;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::discover_hub::DiscoverHub;
use crate::modules_cache::{
    DEFAULT_CACHE_MEM_BYTES, ModulesCache, etag_matches, parse_http_range,
};
use crate::store::{Contract, TowerStore};

/// Événement diffusé en temps réel sur les flux SSE des autorités abonnées.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TowerEvent {
    pub network_code: String,
    /// `lease_updated` | `license_throttled` | `license_revoked` | `notice`
    pub kind: String,
    pub lease: LicenseLease,
    pub lease_token: String,
}

struct SimpleRl {
    max: usize,
    window: u64,
    hits: Mutex<HashMap<String, VecDeque<u64>>>,
}

impl SimpleRl {
    fn new(max: usize, window: u64) -> Self {
        Self { max, window, hits: Mutex::new(HashMap::new()) }
    }

    fn check(&self, key: &str, now: u64) -> bool {
        let mut m = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= 10_000 {
            m.retain(|_, q| q.back().is_some_and(|t| now.saturating_sub(*t) < self.window));
            if m.len() >= 10_000 && !m.contains_key(key) {
                return false;
            }
        }
        let q = m.entry(key.to_string()).or_default();
        while q.front().is_some_and(|t| now.saturating_sub(*t) >= self.window) {
            q.pop_front();
        }
        if q.len() >= self.max {
            return false;
        }
        q.push_back(now);
        true
    }
}

pub struct TowerState {
    pub store: Arc<TowerStore>,
    pub modules_cache: Arc<ModulesCache>,
    pub discover: Arc<DiscoverHub>,
    pub events: broadcast::Sender<TowerEvent>,
    activate_rl: SimpleRl,
    pub webhook_secret: Option<String>,
    pub ntfy_url: Option<String>,
    pub stripe_checkout_url: Option<String>,
}

impl TowerState {
    pub fn new(
        store: Arc<TowerStore>,
        webhook_secret: Option<String>,
        ntfy_url: Option<String>,
        stripe_checkout_url: Option<String>,
    ) -> Arc<Self> {
        let cache_dir = store.data_dir().join("modules-cache");
        let modules_cache = Arc::new(
            ModulesCache::open(cache_dir, DEFAULT_CACHE_MEM_BYTES)
                .expect("initialisation du cache d'artefacts modules"),
        );
        Self::with_modules_cache(
            store,
            modules_cache,
            webhook_secret,
            ntfy_url,
            stripe_checkout_url,
        )
    }

    pub fn with_modules_cache(
        store: Arc<TowerStore>,
        modules_cache: Arc<ModulesCache>,
        webhook_secret: Option<String>,
        ntfy_url: Option<String>,
        stripe_checkout_url: Option<String>,
    ) -> Arc<Self> {
        Self::with_discover(
            store,
            modules_cache,
            DiscoverHub::new(DEFAULT_DISCOVER_BASE_URL),
            webhook_secret,
            ntfy_url,
            stripe_checkout_url,
        )
    }

    pub fn with_discover(
        store: Arc<TowerStore>,
        modules_cache: Arc<ModulesCache>,
        discover: Arc<DiscoverHub>,
        webhook_secret: Option<String>,
        ntfy_url: Option<String>,
        stripe_checkout_url: Option<String>,
    ) -> Arc<Self> {
        let (tx, _) = broadcast::channel(256);
        Arc::new(Self {
            store,
            modules_cache,
            discover,
            events: tx,
            activate_rl: SimpleRl::new(20, 3600),
            webhook_secret,
            ntfy_url,
            stripe_checkout_url,
        })
    }

    pub fn broadcast_lease(&self, c: &Contract, kind: &str) {
        let now = now_secs();
        if let Ok(lease) = self.store.sign_lease(c, now)
            && let Ok(lease_token) = lease.encode_token()
        {
            let _ = self.events.send(TowerEvent {
                network_code: c.network_code.clone(),
                kind: kind.to_string(),
                lease,
                lease_token,
            });
        }
    }

    fn notify_ntfy(&self, title: &str, body: &str) {
        let Some(url) = self.ntfy_url.clone().filter(|u| u.starts_with("https://") || u.starts_with("http://")) else {
            return;
        };
        let (title, body) = (title.to_string(), body.to_string());
        std::thread::spawn(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .build()
                .into();
            let _ = ag.post(&url).header("Title", &title).send(body.as_bytes());
        });
    }
}

/// RFC 2104 HMAC-SHA256 en Rust pur (zéro dépendance externe).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k[..32].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn security_headers(req: axum::extract::Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"),
    );
    resp
}

fn json_ok(v: Value) -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], v.to_string()).into_response()
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], json!({ "error": msg }).to_string()).into_response()
}

// ---------------------------------------------------------------------------
// Routes publiques (TOWER_PUBLIC_ADDR :8080)
// ---------------------------------------------------------------------------

async fn health() -> &'static str {
    "ok\n"
}

async fn pubkey(State(st): State<Arc<TowerState>>) -> Response {
    json_ok(json!({ "pubkey_hex": st.store.pubkey_hex() }))
}

#[derive(Deserialize)]
struct ActivateReq {
    #[serde(default)]
    network_code: Option<String>,
    #[serde(default)]
    plan: Option<String>,
}

async fn activate(
    State(st): State<Arc<TowerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    axum::Json(req): axum::Json<ActivateReq>,
) -> Response {
    if !st.activate_rl.check(&peer.ip().to_string(), now_secs()) {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "trop d'activations");
    }
    let now = now_secs();
    let contract = if let Some(code) = req.network_code.filter(|s| !s.trim().is_empty()) {
        match st.store.get(&code).await {
            Some(c) => c,
            None => return json_err(StatusCode::NOT_FOUND, "code réseau inconnu"),
        }
    } else if req.plan.as_deref().unwrap_or("free").eq_ignore_ascii_case("free") {
        match st.store.create_contract("Auto-Free".into(), LicensePlan::Free, Some(10), Some(0)).await {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        }
    } else {
        return json_err(StatusCode::BAD_REQUEST, "plan payant : code réseau requis");
    };
    let Ok(cert) = st.store.sign_cert(&contract, now) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "échec signature certificat");
    };
    let Ok(lease) = st.store.sign_lease(&contract, now) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "échec signature bail");
    };
    let cert_token = cert.encode_token().unwrap_or_default();
    let lease_token = lease.encode_token().unwrap_or_default();
    json_ok(json!({
        "network_code": contract.network_code,
        "plan": contract.plan,
        "max_devices": contract.max_devices,
        "cert": cert,
        "cert_token": cert_token,
        "lease": lease,
        "lease_token": lease_token,
    }))
}

#[derive(Deserialize)]
struct HeartbeatReq {
    network_code: String,
    active_devices: u32,
    #[serde(default)]
    version: String,
    #[serde(default)]
    ts: Option<u64>,
}

async fn heartbeat(
    State(st): State<Arc<TowerState>>,
    axum::Json(req): axum::Json<HeartbeatReq>,
) -> Response {
    let _ = req.ts;
    let now = now_secs();
    let contract = match st.store.record_heartbeat(&req.network_code, req.active_devices, &req.version, now).await {
        Ok(c) => c,
        Err(_) => return json_err(StatusCode::NOT_FOUND, "code réseau inconnu"),
    };
    let Ok(lease) = st.store.sign_lease(&contract, now) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "échec signature bail");
    };
    let lease_token = lease.encode_token().unwrap_or_default();
    json_ok(json!({
        "lease": lease,
        "lease_token": lease_token,
    }))
}

#[derive(Deserialize)]
struct SseQuery {
    network_code: String,
}

async fn sse_events(
    State(st): State<Arc<TowerState>>,
    Query(q): Query<SseQuery>,
) -> Response {
    let code = q.network_code.trim().to_ascii_uppercase();
    if st.store.get(&code).await.is_none() {
        return json_err(StatusCode::NOT_FOUND, "code réseau inconnu");
    }
    let rx = st.events.subscribe();
    let stream = futures_util::stream::unfold((code, rx), |(code, mut rx)| async move {
        loop {
            match rx.recv().await {
                Ok(ev) if ev.network_code == code => {
                    let payload = serde_json::to_string(&ev).unwrap_or_default();
                    let sse_ev = Event::default().event(ev.kind).data(payload);
                    return Some((Ok::<Event, Infallible>(sse_ev), (code, rx)));
                }
                Ok(_) => continue,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(25)).text("keep-alive"))
        .into_response()
}

async fn billing_html(State(st): State<Arc<TowerState>>, Path(code): Path<String>) -> Response {
    let Some(c) = st.store.get(&code).await else {
        return (StatusCode::NOT_FOUND, "Contrat introuvable\n").into_response();
    };
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-store")],
        pages::billing_page(&c, st.stripe_checkout_url.as_deref()),
    )
        .into_response()
}

#[derive(Deserialize)]
struct WebhookPayload {
    network_code: String,
    #[serde(default)]
    days: Option<u64>,
    #[serde(default)]
    plan: Option<LicensePlan>,
    #[serde(default)]
    max_devices: Option<u32>,
}

async fn billing_webhook(
    State(st): State<Arc<TowerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = st.webhook_secret.as_deref().filter(|s| !s.is_empty()) else {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "webhook non configuré");
    };
    let sig_hdr = headers
        .get("x-tower-signature")
        .or_else(|| headers.get("x-signature-256"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig_hex = sig_hdr.strip_prefix("sha256=").unwrap_or(sig_hdr).trim();
    let expected = hex::encode(hmac_sha256(secret.as_bytes(), &body));
    if !ct_eq(sig_hex.to_ascii_lowercase().as_bytes(), expected.as_bytes()) {
        warn!("webhook billing : signature HMAC-SHA256 invalide");
        return json_err(StatusCode::UNAUTHORIZED, "signature invalide");
    }
    let Ok(payload) = serde_json::from_slice::<WebhookPayload>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "payload JSON invalide");
    };
    let days = payload.days.unwrap_or(30).max(1);
    match st.store.renew(&payload.network_code, days, payload.plan, payload.max_devices).await {
        Ok(c) => {
            info!(code = %c.network_code, plan = %c.plan.as_str(), days, "webhook : contrat renouvelé, push SSE");
            st.broadcast_lease(&c, "lease_updated");
            st.notify_ntfy(
                "rust-mesh : contrat renouvelé",
                &format!("{} ({}) +{days}j, quota {}", c.network_code, c.plan.as_str(), c.max_devices),
            );
            json_ok(json!({ "ok": true, "contract": c }))
        }
        Err(e) => json_err(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct CatalogQuery {
    #[serde(default)]
    target: Option<String>,
}

async fn modules_catalog(
    State(st): State<Arc<TowerState>>,
    Query(q): Query<CatalogQuery>,
) -> Response {
    let manifests = st.modules_cache.list_catalog(q.target.as_deref());
    json_ok(json!({ "manifests": manifests }))
}

#[derive(Deserialize)]
struct DownloadQuery {
    #[serde(default)]
    pq_ek: Option<String>,
}

async fn modules_download(
    State(st): State<Arc<TowerState>>,
    Path((module, version, target)): Path<(String, String, String)>,
    Query(q): Query<DownloadQuery>,
    headers: HeaderMap,
) -> Response {
    let cached = match st.modules_cache.get_artifact(&module, &version, &target) {
        Ok(Some(v)) => v,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "artefact module introuvable"),
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let manifest = cached.manifest;
    let bytes = cached.bytes;
    let etag = format!("\"{}\"", manifest.sha256_hex());

    // Mode Post-Quantique ML-KEM-768 à la volée si `?pq_ek=<base64url>` est fourni.
    if let Some(ek_b64) = q.pq_ek.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let ek_bytes = URL_SAFE_NO_PAD
            .decode(ek_b64)
            .or_else(|_| URL_SAFE.decode(ek_b64));
        let Ok(ek_bytes) = ek_bytes else {
            return json_err(StatusCode::BAD_REQUEST, "pq_ek : encodage base64url invalide");
        };
        let envelope = match seal_artifact_pq(&ek_bytes, &manifest, &bytes) {
            Ok(env) => env,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &format!("échec encapsulation PQ : {e}")),
        };
        let cbor = match to_cbor(&envelope) {
            Ok(b) => b,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        };
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, HeaderValue::from_static("application/cbor")),
                (header::CACHE_CONTROL, HeaderValue::from_static("private, no-store")),
                (header::ETAG, HeaderValue::from_str(&etag).unwrap_or_else(|_| HeaderValue::from_static("\"\""))),
                (header::HeaderName::from_static("x-mesh-pq-envelope"), HeaderValue::from_static("ml-kem-768")),
            ],
            cbor,
        )
            .into_response();
    }

    let imm_cc = HeaderValue::from_static("public, max-age=31536000, immutable");
    let etag_hdr = HeaderValue::from_str(&etag).unwrap_or_else(|_| HeaderValue::from_static("\"\""));

    if let Some(inm) = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok())
        && etag_matches(inm, &etag)
    {
        return (
            StatusCode::NOT_MODIFIED,
            [(header::ETAG, etag_hdr), (header::CACHE_CONTROL, imm_cc)],
        )
            .into_response();
    }

    let total = bytes.len();
    if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        let Some((start, end)) = parse_http_range(range_hdr, total) else {
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [
                    (
                        header::CONTENT_RANGE,
                        HeaderValue::from_str(&format!("bytes */{total}"))
                            .unwrap_or_else(|_| HeaderValue::from_static("bytes */0")),
                    ),
                    (header::ETAG, etag_hdr),
                    (header::CACHE_CONTROL, imm_cc),
                ],
            )
                .into_response();
        };
        let slice = bytes[start..=end].to_vec();
        let content_range = format!("bytes {start}-{end}/{total}");
        return (
            StatusCode::PARTIAL_CONTENT,
            [
                (header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream")),
                (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
                (
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&content_range).unwrap_or_else(|_| HeaderValue::from_static("bytes 0-0/0")),
                ),
                (header::ETAG, etag_hdr),
                (header::CACHE_CONTROL, imm_cc),
            ],
            slice,
        )
            .into_response();
    }

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream")),
            (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
            (header::ETAG, etag_hdr),
            (header::CACHE_CONTROL, imm_cc),
        ],
        (*bytes).clone(),
    )
        .into_response()
}

pub fn public_router(state: Arc<TowerState>) -> Router {
    Router::new()
        .route("/sante", get(health))
        .route("/api/v1/license/pubkey", get(pubkey))
        .route("/api/v1/license/activate", post(activate))
        .route("/api/v1/license/heartbeat", post(heartbeat))
        .route("/api/v1/license/events", get(sse_events))
        .route("/api/v1/modules/catalog", get(modules_catalog))
        .route("/api/v1/modules/download/{module}/{version}/{target}", get(modules_download))
        .route("/billing/{network_code}", get(billing_html))
        .route("/api/v1/billing/webhook", post(billing_webhook))
        .route("/api/v1/discover/register", post(discover_hub::register))
        .route("/api/v1/discover/pending/{mesh_id}", get(discover_hub::pending))
        .route("/api/v1/discover/complete/{mesh_id}", post(discover_hub::complete))
        .route("/api/v1/discover/pod-manifest/{mesh_id}", get(discover_hub::pod_manifest))
        .route("/d/{mesh_id}/api/info", get(discover_hub::portal_info))
        .route("/d/{mesh_id}/j/{code}", get(discover_hub::portal_landing))
        .route("/d/{mesh_id}/api/enroll", post(discover_hub::portal_enroll))
        .route("/d/{mesh_id}/relay", get(discover_hub::relay_ws_mesh))
        .route("/relay", get(discover_hub::relay_ws_ephemeral_root))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Routes admin privées (TOWER_ADMIN_ADDR :8081)
// ---------------------------------------------------------------------------

async fn admin_index(State(st): State<Arc<TowerState>>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-store")],
        pages::admin_page(&st.store.pubkey_hex()),
    )
        .into_response()
}

async fn admin_list(State(st): State<Arc<TowerState>>) -> Response {
    let list = st.store.list().await;
    let active_networks = list.iter().filter(|c| c.status == LicenseStatus::Active).count();
    let total_devices: u32 = list.iter().map(|c| c.active_devices).sum();
    let grace_or_throttled = list
        .iter()
        .filter(|c| matches!(c.status, LicenseStatus::Grace | LicenseStatus::Throttled))
        .count();
    let mrr_cents: u32 = list
        .iter()
        .filter(|c| c.status == LicenseStatus::Active)
        .map(|c| c.monthly_price_cents)
        .sum();
    json_ok(json!({
        "kpis": {
            "active_networks": active_networks,
            "total_devices": total_devices,
            "grace_or_throttled": grace_or_throttled,
            "mrr_cents": mrr_cents,
        },
        "contracts": list,
    }))
}

#[derive(Deserialize)]
struct CreateContractReq {
    #[serde(default)]
    label: String,
    plan: LicensePlan,
    #[serde(default)]
    max_devices: Option<u32>,
    #[serde(default)]
    duration_days: Option<u64>,
}

async fn admin_create(
    State(st): State<Arc<TowerState>>,
    axum::Json(req): axum::Json<CreateContractReq>,
) -> Response {
    let now = now_secs();
    let c = match st.store.create_contract(req.label, req.plan, req.max_devices, req.duration_days).await {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let Ok(cert) = st.store.sign_cert(&c, now) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "échec signature certificat");
    };
    let Ok(lease) = st.store.sign_lease(&c, now) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "échec signature bail");
    };
    json_ok(json!({
        "contract": c,
        "cert_token": cert.encode_token().unwrap_or_default(),
        "lease_token": lease.encode_token().unwrap_or_default(),
    }))
}

#[derive(Deserialize)]
struct RenewReq {
    #[serde(default)]
    days: Option<u64>,
    #[serde(default)]
    plan: Option<LicensePlan>,
    #[serde(default)]
    max_devices: Option<u32>,
}

async fn admin_renew(
    State(st): State<Arc<TowerState>>,
    Path(code): Path<String>,
    axum::Json(req): axum::Json<RenewReq>,
) -> Response {
    let days = req.days.unwrap_or(30).max(1);
    match st.store.renew(&code, days, req.plan, req.max_devices).await {
        Ok(c) => {
            st.broadcast_lease(&c, "lease_updated");
            json_ok(json!({ "ok": true, "contract": c }))
        }
        Err(e) => json_err(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

async fn admin_throttle(State(st): State<Arc<TowerState>>, Path(code): Path<String>) -> Response {
    match st
        .store
        .update(&code, |c| {
            c.status = LicenseStatus::Throttled;
            c.bandwidth_kbps = THROTTLED_KBPS;
        })
        .await
    {
        Ok(c) => {
            st.broadcast_lease(&c, "license_throttled");
            json_ok(json!({ "ok": true, "contract": c }))
        }
        Err(e) => json_err(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

async fn admin_revoke(State(st): State<Arc<TowerState>>, Path(code): Path<String>) -> Response {
    match st
        .store
        .update(&code, |c| {
            c.status = LicenseStatus::Revoked;
            c.bandwidth_kbps = 0;
        })
        .await
    {
        Ok(c) => {
            st.broadcast_lease(&c, "license_revoked");
            json_ok(json!({ "ok": true, "contract": c }))
        }
        Err(e) => json_err(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct PatchContractReq {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    plan: Option<LicensePlan>,
    #[serde(default)]
    max_devices: Option<u32>,
    #[serde(default)]
    expires_at: Option<u64>,
}

async fn admin_patch(
    State(st): State<Arc<TowerState>>,
    Path(code): Path<String>,
    axum::Json(req): axum::Json<PatchContractReq>,
) -> Response {
    match st
        .store
        .update(&code, |c| {
            if let Some(l) = req.label {
                c.label = l;
            }
            if let Some(p) = req.plan {
                c.plan = p;
                c.features = p.default_features();
            }
            if let Some(m) = req.max_devices {
                c.max_devices = m.max(1);
            }
            if let Some(e) = req.expires_at {
                c.expires_at = e;
            }
            c.monthly_price_cents = c.plan.estimated_monthly_cents(c.max_devices);
        })
        .await
    {
        Ok(c) => {
            st.broadcast_lease(&c, "lease_updated");
            json_ok(json!({ "ok": true, "contract": c }))
        }
        Err(e) => json_err(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct SetModulesReq {
    enabled_modules: Vec<String>,
}

async fn admin_set_license_modules(
    State(st): State<Arc<TowerState>>,
    Path(code): Path<String>,
    axum::Json(req): axum::Json<SetModulesReq>,
) -> Response {
    let mut normalized = Vec::with_capacity(req.enabled_modules.len());
    for raw in &req.enabled_modules {
        let id = match ModuleId::parse(raw) {
            Ok(id) => id,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        let s = id.as_str().to_string();
        if !normalized.contains(&s) {
            normalized.push(s);
        }
    }
    match st
        .store
        .update(&code, |c| {
            c.enabled_modules = normalized.clone();
        })
        .await
    {
        Ok(c) => {
            info!(code = %c.network_code, modules = ?c.enabled_modules, "modules contrat mis à jour, push SSE");
            st.broadcast_lease(&c, "modules_updated");
            json_ok(json!({
                "ok": true,
                "network_code": c.network_code,
                "enabled_modules": c.enabled_modules,
                "contract": c,
            }))
        }
        Err(e) => json_err(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

pub fn admin_router(state: Arc<TowerState>) -> Router {
    Router::new()
        .route("/", get(admin_index))
        .route("/admin", get(admin_index))
        .route("/admin/", get(admin_index))
        .route("/api/admin/contracts", get(admin_list).post(admin_create))
        .route("/api/admin/contracts/{code}/renew", post(admin_renew))
        .route("/api/admin/contracts/{code}/throttle", post(admin_throttle))
        .route("/api/admin/contracts/{code}/revoke", post(admin_revoke))
        .route("/api/admin/contracts/{code}", patch(admin_patch))
        .route("/api/v1/admin/licenses/{code}/modules", post(admin_set_license_modules))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn e2e_contrat_heartbeat_bridage_renouvellement_sse() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(TowerStore::open(dir.path().to_path_buf()).unwrap());
        let pubkey = store.pubkey();
        let state = TowerState::new(store.clone(), Some("secret-webhook".into()), None, None);

        // 1. Création d'un contrat Solo via le store
        let c = store
            .create_contract("Test Homelab".into(), LicensePlan::Solo, Some(25), Some(30))
            .await
            .unwrap();
        let code = c.network_code.clone();

        // 2. Heartbeat anonyme -> bail Active signé Ed25519
        let c2 = store.record_heartbeat(&code, 7, "0.12.0", now_secs()).await.unwrap();
        assert_eq!(c2.active_devices, 7);
        let lease_ok = store.sign_lease(&c2, now_secs()).unwrap();
        let parsed_ok = lease_ok.verify(&pubkey, now_secs()).unwrap();
        assert_eq!(parsed_ok.status, LicenseStatus::Active);
        assert_eq!(parsed_ok.bandwidth_kbps, 0);

        // 3. Démarrage des serveurs public & admin sur ports éphémères
        let pub_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pub_addr = pub_l.local_addr().unwrap();
        let adm_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adm_addr = adm_l.local_addr().unwrap();

        let pub_app = public_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
        let adm_app = admin_router(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(pub_l, pub_app).await;
        });
        tokio::spawn(async move {
            let _ = axum::serve(adm_l, adm_app).await;
        });

        // 4. Abonnement SSE avant bridage & renouvellement
        let mut rx = state.events.subscribe();

        // 5. Bridage 512 Kbit/s via API admin
        let adm_url = format!("http://{adm_addr}/api/admin/contracts/{code}/throttle");
        let code_for_thr = code.clone();
        tokio::task::spawn_blocking(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder().build().into();
            let r = ag.post(&adm_url).header("Content-Type", "application/json").send("{}").unwrap();
            assert_eq!(r.status().as_u16(), 200);
        })
        .await
        .unwrap();

        let ev_thr = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        assert_eq!(ev_thr.network_code, code_for_thr);
        assert_eq!(ev_thr.kind, "license_throttled");
        let thr_body = ev_thr.lease.verify(&pubkey, now_secs()).unwrap();
        assert_eq!(thr_body.status, LicenseStatus::Throttled);
        assert_eq!(thr_body.bandwidth_kbps, THROTTLED_KBPS);

        // 6. Renouvellement via webhook HMAC-SHA256 -> push SSE immédiat Active (illimité)
        let wh_url = format!("http://{pub_addr}/api/v1/billing/webhook");
        let body = json!({ "network_code": code, "days": 365 }).to_string();
        let sig = format!("sha256={}", hex::encode(hmac_sha256(b"secret-webhook", body.as_bytes())));
        tokio::task::spawn_blocking(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder().build().into();
            let r = ag
                .post(&wh_url)
                .header("Content-Type", "application/json")
                .header("X-Tower-Signature", &sig)
                .send(body.as_bytes())
                .unwrap();
            assert_eq!(r.status().as_u16(), 200);
        })
        .await
        .unwrap();

        let ev_ren = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        assert_eq!(ev_ren.kind, "lease_updated");
        let ren_body = ev_ren.lease.verify(&pubkey, now_secs()).unwrap();
        assert_eq!(ren_body.status, LicenseStatus::Active);
        assert_eq!(ren_body.bandwidth_kbps, 0);
        assert!(ren_body.allow_enroll);
    }

    #[tokio::test]
    async fn e2e_modules_catalog_cache_etag_range_pq_et_sse() {
        use mesh_core::{ModuleManifest, PqArtifactEnvelope, from_cbor};
        use mesh_crypto::pq::PqKeyPair;
        use mesh_crypto::{DeviceIdentity, open_artifact_pq, sign_module_manifest};

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(TowerStore::open(dir.path().to_path_buf()).unwrap());
        let pubkey = store.pubkey();
        let state = TowerState::new(store.clone(), None, None, None);

        let release_key = DeviceIdentity::generate().unwrap();
        let payload = b"ELF-RUSTMESH-SIDECAR-REMOTE-0123456789abcdef".to_vec();
        let sha256: [u8; 32] = Sha256::digest(&payload).into();
        let manifest = ModuleManifest {
            id: ModuleId::remote(),
            version: "0.16.0".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            sha256,
            size_bytes: payload.len() as u64,
            min_core_version: "0.13.0".into(),
            published_at: now_secs(),
            download_path: "/api/v1/modules/download/remote/0.16.0/x86_64-unknown-linux-gnu".into(),
        };
        let signed = sign_module_manifest(&release_key, &manifest).unwrap();
        state
            .modules_cache
            .ingest(signed, &release_key.public(), payload.clone())
            .unwrap();

        let contract = store
            .create_contract("Test Modules".into(), LicensePlan::Pro, Some(50), Some(30))
            .await
            .unwrap();
        let code = contract.network_code.clone();

        let pub_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pub_addr = pub_l.local_addr().unwrap();
        let adm_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adm_addr = adm_l.local_addr().unwrap();

        let pub_app = public_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
        let adm_app = admin_router(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(pub_l, pub_app).await;
        });
        tokio::spawn(async move {
            let _ = axum::serve(adm_l, adm_app).await;
        });

        let expected_etag = format!("\"{}\"", hex::encode(sha256));
        let payload_c = payload.clone();
        let etag_c = expected_etag.clone();
        tokio::task::spawn_blocking(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .into();

            // 1. Catalog filtré par target
            let mut r = ag
                .get(&format!("http://{pub_addr}/api/v1/modules/catalog?target=x86_64-unknown-linux-gnu"))
                .call()
                .unwrap();
            assert_eq!(r.status().as_u16(), 200);
            let cat: Value = serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap();
            assert_eq!(cat["manifests"].as_array().unwrap().len(), 1);

            let mut r_empty = ag
                .get(&format!("http://{pub_addr}/api/v1/modules/catalog?target=aarch64-unknown-linux-gnu"))
                .call()
                .unwrap();
            let cat_empty: Value = serde_json::from_str(&r_empty.body_mut().read_to_string().unwrap()).unwrap();
            assert_eq!(cat_empty["manifests"].as_array().unwrap().len(), 0);

            // 2. Téléchargement brut avec ETag + Cache-Control immutable
            let dl_url = format!("http://{pub_addr}/api/v1/modules/download/remote/0.16.0/x86_64-unknown-linux-gnu");
            let mut r_dl = ag.get(&dl_url).call().unwrap();
            assert_eq!(r_dl.status().as_u16(), 200);
            assert_eq!(r_dl.headers().get("etag").unwrap().to_str().unwrap(), etag_c);
            assert_eq!(
                r_dl.headers().get("cache-control").unwrap().to_str().unwrap(),
                "public, max-age=31536000, immutable"
            );
            assert_eq!(r_dl.body_mut().read_to_vec().unwrap(), payload_c);

            // 3. If-None-Match -> 304 Not Modified
            let r_304 = ag.get(&dl_url).header("If-None-Match", &etag_c).call().unwrap();
            assert_eq!(r_304.status().as_u16(), 304);

            // 4. Range HTTP -> 206 Partial Content
            let mut r_range = ag.get(&dl_url).header("Range", "bytes=0-11").call().unwrap();
            assert_eq!(r_range.status().as_u16(), 206);
            assert_eq!(
                r_range.headers().get("content-range").unwrap().to_str().unwrap(),
                format!("bytes 0-11/{}", payload_c.len())
            );
            assert_eq!(r_range.body_mut().read_to_vec().unwrap(), &payload_c[0..12]);

            // 5. Téléchargement chiffré PQ à la volée (?pq_ek=...)
            let kp = PqKeyPair::generate().unwrap();
            let ek_b64 = URL_SAFE_NO_PAD.encode(kp.encaps_key_bytes());
            let mut r_pq = ag.get(&format!("{dl_url}?pq_ek={ek_b64}")).call().unwrap();
            assert_eq!(r_pq.status().as_u16(), 200);
            assert_eq!(
                r_pq.headers().get("x-mesh-pq-envelope").unwrap().to_str().unwrap(),
                "ml-kem-768"
            );
            let raw_env = r_pq.body_mut().read_to_vec().unwrap();
            let env: PqArtifactEnvelope = from_cbor(&raw_env).unwrap();
            let decrypted = open_artifact_pq(&kp, &env).unwrap();
            assert_eq!(decrypted, payload_c);
        })
        .await
        .unwrap();

        // 6. Activation des modules via API admin + notification SSE temps réel
        let mut rx = state.events.subscribe();
        let mod_url = format!("http://{adm_addr}/api/v1/admin/licenses/{code}/modules");
        tokio::task::spawn_blocking(move || {
            let ag: ureq::Agent = ureq::Agent::config_builder().build().into();
            let r = ag
                .post(&mod_url)
                .header("Content-Type", "application/json")
                .send(json!({ "enabled_modules": ["remote", "fleet"] }).to_string().as_bytes())
                .unwrap();
            assert_eq!(r.status().as_u16(), 200);
        })
        .await
        .unwrap();

        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        assert_eq!(ev.network_code, code);
        assert_eq!(ev.kind, "modules_updated");
        let lease_body = ev.lease.verify(&pubkey, now_secs()).unwrap();
        assert_eq!(lease_body.enabled_modules, vec!["remote".to_string(), "fleet".to_string()]);
    }
}
