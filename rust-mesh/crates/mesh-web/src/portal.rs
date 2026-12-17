//! Portail d'enrôlement de l'autorité (Contrats v5).
//!
//! Routes publiques (jamais d'en-tête d'identité lu ni exigé) : `/j/{code}`, `/api/enroll`, `/api/info`,
//! `/.well-known/assetlinks.json`. Routes privées (401 sans identité oauth2-proxy) : `/`, `/api/qr`,
//! `/api/codes`, `/api/codes/{id}/revoke`.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::codes::{ALLOWED_TTLS, CodeEntry, CodeError, CodeStore};
use crate::identity::{self, Identity};
use crate::pages;
use crate::ratelimit::RateLimiter;

#[derive(Clone, Debug, Default)]
pub struct PortalConfig {
    pub addr: String,
    pub state_dir: PathBuf,
    /// `MESH_PUBLIC_URL` (ex. https://mesh.mortier.live) — contenu du QR et des liens.
    pub public_url: Option<String>,
    /// `MESH_PRIVATE_URL` (ex. https://mesh.priv.example.internal).
    pub private_url: Option<String>,
    /// Empreintes SHA-256 du certificat de signature Android (`MESH_ANDROID_CERT_SHA256`, séparées par des virgules).
    pub android_cert_sha256: Vec<String>,
    /// Groupe administrateur (`MESH_PORTAL_ADMIN_GROUP`, défaut `admins`).
    pub admin_group: String,
    /// `MESH_FEDERATION_REQUIRE_LOGIN` (défaut false) : avec Keycloak configuré, créer/accepter/contresigner un accord et les
    /// invitations « connexion requise » exigent la connexion OIDC d'un administrateur (Contrats v34).
    pub federation_require_login: bool,
    /// `MESH_OIDC_ADMIN_GROUP` : groupe administrateur de ces étapes (défaut : `MESH_PORTAL_ADMIN_GROUP`).
    pub oidc_admin_group: String,
}

impl PortalConfig {
    /// `None` si `MESH_PORTAL_ADDR` est absent.
    pub fn from_env(state_dir: PathBuf) -> Option<Self> {
        let addr = std::env::var("MESH_PORTAL_ADDR").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())?;
        Some(Self::from_env_addr(state_dir, addr))
    }

    /// Lit les autres variables (`MESH_PUBLIC_URL`, …) ; `addr` sert d'URL publique par défaut (`http://addr`).
    /// Utilisé sans portail HTTP : l'API d'invitation par le mesh partage les mêmes codes.
    pub fn from_env_addr(state_dir: PathBuf, addr: String) -> Self {
        let get = |k: &str| std::env::var(k).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        Self {
            addr,
            state_dir,
            public_url: get("MESH_PUBLIC_URL").map(|s| s.trim_end_matches('/').to_string()),
            private_url: get("MESH_PRIVATE_URL").map(|s| s.trim_end_matches('/').to_string()),
            android_cert_sha256: get("MESH_ANDROID_CERT_SHA256")
                .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
                .unwrap_or_default(),
            admin_group: get("MESH_PORTAL_ADMIN_GROUP").unwrap_or_else(|| "admins".into()),
            federation_require_login: get("MESH_FEDERATION_REQUIRE_LOGIN").is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes")),
            oidc_admin_group: get("MESH_OIDC_ADMIN_GROUP").unwrap_or_default(),
        }
    }
}

pub struct PortalState {
    pub(crate) cfg: PortalConfig,
    pub(crate) mesh_name: String,
    mesh_id: String,
    pub(crate) mesh_uuid: String,
    pub(crate) fingerprint: String,
    pub(crate) public_url: String,
    pub(crate) store: Arc<CodeStore>,
    pub(crate) ip_rl: RateLimiter,
    pub(crate) code_rl: RateLimiter,
    /// Diffusion d'une nouvelle liste de révocation (Contrats v10 : admission qui remplace d'anciennes identités).
    crl_sink: std::sync::Mutex<Option<CrlSink>>,
    /// Connexions OIDC d'administrateurs en cours ou réussies (Contrats v34).
    pub(crate) logins: Arc<crate::oidc_login::Logins>,
}

/// Rappel appelé avec la liste de révocation produite par une admission (déjà persistée).
pub type CrlSink = Arc<dyn Fn(mesh_core::SignedRevocationList) + Send + Sync>;

impl PortalState {
    /// Charge le mesh de l'autorité ; erreur si ce nœud n'est pas l'autorité.
    pub fn new(cfg: PortalConfig) -> anyhow::Result<Arc<Self>> {
        Self::with_store(cfg, None)
    }

    /// Comme `new`, avec le magasin de codes partagé du démon (aussi branché sur le journal répliqué).
    pub fn with_store(cfg: PortalConfig, store: Option<Arc<CodeStore>>) -> anyhow::Result<Arc<Self>> {
        let node = mesh_node::load(&cfg.state_dir)?;
        if !node.is_authority() {
            anyhow::bail!("ce nœud n'est pas l'autorité du mesh : portail désactivé");
        }
        let public_url = cfg.public_url.clone().unwrap_or_else(|| format!("http://{}", cfg.addr));
        let store = store.unwrap_or_else(|| Arc::new(CodeStore::open_in(&cfg.state_dir)));
        Ok(Arc::new(Self {
            mesh_name: node.mesh.name.clone(),
            mesh_id: node.mesh.mesh_id.to_string(),
            mesh_uuid: node.mesh.mesh_id.uuid(),
            fingerprint: mesh_core::authority_fingerprint(&node.mesh.authority_key),
            public_url,
            store,
            // 10 demandes / minute / IP ; 5 tentatives / minute / code (anti-bruteforce et rejeu).
            ip_rl: RateLimiter::new(10, 60),
            code_rl: RateLimiter::new(5, 60),
            crl_sink: std::sync::Mutex::new(None),
            logins: Default::default(),
            cfg,
        }))
    }

    /// Branche la diffusion des révocations (le démon l'envoie au moteur).
    pub fn set_crl_sink(&self, sink: CrlSink) {
        *self.crl_sink.lock().unwrap_or_else(|e| e.into_inner()) = Some(sink);
    }

    /// Diffuse une liste de révocation déjà persistée (révocation depuis la console).
    pub(crate) fn push_crl(&self, crl: mesh_core::SignedRevocationList) {
        if let Some(sink) = self.crl_sink.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            sink(crl);
        }
    }

    pub(crate) fn link(&self, code: &str) -> String {
        format!("{}/j/{}#ak={}", self.public_url, code, self.fingerprint)
    }

    /// Crée un code d'enrôlement pour l'autorité elle-même, sans passer par HTTP (téléphone autorité d'un mesh autonome, Contrats v27).
    /// `owner` : nom inscrit dans le certificat des appareils admis. Retourne `{ id, code, ak, mesh_name, expires_at, uses_left }` ;
    /// le lien (`url`) est composé par l'appelant (`mesh_node::local_join_link`) car seul lui connaît l'adresse locale servie.
    pub fn create_local_code(&self, owner: &str, ttl_secs: u64, uses: u32, note: &str) -> Result<serde_json::Value, CodeError> {
        let e = self.store.create_with(owner, owner, "link", ttl_secs, uses, note, false, now())?;
        Ok(json!({ "id": e.id, "code": e.code, "ak": self.fingerprint, "mesh_name": self.mesh_name,
                   "expires_at": e.expires_at, "uses_left": e.uses_left }))
    }

    /// Révoque un code créé par `create_local_code`.
    pub fn revoke_local_code(&self, id: &str) -> bool {
        self.store.revoke(id, None)
    }
}

/// Vrai si `ip` est une adresse de CE nœud (bouclage, IP du pod, IP mesh) : un `bind` n'y réussit que pour une adresse locale, et une
/// source locale ne peut pas être usurpée par un pair (la poignée de main TCP aboutit à cette machine).
pub(crate) fn is_local_addr(ip: IpAddr) -> bool {
    ip.is_loopback() || std::net::UdpSocket::bind((ip, 0)).is_ok()
}

pub(crate) fn now() -> u64 {
    mesh_core::now_secs()
}

pub(crate) fn json_resp(status: StatusCode, v: serde_json::Value) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], v.to_string()).into_response()
}

pub(crate) fn generic_error(status: StatusCode) -> Response {
    json_resp(status, json!({ "error": "demande refusée" }))
}

fn html(body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        body,
    )
        .into_response()
}

/// Identité obligatoire (401 sinon) ; pour les écritures, en-tête anti-CSRF `X-Requested-With: mesh-portal`.
fn require(h: &HeaderMap, write: bool) -> Result<Identity, Response> {
    let Some(id) = identity::from_headers(h) else {
        return Err((StatusCode::UNAUTHORIZED, "authentification requise\n").into_response());
    };
    if write && h.get("x-requested-with").and_then(|v| v.to_str().ok()) != Some("mesh-portal") {
        return Err((StatusCode::FORBIDDEN, "requête refusée\n").into_response());
    }
    Ok(id)
}

fn is_trusted_proxy(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// IP cliente : n'honore `CF-Connecting-IP` / `X-Forwarded-For` que si le pair TCP est un proxy local/RFC1918 de confiance.
pub(crate) fn client_ip(h: &HeaderMap, peer: SocketAddr) -> String {
    if !is_trusted_proxy(peer.ip()) {
        return peer.ip().to_string();
    }
    let from = |name: &str| {
        h.get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
    };
    from("cf-connecting-ip").or_else(|| from("x-forwarded-for")).unwrap_or(peer.ip()).to_string()
}

// --- routes privées ---------------------------------------------------------------------------

async fn home(State(st): State<Arc<PortalState>>, h: HeaderMap) -> Response {
    match require(&h, false) {
        Ok(_) => html(pages::portal_home(&st.mesh_name)),
        Err(r) => r,
    }
}

async fn api_qr(State(st): State<Arc<PortalState>>, h: HeaderMap) -> Response {
    let id = match require(&h, false) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let e = match st.store.current_qr(id.owner_id(), id.owner_name(), now()) {
        Ok(e) => e,
        Err(_) => return generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let url = st.link(&e.code);
    let Ok(code) = qrcode::QrCode::new(url.as_bytes()) else { return generic_error(StatusCode::INTERNAL_SERVER_ERROR) };
    let svg = code.render::<qrcode::render::svg::Color>().min_dimensions(240, 240).quiet_zone(true).build();
    json_resp(
        StatusCode::OK,
        json!({ "url": url, "svg": svg, "expires_at": e.expires_at, "private_url": st.cfg.private_url }),
    )
}

pub(crate) fn code_json(st: &PortalState, e: &CodeEntry) -> serde_json::Value {
    json!({ "id": e.id, "url": st.link(&e.code), "owner_name": e.owner_name, "note": e.note,
            "created_at": e.created_at, "expires_at": e.expires_at, "uses_left": e.uses_left, "max_uses": e.max_uses,
            "can_invite": e.grant_invite, "require_login": e.require_login })
}

async fn list_codes(State(st): State<Arc<PortalState>>, h: HeaderMap) -> Response {
    let id = match require(&h, false) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let admin = id.is_admin(&st.cfg.admin_group);
    let list = st.store.list(if admin { None } else { Some(id.owner_id()) }, now());
    json_resp(
        StatusCode::OK,
        json!({ "mesh_name": st.mesh_name, "user": id.owner_name(), "is_admin": admin,
                "codes": list.iter().map(|e| code_json(&st, e)).collect::<Vec<_>>() }),
    )
}

#[derive(Deserialize)]
struct NewCode {
    ttl_secs: u64,
    max_uses: u32,
    #[serde(default)]
    note: String,
    /// Le nœud admis reçoit le droit d'inviter : réservé aux administrateurs.
    #[serde(default)]
    can_invite: bool,
}

async fn create_code(State(st): State<Arc<PortalState>>, h: HeaderMap, body: Bytes) -> Response {
    let id = match require(&h, true) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let Ok(n) = serde_json::from_slice::<NewCode>(&body) else { return generic_error(StatusCode::BAD_REQUEST) };
    if !ALLOWED_TTLS.contains(&n.ttl_secs) {
        return generic_error(StatusCode::BAD_REQUEST);
    }
    if n.can_invite && !id.is_admin(&st.cfg.admin_group) {
        return (StatusCode::FORBIDDEN, "droit d'inviter : réservé aux administrateurs\n").into_response();
    }
    match st.store.create_with(id.owner_id(), id.owner_name(), "link", n.ttl_secs, n.max_uses, &n.note, n.can_invite, now()) {
        Ok(e) => {
            info!(owner = %e.owner, uses = e.max_uses, ttl = n.ttl_secs, "lien d'enrôlement créé");
            json_resp(StatusCode::OK, code_json(&st, &e))
        }
        Err(CodeError::Limit(m)) => json_resp(StatusCode::TOO_MANY_REQUESTS, json!({ "error": m })),
        Err(CodeError::Param(_)) => generic_error(StatusCode::BAD_REQUEST),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn revoke_code(State(st): State<Arc<PortalState>>, h: HeaderMap, Path(cid): Path<String>) -> Response {
    let id = match require(&h, true) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let admin = id.is_admin(&st.cfg.admin_group);
    if st.store.revoke(&cid, if admin { None } else { Some(id.owner_id()) }) {
        info!(by = %id.owner_id(), id = %cid, "lien d'enrôlement révoqué");
        json_resp(StatusCode::OK, json!({ "ok": true }))
    } else {
        generic_error(StatusCode::NOT_FOUND)
    }
}

// --- routes publiques -------------------------------------------------------------------------

pub(crate) async fn landing(Path(_code): Path<String>) -> Response {
    html(pages::landing())
}

pub(crate) async fn info_route(State(st): State<Arc<PortalState>>) -> Response {
    json_resp(
        StatusCode::OK,
        json!({ "name": st.mesh_name, "mesh_id": st.mesh_id, "mesh_uuid": st.mesh_uuid, "authority_fingerprint": st.fingerprint,
                "public_url": st.cfg.public_url, "private_url": st.cfg.private_url }),
    )
}

pub(crate) async fn assetlinks(State(st): State<Arc<PortalState>>) -> Response {
    let v = if st.cfg.android_cert_sha256.is_empty() {
        json!([])
    } else {
        json!([{ "relation": ["delegate_permission/common.handle_all_urls"],
                 "target": { "namespace": "android_app", "package_name": "com.rustmesh.vpn",
                             "sha256_cert_fingerprints": st.cfg.android_cert_sha256 } }])
    };
    json_resp(StatusCode::OK, v)
}

#[derive(Deserialize)]
struct Enroll {
    code: String,
    join_request: String,
    /// ID token OIDC du porteur, exigé par un code « connexion requise » (Contrats v34).
    #[serde(default)]
    id_token: Option<String>,
}

/// Taille maximale du corps de `/api/enroll` (Contrats v8) : une JoinRequest tient en quelques Ko.
pub const ENROLL_MAX_BODY: usize = 16 * 1024;

/// Lit un corps de taille bornée : refus (403 générique) AVANT lecture si `Content-Length` dépasse
/// `max`, et arrêt de la lecture dès que `max` est franchi (corps sans longueur ou menteur).
pub(crate) async fn read_bounded(h: &HeaderMap, body: axum::body::Body, max: usize) -> Result<Bytes, Response> {
    let declared = h.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > max) {
        return Err(generic_error(StatusCode::FORBIDDEN));
    }
    axum::body::to_bytes(body, max).await.map_err(|_| generic_error(StatusCode::FORBIDDEN))
}

async fn verify_enroll_oidc(state_dir: &std::path::Path, ip: &str, id_token: Option<String>) -> Result<(String, String), Response> {
    let Ok(Some(cfg)) = mesh_node::load_oidc(state_dir) else { return Err(generic_error(StatusCode::FORBIDDEN)) };
    let need = |msg: &str| json_resp(StatusCode::UNAUTHORIZED, json!({ "error": msg, "login_required": true, "oidc_issuer": cfg.issuer, "oidc_client_id": cfg.client_id }));
    let Some(tok) = id_token.filter(|t| !t.is_empty()) else { return Err(need("connexion Keycloak requise pour ce code")) };
    let c2 = cfg.clone();
    let verified = tokio::task::spawn_blocking(move || {
        let cache = mesh_oidc::JwksCache::global();
        match mesh_oidc::verify_id_token(&tok, &c2, cache, now()) {
            Err(mesh_oidc::VerifyError::Transient(_)) => {
                let _ = cache.refresh_blocking(&c2.issuer);
                mesh_oidc::verify_id_token(&tok, &c2, cache, now())
            }
            other => other,
        }
    })
    .await;
    match verified {
        Ok(Ok(id)) => Ok((id.owner, id.sub)),
        Ok(Err(e)) => {
            warn!(%ip, error = %e, "enrôlement : connexion refusée");
            Err(need(&e.to_string()))
        }
        Err(_) => Err(generic_error(StatusCode::INTERNAL_SERVER_ERROR)),
    }
}

pub(crate) async fn enroll(State(st): State<Arc<PortalState>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: axum::body::Body) -> Response {
    // Fail fast (Contrats v8), du moins coûteux au plus coûteux : débit IP, taille, forme, code
    // (lecture seule en mode standalone, ou délégué au leader Raft après validation locale Ed25519 en mode multi-réplicas).
    let ip = client_ip(&h, peer);
    let t = now();
    if !st.ip_rl.check(&ip, t) {
        warn!(%ip, "enrôlement : limite de débit (IP)");
        return generic_error(StatusCode::TOO_MANY_REQUESTS);
    }
    let body = match read_bounded(&h, body, ENROLL_MAX_BODY).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(req) = serde_json::from_slice::<Enroll>(&body) else { return generic_error(StatusCode::FORBIDDEN) };
    let Some(code) = crate::codes::normalize_code(&req.code) else { return generic_error(StatusCode::FORBIDDEN) };
    if !st.code_rl.check(&code, t) {
        warn!(%ip, "enrôlement : limite de débit (code)");
        return generic_error(StatusCode::TOO_MANY_REQUESTS);
    }
    let local_may_redeem = st.store.may_redeem(&code, t);
    if !local_may_redeem && !st.store.is_replicated() {
        return generic_error(StatusCode::FORBIDDEN); // mode standalone : aucune écriture, aucun décodage
    }
    // Code « connexion requise » (Contrats v34) : ID token du porteur vérifié AVANT de consommer le code ; son `sub` est inscrit
    // dans le certificat (`owner_sub`). Réponse 401 `login_required` (avec l'émetteur) pour que le client lance la connexion.
    let mut login_owner: Option<(String, String)> = None;
    if local_may_redeem && st.store.requires_login(&code) {
        match verify_enroll_oidc(&st.cfg.state_dir, &ip, req.id_token.clone()).await {
            Ok(owner) => login_owner = Some(owner),
            Err(resp) => return resp,
        }
    }
    // Demande vérifiée localement (signature Ed25519, borne de taille déjà appliquée) AVANT de consommer le code :
    // une demande invalide ne touche ni au code ni au leader Raft, et le `node_id` reconnaît un réessai (Contrats v18).
    let Ok(node) = mesh_node::join_request_node_id(&req.join_request) else {
        warn!(%ip, "enrôlement refusé : demande d'adhésion invalide");
        return generic_error(StatusCode::FORBIDDEN);
    };
    let redeemed = {
        let (store, code2, node2, check_login) = (st.store.clone(), code.clone(), node.clone(), login_owner.is_none());
        let first = tokio::task::spawn_blocking(move || store.redeem_for_checked(&code2, Some(&node2), t, check_login)).await;
        match first {
            Ok(Ok(r)) => r,
            Ok(Err(CodeError::LoginRequired)) => {
                match verify_enroll_oidc(&st.cfg.state_dir, &ip, req.id_token.clone()).await {
                    Ok(owner) => login_owner = Some(owner),
                    Err(resp) => return resp,
                }
                let (store, code2, node2) = (st.store.clone(), code.clone(), node.clone());
                match tokio::task::spawn_blocking(move || store.redeem_for_checked(&code2, Some(&node2), t, false)).await {
                    Ok(Ok(r)) => r,
                    Ok(Err(_)) => {
                        warn!(%ip, "enrôlement refusé : code invalide, expiré, épuisé ou révoqué");
                        return generic_error(StatusCode::FORBIDDEN);
                    }
                    Err(_) => return generic_error(StatusCode::INTERNAL_SERVER_ERROR),
                }
            }
            Ok(Err(_)) => {
                warn!(%ip, "enrôlement refusé : code invalide, expiré, épuisé ou révoqué");
                return generic_error(StatusCode::FORBIDDEN);
            }
            Err(_) => return generic_error(StatusCode::INTERNAL_SERVER_ERROR),
        }
    };
    let dir = st.cfg.state_dir.clone();
    let owner = login_owner.unwrap_or_else(|| (redeemed.owner_name.clone(), redeemed.owner.clone()));
    let jr = req.join_request;
    let grant_invite = redeemed.grant_invite;
    let res = tokio::task::spawn_blocking(move || mesh_node::admit_portal(&dir, &jr, owner, grant_invite)).await;
    match res {
        Ok(Ok((cert, bundle, crl))) => {
            if let Some(crl) = crl
                && let Some(sink) = st.crl_sink.lock().unwrap_or_else(|e| e.into_inner()).clone()
            {
                sink(crl);
            }
            info!(owner = %redeemed.owner, node = %cert.name, ip = %cert.mesh_ip, retry = redeemed.retry, "nœud admis par le portail");
            match mesh_core::encode_token(mesh_core::ADMISSION_PREFIX, &bundle) {
                Ok(tok) => json_resp(StatusCode::OK, json!({ "bundle": tok })),
                Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
            }
        }
        other => {
            if !redeemed.retry {
                let (store, rid, node2) = (st.store.clone(), redeemed.id.clone(), node.clone());
                let _ = tokio::task::spawn_blocking(move || store.refund_for(&rid, Some(&node2))).await;
            }
            match other {
                Ok(Err(e)) => warn!(%ip, error = %e, "enrôlement : admission refusée"),
                Err(e) => warn!(error = %e, "enrôlement : tâche interrompue"),
                Ok(Ok(_)) => {}
            }
            generic_error(StatusCode::BAD_REQUEST)
        }
    }
}

/// Routes publiques (sans identité) : `/j/{code}`, `/api/info`, `/api/enroll`, `/.well-known/assetlinks.json`.
/// Aussi servies sur le serveur mesh de l'autorité (Contrats v7).
pub fn public_router(st: Arc<PortalState>) -> Router {
    Router::new()
        .route("/j/{code}", get(landing))
        .route("/api/info", get(info_route))
        .route("/api/enroll", post(enroll))
        .route("/api/federation/offer/{code}", get(crate::federation::public_offer))
        .route("/api/federation/accept", post(crate::federation::public_accept))
        .route("/api/federation/revoke", post(crate::federation::public_revoke))
        .route("/api/federation/migration/report", post(crate::migration::public_report))
        .route("/.well-known/assetlinks.json", get(assetlinks))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(st)
}

pub fn portal_router(st: Arc<PortalState>) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/api/qr", get(api_qr))
        .route("/api/codes", get(list_codes).post(create_code))
        .route("/api/codes/{id}/revoke", post(revoke_code))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(st.clone())
        .merge(public_router(st))
}

/// Sert le portail jusqu'à `shutdown`.
pub async fn serve_portal(listener: tokio::net::TcpListener, st: Arc<PortalState>, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    axum::serve(listener, portal_router(st).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await?;
    Ok(())
}

/// Sert SEULEMENT les routes publiques (`/j/…`, `/api/info`, `/api/enroll`) jusqu'à `shutdown` : pour un serveur exposé au réseau local
/// sans proxy d'identité (téléphone autorité, Contrats v27) ; les routes privées (identité lue dans des en-têtes) n'y sont jamais montées.
pub async fn serve_public(listener: tokio::net::TcpListener, st: Arc<PortalState>, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    axum::serve(listener, public_router(st).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await?;
    Ok(())
}

/// Démarre le portail depuis la configuration (lie `cfg.addr`).
pub async fn run_portal(cfg: PortalConfig, shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    let st = PortalState::new(cfg)?;
    run_portal_with(st, shutdown).await
}

/// Comme `run_portal`, avec un état partagé (mêmes codes que l'API d'invitation par le mesh).
pub async fn run_portal_with(st: Arc<PortalState>, shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    let addr = st.cfg.addr.clone();
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!(%addr, "portail d'enrôlement à l'écoute (n'exposer qu'à oauth2-proxy / Traefik)");
    serve_portal(listener, st, shutdown).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::http;
    use std::path::Path as FsPath;

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-web-test-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn init(dir: &FsPath) {
        mesh_node::init_mesh(
            dir,
            &mesh_node::InitOptions {
                mesh_name: "testmesh".into(),
                cidr: "10.73.0.0/16".parse().unwrap(),
                node_name: "auth".into(),
                listen_port: 51820,
                routes: vec![],
            },
        )
        .unwrap();
    }

    async fn start() -> (SocketAddr, PathBuf, watch::Sender<bool>) {
        let dir = tmp();
        init(&dir);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let st = PortalState::new(PortalConfig {
            addr: addr.to_string(),
            state_dir: dir.clone(),
            public_url: Some("https://mesh.test".into()),
            private_url: Some("https://priv.test".into()),
            android_cert_sha256: vec!["AA:BB".into()],
            admin_group: "admins".into(),
            ..Default::default()
        })
        .unwrap();
        let (tx, rx) = watch::channel(false);
        tokio::spawn(serve_portal(l, st, rx));
        (addr, dir, tx)
    }

    const ALICE: &[(&str, &str)] = &[("X-Forwarded-Email", "alice@x"), ("X-Forwarded-User", "alice"), ("X-Forwarded-Groups", "famille"), ("X-Requested-With", "mesh-portal")];
    const BOB: &[(&str, &str)] = &[("X-Forwarded-Email", "bob@x"), ("X-Forwarded-User", "bob"), ("X-Forwarded-Groups", "famille"), ("X-Requested-With", "mesh-portal")];
    const ADMIN: &[(&str, &str)] = &[("X-Forwarded-Email", "root@x"), ("X-Forwarded-User", "root"), ("X-Forwarded-Groups", "/admins"), ("X-Requested-With", "mesh-portal")];

    async fn call(addr: SocketAddr, m: &'static str, p: String, h: &'static [(&'static str, &'static str)], b: String) -> (u16, String) {
        tokio::task::spawn_blocking(move || http(addr, m, &p, h, &b)).await.unwrap()
    }

    fn code_of(url: &str) -> String {
        url.split("/j/").nth(1).unwrap().split('#').next().unwrap().to_string()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn identite_obligatoire_seulement_sur_les_routes_privees() {
        let (addr, _d, _s) = start().await;
        for p in ["/", "/api/qr", "/api/codes"] {
            assert_eq!(call(addr, "GET", p.into(), &[], String::new()).await.0, 401, "{p}");
            // X-Auth-Request-* ne vaut pas identité
            let h: &'static [(&str, &str)] = &[("X-Auth-Request-Email", "a@x"), ("X-Auth-Request-User", "a")];
            assert_eq!(call(addr, "GET", p.into(), h, String::new()).await.0, 401, "{p}");
        }
        assert_eq!(call(addr, "POST", "/api/codes".into(), &[], "{}".into()).await.0, 401);
        // publiques : sans identité
        for p in ["/j/ANYTHING", "/api/info", "/.well-known/assetlinks.json"] {
            assert_eq!(call(addr, "GET", p.into(), &[], String::new()).await.0, 200, "{p}");
        }
        // les en-têtes d'identité n'y changent rien (pas lus)
        let (_, a) = call(addr, "GET", "/j/X".into(), &[], String::new()).await;
        let (_, b) = call(addr, "GET", "/j/X".into(), ALICE, String::new()).await;
        assert_eq!(a, b);
        let (c, body) = call(addr, "GET", "/.well-known/assetlinks.json".into(), &[], String::new()).await;
        assert_eq!(c, 200);
        assert!(body.contains("com.rustmesh.vpn") && body.contains("AA:BB"));
        let (_, body) = call(addr, "GET", "/api/info".into(), &[], String::new()).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["name"], "testmesh");
        assert_eq!(v["authority_fingerprint"].as_str().unwrap().len(), 64);
        assert_eq!(v["private_url"], "https://priv.test");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn creation_liste_revocation() {
        let (addr, _d, _s) = start().await;
        // CSRF : sans X-Requested-With -> 403
        let nocsrf: &'static [(&str, &str)] = &[("X-Forwarded-Email", "alice@x")];
        assert_eq!(call(addr, "POST", "/api/codes".into(), nocsrf, r#"{"ttl_secs":900,"max_uses":1}"#.into()).await.0, 403);
        // durée hors liste / usages hors bornes
        assert_eq!(call(addr, "POST", "/api/codes".into(), ALICE, r#"{"ttl_secs":123,"max_uses":1}"#.into()).await.0, 400);
        assert_eq!(call(addr, "POST", "/api/codes".into(), ALICE, r#"{"ttl_secs":900,"max_uses":11}"#.into()).await.0, 400);
        let (c, body) = call(addr, "POST", "/api/codes".into(), ALICE, r#"{"ttl_secs":900,"max_uses":2,"note":"tel"}"#.into()).await;
        assert_eq!(c, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = v["id"].as_str().unwrap().to_string();
        let url = v["url"].as_str().unwrap();
        assert!(url.starts_with("https://mesh.test/j/") && url.contains("#ak="));
        // Bob ne voit pas, ne peut pas révoquer ; l'admin voit tout
        let list = |h| async move { serde_json::from_str::<serde_json::Value>(&call(addr, "GET", "/api/codes".into(), h, String::new()).await.1).unwrap() };
        assert_eq!(list(ALICE).await["codes"].as_array().unwrap().len(), 1);
        assert_eq!(list(BOB).await["codes"].as_array().unwrap().len(), 0);
        let adm = list(ADMIN).await;
        assert_eq!(adm["codes"].as_array().unwrap().len(), 1);
        assert_eq!(adm["is_admin"], true);
        assert_eq!(call(addr, "POST", format!("/api/codes/{id}/revoke"), BOB, "{}".into()).await.0, 404);
        assert_eq!(call(addr, "POST", format!("/api/codes/{id}/revoke"), ADMIN, "{}".into()).await.0, 200);
        assert_eq!(list(ALICE).await["codes"].as_array().unwrap().len(), 0);
        // QR : SVG + code court réutilisé
        let (c, q1) = call(addr, "GET", "/api/qr".into(), ALICE, String::new()).await;
        assert_eq!(c, 200);
        let q1: serde_json::Value = serde_json::from_str(&q1).unwrap();
        assert!(q1["svg"].as_str().unwrap().contains("<svg"));
        let q2: serde_json::Value = serde_json::from_str(&call(addr, "GET", "/api/qr".into(), ALICE, String::new()).await.1).unwrap();
        assert_eq!(q1["url"], q2["url"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn case_peut_inviter_reservee_aux_admins() {
        let (addr, _d, _s) = start().await;
        let body = r#"{"ttl_secs":900,"max_uses":1,"can_invite":true}"#;
        assert_eq!(call(addr, "POST", "/api/codes".into(), ALICE, body.into()).await.0, 403);
        let (c, v) = call(addr, "POST", "/api/codes".into(), ADMIN, body.into()).await;
        assert_eq!(c, 200);
        let v: serde_json::Value = serde_json::from_str(&v).unwrap();
        assert_eq!(v["can_invite"], true);
        let code = code_of(v["url"].as_str().unwrap());
        let jr = mesh_node::create_join_request(&tmp(), "tel-admin", 51820).unwrap();
        let (c, b) = call(addr, "POST", "/api/enroll".into(), &[], serde_json::json!({ "code": code, "join_request": jr }).to_string()).await;
        assert_eq!(c, 200, "{b}");
        let tok = serde_json::from_str::<serde_json::Value>(&b).unwrap()["bundle"].as_str().unwrap().to_string();
        let bundle: mesh_core::AdmissionBundle = mesh_core::decode_token(mesh_core::ADMISSION_PREFIX, &tok).unwrap();
        assert!(bundle.cert.decode_unverified().unwrap().can_invite());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn enrolement_complet() {
        let (addr, dir, _s) = start().await;
        let v: serde_json::Value = serde_json::from_str(&call(addr, "POST", "/api/codes".into(), ALICE, r#"{"ttl_secs":900,"max_uses":1}"#.into()).await.1).unwrap();
        let code = code_of(v["url"].as_str().unwrap());
        let client = tmp();
        let jr = mesh_node::create_join_request(&client, "laptop-alice", 51820).unwrap();
        let payload = |c: &str, j: &str| serde_json::json!({ "code": c, "join_request": j }).to_string();
        // mauvais code -> 403 générique
        let (c, body) = call(addr, "POST", "/api/enroll".into(), &[], payload("0".repeat(26).as_str(), &jr)).await;
        assert_eq!((c, body.contains("demande refusée")), (403, true));
        // requête corrompue : refusée avant de toucher au code (403 générique, usage non consommé)
        assert_eq!(call(addr, "POST", "/api/enroll".into(), &[], payload(&code, "rmjoin1.AAAA")).await.0, 403);
        // bon code (insensible à la casse)
        let (c, body) = call(addr, "POST", "/api/enroll".into(), &[], payload(&code.to_lowercase(), &jr)).await;
        assert_eq!(c, 200, "{body}");
        let tok = serde_json::from_str::<serde_json::Value>(&body).unwrap()["bundle"].as_str().unwrap().to_string();
        let cert = mesh_node::join(&client, &tok).unwrap();
        assert_eq!(cert.owner.as_deref(), Some("alice"));
        assert_eq!(cert.name, "laptop-alice");
        let ak = mesh_core::authority_fingerprint(&mesh_node::load(&dir).unwrap().mesh.authority_key);
        let b: mesh_core::AdmissionBundle = mesh_core::decode_token(mesh_core::ADMISSION_PREFIX, &tok).unwrap();
        mesh_node::check_bundle_authority(&b, &ak).unwrap();
        // réessai du MÊME appareil (réponse perdue) : admis de nouveau, même adresse, sans usage consommé
        let (c, body) = call(addr, "POST", "/api/enroll".into(), &[], payload(&code, &jr)).await;
        assert_eq!(c, 200, "{body}");
        let tok2 = serde_json::from_str::<serde_json::Value>(&body).unwrap()["bundle"].as_str().unwrap().to_string();
        let b2: mesh_core::AdmissionBundle = mesh_core::decode_token(mesh_core::ADMISSION_PREFIX, &tok2).unwrap();
        assert_eq!(b2.cert.decode_unverified().unwrap().mesh_ip, cert.mesh_ip);
        // rejeu par un AUTRE appareil : refusé
        let jr2 = mesh_node::create_join_request(&tmp(), "autre", 51820).unwrap();
        assert_eq!(call(addr, "POST", "/api/enroll".into(), &[], payload(&code, &jr2)).await.0, 403);
        // code révoqué : refusé
        let v: serde_json::Value = serde_json::from_str(&call(addr, "POST", "/api/codes".into(), ALICE, r#"{"ttl_secs":900,"max_uses":3}"#.into()).await.1).unwrap();
        let id = v["id"].as_str().unwrap().to_string();
        let code2 = code_of(v["url"].as_str().unwrap());
        call(addr, "POST", format!("/api/codes/{id}/revoke"), ALICE, "{}".into()).await;
        assert_eq!(call(addr, "POST", "/api/enroll".into(), &[], payload(&code2, &jr2)).await.0, 403);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn limitation_de_debit_par_ip() {
        let (addr, _d, _s) = start().await;
        let h: &'static [(&str, &str)] = &[("CF-Connecting-IP", "203.0.113.9")];
        let mut codes = vec![];
        for i in 0..12 {
            let c = call(addr, "POST", "/api/enroll".into(), h, serde_json::json!({ "code": format!("{i:0>26}"), "join_request": "x" }).to_string()).await.0;
            codes.push(c);
        }
        assert!(codes[..10].iter().all(|c| *c == 403));
        assert!(codes[10..].iter().all(|c| *c == 429), "{codes:?}");
        // une autre IP n'est pas affectée
        let h2: &'static [(&str, &str)] = &[("CF-Connecting-IP", "203.0.113.10")];
        assert_eq!(call(addr, "POST", "/api/enroll".into(), h2, r#"{"code":"0","join_request":"x"}"#.into()).await.0, 403);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn enrolement_fail_fast_sans_ecriture() {
        let (addr, dir, _s) = start().await;
        let v: serde_json::Value = serde_json::from_str(&call(addr, "POST", "/api/codes".into(), ALICE, r#"{"ttl_secs":900,"max_uses":1}"#.into()).await.1).unwrap();
        let code = code_of(v["url"].as_str().unwrap());
        let snap = || std::fs::read(dir.join("authority/portal-codes.json")).ok();
        let before = snap();
        let big = serde_json::json!({ "code": code, "join_request": "A".repeat(ENROLL_MAX_BODY) }).to_string();
        let t = std::time::Instant::now();
        // trop gros, JSON invalide, code inconnu (avec JoinRequest énorme mais sous la limite) : 403 immédiat
        for body in [big, "pas du json".to_string(), serde_json::json!({ "code": "0".repeat(26), "join_request": "A".repeat(8000) }).to_string()] {
            assert_eq!(call(addr, "POST", "/api/enroll".into(), &[], body).await.0, 403);
        }
        assert!(t.elapsed() < std::time::Duration::from_millis(500), "rejets rapides : {:?}", t.elapsed());
        assert_eq!(snap(), before, "aucune écriture du magasin de codes");
    }

    /// Mesh autonome (Contrats v27) : l'autorité crée un code localement, sert SEULEMENT les routes publiques sur son adresse locale
    /// (aucune URL publique) ; un second nœud rejoint par le lien `http://<ip>:<port>/j/<code>#ak=…&lan=…`.
    #[tokio::test(flavor = "multi_thread")]
    async fn mesh_autonome_adhesion_par_lien_local_sans_url_publique() {
        let auth = tmp();
        mesh_node::create::create_mesh(
            &auth,
            &mesh_node::create::CreateOptions {
                mesh_name: "maison".into(),
                node_name: "tablette".into(),
                cidr: Some("10.90.0.0/16".parse().unwrap()),
                listen_port: 51820,
                default_roles: vec!["member".into(), "invite".into()],
            },
        )
        .unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let st = PortalState::new(PortalConfig { addr: addr.to_string(), state_dir: auth.clone(), ..Default::default() }).unwrap();
        assert_eq!(st.public_url, format!("http://{addr}"), "sans URL publique : l'adresse locale sert de base");
        let (tx, rx) = watch::channel(false);
        tokio::spawn(serve_public(l, st.clone(), rx));
        // routes privées (identité lue dans des en-têtes) : absentes du serveur local, même avec un en-tête forgé
        let (code, _) = tokio::task::spawn_blocking(move || http(addr, "GET", "/api/codes", &[("X-Auth-Request-Email", "x@y.z")], "")).await.unwrap();
        assert_eq!(code, 404);
        let c = st.create_local_code("tablette", 900, 1, "OnePlus").unwrap();
        let link = mesh_node::local_join_link(addr, c["code"].as_str().unwrap(), c["ak"].as_str().unwrap(), 51820);
        let second = tmp();
        let cert = mesh_node::join_with_url(&second, &link, "oneplus", 51820, &[]).await.unwrap();
        assert_eq!(cert.roles, ["member", "invite"], "rôles par défaut du mesh");
        assert!(cert.mesh_ip.octets()[..2] == [10, 90]);
        let n = mesh_node::load(&second).unwrap();
        assert_eq!(n.mesh.name, "maison");
        // pas de relais WSS vers un téléphone ; premier pair = l'adresse locale de l'autorité
        assert_eq!(n.config.relay_url, None);
        assert!(n.config.seeds.contains(&format!("{}:51820", addr.ip())), "seeds : {:?}", n.config.seeds);
        // usage unique : le même lien ne sert plus
        assert!(mesh_node::join_with_url(&tmp(), &link, "autre", 51820, &[]).await.is_err());
        // un code révoqué est refusé
        let c2 = st.create_local_code("tablette", 900, 1, "x").unwrap();
        assert!(st.revoke_local_code(c2["id"].as_str().unwrap()));
        let link2 = mesh_node::local_join_link(addr, c2["code"].as_str().unwrap(), c2["ak"].as_str().unwrap(), 51820);
        assert!(mesh_node::join_with_url(&tmp(), &link2, "autre", 51820, &[]).await.is_err());
        let _ = tx;
    }
}
