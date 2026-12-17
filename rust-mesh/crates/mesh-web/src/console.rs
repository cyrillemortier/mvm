//! Console d'administration du mesh, réservée au réseau local (Contrats v17).
//!
//! Servie par chaque réplique d'autorité sur `MESH_CONSOLE_ADDR` (l'IP du POD, jamais l'IP mesh : un pair du mesh,
//! même en 4G, ne la joint pas). Publiée par Traefik sur le seul nom interne (`*.priv.example.internal`, résolu par le DNS de
//! la maison, jamais par le tunnel Cloudflare). Pas de compte : l'accès au réseau local fait foi, comme pour les autres
//! consoles internes du homelab. Défenses en profondeur : refus d'une requête portant `Cf-Connecting-Ip` (venue du tunnel)
//! ou d'une source dans le CIDR du mesh ; écritures avec l'en-tête anti-CSRF `X-Requested-With: mesh-console`.
//!
//! - `GET /` : page (carte, nœuds, sorties, invitations) ;
//! - `GET /api/console/overview` : mesh, statut de la réplique (pairs, topologie, sorties), registre des nœuds, codes ;
//! - `POST /api/console/codes`, `DELETE /api/console/codes/{id}` : invitations (QR et lien) ;
//! - `POST /api/console/nodes/{node}/role` (`{role, grant}`) : `invite` ou `exit` ;
//! - `POST /api/console/nodes/{node}/revoke` (`{reason}`) ;
//! - `/api/console/login/…` : connexion OIDC d'un administrateur pour les étapes sensibles, si exigée (Contrats v34) ;
//! - `/api/console/federation…` : accords de fédération (offre, lien collé, accords, révocation ; Contrats v32).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::codes::CodeError;
use crate::portal::{PortalState, code_json, generic_error, json_resp, now};
use crate::relay::LocalPortal;

/// Durée d'une invitation créée par la console : 1 minute à 7 jours.
const MIN_TTL: u64 = 60;
const MAX_TTL: u64 = 604_800;
/// Propriétaire inscrit sur les codes créés par la console.
const OWNER: &str = "console";
/// Rôles modifiables depuis la console (`authority` reste en ligne de commande).
const ROLES: [&str; 5] = ["invite", "exit", "dns", "egress-gateway", "site-gateway"];

#[derive(Clone)]
struct ConsoleState {
    portal: LocalPortal,
}

fn refuse(code: StatusCode, msg: &str) -> Response {
    json_resp(code, json!({ "error": msg }))
}

/// Vérifie `MESH_CONSOLE_ALLOW` (liste de CIDR/IP séparés par virgules, ex. `127.0.0.1/32,192.168.100.0/24`).
/// Si la variable est définie et non vide, seules ces adresses peuvent accéder à la console.
fn console_ip_allowed(ip: IpAddr) -> bool {
    let Ok(allow) = std::env::var("MESH_CONSOLE_ALLOW") else { return true };
    let allow = allow.trim();
    if allow.is_empty() {
        return true;
    }
    allow.split(',').map(str::trim).filter(|s| !s.is_empty()).any(|entry| {
        if let Ok(net) = entry.parse::<ipnet::IpNet>() {
            net.contains(&ip)
        } else if let Ok(exact) = entry.parse::<IpAddr>() {
            exact == ip
        } else {
            false
        }
    })
}

/// Contrôle commun : pas de requête venue du tunnel, pas de source dans le mesh, respect de `MESH_CONSOLE_ALLOW` ; écriture = en-tête anti-CSRF.
fn guard(st: &ConsoleState, peer: SocketAddr, h: &HeaderMap, write: bool) -> Result<Arc<PortalState>, Response> {
    if h.contains_key("cf-connecting-ip") || !console_ip_allowed(peer.ip()) {
        return Err(refuse(StatusCode::FORBIDDEN, "console réservée au réseau local"));
    }
    if write && h.get("x-requested-with").and_then(|v| v.to_str().ok()) != Some("mesh-console") {
        return Err(refuse(StatusCode::FORBIDDEN, "requête refusée"));
    }
    let Some(p) = (st.portal)() else {
        return Err(refuse(StatusCode::SERVICE_UNAVAILABLE, "cette réplique n'a pas (encore) le mesh"));
    };
    if let Ok(n) = mesh_node::load(&p.cfg.state_dir) {
        let in_mesh = match peer.ip() {
            IpAddr::V4(ip) => n.mesh.address_space.contains(&ip),
            IpAddr::V6(ip6) => mesh_core::ipv6::mesh_prefix(&n.mesh.mesh_id).contains(&ip6),
        };
        if in_mesh {
            return Err(refuse(StatusCode::FORBIDDEN, "console réservée au réseau local"));
        }
    }
    Ok(p)
}

async fn index(ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    if h.contains_key("cf-connecting-ip") || !console_ip_allowed(peer.ip()) {
        return (StatusCode::FORBIDDEN, "console réservée au réseau local\n").into_response();
    }
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        crate::pages::console_page(),
    )
        .into_response()
}

/// Statut de cette réplique (écrit par le moteur toutes les ~2 s) ; `None` s'il est absent ou vieux de plus d'une minute.
fn local_status(dir: &std::path::Path) -> Option<crate::status::StatusDto> {
    let st: mesh_dataplane::Status = serde_json::from_slice(&std::fs::read(mesh_node::status_file(dir)).ok()?).ok()?;
    (now().saturating_sub(st.updated_at) <= 60).then(|| crate::status::to_dto(&st))
}

async fn overview(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    let p = match guard(&st, peer, &h, false) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let dir = p.cfg.state_dir.clone();
    let res = tokio::task::spawn_blocking(move || (mesh_node::list_nodes(&dir), local_status(&dir))).await;
    let Ok((nodes, status)) = res else { return generic_error(StatusCode::INTERNAL_SERVER_ERROR) };
    let nodes = match nodes {
        Ok(n) => n,
        Err(e) => {
            warn!(error = %e, "console : registre illisible");
            return generic_error(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let mid = p.mesh_uuid.replace('-', "").parse::<mesh_core::MeshId>().ok();
    let nodes: Vec<_> = nodes
        .iter()
        .map(|n| {
            let id = n.node_id.to_string();
            let peer = status.as_ref().and_then(|s| s.peers.iter().find(|q| q.node_id == id));
            let is_self = status.as_ref().is_some_and(|s| s.node_id == id);
            let exit_v6 = status.as_ref().and_then(|s| s.exit_nodes.iter().find(|x| x.node_id == id).map(|x| x.v6));
            let ip6 = mid
                .map(|m| mesh_core::ipv6::mesh_ip6(&m, n.mesh_ip).to_string())
                .or_else(|| peer.and_then(|q| q.mesh_ip6.map(|a| a.to_string())));
            let routes: Vec<String> = if !n.routes.is_empty() {
                n.routes.iter().map(ToString::to_string).collect()
            } else {
                peer.map(|q| q.routes.clone()).unwrap_or_default()
            };
            json!({ "node_id": id, "name": n.name, "mesh_ip": n.mesh_ip, "mesh_ip6": ip6, "routes": routes,
                    "serial": n.serial, "expires_at": n.expires_at,
                    "revoked": n.revoked, "owner": n.owner, "roles": n.roles, "is_self": is_self,
                    "online": is_self || peer.is_some_and(|q| !q.offline && q.last_handshake_secs.is_some_and(|s| s < 180)),
                    "version": if is_self {
                        Some(status.as_ref().map(|s| s.version.clone()).filter(|v| !v.is_empty()).unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()))
                    } else {
                        peer.and_then(|q| q.version.clone())
                    },
                    "path": peer.map(|q| q.path.clone()), "rtt_ms": peer.and_then(|q| q.rtt_ms),
                    "last_handshake_secs": peer.and_then(|q| q.last_handshake_secs), "endpoint": peer.and_then(|q| q.endpoint.clone()), "nat_type": if is_self { status.as_ref().map(|s| s.nat_type) } else { peer.map(|q| q.nat_type) },
                    "rx_bytes": peer.map(|q| q.rx_bytes), "tx_bytes": peer.map(|q| q.tx_bytes),
                    "exit_v6": exit_v6,
                    "ssh_port": if is_self { status.as_ref().and_then(|s| s.ssh_port) } else { peer.and_then(|q| q.ssh_port) },
                    "screen_proto": if is_self { status.as_ref().and_then(|s| s.screen_proto.clone()) } else { peer.and_then(|q| q.screen_proto.clone()) },
                    "capabilities": if is_self { status.as_ref().map(|s| s.capabilities.clone()) } else { peer.map(|q| q.capabilities.clone()) }.unwrap_or_default() })
        })
        .collect();
    let codes: Vec<_> = p.store.list(None, now()).iter().map(|e| code_json(&p, e)).collect();
    let dns_suffix = format!("{}.mesh", p.mesh_name);
    json_resp(
        StatusCode::OK,
        json!({ "login_required": p.login_required(), "mesh": { "name": p.mesh_name, "uuid": p.mesh_uuid, "fingerprint": p.fingerprint,
                          "dns_suffix": dns_suffix, "public_url": p.public_url, "private_url": p.cfg.private_url },
                "status": status, "nodes": nodes, "codes": codes }),
    )
}

#[derive(Deserialize)]
struct NewCode {
    ttl_secs: u64,
    max_uses: u32,
    #[serde(default)]
    note: String,
    #[serde(default)]
    can_invite: bool,
    /// L'enrôlement avec ce code exige la connexion OIDC du porteur (Contrats v34) ; seulement si la connexion est exigée.
    #[serde(default)]
    require_login: bool,
}

fn qr_svg(text: &str) -> Option<String> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some(code.render::<qrcode::render::svg::Color>().min_dimensions(240, 240).quiet_zone(true).build())
}

async fn create_code(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(n) = serde_json::from_slice::<NewCode>(&body) else { return generic_error(StatusCode::BAD_REQUEST) };
    if !(MIN_TTL..=MAX_TTL).contains(&n.ttl_secs) || n.note.chars().count() > 80 {
        return generic_error(StatusCode::BAD_REQUEST);
    }
    if n.require_login && !p.login_required() {
        return refuse(StatusCode::BAD_REQUEST, "connexion Keycloak non exigée sur ce mesh (Keycloak non configuré ou MESH_FEDERATION_REQUIRE_LOGIN absent)");
    }
    let p2 = p.clone();
    let res = tokio::task::spawn_blocking(move || p2.store.create_ext(OWNER, OWNER, "link", n.ttl_secs, n.max_uses, &n.note, n.can_invite, n.require_login, now())).await;
    match res {
        Ok(Ok(e)) => {
            info!(uses = e.max_uses, ttl = e.expires_at.saturating_sub(e.created_at), "console : invitation créée");
            let mut v = code_json(&p, &e);
            v["qr_svg"] = json!(qr_svg(&p.link(&e.code)));
            json_resp(StatusCode::OK, v)
        }
        Ok(Err(CodeError::Limit(m))) => json_resp(StatusCode::TOO_MANY_REQUESTS, json!({ "error": m })),
        Ok(Err(CodeError::Param(_))) => generic_error(StatusCode::BAD_REQUEST),
        _ => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn revoke_code(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path(cid): Path<String>) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let ok = tokio::task::spawn_blocking(move || p.store.revoke(&cid, None)).await.unwrap_or(false);
    if ok { json_resp(StatusCode::OK, json!({ "ok": true })) } else { generic_error(StatusCode::NOT_FOUND) }
}

#[derive(Deserialize)]
struct RoleChange {
    role: String,
    grant: bool,
}

async fn set_role(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path(node): Path<String>, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(c) = serde_json::from_slice::<RoleChange>(&body) else { return generic_error(StatusCode::BAD_REQUEST) };
    if !ROLES.contains(&c.role.as_str()) {
        return refuse(StatusCode::BAD_REQUEST, "rôle non modifiable depuis la console (invite, exit)");
    }
    let dir = p.cfg.state_dir.clone();
    match tokio::task::spawn_blocking(move || mesh_node::set_role(&dir, &node, &c.role, c.grant)).await {
        Ok(Ok(rec)) => {
            info!(node = %rec.name, roles = ?rec.roles, "console : rôles modifiés");
            json_resp(StatusCode::OK, json!({ "ok": true, "roles": rec.roles }))
        }
        Ok(Err(e)) => refuse(StatusCode::BAD_REQUEST, &format!("{e:#}")),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

#[derive(Deserialize)]
struct TagChange {
    tag: String,
    grant: bool,
}

async fn set_tag(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path(node): Path<String>, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(c) = serde_json::from_slice::<TagChange>(&body) else { return generic_error(StatusCode::BAD_REQUEST) };
    let dir = p.cfg.state_dir.clone();
    match tokio::task::spawn_blocking(move || mesh_node::set_tag(&dir, &node, &c.tag, !c.grant)).await {
        Ok(Ok(rec)) => {
            info!(node = %rec.name, roles = ?rec.roles, "console : étiquette modifiée");
            json_resp(StatusCode::OK, json!({ "ok": true, "roles": rec.roles }))
        }
        Ok(Err(e)) => refuse(StatusCode::BAD_REQUEST, &format!("{e:#}")),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

#[derive(Deserialize)]
struct Revoke {
    #[serde(default)]
    reason: String,
}

async fn revoke_node(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path(node): Path<String>, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let r = serde_json::from_slice::<Revoke>(&body).unwrap_or(Revoke { reason: String::new() });
    let reason = if r.reason.trim().is_empty() { "révoqué depuis la console".to_string() } else { r.reason.chars().take(120).collect() };
    let dir = p.cfg.state_dir.clone();
    // Une réplique d'autorité ne se révoque pas depuis la console (perte de quorum) : CLI seulement.
    let res = tokio::task::spawn_blocking(move || {
        let target = mesh_node::list_nodes(&dir)?
            .into_iter()
            .find(|n| !n.revoked && (n.name == node || n.node_id.to_string().starts_with(&node)))
            .ok_or_else(|| anyhow::anyhow!("nœud inconnu ou déjà révoqué"))?;
        if target.roles.iter().any(|r| r == "authority") {
            anyhow::bail!("une réplique d'autorité ne se révoque pas depuis la console");
        }
        mesh_node::revoke(&dir, &target.node_id.to_string(), &reason)
    })
    .await;
    match res {
        Ok(Ok((entry, signed))) => {
            info!(node = %entry.node_id.short(), "console : nœud révoqué");
            p.push_crl(signed);
            json_resp(StatusCode::OK, json!({ "ok": true }))
        }
        Ok(Err(e)) => refuse(StatusCode::BAD_REQUEST, &format!("{e:#}")),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

#[derive(Deserialize)]
struct NewOffer {
    exports: mesh_core::federation::Exports,
    duration_days: u64,
    /// Connexion Keycloak d'un administrateur (Contrats v34), si le mesh l'exige.
    #[serde(default)]
    login_id: Option<String>,
}

#[derive(Deserialize)]
struct LinkReq {
    link: String,
    #[serde(default)]
    exports: mesh_core::federation::Exports,
    #[serde(default)]
    login_id: Option<String>,
}

/// Exécute une action de fédération (bloquante : fichiers, HTTP vers l'autre autorité) et la met en réponse JSON.
async fn fed_run<F>(p: Arc<PortalState>, f: F) -> Response
where
    F: FnOnce(&PortalState) -> Result<serde_json::Value, String> + Send + 'static,
{
    match tokio::task::spawn_blocking(move || f(&p)).await {
        Ok(Ok(v)) => json_resp(StatusCode::OK, v),
        Ok(Err(e)) => refuse(StatusCode::BAD_REQUEST, &e),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn fed_overview(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    match guard(&st, peer, &h, false) {
        Ok(p) => fed_run(p, |p| Ok(crate::federation::overview(p))).await,
        Err(r) => r,
    }
}

async fn mig_overview(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    match guard(&st, peer, &h, false) {
        Ok(p) => fed_run(p, crate::migration::overview).await,
        Err(r) => r,
    }
}

async fn mig_campaign(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(n) = serde_json::from_slice::<crate::migration::NewCampaign>(&body) else { return generic_error(StatusCode::BAD_REQUEST) };
    fed_run(p, move |p| crate::migration::create_campaign(p, n)).await
}

async fn mig_start(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(n) = serde_json::from_slice::<crate::migration::StartMigration>(&body) else { return generic_error(StatusCode::BAD_REQUEST) };
    fed_run(p, move |p| crate::migration::start(p, n)).await
}

async fn mig_cancel(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    match guard(&st, peer, &h, true) {
        Ok(p) => fed_run(p, crate::migration::cancel).await,
        Err(r) => r,
    }
}

async fn fed_offer(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(n) = serde_json::from_slice::<NewOffer>(&body) else { return generic_error(StatusCode::BAD_REQUEST) };
    fed_run(p, move |p| crate::federation::create_offer(p, n.exports, n.duration_days, n.login_id.as_deref())).await
}

async fn fed_offer_delete(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let ok = tokio::task::spawn_blocking(move || p.store.revoke(&id, Some("console"))).await.unwrap_or(false);
    if ok { json_resp(StatusCode::OK, json!({ "ok": true })) } else { generic_error(StatusCode::NOT_FOUND) }
}

async fn fed_preview(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(n) = serde_json::from_slice::<LinkReq>(&body) else { return generic_error(StatusCode::BAD_REQUEST) };
    fed_run(p, move |p| crate::federation::preview(p, &n.link)).await
}

async fn fed_accept(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(n) = serde_json::from_slice::<LinkReq>(&body) else { return generic_error(StatusCode::BAD_REQUEST) };
    fed_run(p, move |p| crate::federation::accept(p, &n.link, n.exports, n.login_id.as_deref())).await
}

async fn login_start(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    fed_run(p, |p| p.login_start()).await
}

async fn login_status(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let p = match guard(&st, peer, &h, false) {
        Ok(p) => p,
        Err(r) => return r,
    };
    json_resp(StatusCode::OK, p.login_status(&id))
}

async fn fed_revoke(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path((mesh, serial)): Path<(String, u64)>) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    fed_run(p, move |p| crate::federation::revoke(p, &mesh, serial)).await
}

/// Politique réseau distribuée (`NetworkPolicy`, `v0.13.0`).
async fn get_policy(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    let p = match guard(&st, peer, &h, false) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let dir = p.cfg.state_dir.clone();
    match tokio::task::spawn_blocking(move || mesh_node::policy::load_network_policy(&dir)).await {
        Ok(pol) => json_resp(StatusCode::OK, json!({ "ok": true, "policy": pol.unwrap_or_default() })),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn set_policy(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(pol) = serde_json::from_slice::<mesh_core::NetworkPolicy>(&body) else {
        return generic_error(StatusCode::BAD_REQUEST);
    };
    let dir = p.cfg.state_dir.clone();
    let mesh_id: mesh_core::MeshId = match p.mesh_uuid.replace('-', "").parse() {
        Ok(id) => id,
        Err(_) => return generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    };
    match tokio::task::spawn_blocking(move || mesh_node::policy::set_network_policy(&dir, pol, mesh_id)).await {
        Ok(Ok(())) => json_resp(StatusCode::OK, json!({ "ok": true })),
        Ok(Err(e)) => refuse(StatusCode::BAD_REQUEST, &format!("{e:#}")),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

#[derive(Deserialize)]
struct ElevateBody {
    role: mesh_core::NodeRole,
    id_token: String,
}

/// Élévation de rôle `Endpoint → Admin` (ou rétrogradation) vérifiée par jeton OIDC Entra ID / Keycloak (`v0.13.0`).
async fn elevate_node(
    State(st): State<ConsoleState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(req) = serde_json::from_slice::<ElevateBody>(&body) else {
        return generic_error(StatusCode::BAD_REQUEST);
    };
    let dir = p.cfg.state_dir.clone();
    match tokio::task::spawn_blocking(move || {
        mesh_node::policy::elevate_role_with_oidc(&dir, &node, req.role, &req.id_token, None, mesh_core::now_secs())
    })
    .await
    {
        Ok(Ok((rec, id))) => {
            info!(node = %rec.name, actor = %id.owner, role = %req.role, "console : élévation de rôle SSO validée");
            json_resp(StatusCode::OK, json!({ "ok": true, "roles": rec.roles, "node_role": rec.node_role(), "actor": id.owner }))
        }
        Ok(Err(e)) => refuse(StatusCode::FORBIDDEN, &format!("{e:#}")),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Politique Egress & Multi-Sites (`v0.15.0`, réservée aux administrateurs / console locale).
async fn get_egress(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    let p = match guard(&st, peer, &h, false) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let dir = p.cfg.state_dir.clone();
    match tokio::task::spawn_blocking(move || {
        let egress = mesh_node::policy::load_egress_policy(&dir).unwrap_or_default();
        let events = mesh_node::policy::read_egress_events(&dir, 100);
        let status_file_snap = std::fs::read(mesh_node::status_file(&dir))
            .ok()
            .and_then(|b| serde_json::from_slice::<mesh_dataplane::Status>(&b).ok())
            .and_then(|s| s.egress);
        let mut stats = status_file_snap
            .as_ref()
            .map(|s| s.stats.clone())
            .unwrap_or_default();
        if stats.denied == 0 && stats.alerts == 0 {
            for ev in &events {
                match ev.action {
                    mesh_core::EgressAction::Allow => stats.allowed += 1,
                    mesh_core::EgressAction::Deny => stats.denied += 1,
                    mesh_core::EgressAction::Alert => stats.alerts += 1,
                }
            }
        }
        let status = mesh_core::EgressStatusSnapshot {
            mode: egress.mode,
            kill_switch_locked: egress.kill_switch_locked,
            active_gateway: status_file_snap
                .as_ref()
                .and_then(|s| s.active_gateway.clone())
                .or_else(|| egress.egress_gateways.first().cloned()),
            filter_enabled: egress.filter.enabled,
            site_gateways_count: egress.site_gateways.len(),
            dns_proxy_running: status_file_snap.as_ref().is_some_and(|s| s.dns_proxy_running),
            kill_switch_applied: status_file_snap.as_ref().is_some_and(|s| s.kill_switch_applied),
            blocked_packets: stats.denied,
            upload_alerts: stats.alerts,
            stats,
        };
        (egress, events, status)
    })
    .await
    {
        Ok((egress, events, status)) => json_resp(
            StatusCode::OK,
            json!({
                "ok": true,
                "egress": egress,
                "status": status,
                "events": events,
                "health_preset": mesh_core::EgressFilterPolicy::health_preset(),
            }),
        ),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn set_egress(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Bytes) -> Response {
    let p = match guard(&st, peer, &h, true) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(egress) = serde_json::from_slice::<mesh_core::EgressPolicy>(&body) else {
        return generic_error(StatusCode::BAD_REQUEST);
    };
    let dir = p.cfg.state_dir.clone();
    let mesh_id: mesh_core::MeshId = match p.mesh_uuid.replace('-', "").parse() {
        Ok(id) => id,
        Err(_) => return generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    };
    match tokio::task::spawn_blocking(move || mesh_node::policy::set_egress_policy(&dir, egress, mesh_id, None)).await {
        Ok(Ok(())) => {
            info!("console : politique Egress & Multi-Sites mise à jour");
            json_resp(StatusCode::OK, json!({ "ok": true }))
        }
        Ok(Err(e)) => refuse(StatusCode::BAD_REQUEST, &format!("{e:#}")),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn get_egress_events(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    let p = match guard(&st, peer, &h, false) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let dir = p.cfg.state_dir.clone();
    match tokio::task::spawn_blocking(move || mesh_node::policy::read_egress_events(&dir, 200)).await {
        Ok(events) => json_resp(StatusCode::OK, json!({ "ok": true, "events": events })),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Journal d'audit de l'autorité (`v0.13.0`).
async fn get_audit(State(st): State<ConsoleState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    let p = match guard(&st, peer, &h, false) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let dir = p.cfg.state_dir.clone();
    match tokio::task::spawn_blocking(move || mesh_node::policy::read_audit(&dir, 100)).await {
        Ok(entries) => json_resp(StatusCode::OK, json!({ "ok": true, "entries": entries })),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Extrait la valeur du paramètre de requête `format` depuis `uri.query()`.
fn query_param<'a>(uri: &'a Uri, key: &str) -> Option<&'a str> {
    uri.query()?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then_some(v)
    })
}

/// Export du journal d'audit chaîné & signé (`v0.14.0`) : `?format=json|syslog`.
async fn export_audit(
    State(st): State<ConsoleState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    uri: Uri,
) -> Response {
    let p = match guard(&st, peer, &h, false) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let fmt = query_param(&uri, "format").unwrap_or("json").to_ascii_lowercase();
    let dir = p.cfg.state_dir.clone();
    let host = p.mesh_name.clone();
    match fmt.as_str() {
        "json" | "jsonl" => match tokio::task::spawn_blocking(move || mesh_node::policy::export_signed_audit_jsonl(&dir)).await {
            Ok(Ok(body)) => (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response(),
            Ok(Err(e)) => refuse(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
        },
        "syslog" | "rfc5424" => match tokio::task::spawn_blocking(move || mesh_node::policy::export_signed_audit_syslog(&dir, &host)).await {
            Ok(Ok(body)) => (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response(),
            Ok(Err(e)) => refuse(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
        },
        other => refuse(
            StatusCode::BAD_REQUEST,
            &format!("format d'export inconnu « {other} » (attendu : json ou syslog)"),
        ),
    }
}

/// Vérification cryptographique (chaînage SHA-256 + signatures Ed25519) du journal d'audit (`v0.14.0`).
async fn verify_audit(
    State(st): State<ConsoleState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Response {
    let p = match guard(&st, peer, &h, false) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let dir = p.cfg.state_dir.clone();
    match tokio::task::spawn_blocking(move || mesh_node::policy::verify_signed_audit(&dir)).await {
        Ok(Ok(report)) => json_resp(
            StatusCode::OK,
            json!({
                "ok": true,
                "valid": report.valid,
                "entries_checked": report.entries_checked,
                "first_seq": report.first_seq,
                "last_seq": report.last_seq,
                "last_hash": report.last_hash,
                "retention_days": mesh_audit::DEFAULT_RETENTION_DAYS,
                "error": serde_json::Value::Null,
            }),
        ),
        Ok(Err(e)) => json_resp(
            StatusCode::OK,
            json!({
                "ok": true,
                "valid": false,
                "entries_checked": 0,
                "retention_days": mesh_audit::DEFAULT_RETENTION_DAYS,
                "error": e.to_string(),
            }),
        ),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// `GET /api/console/modules` : état des modules sidecars (licence, source P2P vs Tower PQ, intégrité).
async fn get_modules(
    State(st): State<ConsoleState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Response {
    let p = match guard(&st, peer, &h, false) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let dir = p.cfg.state_dir.clone();
    match tokio::task::spawn_blocking(move || {
        let status_path = dir.join("modules").join("modules-status.json");
        let mut snap = std::fs::read(&status_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<mesh_core::ModulesStatusSnapshot>(&b).ok())
            .unwrap_or_default();
        if let Some(pol) = mesh_node::license::effective_license(&dir, None, now()) {
            for m in pol.enabled_modules {
                if !snap.enabled_modules.contains(&m) {
                    snap.enabled_modules.push(m);
                }
            }
        }
        snap
    })
    .await
    {
        Ok(snap) => json_resp(
            StatusCode::OK,
            json!({
                "ok": true,
                "enabled_modules": snap.enabled_modules,
                "modules": snap.modules,
                "tower_downloads": snap.tower_downloads,
                "mesh_peer_downloads": snap.mesh_peer_downloads,
                "local_cache_hits": snap.local_cache_hits,
            }),
        ),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Routes de la console. `portal` : état de l'autorité résolu à chaque requête (une réplique admise après le démarrage
/// la sert aussi).
pub fn console_router(portal: LocalPortal) -> Router {
    let st = ConsoleState { portal };
    Router::new()
        .route("/", get(index))
        .route("/api/console/overview", get(overview))
        .route("/api/console/codes", post(create_code))
        .route("/api/console/codes/{id}", delete(revoke_code))
        .route("/api/console/nodes/{node}/role", post(set_role))
        .route("/api/console/nodes/{node}/elevate", post(elevate_node))
        .route("/api/console/nodes/{node}/tag", post(set_tag))
        .route("/api/console/nodes/{node}/revoke", post(revoke_node))
        .route("/api/console/policy", get(get_policy).post(set_policy))
        .route("/api/console/egress", get(get_egress).post(set_egress))
        .route("/api/console/egress/events", get(get_egress_events))
        .route("/api/console/modules", get(get_modules))
        .route("/api/console/audit", get(get_audit))
        .route("/api/console/audit/export", get(export_audit))
        .route("/api/console/audit/verify", get(verify_audit))
        .route("/api/console/login/start", post(login_start))
        .route("/api/console/login/{id}", get(login_status))
        .route("/api/console/federation", get(fed_overview))
        .route("/api/console/migration", get(mig_overview).delete(mig_cancel))
        .route("/api/console/migration/campaigns", post(mig_campaign))
        .route("/api/console/migration/start", post(mig_start))
        .route("/api/console/federation/offers", post(fed_offer))
        .route("/api/console/federation/offers/{id}", delete(fed_offer_delete))
        .route("/api/console/federation/preview", post(fed_preview))
        .route("/api/console/federation/accept", post(fed_accept))
        .route("/api/console/federation/{mesh}/{serial}/revoke", post(fed_revoke))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(st)
}

pub async fn serve_console(
    listener: tokio::net::TcpListener,
    portal: LocalPortal,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    axum::serve(listener, console_router(portal).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|v| *v).await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portal::PortalConfig;
    use crate::testutil::http_from;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-console-test-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    const W: &[(&str, &str)] = &[("X-Requested-With", "mesh-console"), ("Content-Type", "application/json")];

    struct Env {
        addr: SocketAddr,
        dir: PathBuf,
        _stop: watch::Sender<bool>,
    }

    /// Mesh 10.73.0.0/16 (autorité « auth ») + « tel » (member) ; la console écoute sur 127.0.0.1 (hors du mesh).
    async fn start() -> Env {
        start_in("10.73.0.0/16").await
    }

    async fn start_in(cidr: &str) -> Env {
        let dir = tmp();
        mesh_node::init_mesh(
            &dir,
            &mesh_node::InitOptions { mesh_name: "m".into(), cidr: cidr.parse().unwrap(), node_name: "auth".into(), listen_port: 51820, routes: vec![] },
        )
        .unwrap();
        let req = mesh_node::create_join_request(&tmp(), "tel", 51820).unwrap();
        mesh_node::admit(&dir, &req, &mesh_node::AdmitOptions { ip: cidr.starts_with("127.").then(|| Ipv4Addr::new(127, 0, 0, 2)), ..Default::default() }).unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let st = PortalState::new(PortalConfig {
            addr: addr.to_string(),
            state_dir: dir.clone(),
            public_url: Some("https://mesh.test".into()),
            private_url: Some("https://mesh.priv.test".into()),
            admin_group: "admins".into(),
            ..Default::default()
        })
        .unwrap();
        let portal: LocalPortal = Arc::new(move || Some(st.clone()));
        let (tx, rx) = watch::channel(false);
        tokio::spawn(serve_console(l, portal, rx));
        Env { addr, dir, _stop: tx }
    }

    async fn call(e: &Env, m: &'static str, p: &str, h: &'static [(&'static str, &'static str)], b: &str) -> (u16, serde_json::Value) {
        let (addr, p, b) = (e.addr, p.to_string(), b.to_string());
        let (c, t) = tokio::task::spawn_blocking(move || http_from(Some(Ipv4Addr::LOCALHOST), addr, m, &p, h, &b)).await.unwrap();
        (c, serde_json::from_str(&t).unwrap_or(serde_json::Value::Null))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn console_vue_invitation_roles_et_revocation() {
        let e = start().await;
        // page et vue d'ensemble
        let (c, _) = call(&e, "GET", "/", &[], "").await;
        assert_eq!(c, 200);
        let (c, v) = call(&e, "GET", "/api/console/overview", &[], "").await;
        assert_eq!(c, 200);
        assert_eq!(v["mesh"]["name"], "m");
        assert_eq!(v["mesh"]["private_url"], "https://mesh.priv.test");
        let nodes = v["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        let tel = nodes.iter().find(|n| n["name"] == "tel").unwrap()["node_id"].as_str().unwrap().to_string();
        // invitation : QR + lien
        let (c, v) = call(&e, "POST", "/api/console/codes", W, r#"{"ttl_secs":900,"max_uses":1,"note":"tel2"}"#).await;
        assert_eq!(c, 200, "{v}");
        assert!(v["url"].as_str().unwrap().starts_with("https://mesh.test/j/"));
        assert!(v["qr_svg"].as_str().unwrap().contains("<svg"));
        let id = v["id"].as_str().unwrap().to_string();
        let (_, v) = call(&e, "GET", "/api/console/overview", &[], "").await;
        assert_eq!(v["codes"].as_array().unwrap().len(), 1);
        let (c, _) = call(&e, "DELETE", &format!("/api/console/codes/{id}"), W, "").await;
        assert_eq!(c, 200);
        // rôles : invite et exit seulement ; étiquettes tag:<nom> via /tag
        let (c, v) = call(&e, "POST", &format!("/api/console/nodes/{tel}/role"), W, r#"{"role":"invite","grant":true}"#).await;
        assert_eq!(c, 200, "{v}");
        assert!(v["roles"].as_array().unwrap().iter().any(|r| r == "invite"));
        let (c, v) = call(&e, "POST", &format!("/api/console/nodes/{tel}/tag"), W, r#"{"tag":"homelab","grant":true}"#).await;
        assert_eq!(c, 200, "{v}");
        assert!(v["roles"].as_array().unwrap().iter().any(|r| r == "tag:homelab"));
        let (c, v) = call(&e, "POST", &format!("/api/console/nodes/{tel}/tag"), W, r#"{"tag":"tag:homelab","grant":false}"#).await;
        assert_eq!(c, 200, "{v}");
        assert!(!v["roles"].as_array().unwrap().iter().any(|r| r == "tag:homelab"));
        let (c, _) = call(&e, "POST", &format!("/api/console/nodes/{tel}/role"), W, r#"{"role":"authority","grant":true}"#).await;
        assert_eq!(c, 400);
        // l'autorité ne se révoque pas depuis la console ; un membre oui
        let (c, _) = call(&e, "POST", "/api/console/nodes/auth/revoke", W, "{}").await;
        assert_eq!(c, 400);
        let (c, v) = call(&e, "POST", &format!("/api/console/nodes/{tel}/revoke"), W, r#"{"reason":"perdu"}"#).await;
        assert_eq!(c, 200, "{v}");
        let (_, v) = call(&e, "GET", "/api/console/overview", &[], "").await;
        assert!(v["nodes"].as_array().unwrap().iter().any(|n| n["name"] == "tel" && n["revoked"] == true));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn console_refuse_tunnel_et_ecriture_sans_en_tete() {
        let e = start().await;
        // requête venue du tunnel Cloudflare : refusée, page comprise
        let (c, _) = call(&e, "GET", "/", &[("Cf-Connecting-Ip", "1.2.3.4")], "").await;
        assert_eq!(c, 403);
        let (c, _) = call(&e, "GET", "/api/console/overview", &[("Cf-Connecting-Ip", "1.2.3.4")], "").await;
        assert_eq!(c, 403);
        // écriture sans l'en-tête anti-CSRF
        let (c, _) = call(&e, "POST", "/api/console/codes", &[("Content-Type", "application/json")], r#"{"ttl_secs":900,"max_uses":1}"#).await;
        assert_eq!(c, 403);
        // durée hors bornes
        let (c, _) = call(&e, "POST", "/api/console/codes", W, r#"{"ttl_secs":10,"max_uses":1}"#).await;
        assert_eq!(c, 400);
    }

    /// Un pair du mesh (source dans le CIDR du mesh) n'a pas accès à la console, même s'il joint son port.
    #[tokio::test(flavor = "multi_thread")]
    async fn console_refuse_une_source_du_mesh() {
        let e = start_in("127.0.0.0/8").await;
        let addr = e.addr;
        let (c, _) = tokio::task::spawn_blocking(move || http_from(Some(Ipv4Addr::new(127, 0, 0, 2)), addr, "GET", "/api/console/overview", &[], "")).await.unwrap();
        assert_eq!(c, 403);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn console_egress_policy_et_evenements() {
        let e = start().await;
        // Lecture initiale (par défaut : direct)
        let (c, v) = call(&e, "GET", "/api/console/egress", &[], "").await;
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["egress"]["mode"], "direct");

        // Sans en-tête anti-CSRF → 403
        let body = serde_json::to_string(&mesh_core::EgressPolicy {
            mode: mesh_core::EgressMode::ForcedExit,
            egress_gateways: vec!["gw-siege".into()],
            kill_switch_locked: true,
            allow_lan: true,
            filter: mesh_core::EgressFilterPolicy::health_preset(),
            site_gateways: vec![mesh_core::SiteGatewayConfig {
                site_id: "lyon".into(),
                site_name: "Centre Lyon".into(),
                gateway_node: "gw-lyon".into(),
                advertised_routes: vec!["192.168.10.0/24".parse().unwrap()],
                advertised_routes_v6: vec![],
                allowed_peer_sites: vec![],
                allow_egress_via_parent: true,
                subnet_acls: Vec::new(),
            }],
        })
        .unwrap();
        let (c, _) = call(&e, "POST", "/api/console/egress", &[("Content-Type", "application/json")], &body).await;
        assert_eq!(c, 403);

        // Avec en-tête anti-CSRF → 200 et persisté dans NetworkPolicy + MeshContext
        let (c, v) = call(&e, "POST", "/api/console/egress", W, &body).await;
        assert_eq!(c, 200, "{v}");
        let (c, v) = call(&e, "GET", "/api/console/egress", &[], "").await;
        assert_eq!(c, 200);
        assert_eq!(v["egress"]["mode"], "forced-exit");
        assert_eq!(v["egress"]["kill_switch_locked"], true);
        assert_eq!(v["egress"]["site_gateways"].as_array().unwrap().len(), 1);

        // Journal d'événements Egress
        mesh_node::policy::append_egress_event(
            &e.dir,
            &mesh_core::EgressAuditEvent {
                timestamp: 1_700_000_000,
                endpoint_id: "poste-1".into(),
                endpoint_name: None,
                action: mesh_core::EgressAction::Deny,
                reason: "blacklist-dns".into(),
                domain_or_sni: Some("wetransfer.com".into()),
                dst_ip: None,
                dst_port: 53,
                protocol: "dns".into(),
                bytes: 0,
            },
        )
        .unwrap();
        let (c, v) = call(&e, "GET", "/api/console/egress/events", &[], "").await;
        assert_eq!(c, 200);
        assert_eq!(v["events"].as_array().unwrap().len(), 1);
        assert_eq!(v["events"][0]["domain_or_sni"], "wetransfer.com");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn console_audit_signe_verify_et_export_json_syslog() {
        let e = start().await;
        let mesh = mesh_node::load(&e.dir).unwrap().mesh;

        // Applique un profil ACL Santé -> crée des entrées chaînées & signées Ed25519
        mesh_node::policy::apply_health_preset(
            &e.dir,
            mesh_core::HealthProfile::ImagerieIotMedical,
            mesh.mesh_id,
            None,
        )
        .unwrap();

        // Vérification cryptographique via API console
        let (c, v) = call(&e, "GET", "/api/console/audit/verify", &[], "").await;
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["valid"], true);
        assert!(v["entries_checked"].as_u64().unwrap() >= 2);
        assert_eq!(v["retention_days"], 365);

        // Export JSON Lines (SIEM)
        let addr = e.addr;
        let (c, jsonl) = tokio::task::spawn_blocking(move || {
            http_from(Some(Ipv4Addr::LOCALHOST), addr, "GET", "/api/console/audit/export?format=json", &[], "")
        })
        .await
        .unwrap();
        assert_eq!(c, 200);
        let entries: Vec<mesh_audit::SignedAuditEntry> = jsonl
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(entries.len() >= 2);
        assert!(mesh_audit::verify_chain(&entries, None).unwrap().valid);

        // Export Syslog RFC 5424
        let (c, syslog) = tokio::task::spawn_blocking(move || {
            http_from(Some(Ipv4Addr::LOCALHOST), addr, "GET", "/api/console/audit/export?format=syslog", &[], "")
        })
        .await
        .unwrap();
        assert_eq!(c, 200);
        assert!(syslog.contains("[rustmesh@65001 "));
        assert!(syslog.contains("HEALTH_PRESET"));

        // Format invalide -> 400
        let (c, _) = call(&e, "GET", "/api/console/audit/export?format=xml", &[], "").await;
        assert_eq!(c, 400);

        // Refus si venant du tunnel Cloudflare
        let (c, _) = call(&e, "GET", "/api/console/audit/verify", &[("Cf-Connecting-Ip", "1.2.3.4")], "").await;
        assert_eq!(c, 403);

        // Falsification sur disque -> verify retourne valid = false
        let audit_path = e.dir.join(mesh_node::policy::SIGNED_AUDIT_LOG_FILE);
        let tampered = std::fs::read_to_string(&audit_path).unwrap().replace("imagerie", "intrus");
        std::fs::write(&audit_path, tampered).unwrap();
        let (c, v) = call(&e, "GET", "/api/console/audit/verify", &[], "").await;
        assert_eq!(c, 200);
        assert_eq!(v["valid"], false);
        assert!(v["error"].as_str().is_some());
    }

    #[tokio::test]
    async fn console_modules_protege_par_garde_local() {
        let e = start().await;
        let snap = mesh_core::ModulesStatusSnapshot {
            enabled_modules: vec!["remote".into()],
            modules: vec![mesh_core::ModuleStatusEntry {
                id: mesh_core::ModuleId::remote(),
                version: "0.16.0".into(),
                target: "x86_64-unknown-linux-gnu".into(),
                sha256: "a".repeat(64),
                enabled: true,
                state: mesh_core::ModuleRuntimeState::Running,
                source: Some(mesh_core::ModuleDownloadSource::MeshPeer),
                source_peer: Some("node-a".into()),
                scopes: mesh_core::default_scopes_for(&mesh_core::ModuleId::remote()),
                verified: true,
                last_error: None,
                updated_at: now(),
            }],
            tower_downloads: 0,
            mesh_peer_downloads: 1,
            local_cache_hits: 0,
        };
        let mod_dir = e.dir.join("modules");
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::write(
            mod_dir.join("modules-status.json"),
            serde_json::to_vec_pretty(&snap).unwrap(),
        )
        .unwrap();

        let (c, v) = call(&e, "GET", "/api/console/modules", &[], "").await;
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["ok"], true);
        assert_eq!(v["enabled_modules"], json!(["remote"]));
        assert_eq!(v["mesh_peer_downloads"], 1);
        assert_eq!(v["modules"][0]["source"], "mesh-peer");

        // Refus si venant du tunnel Cloudflare
        let (c, _) = call(&e, "GET", "/api/console/modules", &[("Cf-Connecting-Ip", "1.2.3.4")], "").await;
        assert_eq!(c, 403);
    }
}
