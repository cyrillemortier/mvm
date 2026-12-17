//! Sidecar GUI d'administration **MVM (Mortier VPN Mesh)**.
//!
//! Conçu selon l'architecture **Core léger + Sidecars signés PQ** :
//! - ne manipule jamais les clés privées WireGuard, Raft ou d'identité ;
//! - communique uniquement avec le démon local via le socket IPC scopé
//!   (`RUSTMESH_IPC_SOCKET` + `RUSTMESH_IPC_SCOPES`) ;
//! - écoute strictement sur `127.0.0.1:<port>` avec un jeton de session éphémère 256 bits
//!   et un en-tête anti-CSRF (`X-Requested-With: mesh-admin-gui`) sur toutes les écritures ;
//! - utilisable sur **Windows**, **Linux**, **macOS** (fenêtre app dédiée) et **Android** (WebView).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ipnet::Ipv4Net;
use mesh_core::{
    AdminScope, EgressPolicy, IngressPolicy, ModuleDeploymentScope, ModuleId,
    ModulePropagationMode, ModuleScope, admin_scope_from_roles, default_scopes_for,
    is_forbidden_sidecar_scope, now_secs, parse_ipc_scope_str,
};
use mesh_ipc::Request;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tracing::{info, warn};

/// Page SPA embarquée (zéro dépendance externe, compatible Windows/Linux/macOS/Android WebView).
pub const UI_HTML: &str = include_str!("ui.html");

/// En-tête anti-CSRF obligatoire sur toutes les requêtes d'écriture (`/api/*` POST).
pub const CSRF_HEADER: &str = "x-requested-with";
pub const CSRF_VALUE: &str = "mesh-admin-gui";
/// En-tête portant le jeton éphémère de session.
pub const TOKEN_HEADER: &str = "x-admin-token";

/// Configuration d'exécution du sidecar `mesh-admin-gui`.
#[derive(Clone, Debug)]
pub struct AdminGuiConfig {
    pub listen: SocketAddr,
    pub ipc_endpoint: String,
    pub scopes: BTreeSet<ModuleScope>,
    pub token: String,
    /// `true` lorsque la page est embarquée dans une WebView (ex. Android `AdminActivity`).
    pub embed: bool,
}

/// Informations publiées dans `admin-gui.json` pour permettre à `mesh-tray` et `mesh admin-gui`
/// d'ouvrir ou de réutiliser l'instance locale sans relancer un second serveur.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoveryInfo {
    pub url: String,
    pub listen: String,
    pub pid: u32,
    pub started_at: u64,
}

#[derive(Clone)]
struct AppState {
    ipc_endpoint: String,
    scopes: Arc<BTreeSet<ModuleScope>>,
    token: Arc<String>,
    embed: bool,
}

/// Génère un jeton de session aléatoire 256 bits encodé en hexadécimal (64 caractères).
pub fn generate_session_token() -> Result<String> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("getrandom indisponible : {e}"))?;
    Ok(hex::encode(buf))
}

/// Parse la variable d'environnement `RUSTMESH_IPC_SCOPES` en refusant tout scope interdit.
pub fn parse_and_validate_scopes(raw: Option<&str>) -> Result<BTreeSet<ModuleScope>> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default_scopes_for(&ModuleId::admin_gui()).into_iter().collect());
    };
    let mut set = BTreeSet::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if is_forbidden_sidecar_scope(part) {
            bail!("scope IPC strictement interdit au sidecar admin-gui : « {part} »");
        }
        let scope = parse_ipc_scope_str(part)
            .map_err(|e| anyhow::anyhow!("scope IPC invalide « {part} » : {e}"))?;
        set.insert(scope);
    }
    if set.is_empty() {
        bail!("aucun scope IPC valide fourni dans RUSTMESH_IPC_SCOPES");
    }
    Ok(set)
}

/// Comparaison en temps constant (évite les attaques temporelles sur le jeton local).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Chemin du fichier de découverte local `admin-gui.json` (permissions utilisateur `0600` sur Unix).
pub fn discovery_file_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("APPDATA"))
            .map(|d| PathBuf::from(d).join("rust-mesh").join("admin-gui.json"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_RUNTIME_DIR")
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").into()))
            .map(|d| PathBuf::from(d).join("rust-mesh").join("admin-gui.json"))
    }
}

/// Écrit le fichier `admin-gui.json` (mode `0600` sur Unix).
pub fn write_discovery(info: &DiscoveryInfo) -> Option<PathBuf> {
    let path = discovery_file_path()?;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let bytes = serde_json::to_vec_pretty(info).ok()?;
    std::fs::write(&path, bytes).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Some(path)
}

/// Lit le fichier `admin-gui.json` s'il existe.
pub fn read_discovery() -> Option<DiscoveryInfo> {
    let path = discovery_file_path()?;
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Ouvre l'interface dans une fenêtre applicative dédiée (mode `--app=` Edge/Chrome si disponible,
/// sinon navigateur par défaut).
pub fn open_gui_window(url: &str) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let app_arg = format!("--app={url}");
        for bin in ["msedge", "chrome", "brave"] {
            if std::process::Command::new(bin).arg(&app_arg).spawn().is_ok() {
                return Ok(());
            }
        }
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
            .context("impossible d'ouvrir l'interface dans le navigateur Windows")?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let app_arg = format!("--app={url}");
        if std::process::Command::new("open")
            .args(["-na", "Google Chrome", "--args", &app_arg])
            .spawn()
            .is_ok()
        {
            return Ok(());
        }
        std::process::Command::new("open")
            .arg(url)
            .spawn()
            .context("impossible d'ouvrir l'interface sous macOS")?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let app_arg = format!("--app={url}");
        for bin in ["chromium", "chromium-browser", "google-chrome", "brave-browser", "microsoft-edge"] {
            if std::process::Command::new(bin).arg(&app_arg).spawn().is_ok() {
                return Ok(());
            }
        }
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .context("impossible d'ouvrir l'interface (xdg-open introuvable)")?;
        Ok(())
    }
}

/// Construit le routeur Axum complet du sidecar `mesh-admin-gui`.
pub fn build_router(cfg: &AdminGuiConfig) -> Router {
    let st = AppState {
        ipc_endpoint: cfg.ipc_endpoint.clone(),
        scopes: Arc::new(cfg.scopes.clone()),
        token: Arc::new(cfg.token.clone()),
        embed: cfg.embed,
    };
    Router::new()
        .route("/", get(serve_index))
        .route("/health", get(serve_health))
        .route("/api/overview", get(api_overview))
        .route("/api/group/overview", get(api_group_overview))
        .route("/api/local/up", post(api_local_up))
        .route("/api/local/down", post(api_local_down))
        .route("/api/local/renew", post(api_local_renew))
        .route("/api/local/exit", post(api_local_exit))
        .route("/api/nodes/grant", post(api_nodes_grant))
        .route("/api/nodes/revoke", post(api_nodes_revoke))
        .route("/api/nodes/quarantine", post(api_nodes_quarantine))
        .route("/api/nodes/unquarantine", post(api_nodes_unquarantine))
        .route("/api/ingress/policy", post(api_ingress_policy))
        .route("/api/egress/policy", post(api_egress_policy))
        .route("/api/consent/request", post(api_consent_request))
        .route("/api/consent/revoke", post(api_consent_revoke))
        .route("/api/invites", post(api_invites_create))
        .route("/api/modules/verify", post(api_modules_verify))
        .route("/api/modules/toggle", post(api_modules_toggle))
        .route("/api/admin/firewall-strict", post(api_admin_firewall_strict))
        .route("/api/admin/app-fleet", get(api_admin_app_fleet_get).post(api_admin_app_fleet_post))
        .route("/api/admin/chat", get(api_admin_chat_get).post(api_admin_chat_post))
        .route("/api/admin/egress-preset", post(api_admin_egress_preset))
        .route("/api/admin/audit-cef", get(api_admin_audit_cef_get).post(api_admin_audit_cef_post))
        .with_state(st)
}

/// Démarre le serveur HTTP local sur `cfg.listen` et retourne `(adresse_réelle, future)`.
pub async fn bind_server(cfg: AdminGuiConfig) -> Result<(SocketAddr, Router, TcpListener)> {
    let listener = TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("impossible d'écouter sur {}", cfg.listen))?;
    let addr = listener.local_addr()?;
    let app = build_router(&cfg);
    info!(%addr, ipc = %cfg.ipc_endpoint, scopes = cfg.scopes.len(), "sidecar mesh-admin-gui prêt");
    Ok((addr, app, listener))
}

// ---------------------------------------------------------------------------
// Sécurité, helpers IPC & QR SVG
// ---------------------------------------------------------------------------

fn json_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (
        code,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "ok": false, "error": msg.into() })),
    )
        .into_response()
}

fn json_ok(val: Value) -> Response {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(val),
    )
        .into_response()
}

#[allow(clippy::result_large_err)]
fn guard(st: &AppState, headers: &HeaderMap, write: bool, required: ModuleScope) -> Result<(), Response> {
    let presented = headers
        .get(TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct_eq(presented.as_bytes(), st.token.as_bytes()) {
        return Err(json_err(StatusCode::UNAUTHORIZED, "jeton de session invalide ou absent"));
    }
    if write {
        let csrf = headers
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if csrf != CSRF_VALUE {
            return Err(json_err(StatusCode::FORBIDDEN, "en-tête anti-CSRF manquant"));
        }
    }
    if !st.scopes.contains(&required) {
        return Err(json_err(
            StatusCode::FORBIDDEN,
            format!("scope IPC requis manquant : {}", required.as_str()),
        ));
    }
    Ok(())
}

fn wrap_mesh(mesh: Option<&str>, req: Request) -> Request {
    match mesh.map(str::trim).filter(|s| !s.is_empty()) {
        Some(m) => Request::OnMesh { mesh: m.to_string(), req: Box::new(req) },
        None => req,
    }
}

#[allow(clippy::result_large_err)]
async fn ipc_call(st: &AppState, mesh: Option<&str>, req: Request) -> Result<mesh_ipc::Response, Response> {
    let wrapped = wrap_mesh(mesh, req);
    match mesh_ipc::call(&st.ipc_endpoint, &wrapped).await {
        Ok(resp) if resp.ok => Ok(resp),
        Ok(resp) => Err(json_err(
            StatusCode::BAD_REQUEST,
            resp.error.unwrap_or_else(|| "opération refusée par le démon".into()),
        )),
        Err(e) => {
            warn!(error = %e, "échec appel IPC vers le démon");
            Err(json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("démon rust-mesh injoignable : {e:#}"),
            ))
        }
    }
}

pub fn qr_svg(text: &str) -> Option<String> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .min_dimensions(220, 220)
            .quiet_zone(true)
            .build(),
    )
}

// ---------------------------------------------------------------------------
// Handlers HTTP
// ---------------------------------------------------------------------------

async fn serve_index(State(st): State<AppState>) -> Response {
    let frame_opt = if st.embed { "SAMEORIGIN" } else { "DENY" };
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, frame_opt),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
            ),
        ],
        UI_HTML,
    )
        .into_response()
}

async fn serve_health() -> Response {
    json_ok(json!({ "ok": true, "sidecar": mesh_core::MODULE_ADMIN_GUI, "version": env!("CARGO_PKG_VERSION") }))
}

#[derive(Deserialize)]
struct OverviewQuery {
    mesh: Option<String>,
}

async fn api_overview(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<OverviewQuery>,
) -> Response {
    if let Err(r) = guard(&st, &headers, false, ModuleScope::StatusRead) {
        return r;
    }
    let mesh = q.mesh.as_deref();
    let meshes_resp = mesh_ipc::call(&st.ipc_endpoint, &Request::Meshes).await.ok();
    let status_resp = mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(mesh, Request::Status)).await;
    let status = match status_resp {
        Ok(r) => r,
        Err(e) => {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("démon rust-mesh injoignable ({}) : {e:#}", st.ipc_endpoint),
            );
        }
    };

    let nodes = if st.scopes.contains(&ModuleScope::PeersRead) {
        mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(mesh, Request::Nodes))
            .await
            .ok()
            .and_then(|r| if r.ok { r.nodes } else { None })
    } else {
        None
    };

    let consents = mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(mesh, Request::ConsentList))
        .await
        .ok()
        .and_then(|r| if r.ok { r.consents } else { None });

    let ingress_policy = mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(mesh, Request::IngressPolicyShow))
        .await
        .ok()
        .and_then(|r| if r.ok { r.ingress_policy } else { None });

    let egress_resp = mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(mesh, Request::EgressStatus))
        .await
        .ok();
    let egress_status = egress_resp.as_ref().and_then(|r| r.egress_status.clone());
    let egress_policy = egress_resp.and_then(|r| r.egress_policy);

    let modules_status = mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(mesh, Request::ModulesList))
        .await
        .ok()
        .and_then(|r| if r.ok { r.modules_status } else { None });

    let modules_fleet_policy =
        mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(mesh, Request::ModulesFleetPolicyShow))
            .await
            .ok()
            .and_then(|r| if r.ok { r.modules_fleet_policy } else { None });

    let app_fleet_resp =
        mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(mesh, Request::AppFleetInventory))
            .await
            .ok();
    let app_fleet_inventory = app_fleet_resp
        .as_ref()
        .and_then(|r| if r.ok { r.app_fleet_inventory.clone() } else { None });
    let app_fleet_policy = app_fleet_resp.and_then(|r| if r.ok { r.app_fleet_policy } else { None });

    let chat_messages = mesh_ipc::call(
        &st.ipc_endpoint,
        &wrap_mesh(mesh, Request::ChatHistory { channel: String::new() }),
    )
    .await
    .ok()
    .and_then(|r| if r.ok { r.chat_messages } else { None });

    let scopes: Vec<&str> = st.scopes.iter().map(ModuleScope::as_str).collect();

    json_ok(json!({
        "ok": true,
        "now": now_secs(),
        "version": env!("CARGO_PKG_VERSION"),
        "scopes": scopes,
        "meshes": meshes_resp.and_then(|r| r.meshes).unwrap_or_default(),
        "status": status.status,
        "nodes": nodes,
        "consents": consents,
        "ingress_policy": ingress_policy,
        "egress_status": egress_status,
        "egress_policy": egress_policy,
        "modules_status": modules_status,
        "modules_fleet_policy": modules_fleet_policy,
        "app_fleet_inventory": app_fleet_inventory,
        "app_fleet_policy": app_fleet_policy,
        "chat_messages": chat_messages,
    }))
}

/// Extrait les sous-réseaux logiques d'une machine (tags `tag:*` + préfixe IPv4 `/24`).
fn node_subnets(ip: Option<std::net::Ipv4Addr>, roles: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for r in roles {
        if r.starts_with("tag:") && !out.contains(r) {
            out.push(r.clone());
        }
    }
    if let Some(v4) = ip {
        let [a, b, c, _] = v4.octets();
        let cidr = format!("{a}.{b}.{c}.0/24");
        if !out.contains(&cidr) {
            out.push(cidr);
        }
    }
    if out.is_empty() {
        out.push("zone:defaut".into());
    }
    out
}

/// Vue consolidée « Réseau de Réseaux » (Groupe → Bâtiments/Meshes → Sous-réseaux → Machines).
async fn api_group_overview(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = guard(&st, &headers, false, ModuleScope::StatusRead) {
        return r;
    }
    let meshes = match mesh_ipc::call(&st.ipc_endpoint, &Request::Meshes).await {
        Ok(r) if r.ok => r.meshes.unwrap_or_default(),
        Ok(r) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                r.error.unwrap_or_else(|| "impossible de lister les réseaux".into()),
            );
        }
        Err(e) => {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("démon rust-mesh injoignable : {e:#}"),
            );
        }
    };

    let mut group_meshes = Vec::new();
    let mut max_scope = AdminScope::None;

    for m in &meshes {
        let mname = m.name.as_str();
        let status = mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(Some(mname), Request::Status))
            .await
            .ok()
            .and_then(|r| r.status);
        let nodes = mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(Some(mname), Request::Nodes))
            .await
            .ok()
            .and_then(|r| if r.ok { r.nodes } else { None })
            .unwrap_or_default();
        let fleet_pol = mesh_ipc::call(
            &st.ipc_endpoint,
            &wrap_mesh(Some(mname), Request::ModulesFleetPolicyShow),
        )
        .await
        .ok()
        .and_then(|r| if r.ok { r.modules_fleet_policy } else { None })
        .unwrap_or_default();
        let egress_pol =
            mesh_ipc::call(&st.ipc_endpoint, &wrap_mesh(Some(mname), Request::EgressPolicyShow))
                .await
                .ok()
                .and_then(|r| if r.ok { r.egress_policy } else { None });

        // Détermine la portée Admin sur ce réseau
        let self_id = status.as_ref().and_then(|s| s.mesh.as_ref()).map(|ms| ms.node_id.clone());
        let self_roles = self_id
            .as_deref()
            .and_then(|sid| nodes.iter().find(|n| n.node_id == sid))
            .map(|n| n.roles.clone())
            .unwrap_or_default();
        let mut scope = admin_scope_from_roles(&self_roles);
        if scope == AdminScope::None && status.as_ref().is_some_and(|s| s.is_authority) {
            scope = AdminScope::Mesh;
        }
        if scope == AdminScope::Group || (scope == AdminScope::Mesh && max_scope == AdminScope::None)
        {
            max_scope = scope;
        }

        let peers = status
            .as_ref()
            .and_then(|s| s.mesh.as_ref())
            .map(|ms| ms.peers.clone())
            .unwrap_or_default();
        let online_count = peers.iter().filter(|p| !p.offline && p.state != "offline").count();

        // Collecte des sous-réseaux (tags + /24)
        let mut subnets = BTreeSet::new();
        for p in &peers {
            for s in node_subnets(p.mesh_ip, &p.roles) {
                subnets.insert(s);
            }
        }
        for n in &nodes {
            for s in node_subnets(Some(n.mesh_ip), &n.roles) {
                subnets.insert(s);
            }
        }
        let site_links: Vec<String> = egress_pol
            .as_ref()
            .map(|e| e.site_gateways.iter().map(|sg| sg.site_name.clone()).collect())
            .unwrap_or_default();

        group_meshes.push(json!({
            "name": m.name,
            "uuid": m.uuid,
            "range": m.range,
            "mesh_ip": m.mesh_ip,
            "state": m.state,
            "admin_scope": scope.as_str(),
            "online_count": online_count,
            "total_count": nodes.len().max(peers.len()),
            "subnets": subnets.into_iter().collect::<Vec<_>>(),
            "site_links": site_links,
            "peers": peers,
            "nodes": nodes,
            "modules_fleet_policy": fleet_pol,
        }));
    }

    json_ok(json!({
        "ok": true,
        "now": now_secs(),
        "admin_scope": max_scope.as_str(),
        "meshes": group_meshes,
    }))
}

#[derive(Deserialize)]
struct MeshOnly {
    #[serde(default)]
    mesh: Option<String>,
}

async fn api_local_up(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MeshOnly>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::StatusRead) {
        return r;
    }
    match ipc_call(&st, body.mesh.as_deref(), Request::Up).await {
        Ok(_) => json_ok(json!({ "ok": true })),
        Err(r) => r,
    }
}

async fn api_local_down(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MeshOnly>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::StatusRead) {
        return r;
    }
    match ipc_call(&st, body.mesh.as_deref(), Request::Down).await {
        Ok(_) => json_ok(json!({ "ok": true })),
        Err(r) => r,
    }
}

async fn api_local_renew(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MeshOnly>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::StatusRead) {
        return r;
    }
    match ipc_call(&st, body.mesh.as_deref(), Request::Renew).await {
        Ok(_) => json_ok(json!({ "ok": true })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct LocalExitBody {
    #[serde(default)]
    mesh: Option<String>,
    /// `None` ou `"off"` pour couper le nœud de sortie, sinon nom/`auto`.
    #[serde(default)]
    target: Option<String>,
}

async fn api_local_exit(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LocalExitBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::EgressControl) {
        return r;
    }
    let req = match body.target.as_deref().map(str::trim) {
        None | Some("") | Some("off") => Request::ExitOff,
        Some(t) => Request::ExitUse { target: t.to_string() },
    };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(_) => json_ok(json!({ "ok": true })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct GrantBody {
    #[serde(default)]
    mesh: Option<String>,
    target: String,
    role: String,
    #[serde(default)]
    remove: bool,
}

async fn api_nodes_grant(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<GrantBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::AdminNodes) {
        return r;
    }
    let req = Request::Grant { target: body.target, role: body.role, remove: body.remove };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(_) => json_ok(json!({ "ok": true })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct RevokeBody {
    #[serde(default)]
    mesh: Option<String>,
    target: String,
    #[serde(default)]
    reason: Option<String>,
}

async fn api_nodes_revoke(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RevokeBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::AdminNodes) {
        return r;
    }
    let req = Request::Revoke { target: body.target, reason: body.reason };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(_) => json_ok(json!({ "ok": true })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct QuarantineBody {
    #[serde(default)]
    mesh: Option<String>,
    target: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    allow_admin_forensic: Option<bool>,
}

async fn api_nodes_quarantine(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<QuarantineBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::AdminPolicy) {
        return r;
    }
    let req = Request::Quarantine {
        target: body.target,
        reason: body.reason,
        allow_admin_forensic: body.allow_admin_forensic,
    };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(resp) => json_ok(json!({ "ok": true, "ingress_policy": resp.ingress_policy })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct UnquarantineBody {
    #[serde(default)]
    mesh: Option<String>,
    target: String,
}

async fn api_nodes_unquarantine(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UnquarantineBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::AdminPolicy) {
        return r;
    }
    let req = Request::Unquarantine { target: body.target };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(resp) => json_ok(json!({ "ok": true, "ingress_policy": resp.ingress_policy })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct IngressPolicyBody {
    #[serde(default)]
    mesh: Option<String>,
    policy: IngressPolicy,
}

async fn api_ingress_policy(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<IngressPolicyBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::AdminPolicy) {
        return r;
    }
    let req = Request::IngressPolicySet { policy: body.policy };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(resp) => json_ok(json!({ "ok": true, "ingress_policy": resp.ingress_policy })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct EgressPolicyBody {
    #[serde(default)]
    mesh: Option<String>,
    policy: EgressPolicy,
}

async fn api_egress_policy(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<EgressPolicyBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::EgressControl) {
        return r;
    }
    let req = Request::EgressPolicySet { policy: body.policy };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(resp) => json_ok(json!({ "ok": true, "egress_policy": resp.egress_policy })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct ConsentRequestBody {
    #[serde(default)]
    mesh: Option<String>,
    target: String,
    kind: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

async fn api_consent_request(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ConsentRequestBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::RemoteSession) {
        return r;
    }
    let req = Request::ConsentRequest {
        target: body.target,
        kind: body.kind,
        ttl_secs: body.ttl_secs,
    };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(resp) => json_ok(json!({ "ok": true, "consents": resp.consents })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct ConsentRevokeBody {
    #[serde(default)]
    mesh: Option<String>,
    #[serde(default)]
    id: Option<String>,
}

async fn api_consent_revoke(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ConsentRevokeBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::RemoteSession) {
        return r;
    }
    let req = Request::ConsentRevoke { id: body.id };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(resp) => json_ok(json!({ "ok": true, "consents": resp.consents })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct InviteCreateBody {
    #[serde(default)]
    mesh: Option<String>,
    #[serde(default = "default_invite_ttl")]
    ttl_secs: u64,
    #[serde(default = "default_invite_uses")]
    max_uses: u32,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    routes: Vec<Ipv4Net>,
    #[serde(default)]
    require_oidc: Option<bool>,
}

fn default_invite_ttl() -> u64 {
    3600
}
fn default_invite_uses() -> u32 {
    1
}

async fn api_invites_create(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<InviteCreateBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::AdminNodes) {
        return r;
    }
    let req = Request::InviteCreate {
        ttl_secs: body.ttl_secs.clamp(60, 604_800),
        max_uses: body.max_uses.clamp(1, 1000),
        routes: body.routes,
        roles: body.roles,
        cert_ttl_secs: None,
        require_oidc: body.require_oidc,
    };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(resp) => {
            let token = resp.token.unwrap_or_default();
            let svg = qr_svg(&token);
            json_ok(json!({ "ok": true, "token": token, "qr_svg": svg }))
        }
        Err(r) => r,
    }
}

async fn api_modules_verify(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MeshOnly>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::FleetInventory) {
        return r;
    }
    match ipc_call(&st, body.mesh.as_deref(), Request::ModulesVerify).await {
        Ok(resp) => json_ok(json!({ "ok": true, "modules_status": resp.modules_status })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct ModuleToggleBody {
    #[serde(default)]
    mesh: Option<String>,
    module_id: String,
    scope: ModuleDeploymentScope,
    enabled: bool,
    #[serde(default)]
    propagation: Option<ModulePropagationMode>,
}

async fn api_modules_toggle(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ModuleToggleBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::AdminPolicy) {
        return r;
    }
    let req = Request::ModuleToggle {
        module_id: body.module_id,
        scope: body.scope.clone(),
        enabled: body.enabled,
        propagation: body.propagation,
    };

    // Si portée Groupe sans mesh spécifique : applique sur tous les bâtiments/meshes joints.
    if matches!(body.scope, ModuleDeploymentScope::Group)
        && body.mesh.as_deref().map(str::trim).unwrap_or("").is_empty()
        && let Ok(mr) = mesh_ipc::call(&st.ipc_endpoint, &Request::Meshes).await
        && let Some(meshes) = mr.meshes
        && !meshes.is_empty()
    {
        let mut applied = Vec::new();
        let mut last_policy = None;
        for m in meshes {
            if let Ok(r) = ipc_call(&st, Some(&m.name), req.clone()).await {
                applied.push(m.name);
                if r.modules_fleet_policy.is_some() {
                    last_policy = r.modules_fleet_policy;
                }
            }
        }
        return json_ok(json!({
            "ok": true,
            "applied_meshes": applied,
            "modules_fleet_policy": last_policy,
        }));
    }

    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(resp) => json_ok(json!({
            "ok": true,
            "modules_fleet_policy": resp.modules_fleet_policy,
        })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct FirewallStrictBody {
    #[serde(default)]
    mesh: Option<String>,
    enabled: bool,
}

async fn api_admin_firewall_strict(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<FirewallStrictBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::AdminPolicy) {
        return r;
    }
    let req = Request::StrictFirewallSet { enabled: body.enabled };
    match ipc_call(&st, body.mesh.as_deref(), req).await {
        Ok(resp) => json_ok(json!({ "ok": true, "ingress_policy": resp.ingress_policy })),
        Err(r) => r,
    }
}

async fn api_admin_app_fleet_get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<OverviewQuery>,
) -> Response {
    if let Err(r) = guard(&st, &headers, false, ModuleScope::FleetInventory) {
        return r;
    }
    match ipc_call(&st, q.mesh.as_deref(), Request::AppFleetInventory).await {
        Ok(resp) => json_ok(json!({
            "ok": true,
            "inventory": resp.app_fleet_inventory,
            "policy": resp.app_fleet_policy,
        })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct AppFleetPostBody {
    #[serde(default)]
    mesh: Option<String>,
    #[serde(default = "default_true_flag")]
    dry_run: bool,
}

fn default_true_flag() -> bool {
    true
}

async fn api_admin_app_fleet_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AppFleetPostBody>,
) -> Response {
    let required = if body.dry_run {
        ModuleScope::FleetInventory
    } else {
        ModuleScope::AdminPolicy
    };
    if let Err(r) = guard(&st, &headers, true, required) {
        return r;
    }
    match ipc_call(&st, body.mesh.as_deref(), Request::AppFleetApply { dry_run: body.dry_run }).await {
        Ok(resp) => json_ok(json!({
            "ok": true,
            "apply": resp.app_fleet_apply,
            "policy": resp.app_fleet_policy,
        })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct ChatQuery {
    #[serde(default)]
    mesh: Option<String>,
    #[serde(default)]
    channel: String,
}

async fn api_admin_chat_get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ChatQuery>,
) -> Response {
    if let Err(r) = guard(&st, &headers, false, ModuleScope::StatusRead) {
        return r;
    }
    let mesh = q.mesh.as_deref();
    let msgs_res = ipc_call(&st, mesh, Request::ChatHistory { channel: q.channel }).await;
    let calls_res = mesh_ipc::call(
        &st.ipc_endpoint,
        &wrap_mesh(
            mesh,
            Request::CallAction {
                kind: "list".into(),
                target: String::new(),
                audio: false,
                video: false,
                screen: false,
            },
        ),
    )
    .await
    .ok();
    match msgs_res {
        Ok(resp) => json_ok(json!({
            "ok": true,
            "messages": resp.chat_messages.unwrap_or_default(),
            "calls": calls_res.and_then(|r| r.chat_calls).unwrap_or_default(),
        })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct ChatPostBody {
    #[serde(default)]
    mesh: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    video: bool,
    #[serde(default)]
    screen: bool,
}

async fn api_admin_chat_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ChatPostBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::RemoteSession) {
        return r;
    }
    let mesh = body.mesh.as_deref();
    match body.action.as_deref().map(str::trim) {
        Some("call") | Some("hangup") => {
            let kind = body.action.unwrap_or_else(|| "call".into());
            let target = body.target.or(body.channel).unwrap_or_default();
            let req = Request::CallAction {
                kind,
                target,
                audio: true,
                video: body.video,
                screen: body.screen,
            };
            match ipc_call(&st, mesh, req).await {
                Ok(resp) => json_ok(json!({
                    "ok": true,
                    "call_id": resp.token,
                    "calls": resp.chat_calls.unwrap_or_default(),
                })),
                Err(r) => r,
            }
        }
        _ => {
            let channel = body.channel.or(body.target).unwrap_or_else(|| "general".into());
            let msg_body = body.body.unwrap_or_default();
            if msg_body.trim().is_empty() {
                return json_err(StatusCode::BAD_REQUEST, "corps du message vide");
            }
            match ipc_call(&st, mesh, Request::ChatSend { channel, body: msg_body }).await {
                Ok(resp) => json_ok(json!({
                    "ok": true,
                    "messages": resp.chat_messages.unwrap_or_default(),
                })),
                Err(r) => r,
            }
        }
    }
}

#[derive(Deserialize)]
struct EgressPresetBody {
    #[serde(default)]
    mesh: Option<String>,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    require_dnssec: Option<bool>,
}

async fn api_admin_egress_preset(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<EgressPresetBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::EgressControl) {
        return r;
    }
    let mesh = body.mesh.as_deref();
    let cur = match ipc_call(&st, mesh, Request::EgressPolicyShow).await {
        Ok(r) => r.egress_policy.unwrap_or_default(),
        Err(r) => return r,
    };
    let mut pol = cur;
    if let Some(p) = body.preset.as_deref() {
        match p.trim().to_ascii_lowercase().as_str() {
            "sante-fr" | "sante" | "health" => {
                pol.filter = mesh_core::EgressFilterPolicy::health_preset();
            }
            "m365" | "microsoft365" => {
                pol.apply_microsoft365_preset();
            }
            "sante-m365" | "sante+m365" => {
                pol.apply_sante_m365_bundle();
            }
            "" => {}
            other => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    format!("preset Egress inconnu : « {other} »"),
                );
            }
        }
    }
    if let Some(dnssec) = body.require_dnssec {
        pol.filter.require_dnssec = dnssec;
        pol.filter.dnssec_required = dnssec;
    }
    match ipc_call(&st, mesh, Request::EgressPolicySet { policy: pol }).await {
        Ok(resp) => json_ok(json!({ "ok": true, "egress_policy": resp.egress_policy })),
        Err(r) => r,
    }
}

async fn api_admin_audit_cef_get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<OverviewQuery>,
) -> Response {
    if let Err(r) = guard(&st, &headers, false, ModuleScope::StatusRead) {
        return r;
    }
    match ipc_call(&st, q.mesh.as_deref(), Request::AuditExportCef).await {
        Ok(resp) => json_ok(json!({ "ok": true, "cef": resp.audit_export.unwrap_or_default() })),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct AuditForwardBody {
    #[serde(default)]
    mesh: Option<String>,
    sink: String,
}

async fn api_admin_audit_cef_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AuditForwardBody>,
) -> Response {
    if let Err(r) = guard(&st, &headers, true, ModuleScope::AuditWrite) {
        return r;
    }
    match ipc_call(&st, body.mesh.as_deref(), Request::AuditForwardSiem { sink: body.sink }).await {
        Ok(resp) => json_ok(json!({ "ok": true, "status": resp.token })),
        Err(r) => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_par_defaut_incluent_admin_et_refusent_secrets() {
        let scopes = parse_and_validate_scopes(None).unwrap();
        assert!(scopes.contains(&ModuleScope::StatusRead));
        assert!(scopes.contains(&ModuleScope::AdminNodes));
        assert!(scopes.contains(&ModuleScope::AdminPolicy));
        assert!(parse_and_validate_scopes(Some("status:read,wg:private-key")).is_err());
        assert!(parse_and_validate_scopes(Some("raft:private-key")).is_err());
        assert!(parse_and_validate_scopes(Some("authority:sign")).is_err());
    }

    #[test]
    fn comparaison_temps_constant_et_jeton_256_bits() {
        let t1 = generate_session_token().unwrap();
        let t2 = generate_session_token().unwrap();
        assert_eq!(t1.len(), 64);
        assert!(ct_eq(t1.as_bytes(), t1.as_bytes()));
        assert!(!ct_eq(t1.as_bytes(), t2.as_bytes()));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn qr_svg_genere_un_svg_valide() {
        let svg = qr_svg("rminv1.exemple-test").unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
    }

    #[test]
    fn wrap_mesh_selectionne_le_bon_mesh() {
        assert_eq!(wrap_mesh(None, Request::Status), Request::Status);
        assert_eq!(wrap_mesh(Some("  "), Request::Status), Request::Status);
        assert!(matches!(
            wrap_mesh(Some("prod"), Request::Status),
            Request::OnMesh { mesh, .. } if mesh == "prod"
        ));
    }

    #[tokio::test]
    async fn routes_api_admin_v016_avec_mock_ipc() {
        use axum::body::Body;
        use axum::http::Request as HttpRequest;
        use http_body_util::BodyExt;
        use tokio::sync::watch;
        use tower::ServiceExt;

        let sock_path = std::env::temp_dir().join(format!(
            "rm-gui-v016-{}.sock",
            mesh_core::NodeId::random().unwrap().short()
        ));
        let endpoint = sock_path.to_string_lossy().into_owned();
        let (stop_tx, stop_rx) = watch::channel(false);
        let ep_srv = endpoint.clone();
        let srv = tokio::spawn(async move {
            mesh_ipc::serve(
                &ep_srv,
                |req| {
                    Box::pin(async move {
                        match req {
                            Request::StrictFirewallSet { enabled } => mesh_ipc::Response {
                                ok: true,
                                ingress_policy: Some(IngressPolicy {
                                    strict_lan_lock: enabled,
                                    ..Default::default()
                                }),
                                ..Default::default()
                            },
                            Request::AppFleetInventory => mesh_ipc::Response {
                                ok: true,
                                app_fleet_inventory: Some(mesh_core::NodeInventoryReport {
                                    hostname: "poste-test".into(),
                                    os: "linux".into(),
                                    ..Default::default()
                                }),
                                app_fleet_policy: Some(mesh_core::AppFleetPolicy::default()),
                                ..Default::default()
                            },
                            Request::AppFleetApply { dry_run } => mesh_ipc::Response {
                                ok: true,
                                app_fleet_apply: Some(mesh_ipc::AppFleetApplySummary {
                                    dry_run,
                                    skipped_idempotent: 1,
                                    ..Default::default()
                                }),
                                ..Default::default()
                            },
                            Request::ChatSend { .. } | Request::ChatHistory { .. } => {
                                mesh_ipc::Response {
                                    ok: true,
                                    chat_messages: Some(Vec::new()),
                                    ..Default::default()
                                }
                            }
                            Request::CallAction { kind, .. } => mesh_ipc::Response {
                                ok: true,
                                token: (kind == "call").then(|| "call-123".into()),
                                chat_calls: Some(Vec::new()),
                                ..Default::default()
                            },
                            Request::EgressPolicyShow => mesh_ipc::Response {
                                ok: true,
                                egress_policy: Some(EgressPolicy::default()),
                                ..Default::default()
                            },
                            Request::EgressPolicySet { policy } => mesh_ipc::Response {
                                ok: true,
                                egress_policy: Some(policy),
                                ..Default::default()
                            },
                            Request::AuditExportCef => mesh_ipc::Response {
                                ok: true,
                                audit_export: Some("CEF:0|Mortier|MVM|0.16.0|TEST|ok|3|\n".into()),
                                ..Default::default()
                            },
                            _ => mesh_ipc::Response::ok(),
                        }
                    })
                },
                stop_rx,
            )
            .await
        });
        // Attendre que le socket IPC soit prêt
        for _ in 0..40 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }

        let token = generate_session_token().unwrap();
        let cfg = AdminGuiConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            ipc_endpoint: endpoint,
            scopes: parse_and_validate_scopes(None).unwrap(),
            token: token.clone(),
            embed: false,
        };
        let app = build_router(&cfg);

        // 1. Sans jeton -> 401
        let unauth = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/api/admin/audit-cef")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. POST sans CSRF -> 403
        let no_csrf = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/admin/firewall-strict")
                    .header(TOKEN_HEADER, &token)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"enabled":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        // 3. POST /api/admin/firewall-strict -> 200
        let fw = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/admin/firewall-strict")
                    .header(TOKEN_HEADER, &token)
                    .header(CSRF_HEADER, CSRF_VALUE)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"enabled":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fw.status(), StatusCode::OK);
        let fw_json: Value = serde_json::from_slice(&fw.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(fw_json["ingress_policy"]["strict_lan_lock"], true);

        // 4. GET & POST /api/admin/app-fleet
        let inv = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/api/admin/app-fleet")
                    .header(TOKEN_HEADER, &token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inv.status(), StatusCode::OK);

        let app_post = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/admin/app-fleet")
                    .header(TOKEN_HEADER, &token)
                    .header(CSRF_HEADER, CSRF_VALUE)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"dry_run":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(app_post.status(), StatusCode::OK);

        // 5. POST /api/admin/egress-preset
        let eg = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/admin/egress-preset")
                    .header(TOKEN_HEADER, &token)
                    .header(CSRF_HEADER, CSRF_VALUE)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"preset":"sante-m365","require_dnssec":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(eg.status(), StatusCode::OK);
        let eg_json: Value = serde_json::from_slice(&eg.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(eg_json["egress_policy"]["filter"]["require_dnssec"], true);

        // 6. GET & POST /api/admin/chat + GET /api/admin/audit-cef
        let chat_get = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/api/admin/chat?channel=general")
                    .header(TOKEN_HEADER, &token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chat_get.status(), StatusCode::OK);

        let chat_post = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/admin/chat")
                    .header(TOKEN_HEADER, &token)
                    .header(CSRF_HEADER, CSRF_VALUE)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"channel":"general","body":"hello"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chat_post.status(), StatusCode::OK);

        let cef_get = app
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/api/admin/audit-cef")
                    .header(TOKEN_HEADER, &token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cef_get.status(), StatusCode::OK);
        let cef_json: Value = serde_json::from_slice(&cef_get.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert!(cef_json["cef"].as_str().unwrap().contains("CEF:0|Mortier|MVM|"));

        let _ = stop_tx.send(true);
        let _ = srv.await;
        let _ = std::fs::remove_file(&sock_path);
    }
}
