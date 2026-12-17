//! Partage de fichiers entre appareils (Contrats v28), DANS le mesh seulement.
//!
//! Serveur HTTP lié aux seules adresses mesh du nœud (IPv4, et IPv6 si actif) : jamais une autre interface.
//! L'appelant est identifié par son IP source mesh (le moteur WireGuard garantit qu'elle correspond au pair) -> certificat
//! -> nœud et propriétaire. Accès : même propriétaire par défaut, ou liste `files_allow` (noms de nœuds, `*`). Refus : 403.
//!
//! - `GET /files/` et `GET /files/<dossier>/` : liste JSON `{path, entries:[{name,size,modified,dir}]}` ;
//! - `GET /files/<chemin>` : téléchargement (en-tête `Range` géré) ;
//! - `PUT /files/<chemin>` : dépôt atomique (`.part` puis renommage), taille bornée ;
//! - `DELETE /files/<chemin>` : suppression, seulement si `files_write`.
//!
//! Les écritures exigent l'en-tête anti-CSRF `X-Requested-With: mesh-files`.

use std::collections::HashMap;
use std::io::SeekFrom;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::StreamExt;
use mesh_dataplane::Status;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::ratelimit::RateLimiter;

/// Port du serveur de fichiers sur l'IP mesh.
pub const FILES_PORT: u16 = 8090;
/// Taille maximale d'un dépôt par défaut : 2 Gio.
pub const DEFAULT_MAX_PUT: u64 = 2 << 30;
/// En-tête anti-CSRF exigé pour `PUT` et `DELETE`.
pub const CSRF_HEADER: &str = "mesh-files";
const CHUNK: usize = 64 * 1024;
const PART_EXT: &str = ".part";
const MAX_ENTRIES: usize = 5000;
const MAX_NAME_BYTES: usize = 255;

/// Réglages du serveur de fichiers.
#[derive(Clone, Debug)]
pub struct FilesConfig {
    /// Dossier partagé (créé au démarrage).
    pub root: PathBuf,
    /// Accès élargi : noms de nœuds (insensible à la casse) ou `*`. Vide : seulement le même propriétaire.
    pub allow: Vec<String>,
    /// `DELETE` autorisé.
    pub write: bool,
    /// Taille maximale d'un dépôt, en octets.
    pub max_put: u64,
    /// Débit maximal par transfert, en octets par seconde (0 : illimité).
    pub max_rate: u64,
    /// Transferts simultanés par appelant.
    pub max_parallel: usize,
    /// Requêtes par minute et par appelant.
    pub max_per_minute: usize,
}

impl FilesConfig {
    pub fn new(root: PathBuf, allow: Vec<String>, write: bool, max_put: Option<u64>) -> Self {
        Self { root, allow, write, max_put: max_put.unwrap_or(DEFAULT_MAX_PUT), max_rate: 64 << 20, max_parallel: 4, max_per_minute: 600 }
    }
}

// ---------------------------------------------------------------------------
// Identité et politique d'accès
// ---------------------------------------------------------------------------

/// Appelant identifié par son IP mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub name: String,
    pub owner: Option<String>,
    pub owner_sub: Option<String>,
    /// L'appel vient de ce nœud lui-même (CLI locale).
    pub is_self: bool,
}

/// Retrouve l'appelant d'après son IP source dans le statut du moteur ; `None` : inconnu (pas un membre).
pub fn identify(st: &Status, ip: IpAddr) -> Option<Caller> {
    let ip = ip.to_canonical();
    let me = |name: &str| Caller { name: name.to_string(), owner: st.owner.clone(), owner_sub: st.owner_sub.clone(), is_self: true };
    match ip {
        IpAddr::V4(v4) => {
            if st.mesh_ip == Some(v4) {
                return Some(me(&st.node_name));
            }
            st.peers.iter().find(|p| p.mesh_ip == Some(v4))
        }
        IpAddr::V6(v6) => {
            if st.mesh_ip6 == Some(v6) {
                return Some(me(&st.node_name));
            }
            st.peers.iter().find(|p| p.mesh_ip6 == Some(v6))
        }
    }
    .map(|p| Caller { name: p.name.clone(), owner: p.owner.clone(), owner_sub: p.owner_sub.clone(), is_self: false })
}

/// Deux certificats ont le même propriétaire : `owner_sub` identique si les deux en ont un, sinon `owner` identique si
/// aucun n'a de `sub` ; un nœud sans propriétaire (admis sans OIDC) n'est jamais « du même propriétaire ».
pub fn same_owner(a: (&Option<String>, &Option<String>), b: (&Option<String>, &Option<String>)) -> bool {
    match (a.1, b.1) {
        (Some(x), Some(y)) => x == y,
        (None, None) => matches!((a.0, b.0), (Some(x), Some(y)) if x == y),
        _ => false,
    }
}

/// Politique d'accès : soi-même, même propriétaire, ou nom de nœud / étiquette `tag:<nom>` présent dans `allow` (`*` = tout membre).
pub fn authorize(st: &Status, caller: &Caller, allow: &[String]) -> bool {
    caller.is_self
        || same_owner((&st.owner, &st.owner_sub), (&caller.owner, &caller.owner_sub))
        || allow.iter().any(|a| {
            let a = a.trim();
            a == "*"
                || a.eq_ignore_ascii_case(&caller.name)
                || (a.len() > 4
                    && a.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tag:"))
                    && st.peers.iter().any(|p| {
                        p.mesh.is_none()
                            && p.name.eq_ignore_ascii_case(&caller.name)
                            && p.roles.iter().any(|r| r.eq_ignore_ascii_case(a))
                    }))
        })
}

// ---------------------------------------------------------------------------
// Chemins
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum PathError {
    /// Chemin absolu ou lettre de lecteur.
    Absolute,
    /// Composant `..`.
    Parent,
    /// Nom invalide (vide, `.`, caractères interdits, trop long, réservé).
    Invalid,
    /// Sortie du dossier partagé (lien symbolique).
    Escapes,
}

/// Valide un nom de fichier ou de dossier.
pub fn validate_name(n: &str) -> Result<(), PathError> {
    let bad = n.is_empty()
        || n == "."
        || n.len() > MAX_NAME_BYTES
        || n.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        || n.ends_with(' ')
        || n.ends_with('.')
        || n.to_ascii_lowercase().ends_with(PART_EXT);
    if n == ".." {
        return Err(PathError::Parent);
    }
    if bad { Err(PathError::Invalid) } else { Ok(()) }
}

/// Normalisation stricte d'un chemin relatif (déjà décodé) : composants validés, pas de `..`, pas de chemin absolu, pas de `//`.
/// Un `/` final est toléré (dossier). Chaîne vide : la racine.
pub fn clean_rel(rel: &str) -> Result<Vec<String>, PathError> {
    if rel.starts_with('/') || rel.starts_with('\\') || rel.contains('\\') || rel.contains('\0') {
        return Err(if rel.contains("..") { PathError::Parent } else { PathError::Absolute });
    }
    let rel = rel.strip_suffix('/').unwrap_or(rel);
    if rel.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for c in rel.split('/') {
        if c.len() == 2 && c.as_bytes()[1] == b':' {
            return Err(PathError::Absolute);
        }
        validate_name(c)?;
        out.push(c.to_string());
    }
    Ok(out)
}

/// Chemin système pour des composants déjà validés, sous `root` (canonique). Le plus profond ancêtre existant doit rester
/// DANS `root` une fois les liens symboliques résolus ; un lien qui sort du dossier est refusé.
pub fn resolve(root: &FsPath, comps: &[String]) -> Result<PathBuf, PathError> {
    let mut p = root.to_path_buf();
    for c in comps {
        p.push(c);
    }
    let mut anc = p.as_path();
    while anc.symlink_metadata().is_err() {
        anc = anc.parent().ok_or(PathError::Escapes)?;
    }
    let canon = anc.canonicalize().map_err(|_| PathError::Escapes)?;
    if !canon.starts_with(root) {
        return Err(PathError::Escapes);
    }
    Ok(p)
}

/// Résultat de l'analyse d'un `Range`.
#[derive(Debug, PartialEq, Eq)]
pub enum RangeSpec {
    /// Pas de `Range` utilisable : contenu entier.
    Full,
    /// Octets `start..=end`.
    Part(u64, u64),
    /// Hors du fichier (416).
    Unsatisfiable,
}

/// Analyse `bytes=a-b`, `bytes=a-`, `bytes=-n` (plage unique ; plusieurs plages : contenu entier).
pub fn parse_range(h: Option<&str>, len: u64) -> RangeSpec {
    let Some(h) = h else { return RangeSpec::Full };
    let Some(spec) = h.trim().strip_prefix("bytes=") else { return RangeSpec::Full };
    if spec.contains(',') {
        return RangeSpec::Full;
    }
    let Some((a, b)) = spec.split_once('-') else { return RangeSpec::Full };
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() {
        let Ok(n) = b.parse::<u64>() else { return RangeSpec::Full };
        if n == 0 || len == 0 {
            return RangeSpec::Unsatisfiable;
        }
        return RangeSpec::Part(len.saturating_sub(n), len - 1);
    }
    let Ok(start) = a.parse::<u64>() else { return RangeSpec::Full };
    if start >= len {
        return RangeSpec::Unsatisfiable;
    }
    let end = if b.is_empty() {
        len - 1
    } else {
        match b.parse::<u64>() {
            Ok(e) if e >= start => e.min(len - 1),
            _ => return RangeSpec::Full,
        }
    };
    RangeSpec::Part(start, end)
}

// ---------------------------------------------------------------------------
// Adresses d'écoute
// ---------------------------------------------------------------------------

/// Adresses sur lesquelles le serveur écoute : l'IPv4 mesh, et l'IPv6 mesh si elle est active. JAMAIS `0.0.0.0` ni `::`.
pub fn bind_addrs(ip4: Ipv4Addr, ip6: Option<Ipv6Addr>, port: u16) -> Vec<SocketAddr> {
    let mut v = vec![SocketAddr::from((ip4, port))];
    if let Some(a) = ip6 {
        v.push(SocketAddr::from((a, port)));
    }
    v.retain(|a| !a.ip().is_unspecified());
    v
}

// ---------------------------------------------------------------------------
// Serveur
// ---------------------------------------------------------------------------

struct FilesState {
    cfg: FilesConfig,
    rx: watch::Receiver<Status>,
    limiter: RateLimiter,
    active: Mutex<HashMap<String, usize>>,
}

/// Réserve un transfert pour un appelant ; libérée à la destruction.
struct Permit {
    st: Arc<FilesState>,
    key: String,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut m = self.st.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

fn permit(st: &Arc<FilesState>, key: &str) -> Option<Permit> {
    let mut m = st.active.lock().unwrap_or_else(|e| e.into_inner());
    let n = m.entry(key.to_string()).or_insert(0);
    if *n >= st.cfg.max_parallel {
        return None;
    }
    *n += 1;
    Some(Permit { st: st.clone(), key: key.to_string() })
}

fn text(code: StatusCode, msg: &str) -> Response {
    (code, [(header::CACHE_CONTROL, "no-store")], format!("{msg}\n")).into_response()
}

fn json_resp(code: StatusCode, v: serde_json::Value) -> Response {
    (code, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], v.to_string()).into_response()
}

fn path_err(e: PathError) -> Response {
    match e {
        PathError::Escapes => text(StatusCode::FORBIDDEN, "chemin hors du dossier partagé"),
        PathError::Absolute | PathError::Parent | PathError::Invalid => text(StatusCode::BAD_REQUEST, "chemin invalide"),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Identifie l'appelant, applique la politique d'accès, le garde-fou CSRF et la limite de requêtes.
fn gate(st: &Arc<FilesState>, peer: SocketAddr, h: &HeaderMap, write: bool) -> Result<Caller, Response> {
    let snapshot = st.rx.borrow().clone();
    let Some(caller) = identify(&snapshot, peer.ip()) else {
        return Err(text(StatusCode::FORBIDDEN, "accès réservé aux membres du mesh"));
    };
    if !authorize(&snapshot, &caller, &st.cfg.allow) {
        warn!(appelant = %caller.name, "accès aux fichiers refusé");
        return Err(text(StatusCode::FORBIDDEN, "accès refusé : ni même propriétaire ni nœud autorisé"));
    }
    if write && h.get("x-requested-with").and_then(|v| v.to_str().ok()) != Some(CSRF_HEADER) {
        return Err(text(StatusCode::FORBIDDEN, "requête refusée"));
    }
    if !st.limiter.check(&peer.ip().to_string(), now_secs()) {
        return Err(text(StatusCode::TOO_MANY_REQUESTS, "trop de requêtes"));
    }
    Ok(caller)
}

fn canon_root(st: &FilesState) -> Result<PathBuf, Response> {
    std::fs::create_dir_all(&st.cfg.root).and_then(|_| st.cfg.root.canonicalize()).map_err(|e| {
        warn!(error = %e, "dossier partagé inaccessible");
        text(StatusCode::INTERNAL_SERVER_ERROR, "dossier partagé inaccessible")
    })
}

async fn pace(started: Instant, sent: u64, rate: u64) {
    if rate == 0 {
        return;
    }
    let expected = Duration::from_secs_f64(sent as f64 / rate as f64);
    if let Some(wait) = expected.checked_sub(started.elapsed()) {
        tokio::time::sleep(wait).await;
    }
}

async fn get_root(State(st): State<Arc<FilesState>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    serve_get(st, peer, h, String::new()).await
}

async fn get_path(State(st): State<Arc<FilesState>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path(rel): Path<String>) -> Response {
    serve_get(st, peer, h, rel).await
}

async fn serve_get(st: Arc<FilesState>, peer: SocketAddr, h: HeaderMap, rel: String) -> Response {
    if let Err(r) = gate(&st, peer, &h, false) {
        return r;
    }
    let comps = match clean_rel(&rel) {
        Ok(c) => c,
        Err(e) => return path_err(e),
    };
    let root = match canon_root(&st) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let full = match resolve(&root, &comps) {
        Ok(p) => p,
        Err(e) => return path_err(e),
    };
    let Ok(meta) = tokio::fs::metadata(&full).await else { return text(StatusCode::NOT_FOUND, "introuvable") };
    if meta.is_dir() {
        let shown = format!("/{}", comps.join("/"));
        let r = root.clone();
        let entries = tokio::task::spawn_blocking(move || list_dir(&r, &full)).await.unwrap_or_default();
        return json_resp(StatusCode::OK, json!({ "path": shown, "entries": entries }));
    }
    let len = meta.len();
    let (start, end, partial) = match parse_range(h.get(header::RANGE).and_then(|v| v.to_str().ok()), len) {
        RangeSpec::Full => (0, len.saturating_sub(1), false),
        RangeSpec::Part(a, b) => (a, b, true),
        RangeSpec::Unsatisfiable => {
            return (StatusCode::RANGE_NOT_SATISFIABLE, [(header::CONTENT_RANGE, format!("bytes */{len}"))], "plage hors du fichier\n").into_response();
        }
    };
    let Some(permit) = permit(&st, &peer.ip().to_string()) else { return text(StatusCode::TOO_MANY_REQUESTS, "trop de transferts simultanés") };
    let Ok(mut file) = tokio::fs::File::open(&full).await else { return text(StatusCode::NOT_FOUND, "introuvable") };
    if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
        return text(StatusCode::INTERNAL_SERVER_ERROR, "lecture impossible");
    }
    let remaining = if len == 0 { 0 } else { end - start + 1 };
    let rate = st.cfg.max_rate;
    let stream = futures_util::stream::unfold((file, remaining, 0u64, Instant::now(), permit), move |(mut f, mut left, mut sent, t0, p)| async move {
        if left == 0 {
            return None;
        }
        let mut buf = vec![0u8; CHUNK.min(left as usize)];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(k) => {
                buf.truncate(k);
                left -= k as u64;
                sent += k as u64;
                pace(t0, sent, rate).await;
                Some((Ok::<Bytes, std::io::Error>(Bytes::from(buf)), (f, left, sent, t0, p)))
            }
            Err(e) => Some((Err(e), (f, 0, sent, t0, p))),
        }
    });
    let mut resp = Response::new(Body::from_stream(stream));
    let hd = resp.headers_mut();
    hd.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    hd.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    hd.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    hd.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    hd.insert(header::CONTENT_LENGTH, HeaderValue::from(remaining));
    if partial {
        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
        if let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{end}/{len}")) {
            resp.headers_mut().insert(header::CONTENT_RANGE, v);
        }
    }
    resp
}

/// Entrées d'un dossier : dossiers d'abord, puis par nom ; liens sortant du dossier partagé et `.part` omis.
fn list_dir(root: &FsPath, dir: &FsPath) -> Vec<serde_json::Value> {
    let mut v: Vec<(bool, String, u64, u64)> = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    for e in rd.flatten().take(MAX_ENTRIES * 2) {
        let name = e.file_name().to_string_lossy().to_string();
        if validate_name(&name).is_err() {
            continue;
        }
        let Ok(canon) = e.path().canonicalize() else { continue };
        if !canon.starts_with(root) {
            continue;
        }
        let Ok(m) = std::fs::metadata(&canon) else { continue };
        let modified = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
        v.push((m.is_dir(), name, if m.is_dir() { 0 } else { m.len() }, modified));
        if v.len() >= MAX_ENTRIES {
            break;
        }
    }
    v.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase())));
    v.into_iter().map(|(dir, name, size, modified)| json!({ "name": name, "size": size, "modified": modified, "dir": dir })).collect()
}

/// Fichier temporaire de dépôt : supprimé à la destruction sauf s'il a été renommé (connexion coupée, dépassement, erreur).
struct PartFile {
    path: PathBuf,
    keep: bool,
}

impl Drop for PartFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

static PART_SEQ: AtomicU64 = AtomicU64::new(0);

async fn put_path(State(st): State<Arc<FilesState>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path(rel): Path<String>, body: Body) -> Response {
    if let Err(r) = gate(&st, peer, &h, true) {
        return r;
    }
    let comps = match clean_rel(&rel) {
        Ok(c) if !c.is_empty() => c,
        Ok(_) => return text(StatusCode::BAD_REQUEST, "chemin invalide"),
        Err(e) => return path_err(e),
    };
    if let Some(n) = h.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok())
        && n > st.cfg.max_put
    {
        return text(StatusCode::PAYLOAD_TOO_LARGE, "fichier trop gros");
    }
    let root = match canon_root(&st) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let target = match resolve(&root, &comps) {
        Ok(p) => p,
        Err(e) => return path_err(e),
    };
    if let Ok(m) = std::fs::symlink_metadata(&target)
        && (m.is_dir() || m.file_type().is_symlink())
    {
        return text(StatusCode::CONFLICT, "la destination est un dossier ou un lien");
    }
    let Some(parent) = target.parent() else { return text(StatusCode::BAD_REQUEST, "chemin invalide") };
    if let Err(e) = std::fs::create_dir_all(parent) {
        warn!(error = %e, "création du dossier impossible");
        return text(StatusCode::CONFLICT, "dossier de destination impossible");
    }
    // Les dossiers viennent d'être créés : revérifie qu'ils restent sous la racine.
    if parent.canonicalize().map(|c| !c.starts_with(&root)).unwrap_or(true) {
        return path_err(PathError::Escapes);
    }
    let Some(_permit) = permit(&st, &peer.ip().to_string()) else { return text(StatusCode::TOO_MANY_REQUESTS, "trop de transferts simultanés") };
    let tmp = parent.join(format!(".{}.{}.{}{PART_EXT}", comps.last().map(String::as_str).unwrap_or("f"), std::process::id(), PART_SEQ.fetch_add(1, Ordering::Relaxed)));
    let Ok(mut file) = tokio::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).await else {
        return text(StatusCode::INTERNAL_SERVER_ERROR, "écriture impossible");
    };
    let mut guard = PartFile { path: tmp.clone(), keep: false };
    let mut total: u64 = 0;
    let t0 = Instant::now();
    let mut data = body.into_data_stream();
    while let Some(chunk) = data.next().await {
        let Ok(chunk) = chunk else { return text(StatusCode::BAD_REQUEST, "transfert interrompu") };
        total += chunk.len() as u64;
        if total > st.cfg.max_put {
            return text(StatusCode::PAYLOAD_TOO_LARGE, "fichier trop gros");
        }
        if file.write_all(&chunk).await.is_err() {
            return text(StatusCode::INSUFFICIENT_STORAGE, "écriture impossible (disque plein ?)");
        }
        pace(t0, total, st.cfg.max_rate).await;
    }
    if file.flush().await.is_err() || file.sync_all().await.is_err() {
        return text(StatusCode::INSUFFICIENT_STORAGE, "écriture impossible (disque plein ?)");
    }
    drop(file);
    if tokio::fs::rename(&tmp, &target).await.is_err() {
        return text(StatusCode::INTERNAL_SERVER_ERROR, "écriture impossible");
    }
    guard.keep = true;
    info!(appelant = %peer.ip(), fichier = %comps.join("/"), octets = total, "fichier déposé");
    json_resp(StatusCode::CREATED, json!({ "name": comps.join("/"), "size": total }))
}

async fn delete_path(State(st): State<Arc<FilesState>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path(rel): Path<String>) -> Response {
    if let Err(r) = gate(&st, peer, &h, true) {
        return r;
    }
    if !st.cfg.write {
        return text(StatusCode::FORBIDDEN, "suppression non autorisée sur ce nœud (`files_write`)");
    }
    let comps = match clean_rel(&rel) {
        Ok(c) if !c.is_empty() => c,
        Ok(_) => return text(StatusCode::BAD_REQUEST, "chemin invalide"),
        Err(e) => return path_err(e),
    };
    let root = match canon_root(&st) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let full = match resolve(&root, &comps) {
        Ok(p) => p,
        Err(e) => return path_err(e),
    };
    let Ok(meta) = tokio::fs::symlink_metadata(&full).await else { return text(StatusCode::NOT_FOUND, "introuvable") };
    let res = if meta.is_dir() { tokio::fs::remove_dir(&full).await } else { tokio::fs::remove_file(&full).await };
    match res {
        Ok(()) => {
            info!(appelant = %peer.ip(), fichier = %comps.join("/"), "fichier supprimé");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(_) => text(StatusCode::CONFLICT, "suppression impossible (dossier non vide ?)"),
    }
}

/// Routes du serveur de fichiers (l'identité vient de `rx`, le statut du moteur).
pub fn files_router(cfg: FilesConfig, rx: watch::Receiver<Status>) -> Router {
    let limiter = RateLimiter::new(cfg.max_per_minute, 60);
    let st = Arc::new(FilesState { cfg, rx, limiter, active: Mutex::new(HashMap::new()) });
    Router::new()
        .route("/files", get(get_root))
        .route("/files/", get(get_root))
        .route("/files/{*path}", get(get_path).put(put_path).delete(delete_path))
        .with_state(st)
}

/// Lie le serveur sur les adresses mesh (`bind_addrs`) et le sert jusqu'à `shutdown`. L'IPv4 doit se lier ; l'IPv6 est
/// réessayée (adresse en cours de validation par le noyau) puis abandonnée sans erreur fatale.
pub async fn start_files(
    ip4: Ipv4Addr,
    ip6: Option<Ipv6Addr>,
    port: u16,
    cfg: FilesConfig,
    rx: watch::Receiver<Status>,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.root)?;
    let app = files_router(cfg, rx);
    for (i, addr) in bind_addrs(ip4, ip6, port).into_iter().enumerate() {
        let listener = if i == 0 {
            tokio::net::TcpListener::bind(addr).await?
        } else {
            let mut l = None;
            for _ in 0..10 {
                match tokio::net::TcpListener::bind(addr).await {
                    Ok(x) => {
                        l = Some(x);
                        break;
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
                }
            }
            match l {
                Some(l) => l,
                None => {
                    warn!(%addr, "partage de fichiers : adresse IPv6 indisponible, IPv4 seulement");
                    continue;
                }
            }
        };
        info!("partage de fichiers : http://{addr}/files/");
        let (app, mut sd) = (app.clone(), shutdown.clone());
        tokio::spawn(async move {
            let r = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(async move {
                    while !*sd.borrow() {
                        if sd.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            if let Err(e) = r {
                warn!(error = %e, "partage de fichiers arrêté");
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_dataplane::PeerStatus;
    use std::io::{Read, Write};
    use std::os::unix::fs::symlink;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-files-{tag}-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p.canonicalize().unwrap()
    }

    fn s(v: &str) -> Option<String> {
        Some(v.to_string())
    }

    fn peer(name: &str, ip: &str, owner: Option<&str>, sub: Option<&str>) -> PeerStatus {
        PeerStatus {
            name: name.into(),
            mesh_ip: Some(ip.parse().unwrap()),
            owner: owner.map(Into::into),
            owner_sub: sub.map(Into::into),
            ..Default::default()
        }
    }

    /// Ce nœud : 127.0.0.1, propriétaire alice. Pairs : tel (alice, 127.0.0.2), ami (bob, 127.0.0.3), anonyme (sans propriétaire, 127.0.0.4).
    fn statut() -> Status {
        Status {
            node_name: "pc".into(),
            mesh_ip: Some("127.0.0.1".parse().unwrap()),
            owner: s("alice"),
            owner_sub: s("sub-alice"),
            peers: vec![
                peer("tel", "127.0.0.2", Some("alice"), Some("sub-alice")),
                peer("ami", "127.0.0.3", Some("bob"), Some("sub-bob")),
                peer("anonyme", "127.0.0.4", None, None),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn chemins_dangereux_refuses() {
        assert_eq!(clean_rel("").unwrap(), Vec::<String>::new());
        assert_eq!(clean_rel("a/b.txt").unwrap(), vec!["a", "b.txt"]);
        assert_eq!(clean_rel("dossier/").unwrap(), vec!["dossier"]);
        assert_eq!(clean_rel("../secret"), Err(PathError::Parent));
        assert_eq!(clean_rel("a/../../b"), Err(PathError::Parent));
        assert_eq!(clean_rel("a/.."), Err(PathError::Parent));
        assert_eq!(clean_rel("/etc/passwd"), Err(PathError::Absolute));
        assert_eq!(clean_rel("C:/Windows"), Err(PathError::Absolute));
        assert_eq!(clean_rel("a\\b"), Err(PathError::Absolute));
        assert_eq!(clean_rel("a//b"), Err(PathError::Invalid));
        assert_eq!(clean_rel("./a"), Err(PathError::Invalid));
        assert_eq!(clean_rel("a/\u{0}b"), Err(PathError::Absolute));
        assert_eq!(clean_rel("a/b\nc"), Err(PathError::Invalid));
        assert_eq!(clean_rel("x.part"), Err(PathError::Invalid), "les fichiers de dépôt en cours sont invisibles");
        assert_eq!(clean_rel(&"n".repeat(300)), Err(PathError::Invalid));
        assert_eq!(clean_rel("a:b"), Err(PathError::Invalid));
    }

    #[test]
    fn lien_symbolique_sortant_refuse() {
        let racine = tmp("racine");
        let dehors = tmp("dehors");
        std::fs::write(dehors.join("secret.txt"), "secret").unwrap();
        std::fs::write(racine.join("ok.txt"), "ok").unwrap();
        symlink(&dehors, racine.join("sortie")).unwrap();
        symlink(dehors.join("secret.txt"), racine.join("lien.txt")).unwrap();
        symlink(racine.join("ok.txt"), racine.join("interne.txt")).unwrap();
        let r = |p: &str| resolve(&racine, &clean_rel(p).unwrap());
        assert!(r("ok.txt").is_ok());
        assert!(r("interne.txt").is_ok(), "un lien qui reste dans le dossier est toléré");
        assert_eq!(r("sortie"), Err(PathError::Escapes));
        assert_eq!(r("sortie/secret.txt"), Err(PathError::Escapes));
        assert_eq!(r("sortie/nouveau.txt"), Err(PathError::Escapes), "dépôt à travers un lien sortant");
        assert_eq!(r("lien.txt"), Err(PathError::Escapes));
        assert!(r("nouveau/sous/fichier.txt").is_ok(), "chemin inexistant sous la racine : permis (dépôt)");
        // le listing n'expose pas les liens sortants
        let noms: Vec<String> = list_dir(&racine, &racine).iter().map(|e| e["name"].as_str().unwrap().to_string()).collect();
        assert_eq!(noms, vec!["interne.txt", "ok.txt"]);
    }

    #[test]
    fn politique_d_acces() {
        let st = statut();
        let id = |ip: &str| identify(&st, ip.parse().unwrap());
        assert_eq!(id("127.0.0.1").map(|c| c.is_self), Some(true));
        assert!(id("127.0.0.9").is_none(), "IP inconnue : pas un membre");
        let (tel, ami, anonyme) = (id("127.0.0.2").unwrap(), id("127.0.0.3").unwrap(), id("127.0.0.4").unwrap());
        // par défaut : seulement le même propriétaire (ou soi-même)
        assert!(authorize(&st, &id("127.0.0.1").unwrap(), &[]));
        assert!(authorize(&st, &tel, &[]));
        assert!(!authorize(&st, &ami, &[]));
        assert!(!authorize(&st, &anonyme, &[]), "sans propriétaire : jamais « même propriétaire »");
        // liste de noms (insensible à la casse), puis joker
        assert!(authorize(&st, &ami, &["AMI".into()]));
        assert!(!authorize(&st, &anonyme, &["ami".into()]));
        assert!(authorize(&st, &anonyme, &["*".into()]));
        // propriétaires : le `sub` prime sur le nom affiché
        let mut autre = tel.clone();
        autre.owner = s("alice");
        autre.owner_sub = s("sub-usurpe");
        assert!(!authorize(&st, &autre, &[]));
        // sans `sub` des deux côtés : comparaison du nom du propriétaire
        let mut sans_sub = statut();
        sans_sub.owner_sub = None;
        let mut c = tel.clone();
        c.owner_sub = None;
        assert!(authorize(&sans_sub, &c, &[]));
        c.owner = s("mallory");
        assert!(!authorize(&sans_sub, &c, &[]));
        // un `sub` d'un seul côté ne suffit pas
        let mut c = tel.clone();
        c.owner_sub = None;
        assert!(!authorize(&st, &c, &[]));
        // IPv6 mesh : même identification
        let mut st6 = statut();
        st6.peers[0].mesh_ip6 = Some("fd00::2".parse().unwrap());
        assert_eq!(identify(&st6, "fd00::2".parse().unwrap()).map(|c| c.name), Some("tel".into()));
        assert_eq!(identify(&st6, "::ffff:127.0.0.2".parse().unwrap()).map(|c| c.name), Some("tel".into()));
    }

    #[test]
    fn politique_d_acces_etiquette_tag() {
        let mut st = statut();
        // `ami` (127.0.0.3, propriétaire bob) porte l'étiquette `tag:famille`
        st.peers[1].roles = vec!["tag:famille".into()];
        let ami = identify(&st, "127.0.0.3".parse().unwrap()).unwrap();
        let anonyme = identify(&st, "127.0.0.4".parse().unwrap()).unwrap();
        assert!(authorize(&st, &ami, &["tag:famille".into()]));
        assert!(authorize(&st, &ami, &["TAG:FAMILLE".into()]), "insensible à la casse");
        assert!(!authorize(&st, &ami, &["tag:autre".into()]));
        assert!(!authorize(&st, &anonyme, &["tag:famille".into()]));
        // un pair étranger (fédéré) n'est jamais autorisé via un tag local
        st.peers[1].mesh = Some("autre-mesh".into());
        assert!(!authorize(&st, &ami, &["tag:famille".into()]));
    }

    #[test]
    fn serveur_n_ecoute_que_sur_l_ip_mesh() {
        let v4: Ipv4Addr = "10.73.0.5".parse().unwrap();
        let v6: Ipv6Addr = "fd12::5".parse().unwrap();
        assert_eq!(bind_addrs(v4, None, 8090), vec![SocketAddr::from((v4, 8090))]);
        assert_eq!(bind_addrs(v4, Some(v6), 8090), vec![SocketAddr::from((v4, 8090)), SocketAddr::from((v6, 8090))]);
        // jamais d'adresse joker, même mal configurée
        assert!(bind_addrs(Ipv4Addr::UNSPECIFIED, Some(Ipv6Addr::UNSPECIFIED), 8090).is_empty());
        assert!(bind_addrs(v4, Some(v6), 8090).iter().all(|a| !a.ip().is_unspecified() && !a.ip().is_loopback()));
    }

    #[test]
    fn plages_http() {
        assert_eq!(parse_range(None, 100), RangeSpec::Full);
        assert_eq!(parse_range(Some("bytes=0-9"), 100), RangeSpec::Part(0, 9));
        assert_eq!(parse_range(Some("bytes=90-"), 100), RangeSpec::Part(90, 99));
        assert_eq!(parse_range(Some("bytes=-10"), 100), RangeSpec::Part(90, 99));
        assert_eq!(parse_range(Some("bytes=-500"), 100), RangeSpec::Part(0, 99));
        assert_eq!(parse_range(Some("bytes=50-5000"), 100), RangeSpec::Part(50, 99));
        assert_eq!(parse_range(Some("bytes=100-"), 100), RangeSpec::Unsatisfiable);
        assert_eq!(parse_range(Some("bytes=0-1,5-6"), 100), RangeSpec::Full);
        assert_eq!(parse_range(Some("items=0-1"), 100), RangeSpec::Full);
        assert_eq!(parse_range(Some("bytes=9-3"), 100), RangeSpec::Full);
    }

    struct Rep {
        code: u16,
        head: String,
        body: Vec<u8>,
    }

    fn req(src: &str, addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Rep {
        let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        sock.bind(&SocketAddr::from((src.parse::<Ipv4Addr>().unwrap(), 0)).into()).unwrap();
        sock.connect(&addr.into()).unwrap();
        let mut c: std::net::TcpStream = sock.into();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut r = format!("{method} {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        for (k, v) in headers {
            r.push_str(&format!("{k}: {v}\r\n"));
        }
        r.push_str("\r\n");
        c.write_all(r.as_bytes()).unwrap();
        c.write_all(body).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        let i = out.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(out.len());
        let head = String::from_utf8_lossy(&out[..i]).to_string();
        let code = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        Rep { code, head, body: out[i..].to_vec() }
    }

    const W: (&str, &str) = ("X-Requested-With", "mesh-files");

    async fn serveur(cfg: FilesConfig) -> (SocketAddr, watch::Sender<Status>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = watch::channel(statut());
        let app = files_router(cfg, rx);
        tokio::spawn(async move { axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await });
        (addr, tx)
    }

    async fn run<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
        tokio::task::spawn_blocking(f).await.unwrap()
    }

    fn cfg(root: &FsPath) -> FilesConfig {
        let mut c = FilesConfig::new(root.to_path_buf(), vec![], false, Some(1000));
        c.max_rate = 0;
        c
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn acces_refuse_hors_politique() {
        let racine = tmp("acces");
        std::fs::write(racine.join("a.txt"), "bonjour").unwrap();
        let (addr, _tx) = serveur(cfg(&racine)).await;
        let r = run(move || {
            (
                req("127.0.0.2", addr, "GET", "/files/", &[], b"").code,       // même propriétaire
                req("127.0.0.1", addr, "GET", "/files/", &[], b"").code,       // soi-même
                req("127.0.0.3", addr, "GET", "/files/", &[], b"").code,       // autre propriétaire
                req("127.0.0.3", addr, "GET", "/files/a.txt", &[], b"").code,
                req("127.0.0.4", addr, "GET", "/files/", &[], b"").code,       // sans propriétaire
                req("127.0.0.9", addr, "GET", "/files/", &[], b"").code,       // inconnu
                req("127.0.0.3", addr, "PUT", "/files/x.txt", &[W], b"x").code,
            )
        })
        .await;
        assert_eq!(r, (200, 200, 403, 403, 403, 403, 403));
        assert!(!racine.join("x.txt").exists());
        // liste de noms : `ami` passe, `anonyme` toujours refusé
        let racine2 = tmp("acces2");
        let mut c = cfg(&racine2);
        c.allow = vec!["ami".into()];
        let (addr, _tx) = serveur(c).await;
        let r = run(move || (req("127.0.0.3", addr, "GET", "/files/", &[], b"").code, req("127.0.0.4", addr, "GET", "/files/", &[], b"").code)).await;
        assert_eq!(r, (200, 403));
        // joker
        let racine3 = tmp("acces3");
        let mut c = cfg(&racine3);
        c.allow = vec!["*".into()];
        let (addr, _tx) = serveur(c).await;
        assert_eq!(run(move || req("127.0.0.4", addr, "GET", "/files/", &[], b"").code).await, 200);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn liste_et_telechargement_avec_range() {
        let racine = tmp("liste");
        std::fs::write(racine.join("a.txt"), "0123456789").unwrap();
        std::fs::create_dir(racine.join("docs")).unwrap();
        std::fs::write(racine.join("docs").join("b.txt"), "bb").unwrap();
        std::fs::write(racine.join(".x.part"), "partiel").unwrap();
        let (addr, _tx) = serveur(cfg(&racine)).await;
        let (liste, sous, entier, partie, fin, hors, dossier, absent, dehors) = run(move || {
            let g = |p: &str, h: &[(&str, &str)]| req("127.0.0.2", addr, "GET", p, h, b"");
            (g("/files/", &[]), g("/files/docs/", &[]), g("/files/a.txt", &[]), g("/files/a.txt", &[("Range", "bytes=2-4")]), g("/files/a.txt", &[("Range", "bytes=-3")]), g("/files/a.txt", &[("Range", "bytes=50-")]), g("/files/docs", &[]), g("/files/nope.txt", &[]), g("/files/%2e%2e/etc/passwd", &[]))
        })
        .await;
        let v: serde_json::Value = serde_json::from_slice(&liste.body).unwrap();
        assert_eq!(v["path"], "/");
        assert_eq!(v["entries"][0]["name"], "docs");
        assert_eq!(v["entries"][0]["dir"], true);
        assert_eq!((v["entries"][1]["name"].as_str(), v["entries"][1]["size"].as_u64(), v["entries"][1]["dir"].as_bool()), (Some("a.txt"), Some(10), Some(false)));
        assert!(v["entries"][1]["modified"].as_u64().unwrap() > 0);
        assert_eq!(v["entries"].as_array().unwrap().len(), 2, "le .part n'est pas listé");
        let v: serde_json::Value = serde_json::from_slice(&sous.body).unwrap();
        assert_eq!((v["path"].as_str(), v["entries"][0]["name"].as_str()), (Some("/docs"), Some("b.txt")));
        assert_eq!((entier.code, entier.body.as_slice()), (200, b"0123456789".as_slice()));
        assert!(entier.head.to_ascii_lowercase().contains("accept-ranges: bytes"));
        assert_eq!((partie.code, partie.body.as_slice()), (206, b"234".as_slice()));
        assert!(partie.head.to_ascii_lowercase().contains("content-range: bytes 2-4/10"), "{}", partie.head);
        assert_eq!((fin.code, fin.body.as_slice()), (206, b"789".as_slice()));
        assert_eq!(hors.code, 416);
        assert_eq!(dossier.code, 200, "un dossier se liste");
        assert_eq!(absent.code, 404);
        assert!(dehors.code == 400 || dehors.code == 404, "chemin avec .. refusé : {}", dehors.code);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn requetes_dangereuses_refusees_par_le_serveur() {
        let racine = tmp("danger");
        let dehors = tmp("danger-dehors");
        std::fs::write(dehors.join("secret.txt"), "secret").unwrap();
        symlink(&dehors, racine.join("sortie")).unwrap();
        symlink(dehors.join("secret.txt"), racine.join("lien.txt")).unwrap();
        let (addr, _tx) = serveur(cfg(&racine)).await;
        let r = run(move || {
            let g = |p: &str| req("127.0.0.2", addr, "GET", p, &[], b"");
            (
                g("/files/%2e%2e/%2e%2e/etc/passwd").code,
                g("/files/a/%2e%2e/b").code,
                g("/files/%2Fetc%2Fpasswd").code, // chemin absolu encodé
                g("/files//etc/passwd").code,
                g("/files/sortie/secret.txt").code,
                g("/files/lien.txt").code,
                req("127.0.0.2", addr, "PUT", "/files/sortie/pirate.txt", &[W], b"x").code,
                req("127.0.0.2", addr, "PUT", "/files/lien.txt", &[W], b"x").code,
                req("127.0.0.2", addr, "PUT", "/files/..%2Fpirate.txt", &[W], b"x").code,
            )
        })
        .await;
        for (i, c) in [r.0, r.1, r.2, r.3, r.4, r.5, r.6, r.7, r.8].iter().enumerate() {
            assert!(matches!(c, 400 | 403 | 404 | 409), "requête {i} : {c}");
        }
        assert_eq!((r.4, r.5, r.6), (403, 403, 403));
        assert!(!dehors.join("pirate.txt").exists());
        assert_eq!(std::fs::read_to_string(dehors.join("secret.txt")).unwrap(), "secret", "le fichier hors partage n'est pas écrasé");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn depot_atomique_limite_et_suppression() {
        let racine = tmp("depot");
        let (addr, _tx) = serveur(cfg(&racine)).await; // limite 1000 octets, files_write = false
        let r = run(move || {
            let put = |p: &str, h: &[(&str, &str)], b: &[u8]| req("127.0.0.2", addr, "PUT", p, h, b);
            (
                put("/files/nouveau.txt", &[W], b"contenu").code,
                put("/files/sans-csrf.txt", &[], b"x").code,
                put("/files/gros.bin", &[W], &[7u8; 1001]).code,
                put("/files/a/b/profond.txt", &[W], b"p").code,
                put("/files/nouveau.txt", &[W], b"remplace").code,
                req("127.0.0.2", addr, "DELETE", "/files/nouveau.txt", &[W], b"").code,
                put("/files/a", &[W], b"x").code, // un dossier
            )
        })
        .await;
        assert_eq!(r, (201, 403, 413, 201, 201, 403, 409));
        assert_eq!(std::fs::read_to_string(racine.join("nouveau.txt")).unwrap(), "remplace");
        assert!(!racine.join("gros.bin").exists() && !racine.join("sans-csrf.txt").exists(), "rien d'écrit sur refus");
        assert_eq!(std::fs::read_to_string(racine.join("a/b/profond.txt")).unwrap(), "p");
        let restes: Vec<_> = walk(&racine).into_iter().filter(|p| p.to_string_lossy().ends_with(".part")).collect();
        assert!(restes.is_empty(), "aucun .part résiduel : {restes:?}");
        // dépassement sans Content-Length fiable : le flux est coupé et rien n'est conservé
        // (le client de test annonce la bonne taille ; on vérifie le cas annoncé trop grand plus haut)
        // suppression activée
        let racine2 = tmp("depot2");
        std::fs::write(racine2.join("x.txt"), "x").unwrap();
        let mut c = cfg(&racine2);
        c.write = true;
        let (addr, _tx) = serveur(c).await;
        let r = run(move || (req("127.0.0.2", addr, "DELETE", "/files/x.txt", &[W], b"").code, req("127.0.0.2", addr, "DELETE", "/files/x.txt", &[W], b"").code, req("127.0.0.2", addr, "DELETE", "/files/y.txt", &[], b"").code)).await;
        assert_eq!(r, (204, 404, 403));
        assert!(!racine2.join("x.txt").exists());
    }

    fn walk(d: &FsPath) -> Vec<PathBuf> {
        let mut v = Vec::new();
        for e in std::fs::read_dir(d).unwrap().flatten() {
            if e.path().is_dir() {
                v.extend(walk(&e.path()));
            }
            v.push(e.path());
        }
        v
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn depot_trop_gros_sans_longueur_annoncee_est_coupe() {
        // Content-Length annoncé petit mais flux plus long : hyper borne au Content-Length ; on teste donc la limite avec
        // Transfer-Encoding: chunked.
        let racine = tmp("chunked");
        let (addr, _tx) = serveur(cfg(&racine)).await;
        let code = run(move || {
            let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
            sock.bind(&SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 0)).into()).unwrap();
            sock.connect(&addr.into()).unwrap();
            let mut c: std::net::TcpStream = sock.into();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            c.write_all(b"PUT /files/long.bin HTTP/1.1\r\nHost: t\r\nConnection: close\r\nX-Requested-With: mesh-files\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
            for _ in 0..3 {
                let _ = c.write_all(b"1F4\r\n");
                let _ = c.write_all(&[1u8; 500]);
                let _ = c.write_all(b"\r\n");
            }
            let _ = c.write_all(b"0\r\n\r\n");
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out);
            String::from_utf8_lossy(&out).split_whitespace().nth(1).and_then(|c| c.parse::<u16>().ok()).unwrap_or(0)
        })
        .await;
        assert_eq!(code, 413);
        assert!(walk(&racine).is_empty(), "ni fichier ni .part conservé");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn limite_de_requetes_par_appelant() {
        let racine = tmp("limite");
        let mut c = cfg(&racine);
        c.max_per_minute = 3;
        let (addr, _tx) = serveur(c).await;
        let codes = run(move || (0..5).map(|_| req("127.0.0.2", addr, "GET", "/files/", &[], b"").code).collect::<Vec<_>>()).await;
        assert_eq!(codes, vec![200, 200, 200, 429, 429]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn client_et_serveur_de_bout_en_bout() {
        use crate::files_client as c;
        let racine = tmp("e2e");
        std::fs::write(racine.join("a b.txt"), "salut").unwrap();
        let (addr, _tx) = serveur(cfg(&racine)).await;
        let local = tmp("e2e-local");
        let res = run(move || {
            // la source est 127.0.0.1 (ce nœud lui-même : accepté)
            let l = c::list(addr, "/").unwrap();
            let dest = local.join("recu.txt");
            let mut vus = Vec::new();
            let n = c::get(addr, "/a b.txt", &dest, &mut |d, t| vus.push((d, t))).unwrap();
            let src = local.join("depot.bin");
            std::fs::write(&src, vec![9u8; 500]).unwrap();
            let mut dep = 0;
            c::put(addr, "/sous dossier/depot.bin", &src, &mut |d, _| dep = d).unwrap();
            let trop = std::fs::write(local.join("gros.bin"), vec![1u8; 1001]).map(|_| c::put(addr, "/gros.bin", &local.join("gros.bin"), &mut |_, _| {})).unwrap();
            let manque = c::get(addr, "/absent.txt", &local.join("x"), &mut |_, _| {});
            let dossier = c::get(addr, "/", &local.join("y"), &mut |_, _| {});
            let del = c::delete(addr, "/a b.txt");
            (l, n, std::fs::read_to_string(&dest).unwrap(), vus.last().copied(), dep, trop, manque, dossier, del, local.join("recu.txt.part").exists())
        })
        .await;
        assert_eq!(res.0.entries, vec![c::Entry { name: "a b.txt".into(), size: 5, modified: res.0.entries[0].modified, dir: false }]);
        assert_eq!((res.1, res.2.as_str(), res.3), (5, "salut", Some((5, Some(5)))));
        assert_eq!(res.4, 500);
        assert_eq!(std::fs::read(racine.join("sous dossier/depot.bin")).unwrap(), vec![9u8; 500]);
        assert!(res.5.unwrap_err().contains("trop gros"));
        assert!(res.6.unwrap_err().contains("introuvable"));
        assert!(res.7.unwrap_err().contains("dossier"));
        assert!(res.8.unwrap_err().contains("refusé"), "suppression refusée sans files_write");
        assert!(!res.9, "pas de .part client résiduel");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reprise_de_telechargement_part() {
        use crate::files_client as c;
        let racine = tmp("reprise");
        std::fs::write(racine.join("film.bin"), b"0123456789ABCDEF").unwrap();
        let (addr, _tx) = serveur(cfg(&racine)).await;
        let local = tmp("reprise-local");
        let (n, contenu, vus, part_existe, n416, contenu416) = run(move || {
            let dest = local.join("film.bin");
            let part = local.join("film.bin.part");
            // Première moitié déjà présente dans `.part`
            std::fs::write(&part, b"01234567").unwrap();
            let mut vus = Vec::new();
            let n = c::get(addr, "/film.bin", &dest, &mut |d, t| vus.push((d, t))).unwrap();
            let contenu = std::fs::read(&dest).unwrap();
            let part_existe = part.exists();
            // Cas 416 : `.part` plus grand que le fichier distant -> repris depuis 0 automatiquement
            let dest2 = local.join("film2.bin");
            std::fs::write(local.join("film2.bin.part"), [b'X'; 32]).unwrap();
            let n416 = c::get(addr, "/film.bin", &dest2, &mut |_, _| {}).unwrap();
            let contenu416 = std::fs::read(&dest2).unwrap();
            (n, contenu, vus, part_existe, n416, contenu416)
        })
        .await;
        assert_eq!(n, 16);
        assert_eq!(contenu, b"0123456789ABCDEF");
        assert_eq!(vus.first().copied(), Some((8, Some(16))), "reprise à l'offset 8");
        assert_eq!(vus.last().copied(), Some((16, Some(16))));
        assert!(!part_existe);
        assert_eq!(n416, 16);
        assert_eq!(contenu416, b"0123456789ABCDEF");
    }
}
