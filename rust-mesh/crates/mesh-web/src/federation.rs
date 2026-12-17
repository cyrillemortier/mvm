//! Accords de fédération sans Keycloak (Contrats v32) : offre, acceptation, contresignature, révocation.
//!
//! Parcours (A offre, B accepte) :
//! 1. la console de A crée une **offre** (ce que A exporte, durée) : code à usage unique de 15 minutes
//!    (`codes::KIND_FEDERATION`) et lien `{url}/f/{CODE}#ak={empreinte de l'autorité A}[&pu={url privée}]` ;
//! 2. l'admin de B colle le lien dans SA console : elle lit l'offre chez A (`GET /api/federation/offer/{code}`, sans consommer
//!    le code) et vérifie que l'autorité de l'offre porte l'empreinte du lien ;
//! 3. B choisit ce qu'il exporte, signe (`sig_b`) avec l'autorité de SON mesh et envoie (`POST /api/federation/accept`) ;
//! 4. A vérifie que l'accord reprend exactement son offre, consomme le code, contresigne (`sig_a`), stocke l'accord (état
//!    répliqué de l'autorité) et le renvoie ; B vérifie les deux signatures et le stocke à son tour.
//!
//! Une révocation est signée par l'autorité du côté qui la décide, stockée, puis notifiée au pair (`POST /api/federation/revoke`,
//! signature vérifiée contre l'accord). Rien de tout cela ne donne encore de confiance croisée dans le plan de données (F3).

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use mesh_core::federation::{
    Exports, FederationAgreement, FederationOffer, MAX_AGREEMENT_SECS, MAX_EXPORT_ITEMS, SignedAgreement, SignedAgreementRevocation,
};
use mesh_core::{decode_token, encode_token};
use mesh_crypto::federation as fed;
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::codes::{FEDERATION_CODE_TTL, normalize_code};
use crate::portal::{PortalState, client_ip, generic_error, json_resp, now, read_bounded};

pub const OFFER_PREFIX: &str = "rmfoffer1.";
pub const AGREEMENT_PREFIX: &str = "rmfagree1.";
pub const REVOCATION_PREFIX: &str = "rmfrev1.";
/// Taille maximale d'un corps échangé entre autorités.
const MAX_BODY: usize = 32 * 1024;
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn err(code: StatusCode, msg: impl std::fmt::Display) -> Response {
    json_resp(code, json!({ "error": msg.to_string() }))
}

/// Contrôle des exports saisis (nombre et forme des éléments).
pub fn validate_exports(e: &Exports) -> Result<(), String> {
    if e.roles.len() > MAX_EXPORT_ITEMS || e.nodes.len() > MAX_EXPORT_ITEMS || e.subnets.len() > MAX_EXPORT_ITEMS {
        return Err(format!("au plus {MAX_EXPORT_ITEMS} éléments par liste"));
    }
    for s in e.roles.iter().chain(&e.nodes) {
        if s.trim().is_empty() || s.chars().count() > 64 || s.chars().any(|c| c.is_control()) {
            return Err("nom de rôle ou de nœud invalide".into());
        }
    }
    Ok(())
}

impl PortalState {
    /// Lien d'une offre : `{url publique}/f/{code}#ak={empreinte}` (+ `&pu={url privée}` si elle est connue).
    pub(crate) fn fed_link(&self, code: &str) -> String {
        let mut l = format!("{}/f/{}#ak={}", self.public_url, code, self.fingerprint);
        if let Some(pu) = &self.cfg.private_url {
            l.push_str(&format!("&pu={pu}"));
        }
        l
    }
    /// URL de CE portail à communiquer au pair (révocation).
    fn own_urls(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        v.extend(self.cfg.public_url.clone());
        v.extend(self.cfg.private_url.clone());
        v
    }
}

// ---------------------------------------------------------------------------
// Lien d'offre
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub struct OfferLink {
    pub bases: Vec<String>,
    pub code: String,
    pub ak: String,
}

pub fn parse_link(link: &str) -> Option<OfferLink> {
    let link = link.trim();
    let (url, frag) = link.split_once('#')?;
    let (base, code) = url.rsplit_once("/f/")?;
    let code = normalize_code(code)?;
    let mut ak = None;
    let mut bases = Vec::new();
    let ok_base = |b: &str| (b.starts_with("http://") || b.starts_with("https://")) && b.len() <= 200 && !b.contains(char::is_whitespace);
    if ok_base(base) {
        bases.push(base.trim_end_matches('/').to_string());
    }
    for kv in frag.split('&') {
        match kv.split_once('=') {
            Some(("ak", v)) => ak = Some(v.to_string()),
            Some(("pu", v)) if ok_base(v) => bases.push(v.trim_end_matches('/').to_string()),
            _ => {}
        }
    }
    (!bases.is_empty() && ak.as_deref().is_some_and(|a| !a.is_empty())).then(|| OfferLink { bases, code, ak: ak.unwrap_or_default() })
}

// ---------------------------------------------------------------------------
// Client HTTP (console de B vers l'autorité de A)
// ---------------------------------------------------------------------------

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(TIMEOUT))
        .build()
        .into()
}

fn read(mut resp: ureq::http::Response<ureq::Body>) -> Result<(u16, Value), String> {
    let status = resp.status().as_u16();
    let text = resp.body_mut().with_config().limit(64 * 1024).read_to_string().map_err(|e| e.to_string())?;
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

fn is_forbidden_ssrf_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT 100.64.0.0/10
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

/// Protection anti-SSRF : résout l'hôte DNS et rejette toute IP privée, loopback, link-local, CGNAT, ULA ou multicast.
/// Désactivée uniquement en tests unitaires ou si `MESH_FEDERATION_ALLOW_LOCAL=1` (tests locaux).
fn check_ssrf_url(url: &str) -> Result<(), String> {
    if cfg!(test) || std::env::var("MESH_FEDERATION_ALLOW_LOCAL").is_ok_and(|v| v == "1") {
        return Ok(());
    }
    let (scheme, rest) = url.split_once("://").ok_or_else(|| "URL invalide".to_string())?;
    let default_port: u16 = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return Err("schéma URL non autorisé".into()),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = if authority.contains(':') && !authority.ends_with(']') {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    };
    use std::net::ToSocketAddrs;
    let addrs: Vec<std::net::SocketAddr> = host_port
        .to_socket_addrs()
        .map_err(|e| format!("résolution DNS impossible : {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("aucune adresse IP résolue".into());
    }
    for a in addrs {
        if is_forbidden_ssrf_ip(a.ip()) {
            return Err(format!("adresse IP interdite (anti-SSRF) : {}", a.ip()));
        }
    }
    Ok(())
}

fn http_get(url: &str) -> Result<(u16, Value), String> {
    check_ssrf_url(url)?;
    read(agent().get(url).call().map_err(|e| e.to_string())?)
}

fn http_post(url: &str, body: &Value) -> Result<(u16, Value), String> {
    check_ssrf_url(url)?;
    let resp = agent().post(url).header("Content-Type", "application/json").send(body.to_string()).map_err(|e| e.to_string())?;
    read(resp)
}

/// Lit l'offre chez l'autorité du lien (essaie chaque URL du lien) ; l'autorité de l'offre doit porter l'empreinte du lien.
fn fetch_offer(l: &OfferLink) -> Result<(FederationOffer, String), String> {
    let mut last = "aucune adresse".to_string();
    for base in &l.bases {
        match http_get(&format!("{base}/api/federation/offer/{}", l.code)) {
            Ok((200, v)) => {
                let tok = v["offer"].as_str().ok_or("réponse sans offre")?;
                let offer: FederationOffer = decode_token(OFFER_PREFIX, tok).map_err(|e| format!("offre illisible : {e}"))?;
                if !mesh_core::authority_fingerprint(&offer.a.authority_key).eq_ignore_ascii_case(&l.ak) {
                    return Err("l'autorité qui répond ne porte pas l'empreinte du lien (#ak) : offre refusée".into());
                }
                return Ok((offer, base.clone()));
            }
            Ok((s, _)) => last = format!("offre introuvable, expirée ou déjà utilisée (HTTP {s})"),
            Err(e) => last = format!("{base} injoignable : {e}"),
        }
    }
    Err(last)
}

// ---------------------------------------------------------------------------
// Côté A : routes publiques
// ---------------------------------------------------------------------------

/// `GET /api/federation/offer/{code}` : l'offre attachée au code, sans le consommer.
pub(crate) async fn public_offer(State(st): State<Arc<PortalState>>, ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>, h: HeaderMap, Path(code): Path<String>) -> Response {
    let t = now();
    let ip = client_ip(&h, peer);
    if !st.ip_rl.check(&ip, t) {
        return generic_error(StatusCode::TOO_MANY_REQUESTS);
    }
    let Some(code) = normalize_code(&code) else { return generic_error(StatusCode::FORBIDDEN) };
    if !st.code_rl.check(&code, t) {
        return generic_error(StatusCode::TOO_MANY_REQUESTS);
    }
    match st.store.peek_federation(&code, t).and_then(|e| e.payload) {
        Some(tok) => json_resp(StatusCode::OK, json!({ "offer": tok })),
        None => generic_error(StatusCode::FORBIDDEN),
    }
}

#[derive(Deserialize)]
struct Accept {
    code: String,
    agreement: String,
    #[serde(default)]
    peer_urls: Vec<String>,
}

/// `POST /api/federation/accept` : l'accord signé par B (`sig_b`) ; A le vérifie, consomme le code, contresigne et stocke.
pub(crate) async fn public_accept(State(st): State<Arc<PortalState>>, ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>, h: HeaderMap, body: Body) -> Response {
    let t = now();
    let ip = client_ip(&h, peer);
    if !st.ip_rl.check(&ip, t) {
        return generic_error(StatusCode::TOO_MANY_REQUESTS);
    }
    let body = match read_bounded(&h, body, MAX_BODY).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(req) = serde_json::from_slice::<Accept>(&body) else { return generic_error(StatusCode::FORBIDDEN) };
    let Some(code) = normalize_code(&req.code) else { return generic_error(StatusCode::FORBIDDEN) };
    if !st.code_rl.check(&code, t) {
        return generic_error(StatusCode::TOO_MANY_REQUESTS);
    }
    let Some(tok) = st.store.peek_federation(&code, t).and_then(|e| e.payload) else { return generic_error(StatusCode::FORBIDDEN) };
    let Ok(offer) = decode_token::<FederationOffer>(OFFER_PREFIX, &tok) else { return generic_error(StatusCode::INTERNAL_SERVER_ERROR) };
    let Ok(signed) = decode_token::<SignedAgreement>(AGREEMENT_PREFIX, &req.agreement) else { return err(StatusCode::BAD_REQUEST, "accord illisible") };
    let urls: Vec<String> = req.peer_urls.into_iter().filter(|u| (u.starts_with("http://") || u.starts_with("https://")) && u.len() <= 200).take(4).collect();
    let dir = st.cfg.state_dir.clone();
    let store = st.store.clone();
    let require_login = st.login_required();
    let res = tokio::task::spawn_blocking(move || accept_offer(&dir, &store, &code, &offer, signed, urls, t, require_login)).await;
    match res {
        Ok(Ok(full)) => match encode_token(AGREEMENT_PREFIX, &full) {
            Ok(tok) => json_resp(StatusCode::OK, json!({ "agreement": tok })),
            Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
        },
        Ok(Err(AcceptError::Code)) => generic_error(StatusCode::FORBIDDEN),
        Ok(Err(AcceptError::Refused(m))) => {
            warn!(%ip, error = %m, "fédération : accord refusé");
            err(StatusCode::BAD_REQUEST, m)
        }
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

enum AcceptError {
    Code,
    Refused(String),
}

fn refused(e: impl std::fmt::Display) -> AcceptError {
    AcceptError::Refused(e.to_string())
}

/// Vérifie que `signed` reprend exactement l'offre, consomme le code, contresigne et stocke (côté A).
#[allow(clippy::too_many_arguments)]
fn accept_offer(
    dir: &std::path::Path,
    store: &crate::codes::CodeStore,
    code: &str,
    offer: &FederationOffer,
    signed: SignedAgreement,
    peer_urls: Vec<String>,
    t: u64,
    require_login: bool,
) -> Result<SignedAgreement, AcceptError> {
    let ag = &signed.agreement;
    let local = mesh_node::federation::local_ref(dir).map_err(refused)?;
    if ag.a != offer.a || offer.a != local || ag.serial != offer.serial || ag.exports_a != offer.exports_a || ag.not_before != offer.not_before || ag.not_after != offer.not_after {
        return Err(refused("l'accord ne reprend pas l'offre"));
    }
    // F6 : `signed_by_a` est celui de l'offre (l'administrateur de CE mesh qui l'a créée) ; `signed_by_b` est l'identité Keycloak
    // de l'autre côté, couverte par sa signature : acceptée telle quelle si elle est bien formée, et affichée.
    if ag.signed_by_a != offer.signed_by_a {
        return Err(refused("l'identité de l'offrant ne reprend pas l'offre"));
    }
    if require_login && offer.signed_by_a.is_none() {
        return Err(refused("offre sans connexion Keycloak d'un administrateur : refaites l'offre"));
    }
    if ag.signed_by_b.as_deref().is_some_and(|s| !crate::oidc_login::valid_label(s)) {
        return Err(refused("identité de l'autre autorité invalide"));
    }
    validate_exports(&ag.exports_b).map_err(refused)?;
    fed::check_agreement(ag, Some(t)).map_err(refused)?;
    fed::verify_agreement_side(&signed, true).map_err(|e| refused(format!("signature de l'autre autorité : {e}")))?;
    // Le code est consommé AVANT de signer : un seul accord par offre, même sous requêtes concurrentes.
    let redeemed = store.redeem(code, t).map_err(|_| AcceptError::Code)?;
    let go = || -> anyhow::Result<SignedAgreement> {
        let sig_a = mesh_node::federation::sign(dir, &signed.agreement)?;
        let full = SignedAgreement { agreement: signed.agreement.clone(), body: signed.body.clone(), sig_a: Some(sig_a), sig_b: signed.sig_b };
        fed::verify_agreement(&full, Some(t))?;
        mesh_node::federation::submit_agreement(dir, full.clone(), peer_urls)?;
        Ok(full)
    };
    match go() {
        Ok(full) => {
            info!(peer = %full.agreement.b.name, serial = full.agreement.serial, "fédération : accord contresigné");
            Ok(full)
        }
        Err(e) => {
            store.refund(&redeemed.id);
            Err(refused(e))
        }
    }
}

#[derive(Deserialize)]
struct RevokeReq {
    revocation: String,
}

/// `POST /api/federation/revoke` : révocation signée par l'autre autorité (ou la nôtre), vérifiée contre l'accord stocké.
pub(crate) async fn public_revoke(State(st): State<Arc<PortalState>>, ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>, h: HeaderMap, body: Body) -> Response {
    let ip = client_ip(&h, peer);
    if !st.ip_rl.check(&ip, now()) {
        return generic_error(StatusCode::TOO_MANY_REQUESTS);
    }
    let body = match read_bounded(&h, body, MAX_BODY).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(req) = serde_json::from_slice::<RevokeReq>(&body) else { return generic_error(StatusCode::FORBIDDEN) };
    let Ok(rev) = decode_token::<SignedAgreementRevocation>(REVOCATION_PREFIX, &req.revocation) else { return generic_error(StatusCode::FORBIDDEN) };
    let dir = st.cfg.state_dir.clone();
    match tokio::task::spawn_blocking(move || mesh_node::federation::submit_revocation(&dir, rev)).await {
        Ok(Ok(())) => {
            info!(%ip, "fédération : révocation reçue");
            json_resp(StatusCode::OK, json!({ "ok": true }))
        }
        _ => generic_error(StatusCode::FORBIDDEN),
    }
}

// ---------------------------------------------------------------------------
// Console (appelé depuis `console.rs`, dans `spawn_blocking`)
// ---------------------------------------------------------------------------

/// Crée une offre : code à usage unique (15 min) et lien.
pub(crate) fn create_offer(p: &PortalState, exports: Exports, duration_days: u64, login_id: Option<&str>) -> Result<Value, String> {
    validate_exports(&exports)?;
    if !(1..=MAX_AGREEMENT_SECS / 86_400).contains(&duration_days) {
        return Err("durée de l'accord : 1 à 400 jours".into());
    }
    // Avec Keycloak exigé : l'administrateur connecté approuve cette offre (et le contresignage qui suivra).
    let signed_by_a = p.take_approval(login_id)?.map(|a| a.label());
    let t = now();
    let local = mesh_node::federation::local_ref(&p.cfg.state_dir).map_err(|e| e.to_string())?;
    let serial = u64::from_be_bytes(mesh_core::random_bytes::<8>().map_err(|e| e.to_string())?) & (i64::MAX as u64);
    let offer = FederationOffer { serial, a: local, exports_a: exports, not_before: t, not_after: t + duration_days * 86_400, signed_by_a };
    let tok = encode_token(OFFER_PREFIX, &offer).map_err(|e| e.to_string())?;
    let e = p.store.create_federation("console", tok, t).map_err(|e| e.to_string())?;
    Ok(json!({ "id": e.id, "code": e.code, "url": p.fed_link(&e.code), "expires_at": e.expires_at, "ttl_secs": FEDERATION_CODE_TTL }))
}

/// Vue de la console : accords vus depuis ce mesh, offres en attente, identité locale.
pub(crate) fn overview(p: &PortalState) -> Value {
    let t = now();
    let dir = &p.cfg.state_dir;
    let state = mesh_node::federation::load_federation(dir);
    let me = mesh_node::federation::local_ref(dir).map(|m| m.mesh_id).unwrap_or(mesh_core::MeshId([0; 16]));
    let mut views = mesh_crypto::federation::views(&state, &me, t);
    // Flux (Contrats v34) : la console ne dispose que du statut de la réplique d'autorité qui la sert ; on ne
    // montre donc que ce que CE nœud voit (pas de collecte auprès des autres nœuds), et on le dit.
    let (traffic_node, traffic_age) = apply_traffic(dir, &mut views, t);
    let offers: Vec<Value> = p
        .store
        .list_federation(t)
        .iter()
        .filter_map(|e| {
            let o: FederationOffer = decode_token(OFFER_PREFIX, e.payload.as_deref()?).ok()?;
            Some(json!({ "id": e.id, "expires_at": e.expires_at, "exports": o.exports_a, "not_after": o.not_after, "url": p.fed_link(&e.code) }))
        })
        .collect();
    json!({ "federations": views, "offers": offers, "login_required": p.login_required(), "traffic_scope": "node", "traffic_node": traffic_node, "traffic_age_secs": traffic_age })
}

/// Reprend les compteurs du statut de cette réplique (écrit par le moteur) dans les vues d'accords. Renvoie le nom
/// du nœud qui les a comptés et l'âge du statut ; sans statut récent, les compteurs restent à zéro.
fn apply_traffic(dir: &std::path::Path, views: &mut [mesh_core::federation::FederationView], t: u64) -> (Option<String>, Option<u64>) {
    let Some(st) = std::fs::read(mesh_node::status_file(dir)).ok().and_then(|b| serde_json::from_slice::<mesh_dataplane::Status>(&b).ok()) else {
        return (None, None);
    };
    let age = t.saturating_sub(st.updated_at);
    if age > 60 {
        return (None, Some(age));
    }
    for v in views.iter_mut() {
        if let Some(f) = st.federations.iter().find(|f| f.peer_mesh_id == v.peer_mesh_id && f.serial == v.serial) {
            v.traffic = f.traffic.clone();
        }
    }
    (Some(st.node_name.clone()), Some(age))
}

/// Lit une offre depuis un lien collé (sans rien signer) : de quoi afficher ce que le pair propose.
pub(crate) fn preview(p: &PortalState, link: &str) -> Result<Value, String> {
    let l = parse_link(link).ok_or("lien d'offre invalide")?;
    let (offer, _) = fetch_offer(&l)?;
    let local = mesh_node::federation::local_ref(&p.cfg.state_dir).map_err(|e| e.to_string())?;
    fed::check_meshes(&offer.a, &local).map_err(|e| e.to_string())?;
    Ok(json!({ "peer": { "name": offer.a.name, "fingerprint": l.ak, "ipv4_range": offer.a.ipv4_range.to_string() },
               "exports_offered": offer.exports_a, "not_before": offer.not_before, "not_after": offer.not_after }))
}

/// Accepte une offre : signe `sig_b`, la fait contresigner par A, vérifie et stocke.
pub(crate) fn accept(p: &PortalState, link: &str, exports: Exports, login_id: Option<&str>) -> Result<Value, String> {
    validate_exports(&exports)?;
    let signed_by_b = p.take_approval(login_id)?.map(|a| a.label());
    let l = parse_link(link).ok_or("lien d'offre invalide")?;
    let (offer, base) = fetch_offer(&l)?;
    let dir = &p.cfg.state_dir;
    let local = mesh_node::federation::local_ref(dir).map_err(|e| e.to_string())?;
    let ag = FederationAgreement {
        serial: offer.serial,
        a: offer.a.clone(),
        b: local,
        exports_a: offer.exports_a.clone(),
        exports_b: exports,
        not_before: offer.not_before,
        not_after: offer.not_after,
        signed_by_a: offer.signed_by_a.clone().filter(|s| crate::oidc_login::valid_label(s)),
        signed_by_b,
    };
    fed::check_agreement(&ag, Some(now())).map_err(|e| e.to_string())?;
    let sig_b = mesh_node::federation::sign(dir, &ag).map_err(|e| e.to_string())?;
    let half = SignedAgreement::from_parts(ag.clone(), None, Some(sig_b)).map_err(|e| e.to_string())?;
    let tok = encode_token(AGREEMENT_PREFIX, &half).map_err(|e| e.to_string())?;
    let (status, v) = http_post(&format!("{base}/api/federation/accept"), &json!({ "code": l.code, "agreement": tok, "peer_urls": p.own_urls() }))?;
    if status != 200 {
        return Err(v["error"].as_str().map(String::from).unwrap_or_else(|| format!("refusé par l'autre autorité (HTTP {status})")));
    }
    let full: SignedAgreement = decode_token(AGREEMENT_PREFIX, v["agreement"].as_str().ok_or("réponse sans accord")?).map_err(|e| e.to_string())?;
    if full.agreement != ag || full.sig_b != half.sig_b {
        return Err("l'autre autorité a renvoyé un accord différent de celui signé".into());
    }
    fed::verify_agreement(&full, Some(now())).map_err(|e| format!("contresignature invalide : {e}"))?;
    mesh_node::federation::submit_agreement(dir, full.clone(), l.bases.clone()).map_err(|e| e.to_string())?;
    info!(peer = %full.agreement.a.name, serial = full.agreement.serial, "fédération : accord signé par les deux autorités");
    Ok(json!({ "ok": true, "peer": full.agreement.a.name, "serial": full.agreement.serial }))
}

/// Révoque un accord (signature de l'autorité de CE mesh) et notifie le pair au mieux.
pub(crate) fn revoke(p: &PortalState, peer_mesh_id: &str, serial: u64) -> Result<Value, String> {
    let dir = &p.cfg.state_dir;
    let rev = mesh_node::federation::revoke_agreement(dir, peer_mesh_id, serial).map_err(|e| e.to_string())?;
    let urls = mesh_node::federation::load_store(dir).peer_urls.get(peer_mesh_id).cloned().unwrap_or_default();
    let tok = encode_token(REVOCATION_PREFIX, &rev).map_err(|e| e.to_string())?;
    let notified = urls.iter().any(|u| matches!(http_post(&format!("{u}/api/federation/revoke"), &json!({ "revocation": tok })), Ok((200, _))));
    if !notified {
        warn!(peer = peer_mesh_id, "fédération : révocation non notifiée au pair (injoignable) ; il la verra à sa prochaine action");
    }
    Ok(json!({ "ok": true, "peer_notified": notified }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::serve_console;
    use crate::portal::{PortalConfig, serve_public};
    use crate::relay::LocalPortal;
    use crate::testutil::{http, http_from};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use tokio::sync::watch;

    const W: &[(&str, &str)] = &[("X-Requested-With", "mesh-console"), ("Content-Type", "application/json")];

    /// Une autorité simulée : état en mémoire du disque (répertoire temporaire), portail public et console sur 127.0.0.1.
    struct Auth {
        dir: PathBuf,
        st: Arc<PortalState>,
        public: SocketAddr,
        console: SocketAddr,
        _stop: watch::Sender<bool>,
    }

    async fn authority(name: &str, cidr: &str) -> Auth {
        let dir = std::env::temp_dir().join(format!("mesh-fed-test-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&dir).unwrap();
        mesh_node::init_mesh(&dir, &mesh_node::InitOptions { mesh_name: name.into(), cidr: cidr.parse().unwrap(), node_name: format!("{name}-auth"), listen_port: 51820, routes: vec![] }).unwrap();
        let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (public, console) = (pl.local_addr().unwrap(), cl.local_addr().unwrap());
        let st = PortalState::new(PortalConfig {
            addr: public.to_string(),
            state_dir: dir.clone(),
            public_url: Some(format!("http://{public}")),
            private_url: None,
            admin_group: "admins".into(),
            ..Default::default()
        })
        .unwrap();
        let (tx, rx) = watch::channel(false);
        tokio::spawn(serve_public(pl, st.clone(), rx.clone()));
        let s2 = st.clone();
        let portal: LocalPortal = Arc::new(move || Some(s2.clone()));
        tokio::spawn(serve_console(cl, portal, rx));
        Auth { dir, st, public, console, _stop: tx }
    }

    async fn call(addr: SocketAddr, m: &'static str, p: &str, h: &'static [(&'static str, &'static str)], b: &str) -> (u16, Value) {
        let (p, b) = (p.to_string(), b.to_string());
        let (c, t) = tokio::task::spawn_blocking(move || http_from(Some(Ipv4Addr::LOCALHOST), addr, m, &p, h, &b)).await.unwrap();
        (c, serde_json::from_str(&t).unwrap_or(Value::Null))
    }

    async fn pubcall(addr: SocketAddr, m: &'static str, p: &str, b: &str) -> (u16, Value) {
        let (p, b) = (p.to_string(), b.to_string());
        let (c, t) = tokio::task::spawn_blocking(move || http(addr, m, &p, &[("Content-Type", "application/json")], &b)).await.unwrap();
        (c, serde_json::from_str(&t).unwrap_or(Value::Null))
    }

    async fn offer(a: &Auth, body: &str) -> String {
        let (c, v) = call(a.console, "POST", "/api/console/federation/offers", W, body).await;
        assert_eq!(c, 200, "{v}");
        v["url"].as_str().unwrap().to_string()
    }

    fn peer_id(a: &Auth) -> mesh_core::MeshId {
        mesh_node::federation::local_ref(&a.dir).unwrap().mesh_id
    }

    fn mesh_id(a: &Auth) -> String {
        mesh_node::federation::local_ref(&a.dir).unwrap().mesh_id.to_string()
    }

    const OFFER: &str = r#"{"exports":{"roles":["exit"],"nodes":["nas"],"subnets":["192.168.1.0/24"],"exits":true},"duration_days":30}"#;

    #[test]
    fn lien_d_offre() {
        let l = parse_link("https://m.example/f/0123456789ABCDEFGHJKMNPQRS#ak=AB12&pu=http://10.0.0.1:8080").unwrap();
        assert_eq!(l.bases, vec!["https://m.example", "http://10.0.0.1:8080"]);
        assert_eq!((l.code.as_str(), l.ak.as_str()), ("0123456789ABCDEFGHJKMNPQRS", "AB12"));
        assert!(parse_link("https://m.example/f/0123456789ABCDEFGHJKMNPQRS").is_none(), "sans empreinte");
        assert!(parse_link("https://m.example/j/0123456789ABCDEFGHJKMNPQRS#ak=AB").is_none());
        assert!(parse_link("ftp://m/f/0123456789ABCDEFGHJKMNPQRS#ak=AB").is_none());
    }

    /// Parcours complet : offre de A, lien collé chez B, signature de B, contresignature de A, stockage et diffusion
    /// (contexte signé) des deux côtés, puis révocation par B notifiée à A.
    #[tokio::test(flavor = "multi_thread")]
    async fn parcours_offre_acceptation_contresignature_et_revocation() {
        let (a, b) = (authority("maison", "10.73.0.0/16").await, authority("atelier", "10.74.0.0/16").await);
        // points d'entrée annoncés dans l'accord (Contrats v33) : `node.toml`, entrées invalides ignorées
        for (m, seeds) in [(&a, r#"["maison.example:51820", "pas une adresse", "192.0.2.1:51820"]"#), (&b, r#"["atelier.example:51821"]"#)] {
            let p = m.dir.join("node.toml");
            let old = std::fs::read_to_string(&p).unwrap();
            std::fs::write(&p, format!("federation_seeds = {seeds}\n{old}")).unwrap();
        }
        // URL du relais de A, annoncée et signée dans l'accord (Contrats v35 E) ; B n'en annonce pas ; une valeur invalide est ignorée
        {
            let pa = a.dir.join("node.toml");
            let old = std::fs::read_to_string(&pa).unwrap();
            std::fs::write(&pa, format!("federation_relay_url = \"wss://maison.example/relay\"\n{old}")).unwrap();
            let pb = b.dir.join("node.toml");
            let old = std::fs::read_to_string(&pb).unwrap();
            std::fs::write(&pb, format!("federation_relay_url = \"pas une url\"\n{old}")).unwrap();
        }
        assert_eq!(mesh_node::federation::federation_relay_url(&a.dir), "wss://maison.example/relay");
        assert_eq!(mesh_node::federation::federation_relay_url(&b.dir), "");
        let link = offer(&a, OFFER).await;
        assert!(link.contains("/f/") && link.contains("#ak="));
        // B colle le lien : aperçu de ce que A propose
        let body = json!({ "link": link }).to_string();
        let (c, v) = call(b.console, "POST", "/api/console/federation/preview", W, &body).await;
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["peer"]["name"], "maison");
        assert_eq!(v["exports_offered"]["nodes"][0], "nas");
        // B choisit ce qu'il exporte et accepte
        let body = json!({ "link": link, "exports": { "roles": ["member"], "nodes": [], "subnets": [], "exits": false } }).to_string();
        let (c, v) = call(b.console, "POST", "/api/console/federation/accept", W, &body).await;
        assert_eq!(c, 200, "{v}");
        let serial = v["serial"].as_u64().unwrap();
        // les deux côtés stockent l'accord complet, vérifiable
        for (me, peer) in [(&a, &b), (&b, &a)] {
            let st = mesh_node::federation::load_federation(&me.dir);
            assert_eq!(st.agreements.len(), 1);
            mesh_crypto::federation::verify_agreement(&st.agreements[0], Some(mesh_core::now_secs())).unwrap();
            let (c, v) = call(me.console, "GET", "/api/console/federation", &[], "").await;
            assert_eq!(c, 200);
            let f = &v["federations"][0];
            assert_eq!(f["state"], "active");
            assert_eq!(f["peer_name"], mesh_node::federation::local_ref(&peer.dir).unwrap().name);
            assert_eq!(f["serial"], serial);
            // diffusion : le contexte signé de l'autorité porte l'accord (relu et vérifié comme le ferait un nœud)
            let (ctx, _) = mesh_node::load_context(&me.dir).expect("contexte signé");
            assert_eq!(ctx.federation.agreements.len(), 1);
            // le voisin connaît nos points d'entrée (signés avec l'accord)
            let ag = &st.agreements[0].agreement;
            let (mine, theirs) = (ag.peer_of(&peer_id(peer)).unwrap(), ag.peer_of(&peer_id(me)).unwrap());
            assert_eq!(mine.seeds, mesh_node::federation::federation_seeds(&me.dir));
            assert_eq!(theirs.seeds, mesh_node::federation::federation_seeds(&peer.dir));
            assert_eq!(mine.relay_url, mesh_node::federation::federation_relay_url(&me.dir));
            assert_eq!(theirs.relay_url, mesh_node::federation::federation_relay_url(&peer.dir));
            // une liste de révocation signée existe (version 1, vide) : sans elle un nœud ne peut pas prouver qu'il n'est pas révoqué
            let mesh = mesh_node::federation::local_ref(&me.dir).unwrap();
            let params = mesh_node::mesh_params(&me.dir).unwrap();
            let (crl, signed) = mesh_node::load_revocations(&me.dir, &params);
            assert!(signed.is_some() && crl.version >= 1 && crl.entries.is_empty(), "{mesh:?}");
            assert!(ctx.crl.is_some(), "le contexte diffuse la liste");
        }
        assert_eq!(mesh_node::federation::federation_seeds(&a.dir), vec!["maison.example:51820", "192.0.2.1:51820"]);
        // l'offre est consommée : plus listée, le lien ne sert plus
        let (_, v) = call(a.console, "GET", "/api/console/federation", &[], "").await;
        assert!(v["offers"].as_array().unwrap().is_empty());
        let (c, _) = call(b.console, "POST", "/api/console/federation/preview", W, &body).await;
        assert_eq!(c, 400);
        // B révoque : A est notifié et la révocation figure dans les deux contextes
        let (c, v) = call(b.console, "POST", &format!("/api/console/federation/{}/{serial}/revoke", mesh_id(&a)), W, "{}").await;
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["peer_notified"], true);
        for me in [&a, &b] {
            let (_, v) = call(me.console, "GET", "/api/console/federation", &[], "").await;
            assert_eq!(v["federations"][0]["state"], "revoked", "{v}");
            let (ctx, _) = mesh_node::load_context(&me.dir).unwrap();
            assert_eq!(ctx.federation.revocations.len(), 1);
        }
        let (_, v) = call(a.console, "GET", "/api/console/federation", &[], "").await;
        assert_eq!(v["federations"][0]["revoked_by"], "atelier");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn revocation_par_l_offrant_notifiee_a_l_autre_cote() {
        let (a, b) = (authority("maison", "10.73.0.0/16").await, authority("atelier", "10.74.0.0/16").await);
        let link = offer(&a, OFFER).await;
        let (c, v) = call(b.console, "POST", "/api/console/federation/accept", W, &json!({ "link": link }).to_string()).await;
        assert_eq!(c, 200, "{v}");
        let serial = v["serial"].as_u64().unwrap();
        let (c, v) = call(a.console, "POST", &format!("/api/console/federation/{}/{serial}/revoke", mesh_id(&b)), W, "{}").await;
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["peer_notified"], true);
        let (_, v) = call(b.console, "GET", "/api/console/federation", &[], "").await;
        assert_eq!(v["federations"][0]["state"], "revoked");
        assert_eq!(v["federations"][0]["revoked_by"], "maison");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn chevauchement_et_ecritures_protegees() {
        let a = authority("maison", "10.73.0.0/16").await;
        let b = authority("autre", "10.73.0.0/16").await;
        let link = offer(&a, OFFER).await;
        let (c, v) = call(b.console, "POST", "/api/console/federation/preview", W, &json!({ "link": link }).to_string()).await;
        assert_eq!(c, 400);
        assert!(v["error"].as_str().unwrap().contains("IPv4"), "{v}");
        let (c, _) = call(b.console, "POST", "/api/console/federation/accept", W, &json!({ "link": link }).to_string()).await;
        assert_eq!(c, 400);
        assert!(mesh_node::federation::load_federation(&a.dir).agreements.is_empty());
        // anti-CSRF et tunnel
        let (c, _) = call(a.console, "POST", "/api/console/federation/offers", &[("Content-Type", "application/json")], OFFER).await;
        assert_eq!(c, 403);
        let (c, _) = call(a.console, "GET", "/api/console/federation", &[("Cf-Connecting-Ip", "1.2.3.4")], "").await;
        assert_eq!(c, 403);
        // durée hors bornes, exports invalides
        let (c, _) = call(a.console, "POST", "/api/console/federation/offers", W, r#"{"exports":{},"duration_days":0}"#).await;
        assert_eq!(c, 400);
        let (c, _) = call(a.console, "POST", "/api/console/federation/offers", W, r#"{"exports":{"nodes":["\u0007"]},"duration_days":3}"#).await;
        assert_eq!(c, 400);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn code_d_offre_expire_ou_revoque() {
        let (a, b) = (authority("maison", "10.73.0.0/16").await, authority("atelier", "10.74.0.0/16").await);
        // code déjà expiré (créé il y a une heure)
        let o = FederationOffer { serial: 5, a: mesh_node::federation::local_ref(&a.dir).unwrap(), exports_a: Exports::default(), not_before: 1, not_after: 9_999_999_999, signed_by_a: None };
        let tok = encode_token(OFFER_PREFIX, &o).unwrap();
        let old = a.st.store.create_federation("console", tok, now() - 3_600).unwrap();
        let (c, _) = pubcall(a.public, "GET", &format!("/api/federation/offer/{}", old.code), "").await;
        assert_eq!(c, 403);
        let link = a.st.fed_link(&old.code);
        let (c, v) = call(b.console, "POST", "/api/console/federation/preview", W, &json!({ "link": link }).to_string()).await;
        assert_eq!(c, 400, "{v}");
        // offre annulée depuis la console
        let link = offer(&a, OFFER).await;
        let (_, v) = call(a.console, "GET", "/api/console/federation", &[], "").await;
        let id = v["offers"][0]["id"].as_str().unwrap().to_string();
        let (c, _) = call(a.console, "DELETE", &format!("/api/console/federation/offers/{id}"), W, "").await;
        assert_eq!(c, 200);
        let (c, _) = call(b.console, "POST", "/api/console/federation/accept", W, &json!({ "link": link }).to_string()).await;
        assert_eq!(c, 400);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn accord_falsifie_ou_sans_signature_refuse_par_l_offrant() {
        use mesh_core::federation::SignedAgreement;
        let (a, b) = (authority("maison", "10.73.0.0/16").await, authority("atelier", "10.74.0.0/16").await);
        let link = offer(&a, OFFER).await;
        let l = parse_link(&link).unwrap();
        // (lecture directe : le débit par code est limité à 5 requêtes par minute)
        let tok = a.st.store.peek_federation(&l.code, now()).unwrap().payload.unwrap();
        let off: FederationOffer = decode_token(OFFER_PREFIX, &tok).unwrap();
        let ag = FederationAgreement {
            serial: off.serial,
            a: off.a.clone(),
            b: mesh_node::federation::local_ref(&b.dir).unwrap(),
            exports_a: off.exports_a.clone(),
            exports_b: Exports::default(),
            not_before: off.not_before,
            not_after: off.not_after,
            signed_by_a: None,
            signed_by_b: None,
        };
        let sig_b = mesh_node::federation::sign(&b.dir, &ag).unwrap();
        let post = |sa: SignedAgreement| {
            let tok = encode_token(AGREEMENT_PREFIX, &sa).unwrap();
            json!({ "code": l.code, "agreement": tok }).to_string()
        };
        // sans signature de B
        let (c, _) = pubcall(a.public, "POST", "/api/federation/accept", &post(SignedAgreement::from_parts(ag.clone(), None, None).unwrap())).await;
        assert_eq!(c, 400);
        // exports de A modifiés par B (plus rien ne reprend l'offre)
        let mut cheat = ag.clone();
        cheat.exports_a.exits = false;
        let sb = mesh_node::federation::sign(&b.dir, &cheat).unwrap();
        let (c, _) = pubcall(a.public, "POST", "/api/federation/accept", &post(SignedAgreement::from_parts(cheat, None, Some(sb)).unwrap())).await;
        assert_eq!(c, 400);
        // signature de B faite par une autre clé (celle de A)
        let wrong = mesh_node::federation::sign(&a.dir, &ag).unwrap();
        let (c, _) = pubcall(a.public, "POST", "/api/federation/accept", &post(SignedAgreement::from_parts(ag.clone(), None, Some(wrong)).unwrap())).await;
        assert_eq!(c, 400);
        // code inconnu
        let bad = json!({ "code": "0000000000000000000000000Z", "agreement": "x" }).to_string();
        let (c, _) = pubcall(a.public, "POST", "/api/federation/accept", &bad).await;
        assert_eq!(c, 403);
        // aucune de ces tentatives n'a consommé le code ni créé d'accord ; la bonne passe, une seule fois
        assert!(mesh_node::federation::load_federation(&a.dir).agreements.is_empty());
        let good = post(SignedAgreement::from_parts(ag.clone(), None, Some(sig_b)).unwrap());
        let (c, _) = pubcall(a.public, "POST", "/api/federation/accept", &good).await;
        assert_eq!(c, 200);
        let (c, _) = pubcall(a.public, "POST", "/api/federation/accept", &good).await;
        assert_eq!(c, 403, "code à usage unique");
        assert_eq!(mesh_node::federation::load_federation(&a.dir).agreements.len(), 1);
    }

    /// Campagne d'accueil sur A, migration lancée depuis B, rapports signés des appareils de B (Contrats v35).
    #[tokio::test(flavor = "multi_thread")]
    async fn migration_campagne_ordre_et_rapports() {
        let (a, b) = (authority("maison", "10.73.0.0/16").await, authority("atelier", "10.74.0.0/16").await);
        // sans accord : campagne possible chez A, mais B refuse de lancer la migration
        let (c, v) = call(a.console, "POST", "/api/console/migration/campaigns", W, r#"{"note":"atelier","devices":5,"days":7}"#).await;
        assert_eq!(c, 200, "{v}");
        let link = v["url"].as_str().unwrap().to_string();
        assert!(link.contains("/j/") && link.contains("#ak="));
        let start = json!({ "join_link": link, "days": 7 }).to_string();
        let (c, v) = call(b.console, "POST", "/api/console/migration/start", W, &start).await;
        assert_eq!(c, 400, "{v}");
        assert!(v["error"].as_str().unwrap().contains("accord"), "{v}");
        // bornes de la campagne
        for bad in [r#"{"devices":0,"days":7}"#, r#"{"devices":501,"days":7}"#, r#"{"devices":5,"days":0}"#, r#"{"devices":5,"days":31}"#] {
            let (c, _) = call(a.console, "POST", "/api/console/migration/campaigns", W, bad).await;
            assert_eq!(c, 400, "{bad}");
        }
        // écriture sans en-tête console refusée
        let (c, _) = call(b.console, "POST", "/api/console/migration/start", &[("Content-Type", "application/json")], &start).await;
        assert_ne!(c, 200);
        // accord actif A <-> B
        let offer_link = offer(&a, OFFER).await;
        let (c, v) = call(b.console, "POST", "/api/console/federation/accept", W, &json!({ "link": offer_link }).to_string()).await;
        assert_eq!(c, 200, "{v}");
        // la campagne est listée chez A, pas dans les invitations ordinaires
        let (_, v) = call(a.console, "GET", "/api/console/migration", &[], "").await;
        assert_eq!(v["campaigns"].as_array().unwrap().len(), 1);
        let (_, v) = call(a.console, "GET", "/api/console/overview", &[], "").await;
        assert!(v["codes"].as_array().unwrap().is_empty(), "une campagne n'est pas une invitation ordinaire");
        // B lance la migration
        let (c, v) = call(b.console, "POST", "/api/console/migration/start", W, &start).await;
        assert_eq!(c, 200, "{v}");
        let serial = v["serial"].as_u64().unwrap();
        // un appareil membre de B : contexte à jour, ordre vérifié
        let dev = std::env::temp_dir().join(format!("mesh-mig-dev-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&dev).unwrap();
        let req = mesh_node::create_join_request(&dev, "portable", 51820).unwrap();
        let (_, bundle) = mesh_node::admit(&b.dir, &req, &mesh_node::AdmitOptions::default()).unwrap();
        mesh_node::join(&dev, &bundle).unwrap();
        let (_, signed) = mesh_node::load_context(&b.dir).unwrap();
        mesh_node::save_context(&dev, &signed).unwrap();
        let o = match mesh_node::migration::check(&dev, mesh_core::now_secs()) {
            mesh_node::migration::Decision::Run(o) => o,
            d => panic!("{d:?}"),
        };
        assert_eq!((o.serial, o.to_mesh.name.as_str(), o.report_url.as_str()), (serial, "maison", &format!("http://{}", b.public)[..]));
        // tout est « pending » dans la console de B
        let (_, v) = call(b.console, "GET", "/api/console/migration", &[], "").await;
        assert_eq!(v["migration"]["counts"]["pending"], 2, "{v}");
        // le rapport signé de l'appareil arrive au portail public de B
        let rep = mesh_node::migration::build_report(&dev, serial, "joined", "mesh maison joint").unwrap();
        let tok = mesh_core::encode_token(mesh_node::migration::REPORT_PREFIX, &rep).unwrap();
        let (c, _) = pubcall(b.public, "POST", "/api/federation/migration/report", &json!({ "report": tok }).to_string()).await;
        assert_eq!(c, 200);
        let (_, v) = call(b.console, "GET", "/api/console/migration", &[], "").await;
        assert_eq!(v["migration"]["counts"]["joined"], 1, "{v}");
        let n = v["migration"]["nodes"].as_array().unwrap().iter().find(|n| n["name"] == "portable").unwrap().clone();
        assert_eq!(n["detail"], "mesh maison joint");
        // refus : jeton falsifié, rapport d'un autre mesh (portail de A), jeton invalide
        let mut forged = rep.clone();
        forged.report.state = "left".into();
        forged.report.at += 5;
        let ftok = mesh_core::encode_token(mesh_node::migration::REPORT_PREFIX, &forged).unwrap();
        let (c, _) = pubcall(b.public, "POST", "/api/federation/migration/report", &json!({ "report": ftok }).to_string()).await;
        assert_eq!(c, 403);
        let (c, _) = pubcall(a.public, "POST", "/api/federation/migration/report", &json!({ "report": tok }).to_string()).await;
        assert_eq!(c, 403, "A n'a aucune migration en cours");
        let (c, _) = pubcall(b.public, "POST", "/api/federation/migration/report", r#"{"report":"rmmig1.zzz"}"#).await;
        assert_eq!(c, 403);
        // annulation : l'ordre disparaît du contexte
        let (c, _) = call(b.console, "DELETE", "/api/console/migration", W, "").await;
        assert_eq!(c, 200);
        assert!(mesh_node::load_context(&b.dir).unwrap().0.federation.migration.is_none());
        let (_, v) = call(b.console, "GET", "/api/console/migration", &[], "").await;
        assert!(v["migration"]["order"].is_null());
    }
}
