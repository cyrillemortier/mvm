//! API d'invitation par le mesh (Contrats v7), servie par le serveur de statut de l'autorité
//! (IP mesh, port 8080, clients du CIDR du mesh seulement).
//!
//! `GET/POST /api/mesh/codes`, `DELETE /api/mesh/codes/{id}` : l'appelant est identifié par son IP source
//! mesh (WireGuard garantit qu'elle correspond au pair) -> nœud -> certificat ; refus (403) si ce n'est pas
//! un membre, s'il est révoqué/expiré ou s'il n'a pas le droit d'inviter. Écritures : en-tête anti-CSRF
//! `X-Requested-With: mesh-portal`. Les routes publiques (`/api/info`, `/api/enroll`, `/j/…`) sont aussi servies.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use mesh_node::{CallerError, InviteCaller};
use serde::Deserialize;
use serde_json::json;
use tracing::info;

use crate::codes::CodeError;
use crate::portal::{PortalState, code_json, generic_error, json_resp, now, public_router};

/// Durée maximale d'un code créé par le mesh : 7 jours (minimum : 1 minute).
const MIN_TTL: u64 = 60;
const MAX_TTL: u64 = 604_800;

fn refuse(msg: &str) -> Response {
    (StatusCode::FORBIDDEN, format!("{msg}\n")).into_response()
}

/// Identifie l'appelant (403 sinon) ; `write` exige l'en-tête anti-CSRF.
async fn caller(st: &Arc<PortalState>, peer: SocketAddr, h: &HeaderMap, write: bool) -> Result<InviteCaller, Response> {
    if write && h.get("x-requested-with").and_then(|v| v.to_str().ok()) != Some("mesh-portal") {
        return Err(refuse("requête refusée"));
    }
    let IpAddr::V4(ip) = peer.ip() else { return Err(refuse("accès réservé aux membres du mesh")) };
    let dir = st.cfg.state_dir.clone();
    let local = crate::portal::is_local_addr(peer.ip());
    let lookup = move || match mesh_node::invite_caller(&dir, ip) {
        // Appel local (CLI dans le pod, y compris le fondateur dont la source n'est pas son IP mesh) : c'est ce nœud lui-même.
        // Une adresse DANS le CIDR du mesh reste un pair : inconnu de l'IPAM = refus.
        Err(CallerError::NotMember) if local => match mesh_node::load(&dir) {
            Ok(n) if !n.mesh.address_space.contains(&ip) => mesh_node::invite_caller(&dir, n.cert_body.mesh_ip),
            _ => Err(CallerError::NotMember),
        },
        r => r,
    };
    match tokio::task::spawn_blocking(lookup).await {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(CallerError::Internal(e))) => {
            tracing::warn!(error = %e, "API d'invitation : erreur interne");
            Err(generic_error(StatusCode::INTERNAL_SERVER_ERROR))
        }
        Ok(Err(e)) => {
            tracing::warn!(%ip, "API d'invitation refusée : {e}");
            Err(refuse(&e.to_string()))
        }
        Err(_) => Err(generic_error(StatusCode::INTERNAL_SERVER_ERROR)),
    }
}

#[derive(Deserialize)]
struct NewCode {
    ttl_secs: u64,
    max_uses: u32,
    #[serde(default)]
    note: String,
    /// Le nœud admis reçoit le droit d'inviter : réservé aux admins.
    #[serde(default)]
    can_invite: bool,
}

async fn create(State(st): State<Arc<PortalState>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Bytes) -> Response {
    let who = match caller(&st, peer, &h, true).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(n) = serde_json::from_slice::<NewCode>(&body) else { return generic_error(StatusCode::BAD_REQUEST) };
    if !(MIN_TTL..=MAX_TTL).contains(&n.ttl_secs) {
        return generic_error(StatusCode::BAD_REQUEST);
    }
    if n.can_invite && !who.is_admin() {
        return refuse("droit d'inviter : réservé aux administrateurs");
    }
    let owner = who.owner_id();
    match st.store.create_with(owner, owner, "link", n.ttl_secs, n.max_uses, &n.note, n.can_invite, now()) {
        Ok(e) => {
            info!(owner, node = %who.name, uses = e.max_uses, ttl = n.ttl_secs, "code d'enrôlement créé par le mesh");
            let mut v = code_json(&st, &e);
            v["ak"] = json!(st.fingerprint);
            v["mesh_name"] = json!(st.mesh_name);
            json_resp(StatusCode::OK, v)
        }
        Err(CodeError::Limit(m)) => json_resp(StatusCode::TOO_MANY_REQUESTS, json!({ "error": m })),
        Err(CodeError::Param(_)) => generic_error(StatusCode::BAD_REQUEST),
        Err(_) => generic_error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn list(State(st): State<Arc<PortalState>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    let who = match caller(&st, peer, &h, false).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let codes = st.store.list(if who.is_admin() { None } else { Some(who.owner_id()) }, now());
    json_resp(
        StatusCode::OK,
        json!({ "mesh_name": st.mesh_name, "user": who.owner_id(), "is_admin": who.is_admin(),
                "codes": codes.iter().map(|e| code_json(&st, e)).collect::<Vec<_>>() }),
    )
}

async fn revoke(State(st): State<Arc<PortalState>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, Path(cid): Path<String>) -> Response {
    let who = match caller(&st, peer, &h, true).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if st.store.revoke(&cid, if who.is_admin() { None } else { Some(who.owner_id()) }) {
        info!(by = %who.name, id = %cid, "code d'enrôlement révoqué par le mesh");
        json_resp(StatusCode::OK, json!({ "ok": true }))
    } else {
        generic_error(StatusCode::NOT_FOUND)
    }
}

/// Routes de l'API d'invitation (identité = IP source mesh) + routes publiques d'enrôlement.
pub fn mesh_api_router(st: Arc<PortalState>) -> Router {
    Router::new()
        .route("/api/mesh/codes", get(list).post(create))
        .route("/api/mesh/codes/{id}", delete(revoke))
        .with_state(st.clone())
        .merge(public_router(st))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portal::PortalConfig;
    use crate::testutil::http_from;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use tokio::sync::watch;

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-api-test-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    const H: &[(&str, &str)] = &[("X-Requested-With", "mesh-portal")];

    struct Env {
        addr: SocketAddr,
        dir: PathBuf,
        _stop: watch::Sender<bool>,
    }

    /// Mesh 127.0.0.0/8 : autorité 127.0.0.1, `.2` sans droit, `.3` invite (sans owner), `.4` invite (owner bob), `.5` invite (owner bob).
    async fn start() -> Env {
        let dir = tmp();
        mesh_node::init_mesh(
            &dir,
            &mesh_node::InitOptions { mesh_name: "m".into(), cidr: "127.0.0.0/8".parse().unwrap(), node_name: "auth".into(), listen_port: 51820, routes: vec![] },
        )
        .unwrap();
        let add = |n: u8, name: &str, roles: &[&str], owner: Option<&str>| {
            let req = mesh_node::create_join_request(&tmp(), name, 51820).unwrap();
            mesh_node::admit(
                &dir,
                &req,
                &mesh_node::AdmitOptions {
                    ip: Some(Ipv4Addr::new(127, 0, 0, n)),
                    roles: roles.iter().map(|s| s.to_string()).collect(),
                    owner: owner.map(|o| (o.to_string(), format!("sub-{o}"))),
                    ..Default::default()
                },
            )
            .unwrap();
        };
        add(2, "simple", &[], None);
        add(3, "tel-c", &["member", "invite"], None);
        add(4, "tel-bob", &["invite"], Some("bob"));
        add(5, "tab-bob", &["invite"], Some("bob"));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let st = PortalState::new(PortalConfig {
            addr: addr.to_string(),
            state_dir: dir.clone(),
            public_url: Some("https://mesh.test".into()),
            admin_group: "admins".into(),
            ..Default::default()
        })
        .unwrap();
        let (tx, rx) = watch::channel(false);
        let (_stx, srx) = watch::channel(mesh_dataplane::Status::default());
        tokio::spawn(crate::status::serve_status_with_api(l, "127.0.0.0/8".parse().unwrap(), srx, rx, Some(st)));
        Env { addr, dir, _stop: tx }
    }

    async fn call(e: &Env, from: u8, m: &'static str, p: &str, h: &'static [(&'static str, &'static str)], b: &str) -> (u16, serde_json::Value) {
        let (addr, p, b) = (e.addr, p.to_string(), b.to_string());
        let (c, t) = tokio::task::spawn_blocking(move || http_from(Some(Ipv4Addr::new(127, 0, 0, from)), addr, m, &p, h, &b)).await.unwrap();
        (c, serde_json::from_str(&t).unwrap_or(serde_json::Value::Null))
    }

    const NEW: &str = r#"{"ttl_secs":900,"max_uses":1,"note":"tel"}"#;

    /// Fondateur (mesh 10.73.0.0/16, IP 10.73.0.1) : `mesh invite` lancé dans le pod arrive du bouclage, pas de l'IP mesh.
    #[tokio::test(flavor = "multi_thread")]
    async fn l_autorite_accepte_son_propre_appel_local() {
        let dir = tmp();
        mesh_node::init_mesh(
            &dir,
            &mesh_node::InitOptions { mesh_name: "m".into(), cidr: "10.73.0.0/16".parse().unwrap(), node_name: "rust-mesh-0".into(), listen_port: 51820, routes: vec![] },
        )
        .unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let st = PortalState::new(PortalConfig { addr: addr.to_string(), state_dir: dir.clone(), public_url: Some("https://mesh.test".into()), admin_group: "admins".into(), ..Default::default() }).unwrap();
        let (_tx, rx) = watch::channel(false);
        let (_stx, srx) = watch::channel(mesh_dataplane::Status::default());
        tokio::spawn(crate::status::serve_status_with_api(l, "10.73.0.0/16".parse().unwrap(), srx, rx, Some(st)));
        let e = Env { addr, dir, _stop: _tx };
        let (c, v) = tokio::task::spawn_blocking(move || crate::testutil::http(addr, "POST", "/api/mesh/codes", H, NEW)).await.unwrap();
        assert_eq!(c, 200, "{v}");
        assert!(v.contains("#ak="));
        let _ = e;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn refuse_non_membre_sans_droit_et_revoque() {
        let e = start().await;
        // non membre (127.0.0.9 absent de l'IPAM) : lecture et écriture refusées
        assert_eq!(call(&e, 9, "GET", "/api/mesh/codes", &[], "").await.0, 403);
        assert_eq!(call(&e, 9, "POST", "/api/mesh/codes", H, NEW).await.0, 403);
        // membre sans le rôle invite
        assert_eq!(call(&e, 2, "GET", "/api/mesh/codes", &[], "").await.0, 403);
        assert_eq!(call(&e, 2, "POST", "/api/mesh/codes", H, NEW).await.0, 403);
        // avec le droit : accepté
        assert_eq!(call(&e, 3, "POST", "/api/mesh/codes", H, NEW).await.0, 200);
        // révoqué : plus accepté, même avec le droit
        mesh_node::revoke(&e.dir, "tel-c", "test").unwrap();
        assert_eq!(call(&e, 3, "POST", "/api/mesh/codes", H, NEW).await.0, 403);
        assert_eq!(call(&e, 3, "GET", "/api/mesh/codes", &[], "").await.0, 403);
        // aucun code n'a été créé par les refus
        let (c, v) = call(&e, 1, "GET", "/api/mesh/codes", &[], "").await;
        assert_eq!((c, v["codes"].as_array().unwrap().len()), (200, 1));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn creation_proprietaire_liste_revocation_csrf() {
        let e = start().await;
        // anti-CSRF : sans en-tête, refus même pour un membre autorisé
        assert_eq!(call(&e, 3, "POST", "/api/mesh/codes", &[], NEW).await.0, 403);
        assert_eq!(call(&e, 3, "POST", "/api/mesh/codes", &[("X-Requested-With", "autre")], NEW).await.0, 403);
        // paramètres hors bornes
        assert_eq!(call(&e, 3, "POST", "/api/mesh/codes", H, r#"{"ttl_secs":5,"max_uses":1}"#).await.0, 400);
        assert_eq!(call(&e, 3, "POST", "/api/mesh/codes", H, r#"{"ttl_secs":900,"max_uses":11}"#).await.0, 400);
        assert_eq!(call(&e, 3, "POST", "/api/mesh/codes", H, r#"{"ttl_secs":9999999,"max_uses":1}"#).await.0, 400);
        // propriétaire = nom du nœud sans owner dans le certificat ; lien avec empreinte
        let (c, v) = call(&e, 3, "POST", "/api/mesh/codes", H, NEW).await;
        assert_eq!(c, 200);
        let url = v["url"].as_str().unwrap();
        assert!(url.starts_with("https://mesh.test/j/") && url.contains("#ak="));
        assert_eq!(v["ak"].as_str().unwrap().len(), 64);
        let id3 = v["id"].as_str().unwrap().to_string();
        let list = |from: u8| {
            let e = &e;
            async move { call(e, from, "GET", "/api/mesh/codes", &[], "").await.1 }
        };
        let l = list(3).await;
        assert_eq!((l["codes"].as_array().unwrap().len(), l["user"].as_str().unwrap()), (1, "tel-c"));
        // propriétaire = owner du certificat : les deux appareils de bob partagent leurs codes
        let (_, vb) = call(&e, 4, "POST", "/api/mesh/codes", H, NEW).await;
        let idb = vb["id"].as_str().unwrap().to_string();
        assert_eq!(list(5).await["codes"].as_array().unwrap().len(), 1);
        assert_eq!(list(5).await["user"], "bob");
        assert_eq!(list(3).await["codes"].as_array().unwrap().len(), 1, "tel-c ne voit pas les codes de bob");
        // révocation : seulement le propriétaire (404 sinon) ; l'autorité (admin) peut tout voir et révoquer
        assert_eq!(call(&e, 3, "DELETE", &format!("/api/mesh/codes/{idb}"), H, "").await.0, 404);
        assert_eq!(call(&e, 3, "DELETE", &format!("/api/mesh/codes/{idb}"), &[], "").await.0, 403, "CSRF aussi sur DELETE");
        assert_eq!(list(1).await["codes"].as_array().unwrap().len(), 2);
        assert_eq!(call(&e, 5, "DELETE", &format!("/api/mesh/codes/{idb}"), H, "").await.0, 200);
        assert_eq!(call(&e, 1, "DELETE", &format!("/api/mesh/codes/{id3}"), H, "").await.0, 200);
        assert_eq!(list(1).await["codes"].as_array().unwrap().len(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn droit_d_inviter_accorde_par_les_admins_seulement_et_enrolement_public() {
        let e = start().await;
        let body = r#"{"ttl_secs":900,"max_uses":2,"can_invite":true}"#;
        assert_eq!(call(&e, 3, "POST", "/api/mesh/codes", H, body).await.0, 403, "un simple invitant n'accorde pas le droit");
        let (c, v) = call(&e, 1, "POST", "/api/mesh/codes", H, body).await;
        assert_eq!(c, 200);
        let code = v["url"].as_str().unwrap().split("/j/").nth(1).unwrap().split('#').next().unwrap().to_string();
        // routes publiques sur le même serveur : /api/info et /api/enroll sans identité
        assert_eq!(call(&e, 9, "GET", "/api/info", &[], "").await.0, 200);
        let enroll = |name: &str| {
            let jr = mesh_node::create_join_request(&tmp(), name, 51820).unwrap();
            serde_json::json!({ "code": code, "join_request": jr }).to_string()
        };
        let leaked: &'static str = Box::leak(enroll("nouveau").into_boxed_str());
        let (c, v) = call(&e, 9, "POST", "/api/enroll", &[], leaked).await;
        assert_eq!(c, 200, "{v}");
        let b: mesh_core::AdmissionBundle = mesh_core::decode_token(mesh_core::ADMISSION_PREFIX, v["bundle"].as_str().unwrap()).unwrap();
        let cert = b.cert.decode_unverified().unwrap();
        assert!(cert.can_invite(), "le nœud admis reçoit le droit d'inviter");
        assert_eq!(cert.owner.as_deref(), Some("auth"), "propriétaire = nom du nœud de l'autorité (sans owner)");
    }
}
