//! Admission des pods du StatefulSet par jeton Kubernetes (Contrats v14) : serveur HTTP réservé au cluster.
//!
//! Choix : un listener dédié (`MESH_K8S_ADMISSION_ADDR`, défaut `0.0.0.0:8083`), distinct du portail (port exposé à Traefik / oauth2-proxy)
//! et du serveur mesh. Il n'est jamais référencé par un Ingress ni un Service public, seulement par le Service headless
//! `rust-mesh-raft` ; les requêtes portant un en-tête de proxy (`X-Forwarded-*`, `Forwarded`, `CF-*`) sont refusées. Le seul
//! secret en jeu est le jeton projeté du pod (audience dédiée, 10 minutes), validé par TokenReview : rien n'est stocké.
//!
//! Routes : `POST /api/k8s/join` `{ "token", "join_request" }` -> `{ "bundle" }` ; `GET /api/k8s/state` -> `{ "mesh", "authority" }`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use mesh_node::k8s::{K8sAdmitError, K8sPolicy, TokenReviewer};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::portal::{json_resp, now, read_bounded};
use crate::ratelimit::RateLimiter;

/// Taille maximale du corps : un jeton (16 Kio au plus) et une demande d'adhésion.
pub const JOIN_MAX_BODY: usize = 40 * 1024;

/// Rappel appelé avec la liste de révocation produite par une admission (déjà persistée).
pub type CrlSink = Arc<dyn Fn(mesh_core::SignedRevocationList) + Send + Sync>;

pub struct K8sJoinState {
    pub dir: PathBuf,
    pub policy: K8sPolicy,
    pub reviewer: Arc<dyn TokenReviewer>,
    /// Diffusion d'une nouvelle liste de révocation au moteur (identité précédente du pod).
    pub crl_sink: CrlSink,
    rl: RateLimiter,
}

impl K8sJoinState {
    pub fn new(dir: PathBuf, policy: K8sPolicy, reviewer: Arc<dyn TokenReviewer>, crl_sink: CrlSink) -> Arc<Self> {
        // 60 demandes par minute et par IP source : largement au-dessus d'une attente active à 3 s, sans laisser marteler TokenReview.
        Arc::new(Self { dir, policy, reviewer, crl_sink, rl: RateLimiter::new(60, 60) })
    }
}

#[derive(Deserialize)]
struct JoinReq {
    token: String,
    join_request: String,
}

fn err(status: StatusCode, msg: &str) -> Response {
    json_resp(status, json!({ "error": msg }))
}

fn check_admission_secret(h: &HeaderMap) -> bool {
    let Ok(expected) = std::env::var("MESH_K8S_ADMISSION_SECRET") else { return true };
    let expected = expected.trim();
    if expected.is_empty() {
        return true;
    }
    let got = h.get("x-admission-secret").and_then(|v| v.to_str().ok()).unwrap_or("");
    crate::identity::ct_eq(got.as_bytes(), expected.as_bytes())
}

async fn state(State(st): State<Arc<K8sJoinState>>, h: HeaderMap) -> Response {
    if !check_admission_secret(&h) {
        return err(StatusCode::FORBIDDEN, "secret d'admission requis");
    }
    let dir = st.dir.clone();
    let (mesh, authority) = tokio::task::spawn_blocking(move || (dir.join("mesh.toml").exists(), mesh_node::is_authority(&dir))).await.unwrap_or((false, false));
    json_resp(StatusCode::OK, json!({ "mesh": mesh, "authority": authority }))
}

async fn join(State(st): State<Arc<K8sJoinState>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: axum::body::Body) -> Response {
    // Fail fast, du moins coûteux au plus coûteux : proxy, secret cluster, débit, taille, forme, jeton (TokenReview), PUIS demande et admission.
    if !check_admission_secret(&h) {
        warn!(%peer, "admission k8s refusée : secret d'admission invalide");
        return err(StatusCode::FORBIDDEN, "secret d'admission requis");
    }
    if h.keys().any(|k| {
        let k = k.as_str();
        k.starts_with("x-forwarded-") || k == "forwarded" || k.starts_with("cf-") || k == "x-real-ip"
    }) {
        warn!(%peer, "admission k8s refusée : requête relayée par un proxy");
        return err(StatusCode::FORBIDDEN, "réservé au cluster");
    }
    if !st.rl.check(&peer.ip().to_string(), now()) {
        return err(StatusCode::TOO_MANY_REQUESTS, "trop de demandes");
    }
    let body = match read_bounded(&h, body, JOIN_MAX_BODY).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(req) = serde_json::from_slice::<JoinReq>(&body) else { return err(StatusCode::BAD_REQUEST, "corps invalide") };
    let (dir, policy, reviewer) = (st.dir.clone(), st.policy.clone(), st.reviewer.clone());
    // TokenReview et admission sont bloquants (HTTP vers l'API, écriture répliquée).
    let res = tokio::task::spawn_blocking(move || mesh_node::k8s::admit_pod(&dir, &policy, reviewer.as_ref(), &req.token, &req.join_request)).await;
    match res {
        Ok(Ok((cert, bundle, crl))) => {
            if let Some(crl) = crl {
                (st.crl_sink)(crl);
            }
            info!(pod = %cert.name, ip = %cert.mesh_ip, "pod admis par jeton Kubernetes");
            match mesh_core::encode_token(mesh_core::ADMISSION_PREFIX, &bundle) {
                Ok(tok) => json_resp(StatusCode::OK, json!({ "bundle": tok })),
                Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "encodage impossible"),
            }
        }
        Ok(Err(K8sAdmitError::Rejected(m))) => {
            warn!(%peer, motif = %m, "admission k8s refusée");
            err(StatusCode::FORBIDDEN, &m)
        }
        Ok(Err(K8sAdmitError::Unavailable(m))) => {
            warn!(%peer, motif = %m, "admission k8s indisponible");
            err(StatusCode::SERVICE_UNAVAILABLE, &m)
        }
        Err(e) => {
            warn!(error = %e, "admission k8s : tâche interrompue");
            err(StatusCode::INTERNAL_SERVER_ERROR, "erreur interne")
        }
    }
}

pub fn k8s_join_router(st: Arc<K8sJoinState>) -> Router {
    Router::new()
        .route("/api/k8s/join", post(join))
        .route("/api/k8s/state", get(state))
        .layer(DefaultBodyLimit::max(JOIN_MAX_BODY))
        .with_state(st)
}

/// Sert l'admission Kubernetes jusqu'à `shutdown`.
pub async fn serve_k8s_join(listener: tokio::net::TcpListener, st: Arc<K8sJoinState>, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    axum::serve(listener, k8s_join_router(st).into_make_service_with_connect_info::<SocketAddr>())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::http;
    use mesh_node::k8s::TokenReview;
    use std::sync::Mutex;

    struct Fake;
    impl TokenReviewer for Fake {
        fn review(&self, token: &str, audience: &str) -> anyhow::Result<TokenReview> {
            Ok(match token.strip_prefix("pod:") {
                Some(p) => TokenReview {
                    authenticated: true,
                    username: "system:serviceaccount:mesh:rust-mesh".into(),
                    audiences: vec![audience.into()],
                    pod_name: Some(p.into()),
                    error: None,
                },
                None => TokenReview { error: Some("refusé".into()), ..Default::default() },
            })
        }
    }

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-web-k8s-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    async fn start() -> (SocketAddr, PathBuf, Arc<Mutex<u32>>, watch::Sender<bool>) {
        let dir = tmp();
        mesh_node::init_mesh(
            &dir,
            &mesh_node::InitOptions { mesh_name: "m".into(), cidr: "10.73.0.0/16".parse().unwrap(), node_name: "rust-mesh-0".into(), listen_port: 51820, routes: vec![] },
        )
        .unwrap();
        let policy = K8sPolicy {
            audience: "rust-mesh".into(),
            namespace: "mesh".into(),
            service_account: "rust-mesh".into(),
            peers: vec!["rust-mesh-0".into(), "rust-mesh-1".into()],
            pod_routes: vec![],
        };
        let sunk = Arc::new(Mutex::new(0u32));
        let s2 = sunk.clone();
        let st = K8sJoinState::new(dir.clone(), policy, Arc::new(Fake), Arc::new(move |_| *s2.lock().unwrap() += 1));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        tokio::spawn(serve_k8s_join(l, st, rx));
        (addr, dir, sunk, tx)
    }

    async fn call(addr: SocketAddr, m: &'static str, p: &'static str, h: &'static [(&'static str, &'static str)], b: String) -> (u16, String) {
        tokio::task::spawn_blocking(move || http(addr, m, p, h, &b)).await.unwrap()
    }

    fn body(tok: &str, req: &str) -> String {
        json!({ "token": tok, "join_request": req }).to_string()
    }

    #[tokio::test]
    async fn admission_http_acceptee_puis_refus_sans_ecriture() {
        let (addr, dir, sunk, _tx) = start().await;
        let (c, s) = call(addr, "GET", "/api/k8s/state", &[], String::new()).await;
        assert_eq!(c, 200);
        assert!(s.contains("\"authority\":true"), "{s}");
        let pod = tmp();
        let req = mesh_node::create_join_request(&pod, "rust-mesh-1", 51820).unwrap();
        let ipam = std::fs::read(dir.join("authority/ipam.toml")).unwrap();
        // Refus : jeton invalide, en-tête de proxy, pod hors liste, corps illisible.
        assert_eq!(call(addr, "POST", "/api/k8s/join", &[], body("mauvais", &req)).await.0, 403);
        assert_eq!(call(addr, "POST", "/api/k8s/join", &[("X-Forwarded-For", "1.2.3.4")], body("pod:rust-mesh-1", &req)).await.0, 403);
        assert_eq!(call(addr, "POST", "/api/k8s/join", &[], body("pod:rust-mesh-7", &req)).await.0, 403);
        assert_eq!(call(addr, "POST", "/api/k8s/join", &[], "pas du json".into()).await.0, 400);
        assert_eq!(std::fs::read(dir.join("authority/ipam.toml")).unwrap(), ipam, "aucune écriture sur refus");
        // Succès : le pod applique le bundle reçu.
        let (c, s) = call(addr, "POST", "/api/k8s/join", &[], body("pod:rust-mesh-1", &req)).await;
        assert_eq!(c, 200, "{s}");
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        let cert = mesh_node::join(&pod, v["bundle"].as_str().unwrap()).unwrap();
        assert!(cert.roles.iter().any(|r| r == "authority"));
        assert_eq!(*sunk.lock().unwrap(), 0, "pas de révocation à la première admission");
        // Redémarrage du pod : nouvelle identité, même IP, ancienne révoquée et diffusée.
        let req2 = mesh_node::create_join_request(&tmp(), "rust-mesh-1", 51820).unwrap();
        let (c, s) = call(addr, "POST", "/api/k8s/join", &[], body("pod:rust-mesh-1", &req2)).await;
        assert_eq!(c, 200, "{s}");
        assert_eq!(*sunk.lock().unwrap(), 1);
    }
}
