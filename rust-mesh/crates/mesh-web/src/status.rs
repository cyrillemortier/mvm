//! Page de statut du nœud (lecture seule), servie sur l'IP mesh : `GET /`, `GET /api/status`.
//! Seuls les clients dont l'IP source appartient au CIDR du mesh sont acceptés (403 sinon).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use ipnet::Ipv4Net;
use mesh_dataplane::Status;
use serde::Serialize;
use tokio::sync::watch;

use crate::mesh_api::mesh_api_router;
use crate::pages;
use crate::portal::PortalState;

#[derive(Clone)]
struct StatusState {
    cidr: Ipv4Net,
    rx: watch::Receiver<Status>,
}

#[derive(Serialize)]
pub struct PeerDto {
    pub node_id: String,
    pub name: String,
    pub mesh_ip: Option<Ipv4Addr>,
    /// IPv6 du pair dans le mesh (Contrats v21).
    pub mesh_ip6: Option<Ipv6Addr>,
    pub endpoint: Option<String>,
    /// `lan`, `internet` ou `inconnu`.
    pub path: String,
    pub state: String,
    pub last_handshake_secs: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub rtt_ms: Option<u32>,
    pub routes: Vec<String>,
    /// Aucun signe de vie depuis plus de 10 minutes : grisé, non compté (Contrats v10).
    pub offline: bool,
    pub last_seen_secs: Option<u64>,
    /// Type de NAT annoncé par le pair : `inconnu`, `aucun`, `independant`, `dependant` (Contrats v22).
    pub nat_type: mesh_dataplane::nat::NatKind,
    /// Capacités annoncées par le pair (Contrats v28) : `files`, …
    pub capabilities: Vec<String>,
    /// Port SSH annoncé par le pair (capacité `ssh`, Contrats v29).
    pub ssh_port: Option<u16>,
    /// Protocole et port d'écran annoncés par le pair (capacité `screen`, Contrats v30).
    pub screen_proto: Option<String>,
    pub screen_port: Option<u16>,
    /// Mesh d'origine d'un pair étranger accepté par un accord de fédération (Contrats v33) ; `name` est alors `nom@mesh`.
    pub mesh: Option<String>,
    /// Version de l'agent annoncée par le pair (`v0.16.4`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Serialize)]
pub struct StatusDto {
    pub version: String,
    pub mesh_name: String,
    pub mesh_uuid: String,
    pub node_id: String,
    pub node_name: String,
    pub mesh_ip: Option<Ipv4Addr>,
    /// IPv6 de ce nœud dans le mesh (Contrats v21) ; absente si l'IPv6 est coupé.
    pub mesh_ip6: Option<Ipv6Addr>,
    pub listen_port: u16,
    /// Type de NAT IPv4 de ce nœud (Contrats v22) : `inconnu`, `aucun`, `independant`, `dependant`.
    pub nat_type: mesh_dataplane::nat::NatKind,
    /// Endpoints publics joignables (IPv4 vues par les pairs, IPv6 globales), Contrats v22.
    pub public_endpoints: Vec<String>,
    pub updated_at: u64,
    pub crl_version: u64,
    /// Version du contexte du mesh connu de cet appareil (Contrats v13).
    pub ctx_version: u64,
    pub cert_serial: u64,
    pub cert_expires_at: Option<u64>,
    pub observed_endpoints: Vec<String>,
    pub peers: Vec<PeerDto>,
    pub topology: Vec<mesh_dataplane::Edge>,
    /// Nœuds de sortie Internet connus et sortie choisie (Contrats v12).
    pub exit_nodes: Vec<mesh_dataplane::ExitNodeStatus>,
    pub exit_selected: Option<String>,
    #[serde(default)]
    pub exit_mode: String,
    #[serde(default)]
    pub exit_set: Vec<String>,
    #[serde(default)]
    pub exit_all: bool,
    #[serde(default)]
    pub exit_elected: Option<String>,
    pub exit_offering: bool,
    #[serde(default)]
    pub exit_offering_v6: bool,
    pub exit_route_on: bool,
    #[serde(default)]
    pub exit_route_v6: bool,
    pub exit_kill_switch: bool,
    pub exit_allow_lan: bool,
    /// DNS partagés (Contrats v25) : reçus des pairs (`used` : celui qui est interrogé), annoncés par ce nœud, utilisation activée.
    pub dns_shared: Vec<mesh_dataplane::SharedDnsStatus>,
    pub dns_share_own: Vec<mesh_core::dns::DnsRoute>,
    pub dns_use_shared: bool,
    /// Accords de fédération connus de ce mesh (Contrats v32).
    pub federations: Vec<mesh_core::federation::FederationView>,
    /// Capacités offertes par CE nœud (Contrats v28).
    pub capabilities: Vec<String>,
    /// Port SSH annoncé par CE nœud (capacité `ssh`, Contrats v29) et empreinte de sa clé d'hôte publique.
    pub ssh_port: Option<u16>,
    pub ssh_fingerprint: Option<String>,
    /// Protocole et port d'écran annoncés par CE nœud (capacité `screen`, Contrats v30).
    pub screen_proto: Option<String>,
    pub screen_port: Option<u16>,
}

pub use mesh_dataplane::path_kind;

pub fn to_dto(s: &Status) -> StatusDto {
    StatusDto {
        version: if s.version.is_empty() { env!("CARGO_PKG_VERSION").to_string() } else { s.version.clone() },
        mesh_name: s.mesh_name.clone(),
        mesh_uuid: s.mesh_uuid.clone(),
        node_id: s.node_id.clone(),
        node_name: s.node_name.clone(),
        mesh_ip: s.mesh_ip,
        mesh_ip6: s.mesh_ip6,
        listen_port: s.listen_port,
        nat_type: s.nat_type,
        public_endpoints: s.public_endpoints.iter().map(|e| e.to_string()).collect(),
        updated_at: s.updated_at,
        crl_version: s.crl_version,
        ctx_version: s.ctx_version,
        cert_serial: s.cert_serial,
        cert_expires_at: s.cert_expires_at,
        observed_endpoints: s.observed_endpoints.iter().map(|e| e.to_string()).collect(),
        topology: s.topology.clone(),
        exit_nodes: s.exit_nodes.clone(),
        exit_selected: s.exit_selected.clone(),
        exit_mode: s.exit_mode.clone(),
        exit_set: s.exit_set.clone(),
        exit_all: s.exit_all,
        exit_elected: s.exit_elected.clone(),
        exit_offering: s.exit_offering,
        exit_offering_v6: s.exit_offering_v6,
        exit_route_on: s.exit_route_on,
        exit_route_v6: s.exit_route_v6,
        exit_kill_switch: s.exit_kill_switch,
        exit_allow_lan: s.exit_allow_lan,
        dns_shared: s.dns_shared.clone(),
        dns_share_own: s.dns_share_own.clone(),
        dns_use_shared: s.dns_use_shared,
        federations: s.federations.clone(),
        capabilities: s.capabilities.clone(),
        ssh_port: s.ssh_port,
        screen_proto: s.screen_proto.clone(),
        screen_port: s.screen_port,
        ssh_fingerprint: s.ssh_host_key.as_deref().and_then(|k| mesh_proto::ssh::SshHostKey::parse(k).ok()).map(|k| k.fingerprint()),
        peers: s
            .peers
            .iter()
            .map(|p| PeerDto {
                node_id: p.node_id.clone(),
                name: p.name.clone(),
                mesh_ip: p.mesh_ip,
                mesh_ip6: p.mesh_ip6,
                endpoint: p.endpoint.map(|e| e.to_string()),
                path: if p.path.is_empty() { path_kind(p.endpoint).to_string() } else { p.path.clone() },
                state: p.state.clone(),
                last_handshake_secs: p.last_handshake_secs,
                tx_bytes: p.tx_bytes,
                rx_bytes: p.rx_bytes,
                rtt_ms: p.rtt_ms,
                routes: p.routes.iter().map(|r| r.to_string()).collect(),
                offline: p.offline,
                last_seen_secs: p.last_seen_secs,
                nat_type: p.nat,
                capabilities: p.capabilities.clone(),
                ssh_port: p.ssh_port,
                screen_proto: p.screen_proto.clone(),
                screen_port: p.screen_port,
                mesh: p.mesh.clone(),
                version: p.version.clone(),
            })
            .collect(),
    }
}

async fn only_mesh(State(st): State<StatusState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request, next: Next) -> Response {
    // Un appel venu de ce nœud lui-même (`mesh invite` dans le pod fondateur) n'a pas pour source son IP mesh : adresse locale acceptée.
    // Seule l'API d'invitation (`/api/mesh/*`, ré-identifiée ensuite par `mesh_api::caller`) bénéficie de cette exception.
    let local_api = req.uri().path().starts_with("/api/mesh/") && crate::portal::is_local_addr(peer.ip());
    let ok = local_api || matches!(peer.ip(), IpAddr::V4(ip) if st.cidr.contains(&ip));
    if !ok {
        return (StatusCode::FORBIDDEN, "accès réservé aux membres du mesh\n").into_response();
    }
    next.run(req).await
}

async fn index() -> Response {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], pages::status_page()).into_response()
}

async fn api_status(State(st): State<StatusState>) -> Response {
    let dto = to_dto(&st.rx.borrow());
    let body = serde_json::to_string(&dto).unwrap_or_else(|_| "{}".into());
    ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], body).into_response()
}

pub fn status_router(cidr: Ipv4Net, rx: watch::Receiver<Status>) -> Router {
    status_router_with_api(cidr, rx, None)
}

/// Page de statut + (sur l'autorité) API d'invitation par le mesh et routes publiques d'enrôlement (Contrats v7).
/// Le filtre « clients du CIDR du mesh » couvre l'ensemble.
pub fn status_router_with_api(cidr: Ipv4Net, rx: watch::Receiver<Status>, api: Option<Arc<PortalState>>) -> Router {
    let st = StatusState { cidr, rx };
    let mut app = Router::new().route("/", get(index)).route("/api/status", get(api_status)).with_state(st.clone());
    if let Some(api) = api {
        app = app.merge(mesh_api_router(api));
    }
    app.layer(middleware::from_fn_with_state(st, only_mesh))
}

/// Sert la page de statut jusqu'à `shutdown` (ou jusqu'à la fermeture de la source de statut).
pub async fn serve_status(
    listener: tokio::net::TcpListener,
    cidr: Ipv4Net,
    rx: watch::Receiver<Status>,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_status_with_api(listener, cidr, rx, shutdown, None).await
}

pub async fn serve_status_with_api(
    listener: tokio::net::TcpListener,
    cidr: Ipv4Net,
    rx: watch::Receiver<Status>,
    mut shutdown: watch::Receiver<bool>,
    api: Option<Arc<PortalState>>,
) -> anyhow::Result<()> {
    let app = status_router_with_api(cidr, rx, api);
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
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

/// Lie le port sur l'IP mesh et sert la page ; renvoie la tâche et le signal d'arrêt.
pub async fn start_status(
    ip: Ipv4Addr,
    port: u16,
    cidr: Ipv4Net,
    rx: watch::Receiver<Status>,
    shutdown: watch::Receiver<bool>,
    api: Option<Arc<PortalState>>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((ip, port))).await?;
    Ok(tokio::spawn(async move {
        if let Err(e) = serve_status_with_api(listener, cidr, rx, shutdown, api).await {
            tracing::warn!(error = %e, "page de statut arrêtée");
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::http;

    #[test]
    fn chemin_lan_ou_internet() {
        let a = |s: &str| Some(s.parse::<SocketAddr>().unwrap());
        assert_eq!(path_kind(a("192.168.1.5:1")), "lan");
        assert_eq!(path_kind(a("10.0.0.1:1")), "lan");
        assert_eq!(path_kind(a("100.64.1.1:1")), "lan");
        assert_eq!(path_kind(a("8.8.8.8:1")), "internet");
        assert_eq!(path_kind(a("[2001:db8::1]:1")), "internet");
        assert_eq!(path_kind(None), "inconnu");
    }

    #[test]
    fn dto_expose_les_sorties() {
        let s = Status {
            exit_nodes: vec![mesh_dataplane::ExitNodeStatus { node_id: "ab".into(), name: "paris".into(), online: true, selected: true, ..Default::default() }],
            exit_selected: Some("ab".into()),
            exit_mode: "auto".into(),
            exit_elected: Some("ab".into()),
            exit_route_on: true,
            ..Default::default()
        };
        let v = serde_json::to_value(to_dto(&s)).unwrap();
        assert_eq!(v["exit_selected"], "ab");
        assert_eq!((v["exit_mode"].as_str(), v["exit_elected"].as_str()), (Some("auto"), Some("ab")));
        assert_eq!(v["exit_nodes"][0]["name"], "paris");
        assert_eq!(v["exit_nodes"][0]["online"], true);
        // DNS partagés (Contrats v25)
        let st = Status {
            dns_shared: vec![mesh_dataplane::SharedDnsStatus { domain: "priv.example.internal".into(), node: "rust-mesh-0".into(), servers: vec!["192.168.100.200".parse().unwrap()], used: true, ..Default::default() }],
            ..Default::default()
        };
        let d = serde_json::to_value(to_dto(&st)).unwrap();
        assert_eq!(d["dns_shared"][0]["domain"], "priv.example.internal");
        assert_eq!(d["dns_shared"][0]["servers"][0], "192.168.100.200");
        assert_eq!(d["dns_shared"][0]["used"], true);
        assert_eq!(v["exit_route_on"], true);
        assert_eq!(serde_json::to_value(to_dto(&Status::default())).unwrap()["exit_nodes"], serde_json::json!([]));
    }

    /// Contrats v28 : les capacités de ce nœud et de chaque pair sont exposées (page de statut, console).
    #[test]
    fn dto_expose_les_capacites() {
        let s = Status {
            capabilities: vec!["files".into(), "ssh".into(), "screen".into()],
            ssh_port: Some(2222),
            screen_proto: Some("rdp".into()),
            screen_port: Some(3389),
            ssh_host_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f".into()),
            peers: vec![mesh_dataplane::PeerStatus { name: "tel".into(), capabilities: vec!["files".into(), "ssh".into()], ssh_port: Some(22), screen_proto: Some("vnc".into()), screen_port: Some(5900), ..Default::default() }, mesh_dataplane::PeerStatus::default()],
            ..Default::default()
        };
        let v = serde_json::to_value(to_dto(&s)).unwrap();
        assert_eq!(v["capabilities"], serde_json::json!(["files", "ssh", "screen"]));
        assert_eq!(v["peers"][0]["capabilities"], serde_json::json!(["files", "ssh"]));
        assert_eq!(v["peers"][1]["capabilities"], serde_json::json!([]));
        // Contrats v29 : port SSH et empreinte (jamais la clé complète, ni rien de privé)
        assert_eq!((&v["ssh_port"], &v["peers"][0]["ssh_port"], &v["peers"][1]["ssh_port"]), (&serde_json::json!(2222), &serde_json::json!(22), &serde_json::Value::Null));
        assert!(v["ssh_fingerprint"].as_str().unwrap().starts_with("SHA256:"));
        // Contrats v30 : protocole et port d'écran
        assert_eq!((&v["screen_proto"], &v["screen_port"]), (&serde_json::json!("rdp"), &serde_json::json!(3389)));
        assert_eq!((&v["peers"][0]["screen_proto"], &v["peers"][0]["screen_port"], &v["peers"][1]["screen_proto"]), (&serde_json::json!("vnc"), &serde_json::json!(5900), &serde_json::Value::Null));
    }

    async fn run(cidr: &str) -> (SocketAddr, watch::Sender<bool>, watch::Sender<Status>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (stx, srx) = watch::channel(Status { mesh_name: "m".into(), node_name: "n1".into(), ..Default::default() });
        let (down_tx, down_rx) = watch::channel(false);
        tokio::spawn(serve_status(l, cidr.parse().unwrap(), srx, down_rx));
        (addr, down_tx, stx)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn refuse_les_clients_hors_cidr() {
        let (addr, _d, _s) = run("10.73.0.0/16").await;
        let (code, body) = tokio::task::spawn_blocking(move || http(addr, "GET", "/api/status", &[], "")).await.unwrap();
        assert_eq!(code, 403);
        assert!(!body.contains("n1"), "aucune fuite d'information");
        let (code, _) = tokio::task::spawn_blocking(move || http(addr, "GET", "/", &[], "")).await.unwrap();
        assert_eq!(code, 403);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn accepte_les_clients_du_cidr() {
        let (addr, down, _s) = run("127.0.0.0/8").await;
        let (code, body) = tokio::task::spawn_blocking(move || http(addr, "GET", "/api/status", &[], "")).await.unwrap();
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["node_name"], "n1");
        let (code, html) = tokio::task::spawn_blocking(move || http(addr, "GET", "/", &[], "")).await.unwrap();
        assert_eq!(code, 200);
        assert!(html.contains("<svg") || html.contains("map"));
        let _ = down.send(true);
    }
}
