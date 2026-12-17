//! Campagne de migration, côté portail et console (Contrats v35).
//!
//! Mesh d'accueil A : la console crée une **campagne d'accueil** (un code multi-usage borné, usage unique par appareil, lien).
//! Mesh d'origine B : la console colle ce lien et lance la migration (`mesh_node::migration::start`) ; les nœuds de B
//! rapportent leur état au portail public (`POST /api/federation/migration/report`, signé par chaque nœud).

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use mesh_core::decode_token;
use mesh_core::federation::SignedMigrationReport;
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::info;

use crate::codes::{CodeError, MAX_CAMPAIGN_TTL};
use crate::portal::{PortalState, client_ip, code_json, generic_error, json_resp, now, read_bounded};

const MAX_BODY: usize = 16 * 1024;

#[derive(Deserialize)]
pub(crate) struct NewCampaign {
    /// Libellé affiché (nom du mesh qui migre, par exemple).
    #[serde(default)]
    pub note: String,
    /// Nombre d'appareils attendus (1 à 500).
    pub devices: u32,
    /// Durée de validité, en jours (1 à 30).
    pub days: u64,
    /// Les appareils accueillis reçoivent le droit d'inviter.
    #[serde(default)]
    pub can_invite: bool,
}

#[derive(Deserialize)]
pub(crate) struct StartMigration {
    /// Lien d'accueil donné par l'administrateur du mesh cible.
    pub join_link: String,
    /// Échéance, en jours (1 à 30).
    pub days: u64,
    #[serde(default = "yes")]
    pub leave_after_join: bool,
}

fn yes() -> bool {
    true
}

/// Console du mesh d'accueil : crée la campagne (un seul code, pas N codes : la limite de 50 codes actifs ne s'applique
/// qu'une fois et chaque appareil reste limité à un usage grâce à `redeemed_by`).
pub(crate) fn create_campaign(p: &PortalState, n: NewCampaign) -> Result<Value, String> {
    if !(1..=30).contains(&n.days) || n.days * 86_400 > MAX_CAMPAIGN_TTL {
        return Err("durée de 1 à 30 jours".into());
    }
    let e = p.store.create_campaign("console", &n.note, n.days * 86_400, n.devices, n.can_invite, now()).map_err(|e| match e {
        CodeError::Param(_) => "nombre d'appareils de 1 à 500".to_string(),
        e => e.to_string(),
    })?;
    info!(devices = e.max_uses, days = n.days, "console : campagne d'accueil créée");
    Ok(code_json(p, &e))
}

/// Console : campagnes d'accueil actives (mesh d'accueil) et ordre de migration avec l'état des nœuds (mesh d'origine).
pub(crate) fn overview(p: &PortalState) -> Result<Value, String> {
    let campaigns: Vec<Value> = p.store.list_campaigns(now()).iter().map(|e| code_json(p, e)).collect();
    let migration = mesh_node::migration::overview(&p.cfg.state_dir).map_err(|e| e.to_string())?;
    Ok(json!({ "campaigns": campaigns, "migration": migration }))
}

/// Console du mesh d'origine : diffuse l'ordre de migration dans le contexte signé.
pub(crate) fn start(p: &PortalState, n: StartMigration) -> Result<Value, String> {
    if !(1..=30).contains(&n.days) {
        return Err("échéance de 1 à 30 jours".into());
    }
    if p.public_url.is_empty() {
        return Err("URL publique du portail non configurée : les nœuds ne sauraient pas où rapporter leur état".into());
    }
    let t = now();
    let o = mesh_node::migration::start(&p.cfg.state_dir, &n.join_link, t + n.days * 86_400, n.leave_after_join, &p.public_url).map_err(|e| format!("{e:#}"))?;
    info!(to = %o.to_mesh.name, serial = o.serial, leave = o.leave_after_join, "console : migration lancée");
    Ok(json!({ "ok": true, "serial": o.serial, "to_mesh": o.to_mesh.name, "deadline": o.deadline }))
}

pub(crate) fn cancel(p: &PortalState) -> Result<Value, String> {
    mesh_node::migration::cancel(&p.cfg.state_dir).map_err(|e| format!("{e:#}"))?;
    info!("console : migration annulée");
    Ok(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct ReportReq {
    report: String,
}

/// `POST /api/federation/migration/report` : rapport d'état signé par un nœud du mesh. Réponse uniforme en cas de refus.
pub(crate) async fn public_report(State(st): State<Arc<PortalState>>, ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>, h: HeaderMap, body: Body) -> Response {
    let ip = client_ip(&h, peer);
    if !st.ip_rl.check(&ip, now()) {
        return generic_error(StatusCode::TOO_MANY_REQUESTS);
    }
    let body = match read_bounded(&h, body, MAX_BODY).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(req) = serde_json::from_slice::<ReportReq>(&body) else { return generic_error(StatusCode::FORBIDDEN) };
    let Ok(rep) = decode_token::<SignedMigrationReport>(mesh_node::migration::REPORT_PREFIX, &req.report) else { return generic_error(StatusCode::FORBIDDEN) };
    let dir = st.cfg.state_dir.clone();
    let (node, state) = (rep.report.node_id.to_string(), rep.report.state.clone());
    match tokio::task::spawn_blocking(move || mesh_node::migration::submit_report(&dir, rep)).await {
        Ok(Ok(())) => {
            info!(%ip, node = %node, state = %state, "migration : rapport reçu");
            json_resp(StatusCode::OK, json!({ "ok": true }))
        }
        _ => generic_error(StatusCode::FORBIDDEN),
    }
}
