//! Client Tour de Contrôle (`MESH_TOWER_URL`) :
//! - Applique la politique locale au démarrage (`SetBandwidthLimit`) ;
//! - Envoie un heartbeat strictement anonyme (`{ network_code, active_devices, version, ts }`) au démarrage puis toutes les 24 h ;
//! - Maintient un flux SSE (`/api/v1/license/events?network_code=...`) avec reconnexion exponentielle (2 s → 60 s)
//!   pour appliquer en temps réel (< 2 s) tout renouvellement, upgrade, bridage 512 Kbit/s ou révocation signé Ed25519.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::Duration;

use mesh_core::{Key32, now_secs};
use mesh_crypto::license::LicenseLease;
use mesh_dataplane::EngineCmd;
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(24 * 3600);

fn http_agent(timeout: Option<Duration>) -> ureq::Agent {
    let mut b = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0);
    if let Some(t) = timeout {
        b = b.timeout_global(Some(t));
    }
    b.build().into()
}

fn resolve_pubkey(tower_url: &str) -> Option<Key32> {
    if let Some(k) = mesh_node::license::tower_pubkey_from_env() {
        return Some(k);
    }
    let ag = http_agent(Some(Duration::from_secs(10)));
    let mut r = ag.get(&format!("{tower_url}/api/v1/license/pubkey")).call().ok()?;
    if r.status().as_u16() != 200 {
        return None;
    }
    let body = r.body_mut().with_config().limit(16 * 1024).read_to_string().ok()?;
    let v: Value = serde_json::from_str(&body).ok()?;
    let hex_pk = v["pubkey_hex"].as_str()?;
    let bytes = hex::decode(hex_pk.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Key32(arr))
}

fn apply_verified_lease(
    dir: &Path,
    lease_token: &str,
    pubkey: &Key32,
    cmd_tx: &mpsc::UnboundedSender<EngineCmd>,
) {
    let Ok(lease) = LicenseLease::decode_token(lease_token) else {
        warn!("tower : format LicenseLease invalide");
        return;
    };
    let now = now_secs();
    let Ok(body) = lease.verify(pubkey, now) else {
        warn!("tower : signature Ed25519 ou validité du LicenseLease refusée");
        return;
    };
    if let Err(e) = mesh_node::license::save_license_lease(dir, lease_token) {
        warn!(error = %e, "tower : persistance du bail impossible");
    }
    let _ = cmd_tx.send(EngineCmd::SetBandwidthLimit(body.bandwidth_kbps));
    info!(
        code = %body.network_code,
        status = %body.status.as_str(),
        max_devices = body.max_devices,
        bandwidth_kbps = body.bandwidth_kbps,
        "licence mise à jour en temps réel"
    );
}

fn send_heartbeat(
    dir: &Path,
    tower_url: &str,
    network_code: &str,
    pubkey: &Key32,
    cmd_tx: &mpsc::UnboundedSender<EngineCmd>,
) {
    let active_devices = mesh_node::license::active_device_count(dir);
    let payload = json!({
        "network_code": network_code,
        "active_devices": active_devices,
        "version": env!("CARGO_PKG_VERSION"),
        "ts": now_secs(),
    });
    let ag = http_agent(Some(Duration::from_secs(15)));
    match ag
        .post(&format!("{tower_url}/api/v1/license/heartbeat"))
        .header("Content-Type", "application/json")
        .send(payload.to_string().as_bytes())
    {
        Ok(mut r) if r.status().as_u16() == 200 => {
            if let Ok(text) = r.body_mut().with_config().limit(64 * 1024).read_to_string()
                && let Ok(v) = serde_json::from_str::<Value>(&text)
                && let Some(tok) = v["lease_token"].as_str()
            {
                apply_verified_lease(dir, tok, pubkey, cmd_tx);
            }
        }
        Ok(r) => debug!(status = r.status().as_u16(), "tower heartbeat refusé"),
        Err(e) => debug!(error = %e, "tower heartbeat indisponible"),
    }
}

/// Démarre le client Tour de Contrôle si une licence est installée (et si `MESH_TOWER_URL` est configuré).
pub fn spawn(
    dir: PathBuf,
    cmd_tx: mpsc::UnboundedSender<EngineCmd>,
    mut stop_rx: watch::Receiver<bool>,
) {
    // 1. Applique immédiatement la politique locale connue (même hors ligne).
    if let Some(pol) = mesh_node::license::effective_license(&dir, None, now_secs()) {
        let _ = cmd_tx.send(EngineCmd::SetBandwidthLimit(pol.bandwidth_kbps));
    }

    let Ok(tower_url) = std::env::var("MESH_TOWER_URL") else { return };
    let tower_url = tower_url.trim().trim_end_matches('/').to_string();
    if tower_url.is_empty() {
        return;
    }
    let Some(pol) = mesh_node::license::effective_license(&dir, None, now_secs()) else {
        return;
    };
    let network_code = pol.network_code;

    // 2. Tâche heartbeat (démarrage + toutes les 24 h).
    let (dir_hb, url_hb, code_hb, tx_hb) = (dir.clone(), tower_url.clone(), network_code.clone(), cmd_tx.clone());
    let mut stop_hb = stop_rx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(HEARTBEAT_INTERVAL);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let (d, u, c, tx) = (dir_hb.clone(), url_hb.clone(), code_hb.clone(), tx_hb.clone());
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Some(pk) = resolve_pubkey(&u) {
                            send_heartbeat(&d, &u, &c, &pk, &tx);
                        }
                    }).await;
                }
                r = stop_hb.changed() => {
                    if r.is_err() || *stop_hb.borrow() { break; }
                }
            }
        }
    });

    // 3. Thread SSE temps réel avec reconnexion exponentielle (2 s -> 60 s).
    std::thread::spawn(move || {
        let mut backoff = Duration::from_secs(2);
        let sse_url = format!("{tower_url}/api/v1/license/events?network_code={network_code}");
        loop {
            if *stop_rx.borrow() {
                break;
            }
            let Some(pk) = resolve_pubkey(&tower_url) else {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(60));
                continue;
            };
            let ag = http_agent(None);
            match ag.get(&sse_url).header("Accept", "text/event-stream").call() {
                Ok(resp) if resp.status().as_u16() == 200 => {
                    backoff = Duration::from_secs(2);
                    info!(code = %network_code, "flux SSE Tour de Contrôle connecté");
                    let reader = BufReader::new(resp.into_body().into_reader());
                    for line in reader.lines() {
                        if *stop_rx.borrow() {
                            return;
                        }
                        let Ok(l) = line else { break };
                        if let Some(data) = l.strip_prefix("data:")
                            && let Ok(v) = serde_json::from_str::<Value>(data.trim())
                            && let Some(tok) = v["lease_token"].as_str()
                        {
                            apply_verified_lease(&dir, tok, &pk, &cmd_tx);
                        }
                    }
                }
                Ok(r) => debug!(status = r.status().as_u16(), "flux SSE refusé"),
                Err(e) => debug!(error = %e, "flux SSE interrompu"),
            }
            if *stop_rx.borrow() {
                break;
            }
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
        let _ = stop_rx.borrow_and_update();
    });
}
