//! Client Blind Discover (`https://vpn.mortier.live/d/<mesh_id>`) pour le nœud fondateur / autorité.
//!
//! Permet à un téléphone ou un poste derrière un NAT/4G (sans port entrant ni Reverse Tunnel)
//! d'enregistrer un salon éphémère sur un point de rendez-vous aveugle (`mesh-tower`), de récupérer
//! les demandes d'adhésion en attente et de renvoyer des `AdmissionBundle` signés localement.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use mesh_core::{AdmissionBundle, MeshParams};
use mesh_core::discover::{
    DEFAULT_DISCOVER_BASE_URL, DEFAULT_DISCOVER_TTL_SECS, DISCOVER_REGISTER_SIG_CTX, DiscoverCompleteReq,
    DiscoverPendingEnrollment, DiscoverRegisterReq, DiscoverRegisterResp,
};
use serde::{Deserialize, Serialize};

use crate::{
    AdmitOptions, MESH_FILE, NODE_FILE, NodeConfig, admit_body, default_enroll_roles, ensure_dir, load_authority_key,
    read_toml, set_relay_url_if_absent, update_node_config, web_agent, write_toml,
};

const DISCOVER_CODES_FILE: &str = "authority/discover-codes.toml";
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_LEN: usize = 26;
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DiscoverCodeStore {
    #[serde(default)]
    codes: Vec<DiscoverCodeEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DiscoverCodeEntry {
    code: String,
    expires_at: u64,
    #[serde(default)]
    redeemed_by: Vec<String>,
}

fn normalize_base_url(base_url: &str) -> Result<String> {
    let raw = base_url.trim();
    let b = if raw.is_empty() { DEFAULT_DISCOVER_BASE_URL } else { raw }.trim_end_matches('/');
    if !b.starts_with("https://") && !b.starts_with("http://") {
        bail!("URL Discover invalide (http:// ou https:// attendu) : {b}");
    }
    Ok(b.to_string())
}

fn generate_invite_code() -> Result<String> {
    let raw = mesh_core::random_bytes::<16>()?;
    let mut out = String::with_capacity(CODE_LEN);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for byte in raw {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 && out.len() < CODE_LEN {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 0x1F) as usize] as char);
        }
    }
    while out.len() < CODE_LEN {
        out.push(ALPHABET[0] as char);
    }
    Ok(out)
}

fn record_discover_code(state_dir: &Path, code: &str, expires_at: u64, now: u64) -> Result<()> {
    ensure_dir(&state_dir.join("authority"))?;
    let path = state_dir.join(DISCOVER_CODES_FILE);
    let mut store: DiscoverCodeStore = read_toml(&path).unwrap_or_default();
    store.codes.retain(|c| c.expires_at.saturating_add(3600) > now);
    store.codes.push(DiscoverCodeEntry {
        code: code.to_string(),
        expires_at,
        redeemed_by: Vec::new(),
    });
    write_toml(&path, &store)
}

fn verify_and_mark_code(state_dir: &Path, code: &str, node_id: &str, now: u64) -> Result<()> {
    let path = state_dir.join(DISCOVER_CODES_FILE);
    if !path.exists() {
        return Ok(());
    }
    let mut store: DiscoverCodeStore = read_toml(&path)?;
    let Some(entry) = store.codes.iter_mut().find(|c| c.code == code) else {
        bail!("code d'invitation Discover inconnu");
    };
    let is_retry = entry.redeemed_by.iter().any(|n| n == node_id);
    if !is_retry && entry.expires_at <= now {
        bail!("code d'invitation Discover expiré");
    }
    if is_retry && entry.expires_at.saturating_add(600) <= now {
        bail!("délai de grâce du code Discover dépassé");
    }
    if !is_retry {
        entry.redeemed_by.push(node_id.to_string());
        write_toml(&path, &store)?;
    }
    Ok(())
}

/// Enregistre un salon éphémère Blind Discover auprès de `{base_url}/api/v1/discover/register`
/// avec la signature Ed25519 de l'autorité locale et configure `relay_url` dans `node.toml`.
pub fn register_discover(state_dir: &Path, base_url: &str, ttl_secs: u64) -> Result<DiscoverRegisterResp> {
    let base = normalize_base_url(base_url)?;
    let mesh: MeshParams =
        read_toml(&state_dir.join(MESH_FILE)).map_err(|_| anyhow!("aucun mesh dans {}", state_dir.display()))?;
    let authority_id = load_authority_key(state_dir, &mesh)
        .map_err(|_| anyhow!("ce nœud n'est pas l'autorité du mesh « {} »", mesh.name))?;

    let ttl = if ttl_secs == 0 { DEFAULT_DISCOVER_TTL_SECS } else { ttl_secs };
    let invite_code = generate_invite_code()?;
    let timestamp = mesh_core::now_secs();
    let payload =
        DiscoverRegisterReq::signing_payload(&mesh.mesh_id, &mesh.authority_key, &invite_code, timestamp, ttl);
    let signature = authority_id.sign(DISCOVER_REGISTER_SIG_CTX, &payload);
    let req = DiscoverRegisterReq {
        mesh_id: mesh.mesh_id,
        mesh_name: mesh.name.clone(),
        authority_key: mesh.authority_key,
        invite_code: invite_code.clone(),
        timestamp,
        ttl_secs: ttl,
        signature,
    };

    let body = serde_json::to_string(&req)?;
    let endpoint = format!("{base}/api/v1/discover/register");
    let mut resp = web_agent(DISCOVER_TIMEOUT)
        .post(&endpoint)
        .content_type("application/json")
        .send(body)
        .map_err(|e| anyhow!("service Discover injoignable ({endpoint}) : {e}"))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().map_err(|e| anyhow!("{e}"))?;
    if !(200..300).contains(&status) {
        let msg = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v["error"].as_str().map(String::from));
        bail!(
            "enregistrement Discover refusé (HTTP {status}){}",
            msg.map(|m| format!(" : {m}")).unwrap_or_default()
        );
    }
    let parsed: DiscoverRegisterResp =
        serde_json::from_str(&text).with_context(|| "réponse Discover illisible")?;
    record_discover_code(state_dir, &invite_code, parsed.expires_at, timestamp)?;
    update_node_config(state_dir, |c| {
        c.relay_url = Some(parsed.mesh_discover_base.clone());
    })?;
    Ok(parsed)
}

fn parse_pending_list(text: &str) -> Result<Vec<DiscoverPendingEnrollment>> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(list) = serde_json::from_str::<Vec<DiscoverPendingEnrollment>>(text) {
        return Ok(list);
    }
    let v: serde_json::Value = serde_json::from_str(text).context("réponse pending Discover illisible")?;
    if let Some(arr) = v.get("pending") {
        return serde_json::from_value(arr.clone()).context("champ pending Discover illisible");
    }
    bail!("format inattendu pour pending Discover")
}

/// Récupère les demandes d'adhésion en attente (`GET {base_url}/api/v1/discover/pending/{mesh_id}`),
/// signe localement chaque `AdmissionBundle` et renvoie la décision à `POST {base_url}/api/v1/discover/complete/{mesh_id}`.
pub fn poll_discover_once(state_dir: &Path, base_url: &str) -> Result<usize> {
    let base = normalize_base_url(base_url)?;
    let mesh: MeshParams =
        read_toml(&state_dir.join(MESH_FILE)).map_err(|_| anyhow!("aucun mesh dans {}", state_dir.display()))?;
    let authority_id = load_authority_key(state_dir, &mesh)
        .map_err(|_| anyhow!("ce nœud n'est pas l'autorité du mesh « {} »", mesh.name))?;
    let node_cfg: NodeConfig = read_toml(&state_dir.join(NODE_FILE))?;
    let mesh_hex = mesh.mesh_id.to_string();
    let _ = set_relay_url_if_absent(state_dir, &format!("{base}/d/{mesh_hex}"));

    let agent = web_agent(DISCOVER_TIMEOUT);
    let pending_url = format!("{base}/api/v1/discover/pending/{mesh_hex}");
    let mut resp = agent
        .get(&pending_url)
        .call()
        .map_err(|e| anyhow!("service Discover injoignable ({pending_url}) : {e}"))?;
    let status = resp.status().as_u16();
    if status == 204 {
        return Ok(0);
    }
    let text = resp.body_mut().read_to_string().map_err(|e| anyhow!("{e}"))?;
    if !(200..300).contains(&status) {
        let msg = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v["error"].as_str().map(String::from));
        bail!(
            "lecture des demandes Discover refusée (HTTP {status}){}",
            msg.map(|m| format!(" : {m}")).unwrap_or_default()
        );
    }

    let pending = parse_pending_list(&text)?;
    let mut admitted = 0usize;
    let complete_url = format!("{base}/api/v1/discover/complete/{mesh_hex}");
    for item in pending {
        let now = mesh_core::now_secs();
        let outcome: std::result::Result<AdmissionBundle, String> = (|| -> Result<AdmissionBundle> {
            let body = mesh_crypto::verify_join_request(&item.join_request)
                .map_err(|e| anyhow!("demande d'adhésion invalide : {e}"))?;
            if body.name.is_empty() || body.name.len() > 64 {
                bail!("nom de nœud invalide");
            }
            verify_and_mark_code(state_dir, &item.invite_code, &body.node_id.to_string(), now)?;
            let roles = default_enroll_roles(state_dir);
            let opts = AdmitOptions {
                owner: Some((node_cfg.name.clone(), node_cfg.name.clone())),
                roles,
                ..Default::default()
            };
            let (bundle, _) = admit_body(state_dir, &body, &opts)?;
            Ok(bundle)
        })()
        .map_err(|e| format!("{e:#}"));

        let is_ok = outcome.is_ok();
        let ts = mesh_core::now_secs();
        let payload = DiscoverCompleteReq::signing_payload(&mesh.mesh_id, &item.request_id, ts);
        let signature = authority_id.sign(DISCOVER_REGISTER_SIG_CTX, &payload);
        let complete = DiscoverCompleteReq {
            request_id: item.request_id,
            timestamp: ts,
            outcome,
            signature,
        };
        let req_body = serde_json::to_string(&complete)?;
        let mut r2 = agent
            .post(&complete_url)
            .content_type("application/json")
            .send(req_body)
            .map_err(|e| anyhow!("envoi décision Discover échoué ({complete_url}) : {e}"))?;
        let s2 = r2.status().as_u16();
        let t2 = r2.body_mut().read_to_string().unwrap_or_default();
        if !(200..300).contains(&s2) {
            bail!("complétion Discover refusée (HTTP {s2}) : {t2}");
        }
        if is_ok {
            admitted += 1;
        }
    }
    Ok(admitted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    use mesh_core::{JOIN_REQUEST_PREFIX, JoinRequest, NodeId};

    use crate::create::{CreateOptions, create_mesh};
    use crate::{create_join_request, load, resolve_relay_url};

    fn tmp() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-discover-test-{}", NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn read_http_req(stream: &mut std::net::TcpStream) -> (String, String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).unwrap();
            assert!(n > 0, "EOF avant fin d'en-têtes");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = headers.lines();
        let req_line = lines.next().unwrap();
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap().to_string();
        let path = parts.next().unwrap().to_string();
        let content_len: usize = lines
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).unwrap();
            assert!(n > 0, "EOF avant fin du corps");
            buf.extend_from_slice(&tmp[..n]);
        }
        (method, path, buf[header_end..header_end + content_len].to_vec())
    }

    #[test]
    fn register_et_poll_discover_bout_en_bout() {
        let auth_dir = tmp();
        create_mesh(
            &auth_dir,
            &CreateOptions {
                mesh_name: "famille".into(),
                node_name: "pixel".into(),
                cidr: Some("10.88.0.0/16".parse().unwrap()),
                listen_port: 51820,
                default_roles: vec!["member".into()],
            },
        )
        .unwrap();
        let mesh = load(&auth_dir).unwrap().mesh;
        let mesh_hex = mesh.mesh_id.to_string();
        let ak_fp = mesh_core::authority_fingerprint(&mesh.authority_key);

        let joiner_dir = tmp();
        let jr_tok = create_join_request(&joiner_dir, "laptop", 51820).unwrap();
        let jr: JoinRequest = mesh_core::decode_token(JOIN_REQUEST_PREFIX, &jr_tok).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let registered_code = Arc::new(Mutex::new(String::new()));
        let completed_req = Arc::new(Mutex::new(None::<DiscoverCompleteReq>));
        let reg_code_srv = registered_code.clone();
        let comp_srv = completed_req.clone();
        let mesh_hex_srv = mesh_hex.clone();
        let ak_fp_srv = ak_fp.clone();
        let base_srv = base_url.clone();

        let srv = std::thread::spawn(move || {
            for step in 0..3 {
                let (mut s, _) = listener.accept().unwrap();
                let (method, path, body) = read_http_req(&mut s);
                let resp_json = match step {
                    0 => {
                        assert_eq!(method, "POST");
                        assert_eq!(path, "/api/v1/discover/register");
                        let req: DiscoverRegisterReq = serde_json::from_slice(&body).unwrap();
                        assert_eq!(req.mesh_id, mesh.mesh_id);
                        assert_eq!(req.ttl_secs, 600);
                        let payload = DiscoverRegisterReq::signing_payload(
                            &req.mesh_id,
                            &req.authority_key,
                            &req.invite_code,
                            req.timestamp,
                            req.ttl_secs,
                        );
                        assert!(mesh_crypto::verify(
                            &req.authority_key,
                            DISCOVER_REGISTER_SIG_CTX,
                            &payload,
                            &req.signature
                        ).is_ok());
                        *reg_code_srv.lock().unwrap() = req.invite_code.clone();
                        let resp = DiscoverRegisterResp {
                            mesh_discover_base: format!("{base_srv}/d/{mesh_hex_srv}"),
                            join_url: format!("{base_srv}/d/{mesh_hex_srv}/j/{}#ak={ak_fp_srv}", req.invite_code),
                            ephemeral_relay_wss: format!(
                                "ws://{addr}/d/{mesh_hex_srv}/relay"
                            ),
                            expires_at: req.timestamp + 600,
                        };
                        serde_json::to_string(&resp).unwrap()
                    }
                    1 => {
                        assert_eq!(method, "GET");
                        assert_eq!(path, format!("/api/v1/discover/pending/{mesh_hex_srv}"));
                        let code = reg_code_srv.lock().unwrap().clone();
                        let list = vec![DiscoverPendingEnrollment {
                            request_id: "req-1".into(),
                            invite_code: code,
                            join_request: jr.clone(),
                            observed_peer_ip: Some("203.0.113.5".into()),
                        }];
                        serde_json::to_string(&list).unwrap()
                    }
                    2 => {
                        assert_eq!(method, "POST");
                        assert_eq!(path, format!("/api/v1/discover/complete/{mesh_hex_srv}"));
                        let comp: DiscoverCompleteReq = serde_json::from_slice(&body).unwrap();
                        let payload = DiscoverCompleteReq::signing_payload(
                            &mesh.mesh_id,
                            &comp.request_id,
                            comp.timestamp,
                        );
                        assert!(mesh_crypto::verify(
                            &mesh.authority_key,
                            DISCOVER_REGISTER_SIG_CTX,
                            &payload,
                            &comp.signature
                        ).is_ok());
                        *comp_srv.lock().unwrap() = Some(comp);
                        "{}".to_string()
                    }
                    _ => unreachable!(),
                };
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_json.len(),
                    resp_json
                );
                s.write_all(http.as_bytes()).unwrap();
            }
        });

        let reg = register_discover(&auth_dir, &base_url, 600).unwrap();
        assert_eq!(reg.mesh_discover_base, format!("{base_url}/d/{mesh_hex}"));
        let loaded = load(&auth_dir).unwrap();
        assert_eq!(loaded.config.relay_url.as_deref(), Some(reg.mesh_discover_base.as_str()));
        assert_eq!(
            loaded.engine_config(None).relay_url.as_deref(),
            resolve_relay_url(&reg.mesh_discover_base).as_deref()
        );

        let n = poll_discover_once(&auth_dir, &base_url).unwrap();
        assert_eq!(n, 1);
        srv.join().unwrap();

        let comp = completed_req.lock().unwrap().take().unwrap();
        let bundle = comp.outcome.expect("admission réussie");
        assert_eq!(bundle.mesh.mesh_id, mesh.mesh_id);
        let cert = mesh_crypto::verify_cert(
            &mesh.authority_key,
            &mesh.mesh_id,
            &bundle.cert,
            mesh_core::now_secs(),
        )
        .unwrap();
        assert_eq!(cert.name, "laptop");
    }
}
