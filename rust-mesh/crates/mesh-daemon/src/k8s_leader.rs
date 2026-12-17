//! Élection du pod « leader » par Lease Kubernetes (Contrats v8), activée par `MESH_K8S_LEADER_LEASE=<nom du Lease>`.
//!
//! Variables : `POD_NAMESPACE`, `POD_NAME`, compte de service monté (`/var/run/secrets/kubernetes.io/serviceaccount`).
//! Bail de 15 s, renouvellement toutes les 5 s. Le leader pose le label `rust-mesh.mortier.live/leader=true` sur son pod,
//! les autres le retirent. RBAC requis : Role `leases` get/create/update, `pods` get/patch (voir docker/README.md).

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::sync::watch;
use tracing::{info, warn};

pub const LEASE_SECS: u64 = 15;
pub const RENEW_SECS: u64 = 5;
pub const LEADER_LABEL: &str = "rust-mesh.mortier.live/leader";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub holder: Option<String>,
    pub renew_secs: u64,
    pub resource_version: String,
    pub transitions: u64,
}

/// Accès à l'API Kubernetes (remplaçable dans les tests).
pub trait Kube {
    fn get_lease(&self) -> Result<Option<Lease>>;
    /// `Ok(false)` si conflit (409 : quelqu'un d'autre a écrit entre-temps).
    fn put_lease(&self, existing: Option<&Lease>, holder: &str, now: u64) -> Result<bool>;
    fn set_label(&self, leader: bool) -> Result<()>;
}

/// Un tour d'élection : retourne vrai si ce pod est leader à l'issue du tour.
pub fn step(kube: &dyn Kube, me: &str, now: u64) -> Result<bool> {
    let cur = kube.get_lease()?;
    let leader = match &cur {
        Some(l) if l.holder.as_deref() == Some(me) => kube.put_lease(Some(l), me, now)?,
        Some(l) if l.holder.is_some() && now < l.renew_secs.saturating_add(LEASE_SECS) => false,
        other => kube.put_lease(other.as_ref(), me, now)?,
    };
    kube.set_label(leader)?;
    Ok(leader)
}

// --- horodatage RFC 3339 (MicroTime) sans dépendance ---------------------------------------------

fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn format_micro_time(secs: u64) -> String {
    let (y, m, d) = civil((secs / 86_400) as i64);
    let r = secs % 86_400;
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000000Z", r / 3600, r % 3600 / 60, r % 60)
}

pub fn parse_micro_time(s: &str) -> Option<u64> {
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let (y, m, d): (i64, u32, u32) = (dp.next()?.parse().ok()?, dp.next()?.parse().ok()?, dp.next()?.parse().ok()?);
    let time = time.trim_end_matches('Z');
    let time = time.split(['.', '+']).next()?;
    let mut tp = time.split(':');
    let (h, mi, se): (u64, u64, u64) = (tp.next()?.parse().ok()?, tp.next()?.parse().ok()?, tp.next()?.parse().ok()?);
    let days = days_from_civil(y, m, d);
    u64::try_from(days).ok().map(|d| d * 86_400 + h * 3600 + mi * 60 + se)
}

// --- client réel -----------------------------------------------------------------------------------

pub struct KubeClient {
    agent: ureq::Agent,
    base: String,
    token: String,
    ns: String,
    pod: String,
    lease: String,
}

const SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

impl KubeClient {
    pub fn from_env(lease: &str) -> Result<Self> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").context("KUBERNETES_SERVICE_HOST absent (pas dans un pod ?)")?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
        let ns = std::env::var("POD_NAMESPACE")
            .ok()
            .or_else(|| std::fs::read_to_string(format!("{SA_DIR}/namespace")).ok().map(|s| s.trim().to_string()))
            .context("POD_NAMESPACE absent")?;
        let pod = std::env::var("POD_NAME").context("POD_NAME absent")?;
        let token = std::fs::read_to_string(format!("{SA_DIR}/token")).context("jeton du compte de service")?.trim().to_string();
        let ca = std::fs::read(format!("{SA_DIR}/ca.crt")).context("ca.crt du compte de service")?;
        let cert = ureq::tls::Certificate::from_pem(&ca).map_err(|e| anyhow!("ca.crt : {e}"))?;
        let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::new_with_certs(&[cert])).build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(4)))
            .tls_config(tls)
            .build()
            .into();
        let host = if host.contains(':') { format!("[{host}]") } else { host };
        Ok(Self { agent, base: format!("https://{host}:{port}"), token, ns, pod, lease: lease.to_string() })
    }

    pub fn pod_name(&self) -> &str {
        &self.pod
    }

    /// Espace de noms du pod (`POD_NAMESPACE` ou fichier du compte de service).
    pub fn namespace(&self) -> &str {
        &self.ns
    }

    /// Jeton du compte de service du pod : relu à chaque appel (le kubelet le renouvelle), sinon celui lu au démarrage.
    fn bearer(&self) -> String {
        std::fs::read_to_string(format!("{SA_DIR}/token")).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| self.token.clone())
    }

    fn lease_url(&self) -> String {
        format!("{}/apis/coordination.k8s.io/v1/namespaces/{}/leases", self.base, self.ns)
    }
}

/// Validation d'un jeton par l'API TokenReview (Contrats v14). RBAC requis : `create` sur `tokenreviews.authentication.k8s.io`.
impl mesh_node::k8s::TokenReviewer for KubeClient {
    fn review(&self, token: &str, audience: &str) -> Result<mesh_node::k8s::TokenReview> {
        let body = json!({"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": {"token": token, "audiences": [audience]}});
        let mut r = self
            .agent
            .post(&format!("{}/apis/authentication.k8s.io/v1/tokenreviews", self.base))
            .header("Authorization", &format!("Bearer {}", self.bearer()))
            .header("Content-Type", "application/json")
            .send(body.to_string().as_bytes())
            .map_err(|e| anyhow!("{e}"))?;
        let status = r.status().as_u16();
        let v = body_json(&mut r)?;
        if !matches!(status, 200 | 201) {
            bail!("TokenReview : HTTP {status}");
        }
        Ok(parse_token_review(&v))
    }
}

/// Extrait le `status` d'une réponse TokenReview.
pub fn parse_token_review(v: &Value) -> mesh_node::k8s::TokenReview {
    let st = &v["status"];
    let strs = |x: &Value| x.as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect::<Vec<_>>()).unwrap_or_default();
    mesh_node::k8s::TokenReview {
        authenticated: st["authenticated"].as_bool().unwrap_or(false),
        username: st["user"]["username"].as_str().unwrap_or_default().to_string(),
        audiences: strs(&st["audiences"]),
        pod_name: strs(&st["user"]["extra"][mesh_node::k8s::EXTRA_POD_NAME]).into_iter().next(),
        error: st["error"].as_str().filter(|s| !s.is_empty()).map(str::to_string),
    }
}

fn body_json(resp: &mut ureq::http::Response<ureq::Body>) -> Result<Value> {
    let b = resp.body_mut().with_config().limit(256 * 1024).read_to_vec().map_err(|e| anyhow!("{e}"))?;
    Ok(serde_json::from_slice(&b).unwrap_or(Value::Null))
}

impl Kube for KubeClient {
    fn get_lease(&self) -> Result<Option<Lease>> {
        let mut r = self
            .agent
            .get(&format!("{}/{}", self.lease_url(), self.lease))
            .header("Authorization", &format!("Bearer {}", self.bearer()))
            .call()
            .map_err(|e| anyhow!("{e}"))?;
        match r.status().as_u16() {
            404 => Ok(None),
            200 => {
                let v = body_json(&mut r)?;
                Ok(Some(Lease {
                    holder: v["spec"]["holderIdentity"].as_str().filter(|s| !s.is_empty()).map(str::to_string),
                    renew_secs: v["spec"]["renewTime"].as_str().and_then(parse_micro_time).unwrap_or(0),
                    resource_version: v["metadata"]["resourceVersion"].as_str().unwrap_or_default().to_string(),
                    transitions: v["spec"]["leaseTransitions"].as_u64().unwrap_or(0),
                }))
            }
            s => bail!("lecture du Lease : HTTP {s}"),
        }
    }

    fn put_lease(&self, existing: Option<&Lease>, holder: &str, now: u64) -> Result<bool> {
        let t = format_micro_time(now);
        let changed = existing.is_none_or(|l| l.holder.as_deref() != Some(holder));
        let mut spec = json!({"holderIdentity": holder, "leaseDurationSeconds": LEASE_SECS, "renewTime": t,
            "leaseTransitions": existing.map_or(0, |l| l.transitions + u64::from(changed))});
        if changed {
            spec["acquireTime"] = json!(t);
        }
        let auth = format!("Bearer {}", self.bearer());
        let mut resp = match existing {
            None => {
                let body = json!({"apiVersion": "coordination.k8s.io/v1", "kind": "Lease", "metadata": {"name": self.lease, "namespace": self.ns}, "spec": spec});
                self.agent.post(&self.lease_url()).header("Authorization", &auth).header("Content-Type", "application/json").send(body.to_string().as_bytes())
            }
            Some(l) => {
                let body = json!({"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                    "metadata": {"name": self.lease, "namespace": self.ns, "resourceVersion": l.resource_version}, "spec": spec});
                self.agent.put(&format!("{}/{}", self.lease_url(), self.lease)).header("Authorization", &auth).header("Content-Type", "application/json").send(body.to_string().as_bytes())
            }
        }
        .map_err(|e| anyhow!("{e}"))?;
        match resp.status().as_u16() {
            200 | 201 => Ok(true),
            409 => Ok(false),
            s => {
                let _ = body_json(&mut resp);
                bail!("écriture du Lease : HTTP {s}")
            }
        }
    }

    fn set_label(&self, leader: bool) -> Result<()> {
        let value = if leader { json!("true") } else { Value::Null }; // null = suppression du label (merge patch)
        let body = json!({"metadata": {"labels": {LEADER_LABEL: value}}});
        let resp = self
            .agent
            .patch(&format!("{}/api/v1/namespaces/{}/pods/{}", self.base, self.ns, self.pod))
            .header("Authorization", &format!("Bearer {}", self.bearer()))
            .header("Content-Type", "application/merge-patch+json")
            .send(body.to_string().as_bytes())
            .map_err(|e| anyhow!("{e}"))?;
        if !resp.status().is_success() {
            bail!("patch du pod : HTTP {}", resp.status());
        }
        Ok(())
    }
}

/// Ancre publique du mesh : ConfigMap `rust-mesh-ancre` (Contrats v15). RBAC requis : `configmaps` get/create/update.
impl crate::k8s_anchor::AnchorStore for KubeClient {
    fn get(&self) -> Result<Option<crate::k8s_anchor::Anchor>> {
        let url = format!("{}/api/v1/namespaces/{}/configmaps/{}", self.base, self.ns, crate::k8s_anchor::ANCHOR_NAME);
        let mut r = self.agent.get(&url).header("Authorization", &format!("Bearer {}", self.bearer())).call().map_err(|e| anyhow!("{e}"))?;
        match r.status().as_u16() {
            404 => Ok(None),
            200 => {
                let v = body_json(&mut r)?;
                let data: std::collections::BTreeMap<String, String> =
                    v["data"].as_object().map(|o| o.iter().filter_map(|(k, x)| x.as_str().map(|x| (k.clone(), x.to_string()))).collect()).unwrap_or_default();
                crate::k8s_anchor::Anchor::from_data(&data).map(Some)
            }
            s => bail!("lecture de l'ancre : HTTP {s}"),
        }
    }

    fn create(&self, a: &crate::k8s_anchor::Anchor) -> Result<bool> {
        let url = format!("{}/api/v1/namespaces/{}/configmaps", self.base, self.ns);
        let body = json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": crate::k8s_anchor::ANCHOR_NAME, "namespace": self.ns, "labels": {"app": "rust-mesh"}}, "data": a.to_data()});
        let mut r = self
            .agent
            .post(&url)
            .header("Authorization", &format!("Bearer {}", self.bearer()))
            .header("Content-Type", "application/json")
            .send(body.to_string().as_bytes())
            .map_err(|e| anyhow!("{e}"))?;
        match r.status().as_u16() {
            200 | 201 => Ok(true),
            409 => Ok(false),
            s => {
                let _ = body_json(&mut r);
                bail!("écriture de l'ancre : HTTP {s}")
            }
        }
    }
}

/// Boucle d'élection (bloquante : à lancer dans `spawn_blocking`). S'arrête quand `stop` passe à vrai ; retire alors le label.
pub fn run_blocking(kube: &dyn Kube, me: &str, stop: &watch::Receiver<bool>) {
    let mut was = None;
    while !*stop.borrow() {
        match step(kube, me, mesh_core::now_secs()) {
            Ok(l) => {
                if was != Some(l) {
                    info!(leader = l, "élection Lease : état changé");
                }
                was = Some(l);
            }
            Err(e) => warn!(error = %e, "élection Lease"),
        }
        for _ in 0..RENEW_SECS * 4 {
            if *stop.borrow() {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    let _ = kube.set_label(false);
}

/// Variante Raft (Contrats v11) : le label `leader=true` suit la direction Raft au lieu du Lease. Bloquante
/// (à lancer dans `spawn_blocking`) ; s'arrête quand `stop` passe à vrai et retire alors le label.
pub fn run_raft_label_blocking(kube: &dyn Kube, leader: &watch::Receiver<bool>, stop: &watch::Receiver<bool>) {
    let mut was = None;
    let mut ticks = 0u32;
    while !*stop.borrow() {
        let l = *leader.borrow();
        // Réaffirme le label toutes les 5 s (un pod recréé, un label retiré à la main).
        if was != Some(l) || ticks.is_multiple_of(20) {
            match kube.set_label(l) {
                Ok(()) => {
                    if was != Some(l) {
                        info!(leader = l, "direction Raft : label du pod mis à jour");
                    }
                    was = Some(l);
                }
                Err(e) => warn!(error = %e, "label du pod leader"),
            }
        }
        ticks = ticks.wrapping_add(1);
        std::thread::sleep(Duration::from_millis(250));
    }
    let _ = kube.set_label(false);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake {
        lease: RefCell<Option<Lease>>,
        label: RefCell<Option<bool>>,
        conflict: RefCell<bool>,
    }

    impl Kube for Fake {
        fn get_lease(&self) -> Result<Option<Lease>> {
            Ok(self.lease.borrow().clone())
        }
        fn put_lease(&self, existing: Option<&Lease>, holder: &str, now: u64) -> Result<bool> {
            if *self.conflict.borrow() {
                return Ok(false);
            }
            *self.lease.borrow_mut() = Some(Lease {
                holder: Some(holder.into()),
                renew_secs: now,
                resource_version: "1".into(),
                transitions: existing.map_or(0, |l| l.transitions + 1),
            });
            Ok(true)
        }
        fn set_label(&self, leader: bool) -> Result<()> {
            *self.label.borrow_mut() = Some(leader);
            Ok(())
        }
    }

    #[test]
    fn reponse_tokenreview_analysee() {
        let v = json!({"status": {"authenticated": true, "audiences": ["rust-mesh"],
            "user": {"username": "system:serviceaccount:mesh:rust-mesh", "extra": {"authentication.kubernetes.io/pod-name": ["rust-mesh-1"], "authentication.kubernetes.io/pod-uid": ["x"]}}}});
        let r = parse_token_review(&v);
        assert!(r.authenticated);
        assert_eq!(r.username, "system:serviceaccount:mesh:rust-mesh");
        assert_eq!(r.audiences, ["rust-mesh"]);
        assert_eq!(r.pod_name.as_deref(), Some("rust-mesh-1"));
        let r = parse_token_review(&json!({"status": {"authenticated": false, "error": "token has expired"}}));
        assert!(!r.authenticated && r.pod_name.is_none());
        assert_eq!(r.error.as_deref(), Some("token has expired"));
        assert_eq!(parse_token_review(&json!({})), mesh_node::k8s::TokenReview::default());
    }

    #[test]
    fn horodatage_aller_retour() {
        for s in [0u64, 951_782_400, 1_795_540_000, 4_102_444_800] {
            assert_eq!(parse_micro_time(&format_micro_time(s)), Some(s));
        }
        assert_eq!(format_micro_time(1_000_000_000), "2001-09-09T01:46:40.000000Z");
    }

    #[test]
    fn election_bail_renouvellement_et_prise_de_relais() {
        let k = Fake::default();
        assert!(step(&k, "a", 100).unwrap(), "bail absent : a le prend");
        assert_eq!(*k.label.borrow(), Some(true));
        assert!(!step(&k, "b", 105).unwrap(), "bail valide : b ne le prend pas");
        assert_eq!(*k.label.borrow(), Some(false), "non-leader : label retiré");
        assert!(step(&k, "a", 105).unwrap(), "a renouvelle");
        assert!(!step(&k, "b", 119).unwrap(), "bail renouvelé à 105, valide jusqu'à 120");
        assert!(step(&k, "b", 120).unwrap(), "bail expiré : b prend le relais");
        assert_eq!(k.lease.borrow().as_ref().unwrap().holder.as_deref(), Some("b"));
        assert!(!step(&k, "a", 121).unwrap());
    }

    #[test]
    fn conflit_d_ecriture_perd_l_election() {
        let k = Fake::default();
        *k.conflict.borrow_mut() = true;
        assert!(!step(&k, "a", 100).unwrap());
        assert_eq!(*k.label.borrow(), Some(false));
    }
}
