//! Admission Kubernetes des pods du StatefulSet par jeton de compte de service projeté (Contrats v14), côté pod entrant.
//!
//! `MESH_K8S_ADMISSION=on`. Un pod sans état lit son jeton projeté (`MESH_K8S_TOKEN_FILE`), génère ses clés et l'envoie avec sa demande
//! signée à l'une des autres répliques (`http://<pod>.<service headless>:<port>`, ou `MESH_K8S_ENTRIES`). Le fondateur (`MESH_INIT_NODE`)
//! commence par chercher un quorum existant : il ne fonde un mesh que si aucune réplique n'en porte un.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mesh_core::MemberCert;

use crate::k8s_anchor::{ANCHOR_NAME, AnchorFn, AnchorLookup, RECOVERY_MESSAGE};
use serde_json::{Value, json};
use tracing::{info, warn};

pub const DEFAULT_PORT: u16 = 8083;
pub const DEFAULT_TOKEN_FILE: &str = "/var/run/secrets/rust-mesh/token";
pub const DEFAULT_SERVICE: &str = "rust-mesh-raft";
pub const DEFAULT_FOUNDER_WAIT_SECS: u64 = 10;
const SA_NAMESPACE_FILE: &str = "/var/run/secrets/kubernetes.io/serviceaccount/namespace";

/// Réglages `MESH_K8S_*` de l'admission par jeton.
#[derive(Clone, Debug)]
pub struct K8sEnv {
    /// `MESH_K8S_TOKEN_FILE` : jeton projeté (audience dédiée) lu à chaque tentative.
    pub token_file: PathBuf,
    /// `MESH_K8S_AUDIENCE` (défaut `rust-mesh`).
    pub audience: String,
    /// `MESH_K8S_SERVICE_ACCOUNT` (défaut `rust-mesh`).
    pub service_account: String,
    /// `POD_NAMESPACE` ou fichier du compte de service.
    pub namespace: Option<String>,
    /// `MESH_K8S_ADMISSION_ADDR` (défaut `0.0.0.0:8083`) : écoute du serveur d'admission (réservé au cluster).
    pub listen: String,
    /// `MESH_K8S_SERVICE` : Service headless des répliques (défaut `rust-mesh-raft`).
    pub service: String,
    /// `MESH_K8S_ENTRIES` : URL de base explicites (remplacent celles déduites de `MESH_RAFT_PEERS`).
    pub entries: Vec<String>,
    /// `MESH_K8S_FOUNDER_WAIT` (secondes, défaut 10) : durée pendant laquelle le fondateur cherche un quorum avant de fonder.
    pub founder_wait: u64,
    /// `MESH_K8S_AUTHORITY_KEY` : empreinte (publique) de la clé d'autorité attendue ; épingle l'autorité contre une usurpation du DNS.
    pub authority_pin: Option<String>,
}

impl K8sEnv {
    /// `None` si `MESH_K8S_ADMISSION` n'est pas activé.
    pub fn from_env() -> Option<Self> {
        let get = |k: &str| std::env::var(k).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        if !get("MESH_K8S_ADMISSION").is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")) {
            return None;
        }
        Some(Self {
            token_file: get("MESH_K8S_TOKEN_FILE").map(PathBuf::from).unwrap_or_else(|| DEFAULT_TOKEN_FILE.into()),
            audience: get("MESH_K8S_AUDIENCE").unwrap_or_else(|| mesh_node::k8s::DEFAULT_AUDIENCE.into()),
            service_account: get("MESH_K8S_SERVICE_ACCOUNT").unwrap_or_else(|| "rust-mesh".into()),
            namespace: get("POD_NAMESPACE").or_else(|| std::fs::read_to_string(SA_NAMESPACE_FILE).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())),
            listen: get("MESH_K8S_ADMISSION_ADDR").unwrap_or_else(|| {
                let ip = get("POD_IP").unwrap_or_else(|| "127.0.0.1".into());
                format!("{ip}:{DEFAULT_PORT}")
            }),
            service: get("MESH_K8S_SERVICE").unwrap_or_else(|| DEFAULT_SERVICE.into()),
            entries: get("MESH_K8S_ENTRIES").map(|s| s.split(',').map(|x| x.trim().trim_end_matches('/').to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default(),
            founder_wait: get("MESH_K8S_FOUNDER_WAIT").and_then(|s| s.parse().ok()).unwrap_or(DEFAULT_FOUNDER_WAIT_SECS),
            authority_pin: get("MESH_K8S_AUTHORITY_KEY"),
        })
    }

    pub fn port(&self) -> u16 {
        self.listen.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(DEFAULT_PORT)
    }

    /// Points d'entrée des AUTRES répliques : `MESH_K8S_ENTRIES`, sinon `http://<pod>.<service>:<port>` pour chaque pair.
    pub fn entry_urls(&self, me: &str, peers: &[String]) -> Vec<String> {
        if !self.entries.is_empty() {
            return self.entries.clone();
        }
        peers.iter().filter(|p| p.as_str() != me).map(|p| format!("http://{p}.{}:{}", self.service, self.port())).collect()
    }
}

/// Ce que dit une réplique de son état.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerState {
    /// Pas de réponse (pod absent, DNS non résolu, port fermé).
    Unreachable,
    /// Répond, sans mesh : un pod sans état comme nous.
    Empty,
    /// Répond et porte un mesh.
    Mesh,
}

/// Résultat d'une tentative d'adhésion auprès d'une réplique.
#[derive(Debug, PartialEq, Eq)]
pub enum Attempt {
    /// Jeton `rmadmit1.` du bundle d'admission.
    Admitted(String),
    /// Refus définitif (fail fast : on ne réessaie pas).
    Rejected(String),
    /// Réplique injoignable, sans clé d'autorité, sans quorum : à réessayer.
    Unavailable(String),
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder().http_status_as_error(false).timeout_global(Some(Duration::from_secs(20))).build().into()
}

fn read_json(r: &mut ureq::http::Response<ureq::Body>) -> Value {
    r.body_mut().with_config().limit(256 * 1024).read_to_vec().ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

/// `GET /api/k8s/state` d'une réplique.
pub fn probe(base: &str) -> PeerState {
    let ag: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).timeout_global(Some(Duration::from_secs(3))).build().into();
    let mut req = ag.get(&format!("{base}/api/k8s/state"));
    if let Ok(sec) = std::env::var("MESH_K8S_ADMISSION_SECRET")
        && !sec.trim().is_empty()
    {
        req = req.header("X-Admission-Secret", sec.trim());
    }
    match req.call() {
        Ok(mut r) if r.status().as_u16() == 200 => {
            if read_json(&mut r)["mesh"].as_bool().unwrap_or(false) { PeerState::Mesh } else { PeerState::Empty }
        }
        _ => PeerState::Unreachable,
    }
}

/// `POST /api/k8s/join` auprès d'une réplique.
pub fn try_join(base: &str, token: &str, join_request: &str) -> Attempt {
    let body = json!({ "token": token, "join_request": join_request }).to_string();
    let ag = agent();
    let mut req = ag.post(&format!("{base}/api/k8s/join")).header("Content-Type", "application/json");
    if let Ok(sec) = std::env::var("MESH_K8S_ADMISSION_SECRET")
        && !sec.trim().is_empty()
    {
        req = req.header("X-Admission-Secret", sec.trim());
    }
    let mut r = match req.send(body.as_bytes()) {
        Ok(r) => r,
        Err(e) => return Attempt::Unavailable(format!("{base} : {e}")),
    };
    let status = r.status().as_u16();
    let v = read_json(&mut r);
    let msg = v["error"].as_str().unwrap_or("réponse illisible").to_string();
    match status {
        200 => match v["bundle"].as_str() {
            Some(b) => Attempt::Admitted(b.to_string()),
            None => Attempt::Unavailable(format!("{base} : bundle absent")),
        },
        403 => Attempt::Rejected(format!("{base} : {msg}")),
        s => Attempt::Unavailable(format!("{base} : HTTP {s} ({msg})")),
    }
}

/// Essaie chaque point d'entrée : première admission ou premier refus ; sinon indisponibilité.
pub fn join_any(urls: &[String], token: &str, join_request: &str) -> Attempt {
    let mut last = String::from("aucun point d'entrée");
    for u in urls {
        match try_join(u, token, join_request) {
            Attempt::Unavailable(m) => last = m,
            other => return other,
        }
    }
    Attempt::Unavailable(last)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Boot {
    /// Aucun mesh joignable ET aucune ancre : le fondateur peut fonder (première installation).
    Found,
    /// Un quorum existe : rejoindre, ne jamais fonder.
    Join,
    /// L'ancre du mesh existe (ou est illisible) mais aucune réplique ne le porte : le quorum est perdu. Ne PAS fonder ; attendre
    /// qu'une réplique réapparaisse ou qu'un humain supprime l'ancre (récupération volontaire, Contrats v15).
    Recover(String),
}

/// Décision du fondateur. Rejoint dès qu'une réplique porte un mesh. Sans ancre : fonde si toutes les autres répondent « sans mesh »,
/// ou si aucune ne porte de mesh à l'issue de `wait` (pods absents : première installation). Avec une ancre (ou si elle est
/// illisible, API injoignable) : ne fonde JAMAIS, rend `Recover` à l'issue de `wait` si aucune réplique ne porte de mesh.
pub fn founder_decision(urls: &[String], wait: Duration, poll: Duration, probe: &dyn Fn(&str) -> PeerState, anchor: &dyn Fn() -> AnchorLookup) -> Boot {
    let deadline = Instant::now() + wait;
    loop {
        let states: Vec<PeerState> = urls.iter().map(|u| probe(u)).collect();
        if states.contains(&PeerState::Mesh) {
            return Boot::Join;
        }
        let expired = Instant::now() >= deadline;
        match anchor() {
            AnchorLookup::Absent => {
                if states.iter().all(|s| *s == PeerState::Empty) || expired {
                    return Boot::Found;
                }
            }
            AnchorLookup::Present(a) => {
                if expired {
                    return Boot::Recover(format!("{RECOVERY_MESSAGE} (ancre {ANCHOR_NAME} : mesh {}, fondé à {})", a.uuid, a.founded_at));
                }
            }
            AnchorLookup::Unknown(e) => {
                if expired {
                    return Boot::Recover(format!("{RECOVERY_MESSAGE} (ancre {ANCHOR_NAME} illisible, fondation refusée par prudence : {e})"));
                }
            }
        }
        std::thread::sleep(poll);
    }
}

/// Adhésion par jeton jusqu'au succès ou au premier refus. Les clés du pod sont créées une fois (réutilisées d'une tentative à l'autre).
#[allow(clippy::too_many_arguments)]
pub async fn join_loop(dir: &Path, k: &K8sEnv, urls: Vec<String>, name: &str, port: u16, cancel: &AtomicBool, retry: Duration, anchor: AnchorFn) -> Result<MemberCert> {
    let mut tries = 0u32;
    loop {
        if cancel.load(Ordering::Relaxed) {
            bail!("adhésion annulée");
        }
        let token = std::fs::read_to_string(&k.token_file).with_context(|| format!("jeton projeté illisible : {}", k.token_file.display()))?.trim().to_string();
        if token.is_empty() {
            bail!("jeton projeté vide : {}", k.token_file.display());
        }
        let req = mesh_node::create_join_request(dir, name, port)?;
        let urls2 = urls.clone();
        let attempt = tokio::task::spawn_blocking(move || join_any(&urls2, &token, &req)).await?;
        match attempt {
            Attempt::Admitted(b) => {
                let bundle: mesh_core::AdmissionBundle = mesh_core::decode_token(mesh_core::ADMISSION_PREFIX, &b).map_err(|e| anyhow::anyhow!("bundle illisible : {e}"))?;
                if let Some(pin) = &k.authority_pin {
                    mesh_node::check_bundle_authority(&bundle, pin)?;
                }
                // Ancre publique (Contrats v15) : jamais adopter un mesh qui n'est pas celui de l'ancre. Ancre illisible : on réessaie.
                let a2 = anchor.clone();
                match tokio::task::spawn_blocking(move || a2()).await? {
                    AnchorLookup::Present(a) => a.check(&bundle.mesh)?,
                    AnchorLookup::Absent => {}
                    AnchorLookup::Unknown(m) => {
                        warn!(motif = %m, "ancre du mesh illisible : adhésion différée");
                        tokio::time::sleep(retry).await;
                        continue;
                    }
                }
                let cert = mesh_node::join(dir, &b)?;
                info!(ip = %cert.mesh_ip, "pod admis par jeton Kubernetes");
                return Ok(cert);
            }
            Attempt::Rejected(m) => bail!("admission refusée : {m}"),
            Attempt::Unavailable(m) => {
                if tries.is_multiple_of(10) {
                    warn!(motif = %m, "admission Kubernetes : en attente d'une réplique");
                }
                tries += 1;
                tokio::time::sleep(retry).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s_anchor::tests::{MemStore, params};
    use crate::k8s_anchor::{Anchor, AnchorStore};
    use mesh_node::k8s::{K8sPolicy, TokenReview, TokenReviewer};
    use std::sync::Arc;
    use tokio::sync::watch;

    struct Fake;
    impl TokenReviewer for Fake {
        fn review(&self, token: &str, audience: &str) -> Result<TokenReview> {
            Ok(match token.strip_prefix("pod:") {
                Some(p) => TokenReview {
                    authenticated: true,
                    username: "system:serviceaccount:mesh:rust-mesh".into(),
                    audiences: vec![audience.into()],
                    pod_name: Some(p.into()),
                    error: None,
                },
                None => TokenReview::default(),
            })
        }
    }

    fn no_anchor() -> AnchorFn {
        Arc::new(|| AnchorLookup::Absent)
    }

    fn anchor_of(p: &mesh_core::MeshParams) -> AnchorFn {
        let a = Anchor::from_params(p, 1);
        Arc::new(move || AnchorLookup::Present(a.clone()))
    }

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-daemon-k8s-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn env(token_file: PathBuf) -> K8sEnv {
        K8sEnv {
            token_file,
            audience: "rust-mesh".into(),
            service_account: "rust-mesh".into(),
            namespace: Some("mesh".into()),
            listen: "0.0.0.0:8083".into(),
            service: "rust-mesh-raft".into(),
            entries: vec![],
            founder_wait: 1,
            authority_pin: None,
        }
    }

    /// Réplique en place : autorité fondée par `rust-mesh-0`, serveur d'admission sur un port libre.
    async fn replica() -> (String, PathBuf, watch::Sender<bool>) {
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
            peers: vec!["rust-mesh-0".into(), "rust-mesh-1".into(), "rust-mesh-2".into()],
            pod_routes: vec![],
        };
        let st = mesh_web::K8sJoinState::new(dir.clone(), policy, Arc::new(Fake), Arc::new(|_| {}));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = watch::channel(false);
        tokio::spawn(mesh_web::serve_k8s_join(l, st, rx));
        (url, dir, tx)
    }

    #[test]
    fn points_d_entree_deduits_des_pairs() {
        let k = env("/x".into());
        assert_eq!(k.entry_urls("rust-mesh-1", &["rust-mesh-0".into(), "rust-mesh-1".into(), "rust-mesh-2".into()]), ["http://rust-mesh-0.rust-mesh-raft:8083", "http://rust-mesh-2.rust-mesh-raft:8083"]);
        let k = K8sEnv { entries: vec!["http://a:1".into()], ..k };
        assert_eq!(k.entry_urls("x", &["y".into()]), ["http://a:1"]);
    }

    #[test]
    fn le_fondateur_rejoint_s_il_existe_un_quorum_et_fonde_sinon() {
        let urls = vec!["a".to_string(), "b".to_string()];
        let (w, p) = (Duration::from_millis(50), Duration::from_millis(5));
        let absent = || AnchorLookup::Absent;
        // Un quorum existe (une réplique porte le mesh) : jamais de nouveau mesh.
        assert_eq!(founder_decision(&urls, w, p, &|u| if u == "a" { PeerState::Mesh } else { PeerState::Unreachable }, &absent), Boot::Join);
        // Toutes sans mesh, pas d'ancre : première installation, on fonde tout de suite.
        let t = Instant::now();
        assert_eq!(founder_decision(&urls, Duration::from_secs(30), p, &|_| PeerState::Empty, &absent), Boot::Found);
        assert!(t.elapsed() < Duration::from_secs(5));
        // Aucune ne répond, pas d'ancre : on attend le délai, puis on fonde.
        assert_eq!(founder_decision(&urls, w, p, &|_| PeerState::Unreachable, &absent), Boot::Found);
        // Une réplique apparaît avec un mesh pendant l'attente.
        let n = std::cell::Cell::new(0);
        assert_eq!(
            founder_decision(
                &urls,
                Duration::from_secs(5),
                p,
                &|_| {
                    n.set(n.get() + 1);
                    if n.get() > 6 { PeerState::Mesh } else { PeerState::Unreachable }
                },
                &absent
            ),
            Boot::Join
        );
    }

    #[test]
    fn le_fondateur_ne_fonde_jamais_quand_l_ancre_existe_sans_replique() {
        let urls = vec!["a".to_string(), "b".to_string()];
        let (w, p) = (Duration::from_millis(50), Duration::from_millis(5));
        let anchor = Anchor::from_params(&params("homelab"), 1_000);
        let present = || AnchorLookup::Present(anchor.clone());
        // Incident du 2026-11-25 : deux pods sur trois perdus, aucune réplique ne porte le mesh, l'ancre existe : récupération.
        for s in [PeerState::Unreachable, PeerState::Empty] {
            match founder_decision(&urls, w, p, &|_| s, &present) {
                Boot::Recover(m) => assert!(m.contains("quorum perdu : récupération nécessaire") && m.contains(&anchor.uuid), "{m}"),
                autre => panic!("fondation ou adhésion avec une ancre et sans réplique : {autre:?}"),
            }
        }
        // Ancre illisible (API Kubernetes en panne) : dans le doute, ne pas fonder.
        let unknown = || AnchorLookup::Unknown("API hors service".into());
        assert!(matches!(founder_decision(&urls, w, p, &|_| PeerState::Unreachable, &unknown), Boot::Recover(m) if m.contains("API hors service")));
        // Une réplique du mesh réapparaît : on la rejoint (la conformité à l'ancre est vérifiée à l'admission).
        assert_eq!(founder_decision(&urls, w, p, &|u| if u == "b" { PeerState::Mesh } else { PeerState::Unreachable }, &present), Boot::Join);
        // Ancre supprimée volontairement : récupération par fondation d'un nouveau mesh.
        assert_eq!(founder_decision(&urls, w, p, &|_| PeerState::Unreachable, &|| AnchorLookup::Absent), Boot::Found);
    }

    #[test]
    fn sans_ancre_le_fondateur_fonde_puis_le_leader_ecrit_l_ancre() {
        let store = MemStore::default();
        let urls = vec!["a".to_string()];
        let lookup = || crate::k8s_anchor::lookup(&store);
        assert_eq!(founder_decision(&urls, Duration::from_millis(20), Duration::from_millis(5), &|_| PeerState::Empty, &lookup), Boot::Found);
        let mesh = params("homelab");
        assert!(store.get().unwrap().is_none());
        crate::k8s_anchor::ensure(&store, &mesh, 7).unwrap();
        assert_eq!(store.get().unwrap().unwrap().mesh_id, mesh.mesh_id.to_string());
        // Au redémarrage suivant, même sans réplique, le fondateur ne refonde plus.
        assert!(matches!(founder_decision(&urls, Duration::from_millis(20), Duration::from_millis(5), &|_| PeerState::Unreachable, &lookup), Boot::Recover(_)));
    }

    #[tokio::test]
    async fn pod_sans_etat_rejoint_par_jeton_et_le_fondateur_relance_rejoint() {
        let (url, adir, _tx) = replica().await;
        let u = url.clone();
        assert_eq!(tokio::task::spawn_blocking(move || probe(&u)).await.unwrap(), PeerState::Mesh);
        assert_eq!(tokio::task::spawn_blocking(|| probe("http://127.0.0.1:1")).await.unwrap(), PeerState::Unreachable);
        // Le fondateur relancé (sans état) voit le mesh de la réplique : il rejoint au lieu de fonder.
        let urls = vec![url.clone()];
        let boot = tokio::task::spawn_blocking(move || founder_decision(&urls, Duration::from_secs(2), Duration::from_millis(10), &probe, &|| AnchorLookup::Absent)).await.unwrap();
        assert_eq!(boot, Boot::Join);

        let tokf = tmp().join("token");
        std::fs::write(&tokf, "pod:rust-mesh-0\n").unwrap();
        let d0 = tmp();
        let cancel = AtomicBool::new(false);
        let cert = join_loop(&d0, &env(tokf.clone()), vec![url.clone()], "rust-mesh-0", 51820, &cancel, Duration::from_millis(50), no_anchor()).await.unwrap();
        assert!(cert.roles.iter().any(|r| r == "authority"));
        assert_eq!(cert.name, "rust-mesh-0");
        // Même IP que l'ancienne identité du fondateur (remplacée par le nom de pod vérifié).
        let fond = mesh_node::list_nodes(&adir).unwrap().into_iter().find(|n| n.revoked).expect("ancienne identité du fondateur révoquée");
        assert_eq!(fond.mesh_ip, cert.mesh_ip);
        assert!(mesh_node::load(&d0).is_ok());

        // Jeton refusé (autre pod, pas dans la liste) : refus immédiat, sans nouvelle tentative.
        std::fs::write(&tokf, "pod:intrus").unwrap();
        let e = join_loop(&tmp(), &env(tokf.clone()), vec![url.clone()], "intrus", 51820, &cancel, Duration::from_millis(50), no_anchor()).await.unwrap_err();
        assert!(format!("{e:#}").contains("admission refusée"), "{e:#}");
        // Jeton absent : échec immédiat.
        std::fs::remove_file(&tokf).unwrap();
        assert!(join_loop(&tmp(), &env(tokf), vec![url], "rust-mesh-1", 51820, &cancel, Duration::from_millis(50), no_anchor()).await.is_err());
    }

    #[tokio::test]
    async fn aucun_point_d_entree_joignable_reste_en_attente_puis_s_annule() {
        let tokf = tmp().join("token");
        std::fs::write(&tokf, "pod:rust-mesh-1").unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(400)).await;
            c2.store(true, Ordering::Relaxed);
        });
        let d = tmp();
        let e = join_loop(&d, &env(tokf), vec!["http://127.0.0.1:1".into()], "rust-mesh-1", 51820, &cancel, Duration::from_millis(50), no_anchor()).await.unwrap_err();
        assert!(format!("{e:#}").contains("annulée"));
        assert!(!d.join("mesh.toml").exists(), "rien d'adopté sans admission");
    }

    #[tokio::test]
    async fn un_pod_refuse_un_mesh_qui_ne_correspond_pas_a_l_ancre() {
        let (url, adir, _tx) = replica().await;
        let tokf = tmp().join("token");
        std::fs::write(&tokf, "pod:rust-mesh-1").unwrap();
        let cancel = AtomicBool::new(false);
        // Ancre d'un AUTRE mesh (le quorum d'avant l'incident) : le pod refuse, n'adopte rien.
        let d = tmp();
        let e = join_loop(&d, &env(tokf.clone()), vec![url.clone()], "rust-mesh-1", 51820, &cancel, Duration::from_millis(50), anchor_of(&params("homelab"))).await.unwrap_err();
        assert!(format!("{e:#}").contains("ne correspond pas à l'ancre"), "{e:#}");
        assert!(!d.join("mesh.toml").exists(), "aucun mesh adopté malgré le refus");
        // Ancre de CE mesh : adhésion normale.
        let mesh = mesh_node::load(&adir).unwrap().mesh;
        let d = tmp();
        let cert = join_loop(&d, &env(tokf.clone()), vec![url.clone()], "rust-mesh-1", 51820, &cancel, Duration::from_millis(50), anchor_of(&mesh)).await.unwrap();
        assert_eq!(cert.name, "rust-mesh-1");
        // Même identifiant mais clé d'autorité différente : refusé aussi.
        let mut forged = Anchor::from_params(&mesh, 1);
        forged.authority_key = "00".repeat(32);
        let forged: AnchorFn = Arc::new(move || AnchorLookup::Present(forged.clone()));
        let e = join_loop(&tmp(), &env(tokf.clone()), vec![url.clone()], "rust-mesh-1", 51820, &cancel, Duration::from_millis(50), forged).await.unwrap_err();
        assert!(format!("{e:#}").contains("ne correspond pas à l'ancre"), "{e:#}");
        // Ancre illisible : l'adhésion est différée (réessai), jamais acceptée à l'aveugle.
        let c2 = Arc::new(AtomicBool::new(false));
        let c3 = c2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            c3.store(true, Ordering::Relaxed);
        });
        let d = tmp();
        let unknown: AnchorFn = Arc::new(|| AnchorLookup::Unknown("API hors service".into()));
        let e = join_loop(&d, &env(tokf), vec![url], "rust-mesh-1", 51820, &c2, Duration::from_millis(50), unknown).await.unwrap_err();
        assert!(format!("{e:#}").contains("annulée"), "{e:#}");
        assert!(!d.join("mesh.toml").exists());
    }
}
