//! Admission Kubernetes (Contrats v14) de bout en bout avec Raft : trois pods admis par jeton (TokenReview simulé) forment un
//! quorum à 3 votants sans étape humaine ; le pod fondateur, relancé sans état, revient par jeton à la même IP et remplace
//! son ancien votant.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mesh_core::NodeId;
use mesh_node::InitOptions;
use mesh_raft::{raft_id, PeerAddr, RaftAuthority, RaftSettings};

fn tmp() -> PathBuf {
    let p = std::env::temp_dir().join(format!("mesh-raft-k8s-{}", NodeId::random().unwrap().short()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn settings(dir: &Path, port: u16, bootstrap: bool, peers: Arc<Mutex<Vec<PeerAddr>>>) -> RaftSettings {
    let n = mesh_node::load(dir).unwrap();
    let (d2, m2) = (dir.to_path_buf(), n.mesh.clone());
    RaftSettings {
        storage: mesh_raft::Storage::Memory,
        dir: dir.to_path_buf(),
        node_id: n.config.node_id,
        listen: format!("127.0.0.1:{port}").parse().unwrap(),
        advertise: format!("127.0.0.1:{port}"),
        identity: n.identity.clone(),
        cert: n.cert.clone(),
        mesh: n.mesh.clone(),
        key: None,
        replicas: 3,
        bootstrap,
        is_revoked: Arc::new(move |id| mesh_node::load_revocations(&d2, &m2).0.is_revoked(id)),
        discover: Arc::new(move || peers.lock().unwrap().clone()),
        heartbeat_ms: 100,
        election_min_ms: 400,
        election_max_ms: 800,
        snapshot_every: 6,
        entry_points: mesh_core::EntryPoints { public_url: Some("https://m.example".into()), relay_url: None },
    }
}

async fn wait<F: FnMut() -> bool>(what: &str, secs: u64, mut f: F) {
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(std::time::Instant::now() < end, "délai dépassé : {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Faux TokenReview : le jeton `pod:<nom>` authentifie ce pod du compte de service attendu.
struct FakeReview;
impl mesh_node::k8s::TokenReviewer for FakeReview {
    fn review(&self, token: &str, audience: &str) -> anyhow::Result<mesh_node::k8s::TokenReview> {
        Ok(mesh_node::k8s::TokenReview {
            authenticated: token.starts_with("pod:"),
            username: "system:serviceaccount:mesh:rust-mesh".into(),
            audiences: vec![audience.into()],
            pod_name: token.strip_prefix("pod:").map(str::to_string),
            error: None,
        })
    }
}

fn policy() -> mesh_node::k8s::K8sPolicy {
    mesh_node::k8s::K8sPolicy {
        audience: "rust-mesh".into(),
        namespace: "mesh".into(),
        service_account: "rust-mesh".into(),
        peers: (0..3).map(|i| format!("rust-mesh-{i}")).collect(),
        pod_routes: vec![],
    }
}

/// Admission d'un pod par jeton via `via`, puis application du bundle dans un nouveau dossier d'état.
fn k8s_join(via: &Path, pod: &str) -> (PathBuf, mesh_core::MemberCert) {
    let d = tmp();
    let req = mesh_node::create_join_request(&d, pod, 51820).unwrap();
    let (cert, bundle, _) = mesh_node::k8s::admit_pod(via, &policy(), &FakeReview, &format!("pod:{pod}"), &req).unwrap();
    mesh_node::join(&d, &mesh_core::encode_token(mesh_core::ADMISSION_PREFIX, &bundle).unwrap()).unwrap();
    (d, cert)
}

struct Replica {
    dir: PathBuf,
    port: u16,
    node_id: NodeId,
    raft: Option<Arc<RaftAuthority>>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_k8s_trois_votants_sans_etape_humaine_puis_pod_relance() {
    let a = tmp();
    mesh_node::init_mesh(&a, &InitOptions { mesh_name: "m".into(), cidr: "10.73.0.0/16".parse().unwrap(), node_name: "rust-mesh-0".into(), listen_port: 51820, routes: vec![] }).unwrap();
    let (b, cb) = k8s_join(&a, "rust-mesh-1");
    let (c, cc) = k8s_join(&a, "rust-mesh-2");
    assert!(cb.roles.iter().any(|r| r == "authority") && cc.roles.iter().any(|r| r == "authority"));
    let mut reps = Vec::new();
    for d in [a, b, c] {
        reps.push(Replica { node_id: mesh_node::load(&d).unwrap().config.node_id, dir: d, port: free_port(), raft: None });
    }
    let peers = Arc::new(Mutex::new(Vec::new()));
    for (i, r) in reps.iter_mut().enumerate() {
        r.raft = Some(RaftAuthority::start(settings(&r.dir, r.port, i == 0, peers.clone())).await.unwrap());
    }
    *peers.lock().unwrap() = reps.iter().map(|r| PeerAddr { node_id: r.node_id, addr: format!("127.0.0.1:{}", r.port) }).collect();
    let rafts: Vec<_> = reps.iter().map(|r| r.raft.clone().unwrap()).collect();
    wait("3 votants admis par jeton", 30, || rafts.iter().all(|r| r.voters().len() == 3)).await;

    // Le fondateur (pod 0) redémarre sans état : il revient par jeton, sous le même nom, avec la même IP.
    let ip0 = mesh_node::list_nodes(&reps[1].dir).unwrap().into_iter().find(|n| n.name == "rust-mesh-0").unwrap().mesh_ip;
    let old_id = reps[0].node_id;
    reps[0].raft.take().unwrap().shutdown().await;
    wait("leader parmi les deux survivants", 30, || rafts[1].is_leader() || rafts[2].is_leader()).await;
    let (d0, c0) = k8s_join(&reps[1].dir, "rust-mesh-0");
    assert_eq!(c0.mesh_ip, ip0, "IP stable du pod");
    assert_ne!(c0.node_id, old_id);
    let port0 = free_port();
    let new = RaftAuthority::start(settings(&d0, port0, false, peers.clone())).await.unwrap();
    *peers.lock().unwrap() = vec![
        PeerAddr { node_id: reps[1].node_id, addr: format!("127.0.0.1:{}", reps[1].port) },
        PeerAddr { node_id: reps[2].node_id, addr: format!("127.0.0.1:{}", reps[2].port) },
        PeerAddr { node_id: c0.node_id, addr: format!("127.0.0.1:{port0}") },
    ];
    // L'ancien votant (identité remplacée, donc révoquée) quitte le quorum, le nouveau le rejoint : trois votants.
    let (new_id, old_raft) = (raft_id(&c0.node_id), raft_id(&old_id));
    wait("nouveau votant, ancien retiré", 60, || {
        let v = rafts[1].voters();
        v.len() == 3 && v.contains(&new_id) && !v.contains(&old_raft)
    })
    .await;
    wait("clé d'autorité reçue par le pod relancé", 30, || mesh_node::is_authority(&d0)).await;
    new.shutdown().await;
    for r in reps.iter_mut() {
        if let Some(x) = r.raft.take() {
            x.shutdown().await;
        }
    }
}
