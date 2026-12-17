//! Grappe de 3 répliques en processus (TCP sur 127.0.0.1, vrais certificats, vrai magasin chiffré).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use mesh_core::NodeId;
use mesh_node::{AdmitOptions, InitOptions};
use mesh_raft::{raft_id, PeerAddr, RaftAuthority, RaftSettings};

const KEY: [u8; 32] = [42; 32];

/// `MESH_STATE_KEY_FILE` est global au processus : une seule clé pour tous les tests (la clé fautive est passée en paramètre).
fn env_key() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let p = std::env::temp_dir().join(format!("mesh-raft-key-{}", std::process::id()));
        std::fs::write(&p, mesh_core::b64_encode(&KEY)).unwrap();
        // SAFETY: appelé une seule fois avant tout autre fil qui lit l'environnement dans ces tests.
        unsafe { std::env::set_var("MESH_STATE_KEY_FILE", &p) };
    });
}

fn tmp() -> PathBuf {
    let p = std::env::temp_dir().join(format!("mesh-raft-test-{}", NodeId::random().unwrap().short()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn enroll(a: &Path, b: &Path, name: &str, roles: &[&str]) -> mesh_core::MemberCert {
    let req = mesh_node::create_join_request(b, name, 51820).unwrap();
    let (cert, tok) = mesh_node::admit(a, &req, &AdmitOptions { roles: roles.iter().map(|s| s.to_string()).collect(), ..Default::default() }).unwrap();
    mesh_node::join(b, &tok).unwrap();
    cert
}

struct Replica {
    dir: PathBuf,
    port: u16,
    node_id: NodeId,
    raft: Option<Arc<RaftAuthority>>,
}

fn settings(dir: &Path, port: u16, key: Option<mesh_crypto::StateKey>, replicas: usize, bootstrap: bool, peers: Arc<Mutex<Vec<PeerAddr>>>) -> RaftSettings {
    settings_in(mesh_raft::Storage::Disk, dir, port, key, replicas, bootstrap, peers)
}

fn settings_in(storage: mesh_raft::Storage, dir: &Path, port: u16, key: Option<mesh_crypto::StateKey>, replicas: usize, bootstrap: bool, peers: Arc<Mutex<Vec<PeerAddr>>>) -> RaftSettings {
    let n = mesh_node::load(dir).unwrap();
    let (d2, m2) = (dir.to_path_buf(), n.mesh.clone());
    RaftSettings {
        storage,
        dir: dir.to_path_buf(),
        node_id: n.config.node_id,
        listen: format!("127.0.0.1:{port}").parse().unwrap(),
        advertise: format!("127.0.0.1:{port}"),
        identity: n.identity.clone(),
        cert: n.cert.clone(),
        mesh: n.mesh.clone(),
        key,
        replicas,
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

/// Fondateur (A) avec `pre` nœuds déjà enrôlés avant Raft, plus deux réplicas B et C enrôlés avec le rôle `authority`.
async fn cluster(pre: usize) -> (Vec<Replica>, Arc<Mutex<Vec<PeerAddr>>>) {
    cluster_in(pre, mesh_raft::Storage::Disk).await
}

async fn cluster_in(pre: usize, storage: mesh_raft::Storage) -> (Vec<Replica>, Arc<Mutex<Vec<PeerAddr>>>) {
    env_key();
    let a = tmp();
    mesh_node::init_mesh(&a, &InitOptions { mesh_name: "m".into(), cidr: "10.73.0.0/16".parse().unwrap(), node_name: "r0".into(), listen_port: 51820, routes: vec![] }).unwrap();
    for i in 0..pre {
        enroll(&a, &tmp(), &format!("pre{i}"), &[]);
    }
    let (b, c) = (tmp(), tmp());
    enroll(&a, &b, "r1", &["member", "authority"]);
    enroll(&a, &c, "r2", &["member", "authority"]);
    let mut reps = Vec::new();
    for d in [a, b, c] {
        reps.push(Replica { node_id: mesh_node::load(&d).unwrap().config.node_id, dir: d, port: free_port(), raft: None });
    }
    let peers = Arc::new(Mutex::new(Vec::new()));
    for (i, r) in reps.iter_mut().enumerate() {
        let key = (storage == mesh_raft::Storage::Disk).then(|| mesh_crypto::StateKey::from_bytes(KEY));
        let st = settings_in(storage.clone(), &r.dir, r.port, key, 3, i == 0, peers.clone());
        r.raft = Some(RaftAuthority::start(st).await.unwrap());
    }
    *peers.lock().unwrap() = reps.iter().map(|r| PeerAddr { node_id: r.node_id, addr: format!("127.0.0.1:{}", r.port) }).collect();
    let rafts: Vec<_> = reps.iter().map(|r| r.raft.clone().unwrap()).collect();
    wait("3 votants", 30, || rafts[0].voters().len() == 3 && rafts.iter().all(|r| r.voters().len() == 3)).await;
    wait("un leader", 15, || rafts.iter().any(|r| r.is_leader())).await;
    (reps, peers)
}

fn ipam_has(dir: &Path, name: &str) -> bool {
    mesh_node::list_nodes(dir).map(|v| v.iter().any(|n| n.name == name)).unwrap_or(false)
}

fn portal_enroll(dir: &Path, name: &str) -> Result<mesh_core::MemberCert, String> {
    let n = tmp();
    let req = mesh_node::create_join_request(&n, name, 51820).unwrap();
    let dir = dir.to_path_buf();
    mesh_node::admit_portal(&dir, &req, ("o".into(), "o".into()), false).map(|(c, _, _)| c).map_err(|e| e.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grappe_import_suiveur_transmet_et_bascule_du_leader() {
    let (mut reps, _peers) = cluster(2).await;
    let leader = reps.iter().position(|r| r.raft.as_ref().unwrap().is_leader()).unwrap();
    let follower = (0..3).find(|i| *i != leader).unwrap();

    // Import : les 2 nœuds enrôlés AVANT Raft sont dans l'état de chaque réplique, et les répliques B et C ont la clé d'autorité.
    for r in &reps {
        wait("import de l'état existant", 20, || ipam_has(&r.dir, "pre0") && ipam_has(&r.dir, "pre1")).await;
    }
    for r in &reps[1..] {
        let n = mesh_node::load(&r.dir).unwrap();
        assert!(mesh_node::load_authority_key(&r.dir, &n.mesh).is_ok(), "réplique sans clé d'autorité");
        assert!(r.dir.join("authority/authority.key.sealed").exists() && !r.dir.join("authority/authority.key").exists());
    }

    // Un suiveur transmet l'écriture au leader.
    let d = reps[follower].dir.clone();
    let cert = tokio::task::spawn_blocking(move || portal_enroll(&d, "via-suiveur")).await.unwrap().unwrap();
    assert_eq!(cert.name, "via-suiveur");
    for r in &reps {
        wait("réplication", 20, || ipam_has(&r.dir, "via-suiveur")).await;
    }

    // Bascule : le leader tombe, l'enrôlement continue sur les deux autres.
    reps[leader].raft.take().unwrap().shutdown().await;
    let alive: Vec<usize> = (0..3).filter(|i| *i != leader).collect();
    wait("nouveau leader", 30, || alive.iter().any(|i| reps[*i].raft.as_ref().unwrap().is_leader())).await;
    let d = reps[alive[0]].dir.clone();
    let cert = tokio::task::spawn_blocking(move || portal_enroll(&d, "apres-bascule")).await.unwrap().unwrap();
    assert_eq!(cert.name, "apres-bascule");
    for i in &alive {
        wait("réplication après bascule", 20, || ipam_has(&reps[*i].dir, "apres-bascule")).await;
    }
    for r in reps.iter_mut() {
        if let Some(x) = r.raft.take() {
            x.shutdown().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redemarrage_depuis_un_magasin_chiffre_et_instantane() {
    let (mut reps, peers) = cluster(0).await;
    let rafts: Vec<_> = reps.iter().map(|r| r.raft.clone().unwrap()).collect();
    // Plus d'écritures que le seuil d'instantané (6) : le journal est compacté.
    let leader_dir = reps[rafts.iter().position(|r| r.is_leader()).unwrap()].dir.clone();
    for i in 0..9 {
        let d = leader_dir.clone();
        tokio::task::spawn_blocking(move || portal_enroll(&d, &format!("n{i}"))).await.unwrap().unwrap();
    }
    let last = reps.iter().position(|r| !r.raft.as_ref().unwrap().is_leader()).unwrap();
    wait("réplication", 20, || ipam_has(&reps[last].dir, "n8")).await;
    // Le magasin est scellé : aucun nom de nœud en clair.
    let raw = std::fs::read(reps[last].dir.join("raft/raft.state")).unwrap();
    assert!(mesh_crypto::atrest::is_sealed(&raw), "magasin Raft non chiffré");
    assert!(!raw.windows(2).any(|w| w == b"n8") || !String::from_utf8_lossy(&raw).contains("\"n8\""));
    assert!(!String::from_utf8_lossy(&raw).contains("ipam"));

    // Redémarrage de cette réplique avec la bonne clé : l'état revient, elle rejoint la grappe sans réimport.
    reps[last].raft.take().unwrap().shutdown().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let st = settings(&reps[last].dir, reps[last].port, Some(mesh_crypto::StateKey::from_bytes(KEY)), 3, false, peers.clone());
    let again = RaftAuthority::start(st).await.unwrap();
    wait("réplique relancée à jour", 20, || again.voters().len() == 3 && again.last_applied_index().is_some()).await;
    assert!(ipam_has(&reps[last].dir, "n8"));
    let d = leader_dir.clone();
    tokio::task::spawn_blocking(move || portal_enroll(&d, "apres-redemarrage")).await.unwrap().unwrap();
    wait("rattrapage", 20, || ipam_has(&reps[last].dir, "apres-redemarrage")).await;

    // Mauvaise clé, absence de clé : démarrage refusé sur ce magasin chiffré.
    again.shutdown().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let bad = settings(&reps[last].dir, free_port(), Some(mesh_crypto::StateKey::from_bytes([1; 32])), 3, false, peers.clone());
    let e = RaftAuthority::start(bad).await.err().expect("mauvaise clé acceptée").to_string();
    assert!(e.contains("clé"), "{e}");
    let none = settings(&reps[last].dir, free_port(), None, 1, false, peers.clone());
    let e = RaftAuthority::start(none).await.err().expect("absence de clé acceptée").to_string();
    assert!(e.contains("clé"), "{e}");
    // Plusieurs répliques sans clé : refusé d'emblée.
    let multi = settings(&tmp_replica().await, free_port(), None, 3, true, peers.clone());
    let e = RaftAuthority::start(multi).await.err().expect("3 répliques sans clé acceptées").to_string();
    assert!(e.contains("MESH_STATE_KEY_FILE"), "{e}");
    for r in reps.iter_mut() {
        if let Some(x) = r.raft.take() {
            x.shutdown().await;
        }
    }
}

async fn tmp_replica() -> PathBuf {
    env_key();
    let a = tmp();
    mesh_node::init_mesh(&a, &InitOptions { mesh_name: "x".into(), cidr: "10.74.0.0/16".parse().unwrap(), node_name: "solo".into(), listen_port: 51820, routes: vec![] }).unwrap();
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn autorite_unique_importee_sans_cle_comme_avant() {
    // Un mesh à une seule réplique fonctionne sans clé d'état, magasin en clair, état existant importé.
    let a = tmp_replica().await;
    enroll(&a, &tmp(), "avant", &[]);
    let peers = Arc::new(Mutex::new(Vec::new()));
    let r = RaftAuthority::start(settings(&a, free_port(), None, 1, true, peers)).await.unwrap();
    wait("leader", 15, || r.is_leader()).await;
    let d = a.clone();
    tokio::task::spawn_blocking(move || portal_enroll(&d, "apres")).await.unwrap().unwrap();
    assert!(ipam_has(&a, "avant") && ipam_has(&a, "apres"));
    assert!(!mesh_crypto::atrest::is_sealed(&std::fs::read(a.join("raft/raft.state")).unwrap()));
    assert_eq!(raft_id(&r_node(&a)), r.id());
    r.shutdown().await;
}

fn r_node(dir: &Path) -> NodeId {
    mesh_node::load(dir).unwrap().config.node_id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn un_membre_sans_role_authority_est_refuse_par_le_transport() {
    let (mut reps, _p) = cluster(0).await;
    // Un membre ordinaire du même mesh (certificat valide, sans le rôle `authority`) ne peut ni lire ni écrire.
    let m = tmp();
    enroll(&reps[0].dir, &m, "intrus", &[]);
    let n = mesh_node::load(&m).unwrap();
    let auth = Arc::new(mesh_raft::net::Auth {
        identity: n.identity.clone(),
        cert: n.cert.clone(),
        authority_key: n.mesh.authority_key,
        mesh_id: n.mesh.mesh_id,
        is_revoked: Arc::new(|_| false),
    });
    let mut c = mesh_raft::net::Client::new(auth, format!("127.0.0.1:{}", reps[1].port));
    let r = c.call(&mesh_raft::net::Req::Forward(mesh_node::AuthCmd::Revoke { target: "r1".into(), reason: "x".into(), now: 1 })).await;
    assert!(r.is_err(), "un membre sans rôle authority a été accepté");
    assert!(!mesh_node::list_nodes(&reps[0].dir).unwrap().iter().any(|n| n.revoked));
    for r in reps.iter_mut() {
        if let Some(x) = r.raft.take() {
            x.shutdown().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn codes_du_portail_repliques_usage_unique_sur_toute_la_grappe() {
    env_key();
    // Les magasins de codes sont branchés AVANT le démarrage de Raft (comme le démon).
    let a = tmp_replica().await;
    let stores: Vec<Arc<mesh_web::codes::CodeStore>> = vec![Arc::new(mesh_web::codes::CodeStore::open_in(&a))];
    mesh_node::authority::set_ext_applier(&a, Some(Arc::new(mesh_web::codes::CodeApplier(stores[0].clone()))));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let r = RaftAuthority::start(settings(&a, free_port(), Some(mesh_crypto::StateKey::from_bytes(KEY)), 1, true, peers)).await.unwrap();
    wait("leader", 15, || r.is_leader()).await;
    let s = stores[0].clone();
    let (code, red1, red2) = tokio::task::spawn_blocking(move || {
        let c = s.create("alice@x", "alice", "link", 900, 1, "n", mesh_core::now_secs()).unwrap();
        let r1 = s.redeem(&c.code, mesh_core::now_secs());
        let r2 = s.redeem(&c.code, mesh_core::now_secs());
        (c, r1, r2)
    })
    .await
    .unwrap();
    assert!(red1.is_ok() && red2.is_err(), "un code à usage unique ne sert qu'une fois : {code:?}");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quorum_en_memoire_perte_du_leader_et_replique_relancee_vide() {
    let (mut reps, peers) = cluster_in(1, mesh_raft::Storage::Memory).await;
    // Rien du journal Raft n'est écrit sur disque.
    for r in &reps {
        assert!(!r.dir.join("raft/raft.state").exists(), "magasin Raft écrit en mémoire-seule");
    }
    let rafts: Vec<_> = reps.iter().map(|r| r.raft.clone().unwrap()).collect();
    // Le contexte signé, identique sur toutes les répliques, liste les 3 votants et les points d'entrée.
    for r in &reps {
        wait("contexte à 3 votants", 20, || mesh_node::load_context(&r.dir).is_some_and(|(c, _)| c.voters.len() == 3)).await;
    }
    let versions: Vec<u64> = reps.iter().map(|r| mesh_node::context_version(&r.dir)).collect();
    assert!(versions.windows(2).all(|w| w[0] == w[1]), "contextes divergents : {versions:?}");
    assert_eq!(mesh_node::load_context(&reps[1].dir).unwrap().0.entry_points.public_url.as_deref(), Some("https://m.example"));
    let leader = rafts.iter().position(|r| r.is_leader()).unwrap();
    // Le leader tombe : l'enrôlement continue sur les deux autres (quorum 2 sur 3).
    reps[leader].raft.take().unwrap().shutdown().await;
    let alive: Vec<usize> = (0..3).filter(|i| *i != leader).collect();
    wait("nouveau leader", 30, || alive.iter().any(|i| reps[*i].raft.as_ref().unwrap().is_leader())).await;
    let d = reps[alive[0]].dir.clone();
    tokio::task::spawn_blocking(move || portal_enroll(&d, "apres-perte")).await.unwrap().unwrap();
    for i in 0..9 {
        let d = reps[alive[0]].dir.clone();
        tokio::task::spawn_blocking(move || portal_enroll(&d, &format!("m{i}"))).await.unwrap().unwrap();
    }
    for i in &alive {
        wait("réplication", 20, || ipam_has(&reps[*i].dir, "m8")).await;
    }
    // La réplique arrêtée repart VIDE (état local effacé) et rattrape par instantané.
    let dir = reps[leader].dir.clone();
    for f in ["authority/ipam.toml", "authority/revocations.toml"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    let again = RaftAuthority::start(settings_in(mesh_raft::Storage::Memory, &dir, reps[leader].port, None, 3, false, peers.clone())).await.unwrap();
    wait("rattrapage de la réplique vide", 40, || ipam_has(&dir, "m8") && ipam_has(&dir, "apres-perte")).await;
    again.shutdown().await;
    for r in reps.iter_mut() {
        if let Some(x) = r.raft.take() {
            x.shutdown().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contexte_signe_suit_les_admissions_et_les_revocations() {
    let a = tmp_replica().await;
    assert_eq!(mesh_node::context_version(&a), 0);
    let b = tmp();
    enroll(&a, &b, "bob", &[]);
    let (c1, s1) = mesh_node::load_context(&a).expect("contexte après la première admission");
    assert!(c1.members.iter().any(|m| m.name == "bob"));
    enroll(&a, &tmp(), "carol", &[]);
    let (c2, s2) = mesh_node::load_context(&a).unwrap();
    assert!(c2.version > c1.version && c2.members.len() == c1.members.len() + 1);
    // Contenu inchangé : pas de nouvelle version.
    let (c2b, _) = mesh_node::load_context(&a).unwrap();
    assert_eq!(c2b.version, c2.version);
    // Révocation : le membre disparaît du contexte et la liste signée est embarquée.
    mesh_node::revoke(&a, "bob", "test").unwrap();
    let (c3, s3) = mesh_node::load_context(&a).unwrap();
    assert!(c3.version > c2.version && !c3.members.iter().any(|m| m.name == "bob"));
    assert_eq!(c3.crl_version, 1);
    assert!(c3.crl.is_some());
    // Un appareil (carol-like : le mesh de bob) adopte les contextes plus récents seulement, sans joindre l'autorité.
    let dev = tmp();
    enroll(&a, &dev, "dev", &[]);
    assert!(mesh_node::save_context(&dev, &s2).is_ok_and(|w| w), "contexte plus récent refusé");
    assert!(!mesh_node::save_context(&dev, &s1).unwrap(), "contexte plus ancien accepté");
    assert!(mesh_node::save_context(&dev, &s3).unwrap());
    assert_eq!(mesh_node::context_version(&dev), c3.version);
    // Les révocations du contexte sont appliquées localement.
    let mesh = mesh_node::load(&dev).unwrap().mesh;
    assert_eq!(mesh_node::load_revocations(&dev, &mesh).0.version, 1);
    // Contexte d'un autre mesh (même forme, autre autorité) : refusé.
    let other = tmp_replica().await;
    enroll(&other, &tmp(), "x", &[]);
    let (_, foreign) = mesh_node::load_context(&other).unwrap();
    assert!(mesh_node::save_context(&dev, &foreign).is_err(), "contexte d'un autre mesh accepté");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promotion_d_un_membre_en_votant_par_le_quorum() {
    // Un seul votant (le fondateur) ; un membre ordinaire rejoint SANS le rôle authority.
    let a = tmp_replica().await;
    let b = tmp();
    enroll(&a, &b, "membre", &[]);
    let peers = Arc::new(Mutex::new(Vec::new()));
    let ra = RaftAuthority::start(settings_in(mesh_raft::Storage::Memory, &a, free_port(), None, 1, true, peers.clone())).await.unwrap();
    wait("leader", 15, || ra.is_leader()).await;
    let port_b = free_port();
    let nb = mesh_node::load(&b).unwrap();
    *peers.lock().unwrap() = vec![PeerAddr { node_id: nb.config.node_id, addr: format!("127.0.0.1:{port_b}") }];
    // Tant qu'il n'est pas promu, il n'est pas votant (même annoncé par la découverte : son certificat n'a pas le rôle,
    // donc le transport Raft l'authentifie mal et il n'a pas d'état).
    assert_eq!(ra.voters().len(), 1);
    // Promotion décidée par le quorum : écriture répliquée `SetRole authority`, puis renouvellement du certificat du membre.
    let a2 = a.clone();
    let rec = tokio::task::spawn_blocking(move || mesh_node::set_role(&a2, "membre", "authority", true)).await.unwrap().unwrap();
    assert!(rec.roles.iter().any(|r| r == "authority"));
    let (a3, cert) = (a.clone(), nb.cert_body.clone());
    let renewed = tokio::task::spawn_blocking(move || mesh_node::renew_cert(&a3, &cert)).await.unwrap().unwrap();
    mesh_dataplane::Persist::save_cert(&mesh_node::NodeStore::new(b.clone()), &renewed).unwrap();
    // Le membre renouvelé démarre sa réplique ; le leader l'ajoute (apprenant puis votant) et lui envoie l'état.
    let rb = RaftAuthority::start(settings_in(mesh_raft::Storage::Memory, &b, port_b, None, 2, false, peers.clone())).await.unwrap();
    wait("deux votants", 40, || ra.voters().len() == 2 && rb.voters().len() == 2).await;
    wait("état reçu par la réplique promue", 30, || ipam_has(&b, "membre")).await;
    // Il peut ensuite recevoir des écritures transmises au leader.
    let d = b.clone();
    let cert = tokio::task::spawn_blocking(move || portal_enroll(&d, "via-promu")).await.unwrap().unwrap();
    assert_eq!(cert.name, "via-promu");
    wait("réplication", 20, || ipam_has(&a, "via-promu")).await;
    rb.shutdown().await;
    ra.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn un_votant_revoque_est_retire_du_quorum() {
    let (mut reps, _peers) = cluster_in(0, mesh_raft::Storage::Memory).await;
    let rafts: Vec<_> = reps.iter().map(|r| r.raft.clone().unwrap()).collect();
    let leader = rafts.iter().position(|r| r.is_leader()).unwrap();
    // Un votant suiveur autre que le fondateur (r0) est révoqué (identité remplacée ou appareil perdu).
    let victim = (1..3).find(|i| *i != leader).unwrap();
    let (d, name) = (reps[leader].dir.clone(), format!("r{victim}"));
    tokio::task::spawn_blocking(move || mesh_node::revoke(&d, &name, "perdu")).await.unwrap().unwrap();
    wait("votant révoqué retiré du quorum", 40, || rafts[leader].voters().len() == 2).await;
    for r in reps.iter_mut() {
        if let Some(x) = r.raft.take() {
            x.shutdown().await;
        }
    }
}

/// Une réplique est « prête » (même règle que `mesh ready`) : leader, ou votante ayant appliqué tout le journal du leader.
fn ready(r: &RaftAuthority) -> bool {
    let p = r.position();
    p.leader || (p.voter && p.leader_known && p.last_applied.is_some() && p.last_applied >= p.last_log)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mise_a_jour_progressive_une_replique_a_la_fois_garde_le_meme_mesh() {
    // Contrats v15 : avec OrderedReady + readinessProbe, une seule réplique est vide à la fois ; le quorum (2 sur 3) survit
    // donc à chaque redémarrage et le mesh (identifiant, clé, état, contexte) reste le même.
    let (mut reps, peers) = cluster_in(1, mesh_raft::Storage::Memory).await;
    let mesh_id = mesh_node::load(&reps[0].dir).unwrap().mesh.mesh_id;
    // Plus d'entrées que le seuil d'instantané (6) : journal purgé, les répliques relancées rattrapent par instantané.
    let leader = reps.iter().position(|r| r.raft.as_ref().unwrap().is_leader()).unwrap();
    let mut names = vec!["pre0".to_string()];
    for i in 0..9 {
        let (d, n) = (reps[leader].dir.clone(), format!("avant{i}"));
        let n2 = n.clone();
        tokio::task::spawn_blocking(move || portal_enroll(&d, &n2)).await.unwrap().unwrap();
        names.push(n);
    }
    wait("contexte à 3 votants", 30, || mesh_node::load_context(&reps[leader].dir).is_some_and(|(c, _)| c.voters.len() == 3)).await;
    let v0 = mesh_node::load_context(&reps[leader].dir).unwrap().0.version;

    // Ordre du StatefulSet en mise à jour : du dernier pod au premier (le fondateur, ici le leader probable, en dernier).
    for step in (0..3).rev() {
        reps[step].raft.take().unwrap().shutdown().await;
        // Le quorum tient avec les deux autres : un leader existe et les écritures continuent.
        let alive: Vec<usize> = (0..3).filter(|i| *i != step).collect();
        wait("leader parmi les deux répliques restantes", 30, || alive.iter().any(|i| reps[*i].raft.as_ref().unwrap().is_leader())).await;
        let d = reps[alive[0]].dir.clone();
        let n = format!("pendant{step}");
        let n2 = n.clone();
        tokio::task::spawn_blocking(move || portal_enroll(&d, &n2)).await.unwrap().unwrap();
        names.push(n);
        // La réplique repart VIDE (état local effacé) : elle n'est pas prête avant d'avoir rattrapé le leader.
        for f in ["authority/ipam.toml", "authority/revocations.toml"] {
            let _ = std::fs::remove_file(reps[step].dir.join(f));
        }
        let again = RaftAuthority::start(settings_in(mesh_raft::Storage::Memory, &reps[step].dir, reps[step].port, None, 3, false, peers.clone())).await.unwrap();
        assert!(!ready(&again), "réplique vide déclarée prête");
        reps[step].raft = Some(again.clone());
        // Le pod suivant ne redémarre qu'une fois celui-ci revenu dans le quorum et à jour (readiness).
        wait("réplique relancée prête (votante, à jour)", 60, || ready(&again) && again.voters().len() == 3 && names.iter().all(|n| ipam_has(&reps[step].dir, n))).await;
    }

    // Même mesh : identifiant et clé inchangés, tous les enrôlements présents sur chaque réplique, contexte avancé (jamais refondé).
    for r in &reps {
        assert_eq!(mesh_node::load(&r.dir).unwrap().mesh.mesh_id, mesh_id);
        wait("état complet", 30, || names.iter().all(|n| ipam_has(&r.dir, n))).await;
        wait("contexte à 3 votants", 30, || mesh_node::load_context(&r.dir).is_some_and(|(c, _)| c.voters.len() == 3 && c.mesh.mesh_id == mesh_id)).await;
        let (c, _) = mesh_node::load_context(&r.dir).unwrap();
        assert!(c.version >= v0, "contexte revenu en arrière : {} < {v0}", c.version);
    }
    for r in reps.iter_mut() {
        if let Some(x) = r.raft.take() {
            x.shutdown().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn egress_policy_repliquee_sur_toutes_les_repliques_raft() {
    let (mut reps, _p) = cluster(0).await;
    let mesh_id = mesh_node::load(&reps[0].dir).unwrap().mesh.mesh_id;
    let admin_id = mesh_node::load(&reps[0].dir).unwrap().config.node_id;

    let pol = mesh_core::EgressPolicy {
        mode: mesh_core::EgressMode::ForcedExit,
        egress_gateways: vec!["gw-siege".into()],
        kill_switch_locked: true,
        allow_lan: true,
        filter: mesh_core::EgressFilterPolicy::health_preset(),
        site_gateways: vec![mesh_core::SiteGatewayConfig {
            site_id: "lyon".into(),
            site_name: "Centre Lyon".into(),
            gateway_node: "gw-lyon".into(),
            advertised_routes: vec!["192.168.10.0/24".parse().unwrap()],
            advertised_routes_v6: vec![],
            allowed_peer_sites: vec!["paris".into()],
            allow_egress_via_parent: true,
            subnet_acls: Vec::new(),
        }],
    };

    // Soumission depuis une réplique (suiveur ou leader : Raft transfère au leader et réplique en AEAD PQ)
    let dir_submit = reps[1].dir.clone();
    let pol_send = pol.clone();
    tokio::task::spawn_blocking(move || {
        mesh_node::policy::set_egress_policy(&dir_submit, pol_send, mesh_id, Some(admin_id))
    })
    .await
    .unwrap()
    .unwrap();

    // Chaque réplique doit converger vers la même EgressPolicy dans NetworkPolicy ET dans MeshContext
    for r in &reps {
        wait("EgressPolicy répliquée sur la réplique", 20, || {
            mesh_node::policy::load_egress_policy(&r.dir).as_ref() == Some(&pol)
                && mesh_node::load_context(&r.dir)
                    .and_then(|(c, _)| c.policy)
                    .and_then(|p| p.egress)
                    .as_ref()
                    == Some(&pol)
        })
        .await;
    }

    for r in reps.iter_mut() {
        if let Some(x) = r.raft.take() {
            x.shutdown().await;
        }
    }
}

/// `v0.16.4` (Correctifs 2A + 2B) :
/// 1) Un redémarrage intra-processus d'une réplique Raft sur `Storage::SharedMemory` conserve son `term`/`vote`/`log`
///    et les codes du portail sans provoquer de rejet `vote T1 is rejected by local vote T7`.
/// 2) Un code court (`mesh invite --qr`) créé sur le leader est consommable immédiatement via le portail HTTP d'un
///    suiveur même lorsque le magasin local `CodeStore` du suiveur n'a pas encore reçu l'`AppendEntries` (`may_redeem == false`),
///    y compris avec propagation de `401 login_required` sans consommer d'usage si le code exige OIDC sur le leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_memory_restart_et_enrolement_qr_immediat_via_suiveur() {
    env_key();
    let a = tmp();
    mesh_node::init_mesh(
        &a,
        &InitOptions {
            mesh_name: "m".into(),
            cidr: "10.73.0.0/16".parse().unwrap(),
            node_name: "r0".into(),
            listen_port: 51820,
            routes: vec![],
        },
    )
    .unwrap();
    let (b, c) = (tmp(), tmp());
    enroll(&a, &b, "r1", &["member", "authority"]);
    enroll(&a, &c, "r2", &["member", "authority"]);

    let dirs = [a, b, c];
    let mems: Vec<Arc<mesh_raft::MemStore>> = dirs.iter().map(|d| Arc::new(mesh_raft::MemStore::memory(d))).collect();
    let stores: Vec<Arc<mesh_web::codes::CodeStore>> = dirs.iter().map(|d| Arc::new(mesh_web::codes::CodeStore::open_in(d))).collect();
    for i in 0..3 {
        mesh_node::authority::set_ext_applier(
            &dirs[i],
            Some(Arc::new(mesh_web::codes::CodeApplier(stores[i].clone()))),
        );
    }

    let mut reps: Vec<Replica> = dirs
        .into_iter()
        .map(|d| Replica {
            node_id: mesh_node::load(&d).unwrap().config.node_id,
            dir: d,
            port: free_port(),
            raft: None,
        })
        .collect();
    let peers = Arc::new(Mutex::new(Vec::new()));
    for (i, r) in reps.iter_mut().enumerate() {
        let st = settings_in(
            mesh_raft::Storage::SharedMemory(mems[i].clone()),
            &r.dir,
            r.port,
            None,
            3,
            i == 0,
            peers.clone(),
        );
        r.raft = Some(RaftAuthority::start(st).await.unwrap());
    }
    *peers.lock().unwrap() = reps
        .iter()
        .map(|r| PeerAddr {
            node_id: r.node_id,
            addr: format!("127.0.0.1:{}", r.port),
        })
        .collect();

    wait("3 votants", 30, || {
        reps.iter().all(|r| r.raft.as_ref().unwrap().voters().len() == 3)
    })
    .await;
    wait("un leader et clé d'autorité répliquée", 20, || {
        reps.iter().any(|r| r.raft.as_ref().unwrap().is_leader())
            && reps.iter().all(|r| mesh_node::is_authority(&r.dir))
    })
    .await;

    let leader = reps.iter().position(|r| r.raft.as_ref().unwrap().is_leader()).unwrap();
    let follower = (0..3).find(|i| *i != leader).unwrap();

    // 1) Création d'un premier code, puis redémarrage à chaud (`me.restart`) du suiveur sur son `SharedMemory`.
    let now_s = mesh_core::now_secs();
    let s_leader = stores[leader].clone();
    let c_pre = tokio::task::spawn_blocking(move || {
        s_leader.create("alice@x", "alice", "qr", 600, 1, "QR-avant-restart", now_s).unwrap()
    })
    .await
    .unwrap();
    wait("code initial répliqué sur le suiveur", 15, || {
        stores[follower].is_valid_code(&c_pre.code, now_s)
    })
    .await;

    let (term_before, _) = mems[follower].vote_term().expect("HardState vote présent");
    let log_before = mems[follower].log_len();
    assert!(term_before >= 1 && log_before >= 1);

    // Arrêt et redémarrage intra-processus de la réplique Raft suiveuse sur le MÊME `SharedMemory` :
    reps[follower].raft.take().unwrap().shutdown().await;
    assert_eq!(mems[follower].vote_term().unwrap().0, term_before, "term conservé dans SharedMemory");
    assert_eq!(mems[follower].log_len(), log_before, "journal conservé dans SharedMemory");
    let restarted = RaftAuthority::start(settings_in(
        mesh_raft::Storage::SharedMemory(mems[follower].clone()),
        &reps[follower].dir,
        reps[follower].port,
        None,
        3,
        false,
        peers.clone(),
    ))
    .await
    .unwrap();
    reps[follower].raft = Some(restarted);

    // Vérifie que la réplique redémarrée reçoit toujours les nouvelles écritures Raft sans split/rejet de vote !
    let s_leader = stores[leader].clone();
    let c_post = tokio::task::spawn_blocking(move || {
        s_leader.create("alice@x", "alice", "qr", 600, 1, "QR-apres-restart", now_s).unwrap()
    })
    .await
    .unwrap();
    wait("réplication intacte après redémarrage SharedMemory", 15, || {
        stores[follower].is_valid_code(&c_post.code, now_s)
    })
    .await;
    assert!(mems[follower].vote_term().unwrap().0 >= term_before);
    assert!(stores[follower].is_valid_code(&c_pre.code, now_s));

    // 2) Enrôlement HTTP immédiat via le portail du SUIVEUR alors que son `CodeStore` local est en retard (`may_redeem == false`).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let portal_addr = listener.local_addr().unwrap();
    let portal_state = mesh_web::PortalState::with_store(
        mesh_web::PortalConfig {
            addr: portal_addr.to_string(),
            state_dir: reps[follower].dir.clone(),
            public_url: Some("https://mesh.test".into()),
            admin_group: "admins".into(),
            ..Default::default()
        },
        Some(stores[follower].clone()),
    )
    .unwrap();
    let (stop_portal_tx, stop_portal_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(mesh_web::serve_portal(listener, portal_state, stop_portal_rx));

    // Configure OIDC sur le leader et le suiveur pour tester aussi la propagation de `LoginRequired` depuis le leader.
    let (dir_l, dir_f) = (reps[leader].dir.clone(), reps[follower].dir.clone());
    tokio::task::spawn_blocking(move || {
        let oidc_cfg = mesh_node::OidcConfig {
            issuer: "https://sso.test/realms/homelab".into(),
            client_id: "rust-mesh".into(),
            allowed_groups: vec![],
            allowed_emails: vec![],
        };
        mesh_node::set_oidc(&dir_l, &oidc_cfg).unwrap();
        mesh_node::set_oidc(&dir_f, &oidc_cfg).unwrap();
    })
    .await
    .unwrap();

    // Bloque l'application locale des codes sur le suiveur pour simuler un retard d'AppendEntries au moment du scan QR.
    mesh_node::authority::set_ext_applier(&reps[follower].dir, None);
    let _ = std::fs::remove_file(reps[follower].dir.join("authority/portal-codes.json"));
    stores[follower].reload();

    let s_leader = stores[leader].clone();
    let (c_qr, c_oidc) = tokio::task::spawn_blocking(move || {
        let qr = s_leader.create("cyrille@mortier.live", "cyrille", "qr", 600, 1, "QR-live", now_s).unwrap();
        let oidc = s_leader
            .create_ext("console", "console", "link", 600, 1, "OIDC-live", false, true, now_s)
            .unwrap();
        (qr, oidc)
    })
    .await
    .unwrap();

    // Le suiveur n'a PAS encore les codes en mémoire locale ni sur son disque local :
    assert!(!stores[follower].may_redeem(&c_qr.code, now_s), "retard simulé sur le suiveur");
    assert!(stores[follower].is_replicated(), "mode Raft multi-pods détecté");

    let post_enroll = |body: serde_json::Value| async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let payload = body.to_string();
        let mut s = tokio::net::TcpStream::connect(portal_addr).await.unwrap();
        let req = format!(
            "POST /api/enroll HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let txt = String::from_utf8_lossy(&raw).into_owned();
        let (head, rest) = txt.split_once("\r\n\r\n").unwrap();
        let code: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, rest.to_string())
    };

    // Une JoinRequest invalide est rejetée localement (403) sans consommer l'usage du code sur le leader !
    let (status_bad, _) = post_enroll(serde_json::json!({
        "code": c_qr.code,
        "join_request": "rmjoin1.AAAA"
    }))
    .await;
    assert_eq!(status_bad, 403);
    assert!(stores[leader].is_valid_code(&c_qr.code, now_s), "usage intact sur le leader");

    // Un code `require_login = true` non encore répliqué sur le suiveur renvoie bien 401 `login_required` sans consommer d'usage !
    let jr_oidc = mesh_node::create_join_request(&tmp(), "pc-oidc", 51820).unwrap();
    let (status_oidc, body_oidc) = post_enroll(serde_json::json!({
        "code": c_oidc.code,
        "join_request": jr_oidc
    }))
    .await;
    assert_eq!(status_oidc, 401, "{body_oidc}");
    let v_oidc: serde_json::Value = serde_json::from_str(&body_oidc).unwrap();
    assert_eq!(v_oidc["login_required"], true);
    assert!(stores[leader].is_valid_code(&c_oidc.code, now_s), "usage OIDC intact sur le leader");

    // Le vrai mobile scanne le QR et frappe le suiveur en retard : admission réussie du premier coup (200 OK) !
    let mobile_dir = tmp();
    let jr_mobile = mesh_node::create_join_request(&mobile_dir, "oneplus-qr", 51820).unwrap();
    let (status_ok, body_ok) = post_enroll(serde_json::json!({
        "code": c_qr.code,
        "join_request": jr_mobile
    }))
    .await;
    assert_eq!(status_ok, 200, "enrôlement via suiveur en retard doit réussir : {body_ok}");
    let tok = serde_json::from_str::<serde_json::Value>(&body_ok).unwrap()["bundle"]
        .as_str()
        .unwrap()
        .to_string();
    let cert = mesh_node::join(&mobile_dir, &tok).unwrap();
    assert_eq!(cert.name, "oneplus-qr");

    // Un second appareil qui tente de réutiliser ce code QR à usage unique est refusé (403) :
    let jr_other = mesh_node::create_join_request(&tmp(), "autre-mobile", 51820).unwrap();
    let (status_reuse, _) = post_enroll(serde_json::json!({
        "code": c_qr.code,
        "join_request": jr_other
    }))
    .await;
    assert_eq!(status_reuse, 403);

    let _ = stop_portal_tx.send(true);
    for r in reps.iter_mut() {
        if let Some(x) = r.raft.take() {
            x.shutdown().await;
        }
    }
}
