//! Tests de la confiance croisée entre meshes fédérés (Contrats v33) : deux (ou trois) moteurs de meshes différents, accord signé
//! par les deux autorités, diffusé par le contexte signé de chaque mesh. Aucune TUN ni socket : les paquets passent à la main.

use super::*;
use mesh_core::federation::{Exports, FederationAgreement, FederationState, MeshRef, SignedAgreement, SignedAgreementRevocation};
use mesh_core::{Key32, MeshId};
use mesh_crypto::WgKeys;
use mesh_crypto::federation::{sign_agreement, sign_agreement_revocation};

#[derive(Default)]
struct TestIo {
    udp: Vec<(SocketAddr, Vec<u8>)>,
    tun: Vec<Vec<u8>>,
    /// Relais entre meshes simulé (Contrats v35 E) : trames envoyées au relais d'un voisin, remises par le relais de ce nœud,
    /// trames injectées par le relais (client accroché), clients accrochés au relais de ce nœud, relais voisins connectés.
    fwss: Vec<(MeshId, NodeId, Vec<u8>)>,
    hub_out: Vec<(NodeId, NodeId, Vec<u8>)>,
    injected: Vec<(NodeId, Vec<u8>)>,
    attached: Vec<NodeId>,
    fwss_up: Vec<MeshId>,
}
impl PacketIo for TestIo {
    fn relay_inject(&mut self, src: NodeId, payload: &[u8]) {
        self.injected.push((src, payload.to_vec()));
    }
    fn relay_hub_deliver(&mut self, dest: NodeId, src: NodeId, payload: &[u8]) -> bool {
        let ok = self.attached.contains(&dest);
        if ok {
            self.hub_out.push((dest, src, payload.to_vec()));
        }
        ok
    }
    fn relay_wss_foreign(&mut self, mesh: MeshId, dest: NodeId, payload: &[u8]) -> bool {
        let ok = self.fwss_up.contains(&mesh);
        if ok {
            self.fwss.push((mesh, dest, payload.to_vec()));
        }
        ok
    }
    fn udp(&mut self, dst: SocketAddr, data: &[u8]) {
        self.udp.push((dst, data.to_vec()));
    }
    fn tun(&mut self, data: &[u8]) {
        self.tun.push(data.to_vec());
    }
}

#[derive(Default)]
struct Sink {
    routes: std::sync::Mutex<Vec<Ipv4Net>>,
    routes6: std::sync::Mutex<Vec<Ipv6Net>>,
    exits: std::sync::Mutex<Vec<ExitRouting>>,
}
impl RouteSink for Sink {
    fn set_routes(&self, r: &[Ipv4Net]) {
        *self.routes.lock().unwrap() = r.to_vec();
    }
    fn set_routes6(&self, r: &[Ipv6Net]) {
        *self.routes6.lock().unwrap() = r.to_vec();
    }
    fn set_exit(&self, r: &ExitRouting) {
        self.exits.lock().unwrap().push(r.clone());
    }
}

struct Node {
    st: State,
    io: TestIo,
    addr: SocketAddr,
    id: NodeId,
    sink: Arc<Sink>,
}

/// Un mesh de test : identifiant, nom, deuxième octet de sa plage (`10.<octet>.0.0/16`), autorité.
struct Mesh {
    byte: u8,
    name: &'static str,
    octet: u8,
    auth: DeviceIdentity,
    params: MeshParams,
    /// URL du relais de ce mesh dans l'accord (Contrats v35 E) ; vide : pas de relais.
    relay_url: String,
}

impl Mesh {
    fn new(byte: u8, name: &'static str, octet: u8) -> Self {
        let auth = DeviceIdentity::from_seed([byte; 32]);
        let params = MeshParams {
            version: 1,
            mesh_id: MeshId([byte; 16]),
            name: name.into(),
            epoch: 1,
            address_space: format!("10.{octet}.0.0/16").parse().unwrap(),
            authority_key: auth.public(),
            created_at: 0,
        };
        Self { byte, name, octet, auth, params, relay_url: String::new() }
    }
    fn relay(mut self, url: &str) -> Self {
        self.relay_url = url.into();
        self
    }
    fn mref(&self) -> MeshRef {
        MeshRef {
            mesh_id: self.params.mesh_id,
            name: self.name.into(),
            authority_key: self.auth.public(),
            ipv4_range: self.params.address_space,
            ula_prefix: mesh_core::ipv6::mesh_prefix(&self.params.mesh_id),
            seeds: vec![],
            relay_url: self.relay_url.clone(),
        }
    }
    fn node(&self, n: u8, name: &str, roles: &[&str]) -> Builder<'_> {
        Builder { m: self, n, name: name.into(), roles: roles.iter().map(|s| s.to_string()).collect(), ip: None, routes: vec![], exit: false, ssh: None, owner: None, signer: None }
    }
    fn crl(&self, version: u64, ids: &[NodeId]) -> SignedRevocationList {
        let list = RevocationList {
            mesh_id: self.params.mesh_id,
            version,
            entries: ids.iter().map(|n| mesh_core::RevokedEntry { node_id: *n, reason: "test".into(), revoked_at: 1 }).collect(),
            issued_at: 1,
        };
        mesh_crypto::sign_revocations(&self.auth, &list).unwrap()
    }
}

struct Builder<'a> {
    m: &'a Mesh,
    n: u8,
    name: String,
    roles: Vec<String>,
    ip: Option<Ipv4Addr>,
    routes: Vec<Ipv4Net>,
    exit: bool,
    ssh: Option<Vec<String>>,
    owner: Option<&'a str>,
    signer: Option<&'a DeviceIdentity>,
}

impl<'a> Builder<'a> {
    fn ip(mut self, ip: &str) -> Self {
        self.ip = Some(ip.parse().unwrap());
        self
    }
    fn routes(mut self, r: &[&str]) -> Self {
        self.routes = r.iter().map(|s| s.parse().unwrap()).collect();
        self
    }
    fn exit(mut self) -> Self {
        self.exit = true;
        self
    }
    fn ssh(mut self, allow: &[&str]) -> Self {
        self.ssh = Some(allow.iter().map(|s| s.to_string()).collect());
        self
    }
    fn owner(mut self, o: &'a str) -> Self {
        self.owner = Some(o);
        self
    }
    fn signed_by(mut self, s: &'a DeviceIdentity) -> Self {
        self.signer = Some(s);
        self
    }
    fn build(self) -> Node {
        let m = self.m;
        let id = DeviceIdentity::generate().unwrap();
        let wg = WgKeys::generate().unwrap();
        let node_id = NodeId([self.n | (m.byte << 4); 16]);
        let cert = MemberCert {
            version: 1,
            mesh_id: m.params.mesh_id,
            node_id,
            name: self.name.clone(),
            identity_key: id.public(),
            wg_key: wg.public(),
            mesh_ip: self.ip.unwrap_or(Ipv4Addr::new(10, m.octet, 0, self.n)),
            routes: self.routes.clone(),
            roles: self.roles.clone(),
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: self.owner.map(String::from),
            owner_sub: None,
        };
        let signed = mesh_crypto::sign_cert(self.signer.unwrap_or(&m.auth), &cert).unwrap();
        let port = 1000 + u16::from(m.byte) * 100;
        let addr: SocketAddr = format!("192.0.{}.{}:{}", m.byte, self.n, port).parse().unwrap();
        let sink = Arc::new(Sink::default());
        let cfg = EngineConfig {
            mesh: m.params.clone(),
            node_id,
            identity: Arc::new(id),
            wg,
            cert: signed,
            seeds: vec![],
            persistent_keepalive: 25,
            status_file: None,
            admission: None,
            revocations: None,
            persist: None,
            commands: None,
            relay_url: None,
            announce_relay_url: None,
            authority_cert: None,
            internal_cidrs: vec![],
            relay_out: None,
            exit_offer: self.exit.then(|| mesh_proto::ExitOffer { v4: true, v6: false, dns: Some("1.1.1.1".parse().unwrap()) }),
            exit: Default::default(),
            exit_route_assumed: false,
            dns: Default::default(),
            ipv6: true,
            capabilities: Vec::new(),
            ssh: self.ssh.map(|allow| crate::services::SshConfig { port: 22, host_key: None, allow }),
            screen: None,
            egress_filter: None,
            authority_signer: None,
        };
        let st = State::new(cfg, sink.clone(), port, vec![addr]).unwrap();
        Node { st, io: TestIo::default(), addr, id: node_id, sink }
    }
}

fn now() -> u64 {
    mesh_core::now_secs()
}

/// Accord entre `a` (offrant) et `b`, signé par les deux autorités.
fn agree(a: &Mesh, b: &Mesh, ea: Exports, eb: Exports, not_before: u64, not_after: u64) -> SignedAgreement {
    let ag = FederationAgreement { serial: 1, a: a.mref(), b: b.mref(), exports_a: ea, exports_b: eb, not_before, not_after, signed_by_a: None, signed_by_b: None };
    SignedAgreement::from_parts(ag.clone(), Some(sign_agreement(&a.auth, &ag).unwrap()), Some(sign_agreement(&b.auth, &ag).unwrap())).unwrap()
}

fn roles(r: &[&str]) -> Exports {
    Exports { roles: r.iter().map(|s| s.to_string()).collect(), ..Default::default() }
}

fn valid(a: &Mesh, b: &Mesh, ea: Exports, eb: Exports) -> SignedAgreement {
    agree(a, b, ea, eb, now() - 100, now() + 3600)
}

/// Contexte signé du mesh `m` (version `version`, liste de révocation `crl`) avec les accords donnés, adopté par le nœud.
fn deliver(n: &mut Node, m: &Mesh, version: u64, fed: FederationState, crl: SignedRevocationList) {
    let ctx = mesh_core::MeshContext {
        mesh: m.params.clone(),
        version,
        issued_at: 1,
        members: vec![],
        crl_version: crl.decode_unverified().unwrap().version,
        crl: Some(crl),
        voters: vec![],
        entry_points: Default::default(),
        dns: Default::default(),
        federation: fed,
        policy: None,
    };
    let signed = mesh_crypto::sign_context(&m.auth, &ctx).unwrap();
    n.st.adopt_context(signed, None, false, &mut n.io);
}

fn fed(ag: &SignedAgreement) -> FederationState {
    FederationState { agreements: vec![ag.clone()], revocations: vec![], ..Default::default() }
}

fn pump(a: &mut Node, b: &mut Node) {
    let mut out = vec![0u8; 65536];
    for _ in 0..50 {
        let to_b: Vec<_> = std::mem::take(&mut a.io.udp);
        let to_a: Vec<_> = std::mem::take(&mut b.io.udp);
        if to_b.is_empty() && to_a.is_empty() {
            return;
        }
        for (dst, d) in to_b {
            if dst == b.addr {
                b.st.on_udp(a.addr, &d, &mut out, &mut b.io);
            }
        }
        for (dst, d) in to_a {
            if dst == a.addr {
                a.st.on_udp(b.addr, &d, &mut out, &mut a.io);
            }
        }
    }
}

/// Chaque côté connaît le point d'entrée de l'autre (comme avec `MeshRef.seeds`), puis quelques tours de Hello.
fn link(a: &mut Node, b: &mut Node) {
    let (am, bm) = (a.st.mesh.mesh_id, b.st.mesh.mesh_id);
    a.st.set_fed_seed_addrs(vec![(bm, b.addr)]);
    b.st.set_fed_seed_addrs(vec![(am, a.addr)]);
    for _ in 0..4 {
        a.st.on_hello_tick(&mut a.io);
        b.st.on_hello_tick(&mut b.io);
        pump(a, b);
    }
}

fn foreign_count(n: &Node) -> usize {
    n.st.peers.values().filter(|p| p.foreign.is_some()).count()
}

fn ipv4(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p
}

fn tcp4(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut p = ipv4(src, dst);
    p[9] = 6;
    p[22..24].copy_from_slice(&port.to_be_bytes());
    p
}

/// Envoie `pkt` de `a` vers `b` ; vrai s'il arrive dans la TUN de `b`.
fn send(a: &mut Node, b: &mut Node, pkt: &[u8]) -> bool {
    let before = b.io.tun.len();
    let mut out = vec![0u8; 65536];
    a.st.on_tun(pkt, &mut out, &mut a.io);
    pump(a, b);
    b.io.tun.len() > before
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

/// Mesh A (n2 « web » exporté vers B) et mesh B (n2 « srv » exporté vers A), accord actif, listes de révocation en place.
struct World {
    ma: Mesh,
    mb: Mesh,
    a: Node,
    b: Node,
    ag: SignedAgreement,
}

fn world_with(ea: Exports, eb: Exports, a: impl FnOnce(&Mesh) -> Node, b: impl FnOnce(&Mesh) -> Node) -> World {
    world_meshes(Mesh::new(1, "A", 70), Mesh::new(2, "B", 71), ea, eb, a, b)
}

fn world_meshes(ma: Mesh, mb: Mesh, ea: Exports, eb: Exports, a: impl FnOnce(&Mesh) -> Node, b: impl FnOnce(&Mesh) -> Node) -> World {
    let ag = valid(&ma, &mb, ea, eb);
    let (mut na, mut nb) = (a(&ma), b(&mb));
    deliver(&mut na, &ma, 1, fed(&ag), ma.crl(1, &[]));
    deliver(&mut nb, &mb, 1, fed(&ag), mb.crl(1, &[]));
    World { ma, mb, a: na, b: nb, ag }
}

fn world() -> World {
    world_with(roles(&["web"]), roles(&["srv"]), |m| m.node(2, "n2a", &["web"]).build(), |m| m.node(2, "n2b", &["srv"]).build())
}

#[test]
fn pair_etranger_accepte_sous_accord_puis_paquets_de_bout_en_bout() {
    let mut w = world();
    assert_eq!(foreign_count(&w.a), 0);
    link(&mut w.a, &mut w.b);
    assert_eq!((foreign_count(&w.a), foreign_count(&w.b)), (1, 1), "chaque côté accepte le pair de l'autre mesh");
    // statut : le mesh d'origine est marqué
    let s = w.a.st.status();
    let p = &s.peers[0];
    assert_eq!((p.name.as_str(), p.mesh.as_deref(), p.state.as_str()), ("n2b@B", Some("B"), "connected"), "{p:?}");
    assert_eq!(p.mesh_uuid.as_deref(), Some(w.mb.params.mesh_id.uuid().as_str()));
    // la plage du voisin est routée par la TUN (IPv4 et sous-réseau ULA /64 IPv6)
    assert!(w.a.sink.routes.lock().unwrap().contains(&"10.71.0.0/16".parse().unwrap()));
    assert!(w.a.sink.routes6.lock().unwrap().contains(&mesh_core::ipv6::mesh_subnet(&w.mb.mref().ula_prefix)));
    // paquets dans les deux sens
    let (ia, ib) = (ip("10.70.0.2"), ip("10.71.0.2"));
    assert!(send(&mut w.a, &mut w.b, &ipv4(ia, ib)));
    assert!(send(&mut w.b, &mut w.a, &ipv4(ib, ia)));
    // IPv6 : adresses ULA de chaque mesh
    assert_eq!(w.a.st.peers[&w.b.id].foreign.as_ref().unwrap().ip6, Some(mesh_core::ipv6::mesh_ip6(&w.mb.params.mesh_id, ib)));
    // les Hello étrangers ne portent ni liens, ni relais, ni capacités
    let l = w.a.st.fed_link(&w.mb.params.mesh_id).cloned().unwrap();
    let h = w.a.st.build_hello_foreign(&l, false, None).unwrap();
    let v = mesh_proto::open_with(&h, &w.ma.params, mesh_core::now_millis(), |_| None).unwrap();
    assert!(v.hello.links.is_empty() && v.hello.relay_clients.is_empty() && v.hello.relay_url.is_none() && v.hello.capabilities.is_empty());
    assert_eq!((v.hello.ctx_version, v.hello.crl_version), (None, 0));
}

#[test]
fn refus_sans_accord() {
    let (ma, mb) = (Mesh::new(1, "A", 70), Mesh::new(2, "B", 71));
    let (mut a, mut b) = (ma.node(2, "n2a", &["web"]).build(), mb.node(2, "n2b", &["srv"]).build());
    deliver(&mut a, &ma, 1, FederationState::default(), ma.crl(1, &[]));
    deliver(&mut b, &mb, 1, FederationState::default(), mb.crl(1, &[]));
    link(&mut a, &mut b);
    assert_eq!((foreign_count(&a), foreign_count(&b)), (0, 0));
    assert!(a.st.fed_links.is_empty());
    // un nœud d'un mesh sans accord n'a aucune route vers le voisin
    assert!(!send(&mut a, &mut b, &ipv4(ip("10.70.0.2"), ip("10.71.0.2"))));
}

#[test]
fn refus_accord_expire_ou_pas_encore_valide() {
    for (nb, na) in [(now() - 7200, now() - 10), (now() + 3600, now() + 7200)] {
        let (ma, mb) = (Mesh::new(1, "A", 70), Mesh::new(2, "B", 71));
        let ag = agree(&ma, &mb, roles(&["web"]), roles(&["srv"]), nb, na);
        let (mut a, mut b) = (ma.node(2, "n2a", &["web"]).build(), mb.node(2, "n2b", &["srv"]).build());
        deliver(&mut a, &ma, 1, fed(&ag), ma.crl(1, &[]));
        deliver(&mut b, &mb, 1, fed(&ag), mb.crl(1, &[]));
        link(&mut a, &mut b);
        assert_eq!((foreign_count(&a), foreign_count(&b)), (0, 0), "accord hors période : aucun pair");
    }
}

#[test]
fn refus_accord_revoque_par_un_cote_ou_l_autre() {
    for by_a in [true, false] {
        let mut w = world();
        let who = if by_a { &w.ma.auth } else { &w.mb.auth };
        let rev: SignedAgreementRevocation = sign_agreement_revocation(who, &w.ag.agreement, now()).unwrap();
        let st = FederationState { agreements: vec![w.ag.clone()], revocations: vec![rev], ..Default::default() };
        // un seul côté a reçu la révocation : le moteur de ce côté refuse déjà (l'autre l'apprendra par son autorité)
        if by_a {
            deliver(&mut w.a, &w.ma, 2, st, w.ma.crl(1, &[]));
        } else {
            deliver(&mut w.b, &w.mb, 2, st, w.mb.crl(1, &[]));
        }
        link(&mut w.a, &mut w.b);
        let refusing = if by_a { &w.a } else { &w.b };
        assert_eq!(foreign_count(refusing), 0);
        assert!(refusing.st.fed_links.is_empty());
        let other = if by_a { &w.b } else { &w.a };
        assert_eq!(foreign_count(other), 0, "l'autre côté n'a jamais été admis par le refusant : pas de pair");
    }
}

#[test]
fn refus_noeud_non_exporte() {
    // B exporte « srv » seulement ; son nœud est « db »
    let mut w = world_with(roles(&["web"]), roles(&["srv"]), |m| m.node(2, "n2a", &["web"]).build(), |m| m.node(2, "n2b", &["db"]).build());
    link(&mut w.a, &mut w.b);
    assert_eq!(foreign_count(&w.a), 0, "A refuse un nœud que B n'exporte pas");
    // A n'exporte « web » que vers B : le nœud de B, lui, est refusé par A ; B accepte le nœud de A (exporté) mais ne reçoit rien en retour
    assert!(!send(&mut w.a, &mut w.b, &ipv4(ip("10.70.0.2"), ip("10.71.0.2"))));
}

#[test]
fn exports_par_nom_et_sans_casse() {
    let mut w = world_with(
        Exports { nodes: vec!["N2A".into()], ..Default::default() },
        Exports { nodes: vec!["n2B".into()], ..Default::default() },
        |m| m.node(2, "n2a", &[]).build(),
        |m| m.node(2, "n2b", &[]).build(),
    );
    link(&mut w.a, &mut w.b);
    assert_eq!((foreign_count(&w.a), foreign_count(&w.b)), (1, 1));
}

#[test]
fn refus_ip_hors_plage_du_voisin() {
    // le certificat est bien signé par l'autorité de B, mais son adresse sort de la plage de B (vers celle de A)
    let mut w = world_with(roles(&["web"]), roles(&["srv"]), |m| m.node(2, "n2a", &["web"]).build(), |m| m.node(2, "n2b", &["srv"]).ip("10.70.0.77").build());
    link(&mut w.a, &mut w.b);
    assert_eq!(foreign_count(&w.a), 0);
    let mut w = world_with(roles(&["web"]), roles(&["srv"]), |m| m.node(2, "n2a", &["web"]).build(), |m| m.node(2, "n2b", &["srv"]).ip("192.168.1.9").build());
    link(&mut w.a, &mut w.b);
    assert_eq!(foreign_count(&w.a), 0);
}

#[test]
fn refus_cle_d_autorite_differente() {
    // un nœud qui se dit du mesh B mais dont le certificat est signé par une autre clé que celle de l'accord
    let rogue = DeviceIdentity::from_seed([99; 32]);
    let mb = Mesh::new(2, "B", 71);
    let mut w = world_with(roles(&["web"]), roles(&["srv"]), |m| m.node(2, "n2a", &["web"]).build(), |_| mb.node(2, "n2b", &["srv"]).signed_by(&rogue).build());
    link(&mut w.a, &mut w.b);
    assert_eq!(foreign_count(&w.a), 0, "certificat étranger vérifié avec la clé de l'accord, pas celle du paquet");
    // et il n'est pas non plus pris pour un nœud du mesh local
    assert_eq!(w.a.st.peer_count(), 0);
}

#[test]
fn refus_sans_liste_de_revocation_du_voisin() {
    let mut w = world();
    // A n'a jamais reçu la liste de B : refus même avec un certificat valide, puis acceptation dès qu'elle arrive
    let l = w.a.st.fed_link(&w.mb.params.mesh_id).cloned().unwrap();
    let hello = w.b.st.build_hello_foreign(&w.b.st.fed_link(&w.ma.params.mesh_id).cloned().unwrap(), false, None).unwrap();
    let mut out = vec![0u8; 65536];
    w.a.st.on_udp(w.b.addr, &hello, &mut out, &mut w.a.io);
    assert_eq!(foreign_count(&w.a), 0, "liste de B inconnue : refus");
    assert!(crate::fedlink::admit(&l, None, &w.b.st.own).is_err());
    link(&mut w.a, &mut w.b);
    assert_eq!(foreign_count(&w.a), 1);
}

#[test]
fn noeud_revoque_par_son_mesh_est_refuse_puis_retire() {
    let mut w = world();
    link(&mut w.a, &mut w.b);
    assert_eq!(foreign_count(&w.a), 1);
    assert!(send(&mut w.a, &mut w.b, &ipv4(ip("10.70.0.2"), ip("10.71.0.2"))));
    // B révoque son nœud : sa nouvelle liste (version 2) arrive à A par un autre nœud de B (ici n3, hors du tunnel)
    let crl2 = w.mb.crl(2, &[w.b.id]);
    let n3 = w.mb.node(3, "n3b", &["srv"]).build();
    let pkt = mesh_proto::encode_revocations(&n3.st.identity, n3.id, mesh_core::now_millis(), &crl2).unwrap();
    let mut out = vec![0u8; 65536];
    w.a.st.on_udp(n3.addr, &pkt, &mut out, &mut w.a.io);
    assert_eq!(foreign_count(&w.a), 0, "pair révoqué par B retiré tout de suite");
    assert!(!w.a.sink.routes.lock().unwrap().contains(&"10.71.0.0/16".parse().unwrap()), "plus de route vers le mesh voisin");
    assert!(!send(&mut w.a, &mut w.b, &ipv4(ip("10.70.0.2"), ip("10.71.0.2"))), "plus de route");
    // et un nouveau Hello du révoqué est refusé
    let l = w.b.st.fed_link(&w.ma.params.mesh_id).cloned().unwrap();
    let h = w.b.st.build_hello_foreign(&l, false, None).unwrap();
    w.a.st.on_udp(w.b.addr, &h, &mut out, &mut w.a.io);
    assert_eq!(foreign_count(&w.a), 0);
    // une liste plus ancienne ou signée par un autre n'annule rien
    let old = w.mb.crl(1, &[]);
    let pkt = mesh_proto::encode_revocations(&n3.st.identity, n3.id, mesh_core::now_millis() + 1, &old).unwrap();
    w.a.st.on_udp(n3.addr, &pkt, &mut out, &mut w.a.io);
    w.a.st.on_udp(w.b.addr, &h, &mut out, &mut w.a.io);
    assert_eq!(foreign_count(&w.a), 0, "version 1 plus ancienne : ignorée, le nœud reste refusé");
    let forged = mesh_crypto::sign_revocations(&DeviceIdentity::from_seed([77; 32]), &RevocationList { mesh_id: w.mb.params.mesh_id, version: 9, entries: vec![], issued_at: 1 }).unwrap();
    let pkt = mesh_proto::encode_revocations(&n3.st.identity, n3.id, mesh_core::now_millis() + 2, &forged).unwrap();
    w.a.st.on_udp(n3.addr, &pkt, &mut out, &mut w.a.io);
    assert_eq!(w.a.st.fed_crls[&w.mb.params.mesh_id].0.version, 2, "liste forgée refusée");
}

#[test]
fn filtrage_des_destinations_non_exportees_et_anti_usurpation() {
    let mut w = world();
    link(&mut w.a, &mut w.b);
    let (ia, ib) = (ip("10.70.0.2"), ip("10.71.0.2"));
    assert!(send(&mut w.a, &mut w.b, &ipv4(ia, ib)));
    // un A malveillant route tout le /16 de B et l'Internet vers n2b : B abandonne tout sauf ce qu'il exporte (n2b elle-même)
    let bid = w.b.id;
    w.a.st.table = RouteTable::from_entries(vec![("0.0.0.0/0".parse().unwrap(), bid)]);
    for dst in ["10.71.0.9", "10.70.0.1", "8.8.8.8", "192.168.1.1"] {
        assert!(!send(&mut w.a, &mut w.b, &ipv4(ia, ip(dst))), "destination {dst} abandonnée par le pair accepté");
    }
    assert!(send(&mut w.a, &mut w.b, &ipv4(ia, ib)), "ce nœud, lui, reste joignable");
    // source usurpée (une autre adresse de A, ou une adresse de B) : rejetée par l'anti-usurpation
    for src in ["10.70.0.99", "10.71.0.2", "8.8.8.8"] {
        assert!(!send(&mut w.a, &mut w.b, &ipv4(ip(src), ib)), "source {src} usurpée");
    }
}

#[test]
fn services_proteges_jamais_meme_proprietaire_pour_un_etranger() {
    // même propriétaire « alice » des deux côtés : n'ouvre rien à un étranger ; seule l'entrée explicite `nom@mesh` le fait
    let mut w = world_with(
        roles(&["web"]),
        roles(&["srv"]),
        |m| m.node(2, "n2a", &["web"]).owner("alice").build(),
        |m| m.node(2, "n2b", &["srv"]).owner("alice").ssh(&["*", "n2a"]).build(),
    );
    link(&mut w.a, &mut w.b);
    let (ia, ib) = (ip("10.70.0.2"), ip("10.71.0.2"));
    assert!(send(&mut w.a, &mut w.b, &tcp4(ia, ib, 8080)), "autre port : non affecté");
    assert!(!send(&mut w.a, &mut w.b, &tcp4(ia, ib, 22)), "ni même propriétaire, ni `*`, ni nom nu");
    w.b.st.ssh = Some(crate::services::SshConfig { port: 22, host_key: None, allow: vec!["N2A@a".into()] });
    w.b.st.refresh_routes();
    assert!(send(&mut w.a, &mut w.b, &tcp4(ia, ib, 22)), "entrée explicite nom@mesh");
}

#[test]
fn routes_exportees_seulement() {
    // n2b annonce deux sous-réseaux ; l'accord n'en exporte qu'un
    let mut w = world_with(
        roles(&["web"]),
        Exports { roles: vec!["srv".into()], subnets: vec!["192.168.50.0/24".parse().unwrap()], ..Default::default() },
        |m| m.node(2, "n2a", &["web"]).build(),
        |m| m.node(2, "n2b", &["srv"]).routes(&["192.168.50.0/25", "192.168.100.0/24", "10.70.5.0/24"]).build(),
    );
    link(&mut w.a, &mut w.b);
    let p = &w.a.st.peers[&w.b.id];
    assert!(p.allowed.contains(&"192.168.50.0/25".parse().unwrap()));
    assert!(!p.allowed.contains(&"192.168.100.0/24".parse().unwrap()) && !p.allowed.contains(&"10.70.5.0/24".parse().unwrap()));
    let r = w.a.sink.routes.lock().unwrap().clone();
    assert!(r.contains(&"192.168.50.0/25".parse().unwrap()) && r.contains(&"10.71.0.0/16".parse().unwrap()));
    assert!(!r.contains(&"192.168.100.0/24".parse().unwrap()));
}

#[test]
fn sortie_partagee_listee_et_utilisable() {
    let mut w = world_with(
        roles(&["web"]),
        Exports { roles: vec!["srv".into()], exits: true, ..Default::default() },
        |m| m.node(2, "n2a", &["web"]).build(),
        |m| m.node(2, "gw", &["exit"]).exit().build(),
    );
    // l'exportateur sert la sortie : A l'importe, B exporte ses sorties vers A (exits côté B), A n'exporte rien d'autre
    link(&mut w.a, &mut w.b);
    assert_eq!(foreign_count(&w.a), 1, "la sortie exportée est un pair accepté (rôle exit)");
    let s = w.a.st.status();
    assert_eq!(s.exit_nodes.len(), 1);
    assert_eq!((s.exit_nodes[0].name.as_str(), s.exit_nodes[0].mesh.as_deref()), ("gw@B", Some("B")));
    assert!(s.exit_nodes[0].dns.is_some_and(|d| d.to_string() == "1.1.1.1"));
    // « toutes les sorties » ne comprend pas celle du voisin
    w.a.st.set_exit(ExitSelection { all: true, ..Default::default() });
    assert!(w.a.st.exit_active.is_empty());
    // choix explicite par nom@mesh
    w.a.st.set_exit(ExitSelection { names: vec!["gw@B".into()], ..Default::default() });
    assert_eq!(w.a.st.exit_active, vec![w.b.id]);
    // le trafic Internet de A passe par la sortie de B, qui l'accepte (sortie exportée) ; jamais le réseau interne de B
    assert!(send(&mut w.a, &mut w.b, &ipv4(ip("10.70.0.2"), ip("93.184.216.34"))), "Internet via la sortie du voisin");
    assert!(!send(&mut w.a, &mut w.b, &ipv4(ip("10.70.0.2"), ip("192.168.1.10"))), "le LAN de B n'est jamais servi");
    assert!(!send(&mut w.a, &mut w.b, &ipv4(ip("10.70.0.2"), ip("10.71.0.50"))), "ni un autre nœud de B");
}

#[test]
fn sortie_non_partagee_sans_export_exits() {
    // B exporte son nœud « gw » mais pas ses sorties : le pair est accepté, la sortie n'est pas listée
    let mut w = world_with(
        roles(&["web"]),
        roles(&["exit"]),
        |m| m.node(2, "n2a", &["web"]).build(),
        |m| m.node(2, "gw", &["exit"]).exit().build(),
    );
    link(&mut w.a, &mut w.b);
    assert_eq!(foreign_count(&w.a), 1);
    assert!(w.a.st.status().exit_nodes.is_empty(), "exits non exporté : aucune sortie partagée");
    w.a.st.set_exit(ExitSelection { names: vec!["gw@B".into()], ..Default::default() });
    assert!(w.a.st.exit_active.is_empty());
    // et B, qui n'exporte pas ses sorties, ne sert pas l'Internet
    let bid = w.b.id;
    w.a.st.table = RouteTable::from_entries(vec![("0.0.0.0/0".parse().unwrap(), bid)]);
    assert!(!send(&mut w.a, &mut w.b, &ipv4(ip("10.70.0.2"), ip("8.8.8.8"))));
}

#[test]
fn pair_du_mesh_local_inchange_et_pair_ancien() {
    // un accord est actif ; un pair ordinaire du mesh local (ici sans aucune notion de fédération) se connecte comme avant
    let mut w = world();
    let local = w.ma.node(3, "n3a", &["web"]).build();
    let mut local = local;
    let h = local.st.build_hello(false, None).unwrap();
    local.io.udp.push((w.a.addr, h));
    // adresses distinctes dans `pump` : n3a est le pair « a » du pompage
    pump(&mut local, &mut w.a);
    assert_eq!(w.a.st.peers.values().filter(|p| p.foreign.is_none()).count(), 1, "pair local accepté");
    assert_eq!(local.st.peer_count(), 1);
    assert!(send(&mut local, &mut w.a, &ipv4(ip("10.70.0.3"), ip("10.70.0.2"))));
    // ses Hello locaux n'ont pas été envoyés à B, ni ceux de B à A sans accord
    let local_hello = w.a.st.build_hello(false, None).unwrap();
    let mut out = vec![0u8; 65536];
    w.b.st.on_udp(w.a.addr, &local_hello, &mut out, &mut w.b.io);
    assert_eq!(foreign_count(&w.b), 0, "un Hello du mesh A (format ordinaire) n'ouvre pas la fédération : il est vérifié avec la clé de l'accord mais refusé faute de liste");
    // un nœud sans accord (ancien ou autre mesh) ignore un Hello étranger
    let m3 = Mesh::new(3, "C", 72);
    let mut old = m3.node(2, "n2c", &[]).build();
    let fh = w.b.st.build_hello_foreign(&w.b.st.fed_link(&w.ma.params.mesh_id).cloned().unwrap(), false, None).unwrap();
    old.st.on_udp(w.b.addr, &fh, &mut out, &mut old.io);
    assert_eq!(old.st.peer_count(), 0);
    assert!(old.io.udp.is_empty(), "aucune réponse à un mesh sans accord");
    // la liste du mesh local ne montre pas le voisin dans la topologie
    link(&mut w.a, &mut w.b);
    assert!(w.a.st.status().topology.iter().all(|e| e.a != w.b.id.to_string() && e.b != w.b.id.to_string()));
}

#[test]
fn revocation_de_l_accord_coupe_les_deux_moteurs() {
    let mut w = world();
    link(&mut w.a, &mut w.b);
    let (ia, ib) = (ip("10.70.0.2"), ip("10.71.0.2"));
    assert!(send(&mut w.a, &mut w.b, &ipv4(ia, ib)));
    assert!(send(&mut w.b, &mut w.a, &ipv4(ib, ia)));
    // B révoque l'accord ; A l'apprend de son autorité
    let rev = sign_agreement_revocation(&w.mb.auth, &w.ag.agreement, now()).unwrap();
    let st = FederationState { agreements: vec![w.ag.clone()], revocations: vec![rev], ..Default::default() };
    deliver(&mut w.b, &w.mb, 2, st.clone(), w.mb.crl(1, &[]));
    assert_eq!(foreign_count(&w.b), 0, "B coupe aussitôt");
    assert!(!send(&mut w.b, &mut w.a, &ipv4(ib, ia)));
    deliver(&mut w.a, &w.ma, 2, st, w.ma.crl(1, &[]));
    assert_eq!(foreign_count(&w.a), 0);
    assert!(!send(&mut w.a, &mut w.b, &ipv4(ia, ib)), "plus aucun paquet de bout en bout");
    assert!(w.a.st.status().federations.iter().all(|f| f.state == "revoked"));
    // le pair ne revient pas avec de nouveaux Hello
    link(&mut w.a, &mut w.b);
    assert_eq!((foreign_count(&w.a), foreign_count(&w.b)), (0, 0));
}

#[test]
fn echeance_de_l_accord_retire_les_pairs() {
    let mut w = world();
    link(&mut w.a, &mut w.b);
    assert_eq!(foreign_count(&w.a), 1);
    // l'échéance est atteinte : le minuteur recalcule les accords actifs
    w.a.st.fed_recheck_at = Some(1);
    w.a.st.ctx_federation.agreements[0].agreement.not_after = now() - 1; // accord modifié : signature invalide, donc ignoré
    let mut out = vec![0u8; 65536];
    w.a.st.on_timer(&mut out, &mut w.a.io);
    assert_eq!(foreign_count(&w.a), 0);
    assert!(w.a.st.fed_links.is_empty());
}

#[test]
fn indications_du_voisin_limitees_aux_noeuds_exportes() {
    // B a deux pairs locaux : « srv » (exporté vers A) et « db » (non) ; seul le premier est cité à A
    let mut w = world();
    let mut srv = w.mb.node(3, "n3b", &["srv"]).build();
    let mut db = w.mb.node(4, "n4b", &["db"]).build();
    for p in [&mut srv, &mut db] {
        let h = p.st.build_hello(false, None).unwrap();
        p.io.udp.push((w.b.addr, h));
        pump(p, &mut w.b);
    }
    assert_eq!(w.b.st.peers.values().filter(|p| p.foreign.is_none()).count(), 2);
    let l = w.b.st.fed_link(&w.ma.params.mesh_id).cloned().unwrap();
    let h = w.b.st.build_hello_foreign(&l, false, None).unwrap();
    let v = mesh_proto::open_with(&h, &w.mb.params, mesh_core::now_millis(), |_| None).unwrap();
    let ids: Vec<NodeId> = v.hello.hints.iter().map(|h| h.node_id).collect();
    assert_eq!(ids, vec![srv.id], "seul le nœud exporté est cité : {ids:?}");
    // A, qui reçoit ce Hello d'un nœud accepté, retient l'adresse indiquée comme cible de découverte (Hello étranger)
    link(&mut w.a, &mut w.b);
    let mut out = vec![0u8; 65536];
    w.a.st.on_udp(w.b.addr, &h, &mut out, &mut w.a.io);
    assert!(w.a.st.fed_punch.iter().any(|(a, _, _)| *a == srv.addr), "adresse du nœud exporté retenue");
    assert!(!w.a.st.fed_punch.iter().any(|(a, _, _)| *a == db.addr));
    assert!(w.a.st.punch.active(Instant::now()).is_empty() || !w.a.st.punch.active(Instant::now()).contains(&srv.addr), "jamais dans les cibles du mesh local");
}

#[test]
fn le_contexte_du_mesh_local_n_est_pas_envoye_a_un_voisin() {
    let mut w = world();
    link(&mut w.a, &mut w.b);
    // tous les datagrammes émis vers B pendant un tour de Hello sont des Hello étrangers réduits ou des listes de révocation
    w.a.io.udp.clear();
    w.a.st.on_hello_tick(&mut w.a.io);
    assert!(!w.a.io.udp.is_empty());
    for (dst, d) in &w.a.io.udp {
        assert_eq!(*dst, w.b.addr);
        let v = mesh_proto::open_with(d, &w.mb.params, mesh_core::now_millis(), |id| (*id == w.ma.params.mesh_id).then_some(w.ma.auth.public())).unwrap();
        assert!(v.hello.hints.is_empty() && v.hello.links.is_empty() && v.hello.ctx_version.is_none());
    }
    let _ = Key32([0; 32]);
}

#[test]
fn compteurs_par_accord_pour_un_pair_etranger() {
    let mut w = world();
    link(&mut w.a, &mut w.b);
    let (ia, ib) = (ip("10.70.0.2"), ip("10.71.0.2"));
    let t0 = w.a.st.status().federations[0].traffic.clone();
    assert_eq!((t0.peers_seen, t0.peers_direct, t0.peers_relay), (1, 1, 0), "{t0:?}");
    for _ in 0..3 {
        assert!(send(&mut w.a, &mut w.b, &ipv4(ia, ib)));
    }
    assert!(send(&mut w.b, &mut w.a, &ipv4(ib, ia)));
    let ta = w.a.st.status().federations[0].traffic.clone();
    let tb = w.b.st.status().federations[0].traffic.clone();
    assert_eq!(ta.tx_packets - t0.tx_packets, 3, "{ta:?}");
    assert_eq!(ta.rx_packets - t0.rx_packets, 1, "{ta:?}");
    assert!(ta.tx_bytes > t0.tx_bytes && ta.rx_bytes > t0.rx_bytes, "{ta:?}");
    assert_eq!(tb.peers.len(), 1);
    assert_eq!(tb.peers[0].name, "n2a@A");
    assert_eq!(tb.peers[0].path, "internet");
    // un paquet rejeté par le filtre (destination non exportée) n'est pas compté en réception
    let before = w.a.st.status().federations[0].traffic.rx_packets;
    assert!(!send(&mut w.b, &mut w.a, &ipv4(ib, ip("10.70.0.99"))));
    assert_eq!(w.a.st.status().federations[0].traffic.rx_packets, before);
    // le statut du pair reprend les mêmes compteurs
    let s = w.a.st.status();
    assert_eq!(s.peers[0].tx_packets, s.federations[0].traffic.peers[0].tx_packets);
    // sans accord, aucun compteur
    let (ma, mb) = (Mesh::new(1, "A", 70), Mesh::new(2, "B", 71));
    let mut a = ma.node(2, "n2a", &["web"]).build();
    deliver(&mut a, &ma, 1, FederationState::default(), ma.crl(1, &[]));
    let _ = mb;
    assert!(a.st.status().federations.is_empty());
}

// ---------------------------------------------------------------------- relais entre meshes (Contrats v35 E)

const RELAY_B: &str = "wss://relais.b.example/relay";

/// Adresse virtuelle (socket local du relais) d'un nœud distant, comme celle du moteur.
fn shim_of(id: NodeId) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 40000 + u16::from(id.0[0])))
}

/// Mesh B héberge le relais (sa vue sert de filtre) ; A s'y connecte en client. Aucun chemin direct : tout passe par `rpump`.
struct RelayWorld {
    w: World,
    view: Option<Arc<crate::fedlink::FedView>>,
    refused: usize,
}

fn relay_world() -> RelayWorld {
    let mut w = world_meshes(
        Mesh::new(1, "A", 70),
        Mesh::new(2, "B", 71).relay(RELAY_B),
        roles(&["web"]),
        roles(&["srv"]),
        |m| m.node(2, "n2a", &["web"]).build(),
        |m| m.node(2, "n2b", &["srv"]).build(),
    );
    let (ida, mb) = (w.a.id, w.mb.params.mesh_id);
    w.a.io.fwss_up = vec![mb];
    w.a.st.set_fed_relay_up([mb].into());
    w.b.io.attached = vec![ida]; // A est accroché au relais de B
    RelayWorld { w, view: None, refused: 0 }
}

impl RelayWorld {
    /// Fait circuler les paquets : sockets virtuels -> `route_out` ; A -> relais de B (filtre de la vue publiée par le moteur de B) ;
    /// relais de B -> A (filtre de l'émetteur). Aucune trame ne passe sans que la vue de B l'autorise.
    fn pump(&mut self) {
        let mut out = vec![0u8; 65536];
        let (a, b) = (&mut self.w.a, &mut self.w.b);
        let (ma, mb, ida, idb) = (a.st.mesh.mesh_id, b.st.mesh.mesh_id, a.id, b.id);
        for _ in 0..80 {
            if let Some(v) = b.st.fed_view() {
                self.view = Some(v);
            }
            let mut progress = false;
            for (x, owner) in [(&mut *a, idb), (&mut *b, ida)] {
                for (dst, d) in std::mem::take(&mut x.io.udp) {
                    if dst == shim_of(owner) {
                        x.st.route_out(owner, &d, &mut x.io);
                        progress = true;
                    }
                }
            }
            for (mesh, dest, payload) in std::mem::take(&mut a.io.fwss) {
                progress = true;
                assert_eq!(mesh, mb);
                let ok = self.view.as_ref().is_some_and(|v| dest == RELAY_ANY || v.may_reach(&ma, &dest));
                if !ok {
                    self.refused += 1;
                    continue;
                }
                b.st.forward_from_client(a.id, dest, &payload, &mut b.io);
                for (src, p) in std::mem::take(&mut b.io.injected) {
                    b.st.register_relay_shim(src, shim_of(src));
                    b.st.on_udp(shim_of(src), &p, &mut out, &mut b.io);
                }
            }
            for (_dest, src, data) in std::mem::take(&mut b.io.hub_out) {
                progress = true;
                if !self.view.as_ref().is_some_and(|v| v.may_send(&ma, &src)) {
                    self.refused += 1;
                    continue;
                }
                a.st.register_relay_shim(src, shim_of(src));
                a.st.on_udp(shim_of(src), &data, &mut out, &mut a.io);
            }
            if !progress {
                return;
            }
        }
    }

    /// Le direct a eu son délai sans résultat : A tente le relais de B. Quelques tours (liste de révocation puis Hello).
    fn connect(&mut self) {
        let mb = self.w.mb.params.mesh_id;
        self.w.a.st.fed_relay_wait.insert(mb, Instant::now() - Duration::from_secs(10));
        for _ in 0..4 {
            self.w.a.st.fed_relay_boot.clear();
            self.w.a.st.on_hello_tick(&mut self.w.a.io);
            self.pump();
        }
    }

    fn send(&mut self, from_a: bool, pkt: &[u8]) -> bool {
        let mut out = vec![0u8; 65536];
        let before = if from_a { self.w.b.io.tun.len() } else { self.w.a.io.tun.len() };
        if from_a {
            self.w.a.st.on_tun(pkt, &mut out, &mut self.w.a.io);
        } else {
            self.w.b.st.on_tun(pkt, &mut out, &mut self.w.b.io);
        }
        self.pump();
        (if from_a { self.w.b.io.tun.len() } else { self.w.a.io.tun.len() }) > before
    }
}

#[test]
fn relais_entre_meshes_paquets_de_bout_en_bout_puis_coupure_a_la_revocation() {
    let mut r = relay_world();
    let wants = r.w.a.st.fed_relay_wants();
    assert_eq!((wants.len(), wants[0].url.as_str()), (1, RELAY_B), "A veut le relais annoncé par B dans l'accord");
    assert!(r.w.b.st.fed_relay_wants().is_empty(), "B n'a pas de relais chez A");
    r.connect();
    assert_eq!((foreign_count(&r.w.a), foreign_count(&r.w.b)), (1, 1), "chaque côté accepte l'autre par le relais");
    let (ia, ib) = (ip("10.70.0.2"), ip("10.71.0.2"));
    assert!(r.send(true, &ipv4(ia, ib)), "A -> B par le relais");
    assert!(r.send(false, &ipv4(ib, ia)), "B -> A par le relais");
    assert_eq!(r.w.a.st.status().peers[0].path, "relay");
    // le filtre du pair étranger s'applique toujours : un autre nœud de B n'est pas joignable
    assert!(!r.send(true, &ipv4(ia, ip("10.71.0.77"))));
    assert_eq!(r.refused, 0, "rien n'a été refusé par le relais jusque-là");

    // B révoque l'accord : son moteur coupe, sa vue ne laisse plus rien passer ; A l'apprend de son autorité
    let rev = sign_agreement_revocation(&r.w.mb.auth, &r.w.ag.agreement, now()).unwrap();
    let st = FederationState { agreements: vec![r.w.ag.clone()], revocations: vec![rev], ..Default::default() };
    let (ma, mb) = (r.w.ma.params.mesh_id, r.w.mb.params.mesh_id);
    deliver(&mut r.w.b, &r.w.mb, 2, st.clone(), r.w.mb.crl(1, &[]));
    r.pump();
    let v = r.view.clone().unwrap();
    assert!(v.links.is_empty() && !v.may_reach(&ma, &r.w.b.id) && !v.may_send(&ma, &r.w.b.id), "la vue de B ne dessert plus A");
    assert!(!r.send(true, &ipv4(ia, ib)), "plus aucun paquet après la révocation");
    assert!(r.refused > 0, "le relais a refusé les trames");
    deliver(&mut r.w.a, &r.w.ma, 2, st, r.w.ma.crl(1, &[]));
    assert_eq!((foreign_count(&r.w.a), foreign_count(&r.w.b)), (0, 0));
    assert!(r.w.a.st.fed_relay_wants().is_empty(), "A ferme sa connexion au relais de B");
    // le pair ne revient pas par de nouveaux Hello d'amorçage
    r.connect();
    assert_eq!((foreign_count(&r.w.a), foreign_count(&r.w.b)), (0, 0));
    let _ = mb;
}

#[test]
fn relais_repli_seulement_apres_echec_du_direct() {
    let mut r = relay_world();
    // avant le délai : aucun Hello d'amorçage par le relais (le direct a sa chance)
    r.w.a.st.on_hello_tick(&mut r.w.a.io);
    assert!(r.w.a.io.fwss.is_empty(), "pas de relais avant le délai");
    // un pair du mesh voisin déjà connecté en direct : jamais de relais, même passé le délai
    let mut w = world_meshes(
        Mesh::new(1, "A", 70),
        Mesh::new(2, "B", 71).relay(RELAY_B),
        roles(&["web"]),
        roles(&["srv"]),
        |m| m.node(2, "n2a", &["web"]).build(),
        |m| m.node(2, "n2b", &["srv"]).build(),
    );
    let mb = w.mb.params.mesh_id;
    w.a.io.fwss_up = vec![mb];
    w.a.st.set_fed_relay_up([mb].into());
    link(&mut w.a, &mut w.b);
    assert_eq!(foreign_count(&w.a), 1);
    w.a.st.fed_relay_wait.insert(mb, Instant::now() - Duration::from_secs(60));
    w.a.io.fwss.clear();
    w.a.st.on_hello_tick(&mut w.a.io);
    assert!(w.a.io.fwss.is_empty(), "un chemin direct existe : le relais n'est pas utilisé");
    assert!(!w.a.st.fed_relay_wait.contains_key(&mb));
    assert_eq!(w.a.st.status().peers[0].path, "internet");
}

#[test]
fn accord_sans_relay_url_pas_de_relais() {
    let mut w = world();
    assert!(w.a.st.fed_relay_wants().is_empty() && w.b.st.fed_relay_wants().is_empty());
    assert!(w.b.st.fed_view().is_none(), "aucune vue publiée : ce nœud n'héberge pas de relais pour ce voisin");
    let (mb, ida) = (w.mb.params.mesh_id, w.a.id);
    w.a.st.set_fed_relay_up([mb].into());
    w.a.io.fwss_up = vec![mb];
    w.a.st.fed_relay_wait.insert(mb, Instant::now() - Duration::from_secs(60));
    w.a.st.on_hello_tick(&mut w.a.io);
    // un Hello étranger qui arrive par une adresse de relais est ignoré (comportement v33 inchangé)
    let l = w.a.st.fed_link(&mb).cloned().unwrap();
    let hello = w.b.st.build_hello_foreign(&w.b.st.fed_link(&w.ma.params.mesh_id).cloned().unwrap(), false, None).unwrap();
    let mut out = vec![0u8; 65536];
    w.a.st.register_relay_shim(w.b.id, shim_of(w.b.id));
    w.a.st.on_udp(shim_of(w.b.id), &hello, &mut out, &mut w.a.io);
    assert_eq!(foreign_count(&w.a), 0);
    assert!(l.own_relay_url.is_empty() && l.peer.relay_url.is_empty());
    let _ = ida;
}

#[test]
fn hello_par_le_relais_sous_une_autre_identite_refuse() {
    let mut r = relay_world();
    let mb = r.w.mb.params.mesh_id;
    // le relais impose `src` : un Hello de A rejoué sous l'identité d'un autre nœud est refusé
    r.w.a.st.fed_relay_wait.insert(mb, Instant::now() - Duration::from_secs(10));
    r.w.a.st.on_hello_tick(&mut r.w.a.io);
    let (_, _, hello) = r.w.a.io.fwss.pop().expect("Hello d'amorçage");
    let mut out = vec![0u8; 65536];
    let usurpe = NodeId([0x99; 16]);
    r.w.b.st.register_relay_shim(usurpe, shim_of(usurpe));
    r.w.b.st.on_udp(shim_of(usurpe), &hello, &mut out, &mut r.w.b.io);
    assert_eq!(foreign_count(&r.w.b), 0);
    assert!(r.w.b.io.hub_out.is_empty() && r.w.b.io.udp.is_empty(), "aucune réponse à une identité usurpée");
}
