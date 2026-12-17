//! Pair, décisions d'upsert, anti-rejeu, indices (logique pure testable).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use boringtun::noise::Tunn;
use ipnet::Ipv4Net;
use mesh_core::{Key32, MemberCert, NodeId};
use mesh_proto::{LinkInfo, MAX_ENDPOINTS, MAX_HINTS, PeerHint};

/// Sans réception depuis ce délai, l'endpoint n'est plus « actif ».
pub const ENDPOINT_ACTIVE: Duration = Duration::from_secs(15);
/// Délai sans réception WG au-delà duquel le pair n'est plus « connecté ».
pub const CONNECTED_WINDOW: Duration = Duration::from_secs(40);
/// Âge de session (REKEY_AFTER_TIME de WireGuard) à partir duquel on renégocie proactivement.
pub const REKEY_AFTER: Duration = Duration::from_secs(120);
/// Délai supplémentaire laissé au pair de plus grand `node_id` (évite deux initiations simultanées).
pub const REKEY_STAGGER: Duration = Duration::from_secs(15);
/// Un lien est annoncé / affiché tant que le handshake a moins de cet âge.
pub const LINK_FRESH: Duration = Duration::from_secs(180);
/// Les liens annoncés par un pair expirent après ce délai sans Hello.
pub const LINKS_TTL: Duration = Duration::from_secs(300);
/// Un pair sans aucun signe de vie (Hello, paquet WireGuard, handshake, lien annoncé par un autre) depuis ce délai
/// est « hors ligne » : grisé dans les cartes, exclu du compte des pairs.
pub const PEER_OFFLINE_AFTER: Duration = Duration::from_secs(600);
/// Au-delà, le pair est oublié (il reviendra par son Hello ou les hints s'il existe encore).
pub const PEER_FORGET_AFTER: Duration = Duration::from_secs(3600);
/// Durée d'une cible de perçage : réarmée à chaque fenêtre de sondage (`nat::ProbeSchedule`), donc courte.
pub const PUNCH_DURATION: Duration = Duration::from_secs(12);
const MAX_CANDIDATES: usize = 8;
const MAX_PUNCH: usize = 64;

fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

fn stamp(i: Instant) -> u64 {
    i.saturating_duration_since(epoch()).as_nanos() as u64 + 1
}

fn unstamp(v: u64) -> Option<Instant> {
    (v != 0).then(|| epoch() + Duration::from_nanos(v - 1))
}

/// Partie d'un pair partagée avec les threads de données : le `Tunn` (verrou pris par lot),
/// l'endpoint courant et les horodatages de réception (atomiques, 0 = jamais).
pub struct Shared {
    tunn: Mutex<Tunn>,
    endpoint: Mutex<Option<SocketAddr>>,
    last_seen: AtomicU64,
    last_wg_rx: AtomicU64,
    /// Dernier handshake mené à terme (0 = jamais). Indépendant de l'état interne de boringtun,
    /// dont l'âge disparaît quand la session expire ou n'est pas encore « courante ».
    last_handshake: AtomicU64,
    /// Adresse virtuelle (socket local du relais) de ce pair, si le relais est disponible.
    relay_ep: Mutex<Option<SocketAddr>>,
    /// Dernière réception authentifiée par un chemin DIRECT (hors relais).
    last_direct_rx: AtomicU64,
    /// Paquets de données IP échangés avec ce pair depuis le démarrage (Contrats v34).
    rx_pkts: AtomicU64,
    tx_pkts: AtomicU64,
    /// Table bornée de suivi d'état des flux sortants vers ce pair (`Shield Ingress` stateful L4).
    outbound_flows: Arc<crate::ingress::OutboundFlowTable>,
}

/// Un chemin direct vivant (réception authentifiée depuis moins de ce délai) n'est pas supplanté par le relais.
pub const DIRECT_ALIVE: Duration = Duration::from_secs(5);

impl Shared {
    pub fn new(tunn: Tunn) -> Self {
        Self::with_flows(tunn, Arc::new(crate::ingress::OutboundFlowTable::new()))
    }

    pub fn with_flows(tunn: Tunn, outbound_flows: Arc<crate::ingress::OutboundFlowTable>) -> Self {
        Self {
            tunn: Mutex::new(tunn),
            endpoint: Mutex::new(None),
            last_seen: AtomicU64::new(0),
            last_wg_rx: AtomicU64::new(0),
            last_handshake: AtomicU64::new(0),
            relay_ep: Mutex::new(None),
            last_direct_rx: AtomicU64::new(0),
            rx_pkts: AtomicU64::new(0),
            tx_pkts: AtomicU64::new(0),
            outbound_flows,
        }
    }

    pub fn outbound_flows(&self) -> &crate::ingress::OutboundFlowTable {
        &self.outbound_flows
    }

    pub fn outbound_flows_arc(&self) -> Arc<crate::ingress::OutboundFlowTable> {
        self.outbound_flows.clone()
    }

    pub fn note_outbound_ip(&self, pkt: &[u8]) {
        self.outbound_flows.record_outbound(pkt);
    }
    pub fn count_rx_pkt(&self) {
        self.rx_pkts.fetch_add(1, Ordering::Relaxed);
    }
    pub fn count_tx_pkt(&self) {
        self.tx_pkts.fetch_add(1, Ordering::Relaxed);
    }
    pub fn packets(&self) -> (u64, u64) {
        (
            self.rx_pkts.load(Ordering::Relaxed),
            self.tx_pkts.load(Ordering::Relaxed),
        )
    }
    pub fn relay_ep(&self) -> Option<SocketAddr> {
        *self.relay_ep.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn set_relay_ep(&self, e: Option<SocketAddr>) {
        *self.relay_ep.lock().unwrap_or_else(|e| e.into_inner()) = e;
    }
    pub fn last_direct_rx(&self) -> Option<Instant> {
        unstamp(self.last_direct_rx.load(Ordering::Relaxed))
    }
    pub fn clear_direct_rx(&self) {
        self.last_direct_rx.store(0, Ordering::Relaxed);
    }
    pub fn direct_alive(&self, now: Instant) -> bool {
        self.last_direct_rx()
            .is_some_and(|t| now.saturating_duration_since(t) < DIRECT_ALIVE)
    }
    pub fn tunn(&self) -> MutexGuard<'_, Tunn> {
        self.tunn.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn endpoint(&self) -> Option<SocketAddr> {
        *self.endpoint.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn set_endpoint(&self, e: Option<SocketAddr>) {
        *self.endpoint.lock().unwrap_or_else(|e| e.into_inner()) = e;
    }
    pub fn last_seen(&self) -> Option<Instant> {
        unstamp(self.last_seen.load(Ordering::Relaxed))
    }
    pub fn last_wg_rx(&self) -> Option<Instant> {
        unstamp(self.last_wg_rx.load(Ordering::Relaxed))
    }
    pub fn last_handshake(&self) -> Option<Instant> {
        unstamp(self.last_handshake.load(Ordering::Relaxed))
    }
    pub fn touch_handshake(&self, now: Instant) {
        self.last_handshake.store(stamp(now), Ordering::Relaxed);
    }
    pub fn touch_seen(&self, now: Instant) {
        self.last_seen.store(stamp(now), Ordering::Relaxed);
    }
    /// Réception WG authentifiée depuis `src` : met à jour les horodatages et l'endpoint
    /// (itinérance). Renvoie true si l'endpoint a changé.
    pub fn rx_authed(&self, src: SocketAddr, now: Instant) -> bool {
        let s = stamp(now);
        self.last_wg_rx.store(s, Ordering::Relaxed);
        self.last_seen.store(s, Ordering::Relaxed);
        let relay = self.relay_ep();
        let via_relay = relay == Some(src);
        let direct_alive = self.direct_alive(now);
        if !via_relay {
            self.last_direct_rx.store(s, Ordering::Relaxed);
        }
        let mut ep = self.endpoint.lock().unwrap_or_else(|e| e.into_inner());
        if via_relay && direct_alive && ep.is_some() {
            return false; // le chemin direct vit : le relais ne le supplante pas
        }
        if *ep != Some(src) {
            *ep = Some(src);
            true
        } else {
            false
        }
    }
}

/// Âge du dernier handshake : celui de boringtun s'il a une session courante, sinon l'âge
/// de notre propre horodatage (`None` seulement si aucun handshake n'a jamais abouti).
pub fn handshake_age(
    tunn_age: Option<Duration>,
    own: Option<Instant>,
    now: Instant,
) -> Option<Duration> {
    tunn_age.or_else(|| own.map(|t| now.saturating_duration_since(t)))
}

/// Faut-il renégocier maintenant ? boringtun ne le fait qu'à l'émission d'un paquet de données :
/// sur un tunnel au repos la session expirait (180 s) et le pair paraissait déconnecté.
pub fn rekey_due(age: Duration, lower_id_first: bool, after: Duration) -> bool {
    age >= if lower_id_first {
        after
    } else {
        after + REKEY_STAGGER
    }
}

pub struct Peer {
    pub node_id: NodeId,
    pub cert: MemberCert,
    pub index: u32,
    pub shared: Arc<Shared>,
    pub allowed: Vec<Ipv4Net>,
    /// Offre de sortie retenue (annonce du Hello ET rôle `exit` du certificat vérifié, Contrats v12).
    pub exit: Option<mesh_proto::ExitOffer>,
    pub candidates: Vec<SocketAddr>,
    pub up: bool,
    /// Liens annoncés par ce pair dans son dernier Hello valide, et leur horodatage.
    pub links: Vec<LinkInfo>,
    pub links_at: Option<Instant>,
    /// Création de l'entrée (départ du délai « hors ligne » pour un pair jamais vu).
    pub born: Instant,
    /// Nœuds accrochés au relais WSS de ce pair (annoncés dans son Hello).
    pub relay_clients: Vec<NodeId>,
    /// Dernière tentative de passage en direct (limite de débit).
    pub last_upgrade: Option<Instant>,
    /// Instant de la première initiation de handshake envoyée en direct restée sans réponse directe :
    /// c'est le seul cas où l'on « attend une réponse » (un lien au repos ne reçoit que des keepalives).
    pub direct_init_at: std::cell::Cell<Option<Instant>>,
    /// Type de NAT annoncé par le pair (Contrats v22) et planification des sondages directs (recul exponentiel).
    pub nat: crate::nat::NatKind,
    pub probe: crate::nat::ProbeSchedule,
    /// DNS partagés annoncés par ce pair et retenus (rôle `dns`, serveurs joignables, Contrats v25).
    pub dns_share: Vec<mesh_core::dns::DnsRoute>,
    /// Dernière annonce brute reçue (pour ne journaliser les refus qu'à chaque changement).
    pub dns_share_raw: Vec<mesh_core::dns::DnsRoute>,
    /// Capacités annoncées par ce pair (Contrats v28), assainies.
    pub capabilities: Vec<String>,
    /// Port SSH et clé d'hôte publique annoncés par ce pair (Contrats v29), assainis.
    pub ssh_port: Option<u16>,
    pub ssh_host_key: Option<String>,
    /// Écran annoncé par ce pair (Contrats v30), assaini.
    pub screen_proto: Option<String>,
    pub screen_port: Option<u16>,
    /// Services de CE nœud que ce pair peut joindre (bits `1 << SVC_*` : même propriétaire ou `*_allow`, Contrats v29/v30) ; recalculé avec les routes.
    pub svc_ok: u8,
    /// Filtre de micro-segmentation Ingress et quarantaine anti-ransomware compilé pour ce pair.
    pub ingress: Option<Arc<crate::ingress::PeerIngressFilter>>,
    /// Pair d'un AUTRE mesh, accepté par un accord de fédération (Contrats v33) ; `None` : pair du mesh local.
    pub foreign: Option<Foreign>,
    /// Échange de clé post-quantique hybride ML-KEM-768 (PSK WireGuard 256 bits).
    pub pq_supported: bool,
    pub pq_active: bool,
    pub pq_epoch: u64,
    pub pq_psk: Option<zeroize::Zeroizing<[u8; 32]>>,
    pub pq_pending: Option<(u64, mesh_crypto::pq::PqKeyPair, Instant)>,
    pub pq_asm: mesh_proto::PqKexAssembler,
    pub pq_last_sent: Option<Instant>,
    pub pq_established_at: Option<Instant>,
    /// Dernier `boot_id` observé dans le `Hello` de ce pair (`0` si inconnu / nœud <= 0.16.2).
    pub peer_boot_id: u64,
    /// Version de l'agent annoncée par ce pair dans son `Hello` (`v0.16.4`, assainie).
    pub version: Option<String>,
}

/// Ce qui distingue un pair étranger : son mesh, le filtre appliqué à ses paquets, son IPv6 (préfixe ULA de SON mesh).
#[derive(Clone, Debug)]
pub struct Foreign {
    pub mesh_id: mesh_core::MeshId,
    pub mesh_name: String,
    pub policy: Arc<crate::fedlink::Policy>,
    pub ip6: Option<std::net::Ipv6Addr>,
}

/// Initiation de handshake WireGuard (type 1, 148 octets).
pub fn is_handshake_init(d: &[u8]) -> bool {
    d.len() == 148 && d[..4] == [1, 0, 0, 0]
}

/// Endpoint plausible (ni port 0, ni adresse non spécifiée/multicast).
pub fn valid_endpoint(a: &SocketAddr) -> bool {
    a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast()
}

impl Peer {
    pub fn new(cert: MemberCert, index: u32, tunn: Tunn) -> Self {
        Self {
            node_id: cert.node_id,
            allowed: crate::routing::allowed_ips(&cert),
            exit: None,
            cert,
            index,
            shared: Arc::new(Shared::new(tunn)),
            candidates: Vec::new(),
            up: false,
            links: Vec::new(),
            links_at: None,
            born: Instant::now(),
            relay_clients: Vec::new(),
            last_upgrade: None,
            direct_init_at: std::cell::Cell::new(None),
            nat: crate::nat::NatKind::Inconnu,
            probe: crate::nat::ProbeSchedule::default(),
            dns_share: Vec::new(),
            dns_share_raw: Vec::new(),
            capabilities: Vec::new(),
            ssh_port: None,
            ssh_host_key: None,
            screen_proto: None,
            screen_port: None,
            svc_ok: 0,
            ingress: None,
            foreign: None,
            pq_supported: false,
            pq_active: false,
            pq_epoch: 0,
            pq_psk: None,
            pq_pending: None,
            pq_asm: mesh_proto::PqKexAssembler::default(),
            pq_last_sent: None,
            pq_established_at: None,
            peer_boot_id: 0,
            version: None,
        }
    }

    /// Nom affiché : `nom` pour un pair du mesh, `nom@mesh` pour un pair étranger.
    pub fn display_name(&self) -> String {
        match &self.foreign {
            Some(f) => format!("{}@{}", self.cert.name, f.mesh_name),
            None => self.cert.name.clone(),
        }
    }

    /// Note l'envoi de `d` vers `ep` : une initiation partie en direct (hors relais) arme l'attente d'une réponse.
    pub fn note_tx(&self, ep: SocketAddr, d: &[u8], now: Instant) {
        if !is_handshake_init(d) || self.shared.relay_ep() == Some(ep) {
            return;
        }
        let answered = self
            .direct_init_at
            .get()
            .is_none_or(|t| self.shared.last_direct_rx().is_some_and(|r| r >= t));
        if answered {
            self.direct_init_at.set(Some(now));
        }
    }

    /// Une réponse directe est attendue depuis plus de `after` et n'est pas venue.
    pub fn direct_unanswered(&self, now: Instant, after: Duration) -> bool {
        self.direct_init_at.get().is_some_and(|t| {
            now.saturating_duration_since(t) > after
                && self.shared.last_direct_rx().is_none_or(|r| r < t)
        })
    }

    pub fn endpoint(&self) -> Option<SocketAddr> {
        self.shared.endpoint()
    }

    /// Dernier signe de vie direct : Hello, paquet WireGuard reçu, paquet authentifié, handshake, ou création.
    pub fn last_alive(&self) -> Instant {
        [
            self.shared.last_seen(),
            self.shared.last_wg_rx(),
            self.shared.last_handshake(),
            self.links_at,
        ]
        .into_iter()
        .flatten()
        .fold(self.born, Instant::max)
    }

    pub fn endpoint_active(&self, now: Instant) -> bool {
        self.endpoint().is_some()
            && self
                .shared
                .last_seen()
                .is_some_and(|t| now.saturating_duration_since(t) < ENDPOINT_ACTIVE)
    }

    pub fn is_connected(&self, now: Instant) -> bool {
        self.shared.tunn().stats().0.is_some()
            && self
                .shared
                .last_wg_rx()
                .is_some_and(|t| now.saturating_duration_since(t) < CONNECTED_WINDOW)
    }

    pub fn add_candidate(&mut self, a: SocketAddr) {
        if !valid_endpoint(&a) || self.candidates.contains(&a) {
            return;
        }
        if self.candidates.len() >= MAX_CANDIDATES {
            self.candidates.remove(0);
        }
        self.candidates.push(a);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpsertAction {
    Create,
    /// Clé WG changée : nouveau Tunn.
    Recreate,
    /// Serial supérieur, même clé : met à jour cert/routes.
    UpdateCert,
    /// Identique ou plus ancien.
    Ignore,
}

pub fn decide_upsert(existing: Option<(u64, Key32)>, new: &MemberCert) -> UpsertAction {
    match existing {
        None => UpsertAction::Create,
        Some((serial, key)) => {
            if new.serial < serial {
                UpsertAction::Ignore
            } else if key != new.wg_key {
                if new.serial > serial {
                    UpsertAction::Recreate
                } else {
                    UpsertAction::Ignore
                }
            } else if new.serial > serial {
                UpsertAction::UpdateCert
            } else {
                UpsertAction::Ignore
            }
        }
    }
}

/// Anti-rejeu : timestamp strictement croissant par émetteur.
#[derive(Default)]
pub struct ReplayGuard {
    last: HashMap<NodeId, u64>,
}

impl ReplayGuard {
    pub fn accept(&mut self, id: NodeId, ts: u64) -> bool {
        match self.last.get(&id) {
            Some(&l) if ts <= l => false,
            _ => {
                self.last.insert(id, ts);
                true
            }
        }
    }

    pub fn remove(&mut self, id: &NodeId) {
        self.last.remove(id);
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct HintPlan {
    pub known: Vec<(NodeId, Vec<SocketAddr>)>,
    pub unknown: Vec<SocketAddr>,
}

pub fn plan_hints(
    hints: &[PeerHint],
    self_id: &NodeId,
    sender: &NodeId,
    is_known: impl Fn(&NodeId) -> bool,
) -> HintPlan {
    let mut plan = HintPlan::default();
    for h in hints.iter().take(MAX_HINTS) {
        if &h.node_id == self_id || &h.node_id == sender {
            continue;
        }
        let eps: Vec<SocketAddr> = h
            .endpoints
            .iter()
            .filter(|e| valid_endpoint(e))
            .take(MAX_ENDPOINTS)
            .copied()
            .collect();
        if eps.is_empty() {
            continue;
        }
        if is_known(&h.node_id) {
            plan.known.push((h.node_id, eps));
        } else {
            plan.unknown.extend(eps);
        }
    }
    plan
}

/// Cibles à « puncher » avec expiration.
#[derive(Default)]
pub struct PunchSet {
    targets: HashMap<SocketAddr, Instant>,
}

impl PunchSet {
    pub fn add(&mut self, a: SocketAddr, now: Instant) {
        if self.targets.len() >= MAX_PUNCH && !self.targets.contains_key(&a) {
            return;
        }
        self.targets.insert(a, now + PUNCH_DURATION);
    }
    pub fn remove(&mut self, a: &SocketAddr) {
        self.targets.remove(a);
    }
    pub fn active(&mut self, now: Instant) -> Vec<SocketAddr> {
        self.targets.retain(|_, exp| *exp > now);
        self.targets.keys().copied().collect()
    }
}

/// Allocation d'indices incrémentaux (1..2^24).
pub fn alloc_index(next: &mut u32, used: impl Fn(u32) -> bool) -> u32 {
    const MAX: u32 = 1 << 24;
    loop {
        if *next == 0 || *next >= MAX {
            *next = 1;
        }
        let i = *next;
        *next += 1;
        if !used(i) {
            return i;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn handshake_age_fallback_sur_horodatage_propre() {
        let now = Instant::now();
        let earlier = now.checked_sub(Duration::from_secs(30)).unwrap_or(now);
        // session boringtun courante : son âge prime
        assert_eq!(
            handshake_age(Some(Duration::from_secs(5)), Some(earlier), now),
            Some(Duration::from_secs(5))
        );
        // pas de session courante (responder avant 1er paquet, session expirée) : notre horodatage
        assert!(handshake_age(None, Some(earlier), now).is_some());
        // jamais de handshake
        assert_eq!(handshake_age(None, None, now), None);
    }

    #[test]
    fn shared_memorise_le_handshake() {
        let sh = Shared::new(boringtun::noise::Tunn::new(
            boringtun::x25519::StaticSecret::from([1u8; 32]),
            boringtun::x25519::PublicKey::from([2u8; 32]),
            None,
            None,
            1,
            None,
        ));
        assert!(sh.last_handshake().is_none());
        sh.touch_handshake(Instant::now());
        assert!(sh.last_handshake().is_some());
    }

    #[test]
    fn rekey_proactif_echelonne() {
        assert!(!rekey_due(Duration::from_secs(119), true, REKEY_AFTER));
        assert!(rekey_due(Duration::from_secs(120), true, REKEY_AFTER));
        assert!(!rekey_due(Duration::from_secs(120), false, REKEY_AFTER));
        assert!(rekey_due(Duration::from_secs(135), false, REKEY_AFTER));
    }

    use super::*;
    use std::net::Ipv4Addr;

    fn cert(serial: u64, key: u8) -> MemberCert {
        MemberCert {
            version: 1,
            mesh_id: mesh_core::MeshId([1; 16]),
            node_id: NodeId([2; 16]),
            name: "n".into(),
            identity_key: Key32([3; 32]),
            wg_key: Key32([key; 32]),
            mesh_ip: Ipv4Addr::new(10, 73, 0, 2),
            routes: vec![],
            roles: vec![],
            serial,
            issued_at: 0,
            expires_at: None,
            owner: None,
            owner_sub: None,
        }
    }

    #[test]
    fn upsert_decisions() {
        let k = Key32([4; 32]);
        assert_eq!(decide_upsert(None, &cert(1, 4)), UpsertAction::Create);
        assert_eq!(
            decide_upsert(Some((1, k)), &cert(1, 4)),
            UpsertAction::Ignore
        );
        assert_eq!(
            decide_upsert(Some((1, k)), &cert(2, 4)),
            UpsertAction::UpdateCert
        );
        assert_eq!(
            decide_upsert(Some((1, k)), &cert(2, 5)),
            UpsertAction::Recreate
        );
        assert_eq!(
            decide_upsert(Some((2, k)), &cert(1, 5)),
            UpsertAction::Ignore
        );
    }

    #[test]
    fn replay() {
        let mut g = ReplayGuard::default();
        let id = NodeId([1; 16]);
        assert!(g.accept(id, 10));
        assert!(!g.accept(id, 10));
        assert!(!g.accept(id, 9));
        assert!(g.accept(id, 11));
        assert!(g.accept(NodeId([2; 16]), 1));
    }

    #[test]
    fn hints() {
        let me = NodeId([1; 16]);
        let sender = NodeId([2; 16]);
        let known = NodeId([3; 16]);
        let unk = NodeId([4; 16]);
        let ep = |s: &str| s.parse::<SocketAddr>().unwrap();
        let hints = vec![
            PeerHint {
                node_id: me,
                endpoints: vec![ep("1.1.1.1:1")],
            },
            PeerHint {
                node_id: sender,
                endpoints: vec![ep("1.1.1.2:1")],
            },
            PeerHint {
                node_id: known,
                endpoints: vec![ep("1.1.1.3:1"), ep("0.0.0.0:5")],
            },
            PeerHint {
                node_id: unk,
                endpoints: vec![ep("1.1.1.4:1")],
            },
        ];
        let plan = plan_hints(&hints, &me, &sender, |id| *id == known);
        assert_eq!(plan.known, vec![(known, vec![ep("1.1.1.3:1")])]);
        assert_eq!(plan.unknown, vec![ep("1.1.1.4:1")]);
    }

    #[test]
    fn index_alloc() {
        let mut n = 1;
        assert_eq!(alloc_index(&mut n, |_| false), 1);
        assert_eq!(alloc_index(&mut n, |i| i == 2), 3);
        let mut n = (1 << 24) - 1;
        assert_eq!(alloc_index(&mut n, |_| false), (1 << 24) - 1);
        assert_eq!(alloc_index(&mut n, |_| false), 1);
    }
}
