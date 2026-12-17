//! Chemins directs (Contrats v22) : classification du NAT, choix du meilleur chemin, prédiction de port bornée,
//! recul exponentiel des sondages. Logique pure, testée sans réseau.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use mesh_core::NodeId;
use mesh_proto::{NAT_DEPENDENT, NAT_INDEPENDENT, NAT_NONE, NAT_UNKNOWN};
use serde::{Deserialize, Serialize};

/// Type de NAT IPv4 vu d'un nœud.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NatKind {
    /// Pas assez d'observations.
    #[default]
    Inconnu,
    /// Adresse publique portée par une interface locale : pas de NAT.
    Aucun,
    /// Même ip:port vu par tous les pairs (« cône ») : le perçage coordonné fonctionne.
    Independant,
    /// ip:port différent selon le pair (« symétrique ») : le perçage échoue, sauf prédiction de port.
    Dependant,
}

impl NatKind {
    pub fn as_u8(self) -> u8 {
        match self {
            NatKind::Inconnu => NAT_UNKNOWN,
            NatKind::Aucun => NAT_NONE,
            NatKind::Independant => NAT_INDEPENDENT,
            NatKind::Dependant => NAT_DEPENDENT,
        }
    }
    pub fn from_u8(v: Option<u8>) -> Self {
        match v {
            Some(NAT_NONE) => NatKind::Aucun,
            Some(NAT_INDEPENDENT) => NatKind::Independant,
            Some(NAT_DEPENDENT) => NatKind::Dependant,
            _ => NatKind::Inconnu,
        }
    }
    /// Libellé affiché (`mesh status`, console, page de statut).
    pub fn label(self) -> &'static str {
        match self {
            NatKind::Inconnu => "inconnu",
            NatKind::Aucun => "aucun",
            NatKind::Independant => "indépendant",
            NatKind::Dependant => "dépendant (symétrique)",
        }
    }
    /// Un nœud de ce type est joignable par perçage d'une adresse fixe.
    pub fn is_easy(self) -> bool {
        matches!(self, NatKind::Aucun | NatKind::Independant)
    }
}

/// Adresse globale routable sur Internet (ni privée, ni CGNAT, ni lien local, ni ULA, ni documentation, ni loopback).
pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => is_global_v4(v),
        IpAddr::V6(v) => is_global_v6(v),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || o[0] == 0
        || o[0] >= 240)
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Unicast global = 2000::/3, hors documentation 2001:db8::/32 ; exclut ULA fc00::/7 (dont les adresses du mesh),
    // lien local fe80::/10, boucle, multicast, IPv4-mappées.
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

/// Observations de NOTRE adresse publique IPv4 par les pairs (Hello directs : `observed_addr`).
#[derive(Default)]
pub struct NatObservations {
    by_peer: HashMap<NodeId, (SocketAddr, Instant)>,
}

/// Une observation plus vieille est oubliée.
pub const OBS_TTL: Duration = Duration::from_secs(600);

impl NatObservations {
    /// Mémorise l'adresse vue par `peer` (seulement une IPv4 globale : une adresse LAN ne dit rien du NAT).
    pub fn note(&mut self, peer: NodeId, addr: SocketAddr, now: Instant) {
        if addr.is_ipv4() && is_global_ip(addr.ip()) {
            self.by_peer.insert(peer, (addr, now));
        }
    }
    pub fn clear(&mut self) {
        self.by_peer.clear();
    }
    fn fresh(&self, now: Instant) -> Vec<(NodeId, SocketAddr)> {
        let mut v: Vec<_> =
            self.by_peer.iter().filter(|(_, (_, t))| now.saturating_duration_since(*t) < OBS_TTL).map(|(n, (a, _))| (*n, *a)).collect();
        v.sort_by_key(|(n, _)| *n);
        v
    }
    /// Adresses publiques IPv4 distinctes observées (la plus récente d'abord n'est pas garantie : ordre stable par pair).
    pub fn public_v4(&self, now: Instant) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for (_, a) in self.fresh(now) {
            if !out.contains(&a) {
                out.push(a);
            }
        }
        out
    }
    pub fn classify(&self, local: &[SocketAddr], now: Instant) -> NatKind {
        classify(local, &self.fresh(now))
    }
}

/// Classe le NAT IPv4 : `Aucun` si une adresse locale est publique ; sinon, avec au moins deux pairs distincts,
/// `Independant` (même ip:port pour tous) ou `Dependant` (adresses différentes) ; sinon `Inconnu`.
pub fn classify(local: &[SocketAddr], observed: &[(NodeId, SocketAddr)]) -> NatKind {
    if local.iter().any(|a| a.is_ipv4() && is_global_ip(a.ip())) {
        return NatKind::Aucun;
    }
    let mut peers: Vec<&NodeId> = observed.iter().filter(|(_, a)| a.is_ipv4() && is_global_ip(a.ip())).map(|(n, _)| n).collect();
    peers.sort();
    peers.dedup();
    if peers.len() < 2 {
        return NatKind::Inconnu;
    }
    let first = observed.iter().find(|(_, a)| a.is_ipv4() && is_global_ip(a.ip())).map(|(_, a)| *a);
    let all_same = observed.iter().filter(|(_, a)| a.is_ipv4() && is_global_ip(a.ip())).all(|(_, a)| Some(*a) == first);
    if all_same { NatKind::Independant } else { NatKind::Dependant }
}

/// Nombre maximal de ports essayés par rafale de prédiction.
pub const MAX_SPRAY_PORTS: usize = 64;

/// Ports à essayer autour de `base` (le dernier port public observé d'un pair derrière un NAT dépendant) : les NAT
/// symétriques courants allouent des ports voisins ou croissants. Au plus [`MAX_SPRAY_PORTS`], `base` exclu
/// (déjà essayé), ports privilégiés exclus.
pub fn predict_ports(base: u16) -> Vec<u16> {
    let lo = base.saturating_sub(8).max(1024);
    (lo..=u16::MAX).filter(|p| *p != base).take(MAX_SPRAY_PORTS).collect()
}

/// Cibles de la prédiction de port : seulement si NOUS sommes derrière un NAT indépendant (ou sans NAT) et le PAIR
/// derrière un NAT dépendant ; une rafale bornée autour de chaque port public IPv4 connu du pair (un seul : le plus
/// récent). Deux NAT dépendants : aucune (on reste sur le relais).
pub fn spray_targets(own: NatKind, peer: NatKind, peer_public_v4: &[SocketAddr]) -> Vec<SocketAddr> {
    if !own.is_easy() || peer != NatKind::Dependant {
        return Vec::new();
    }
    let Some(last) = peer_public_v4.iter().rev().find(|a| a.is_ipv4() && is_global_ip(a.ip())) else { return Vec::new() };
    predict_ports(last.port()).into_iter().map(|p| SocketAddr::new(last.ip(), p)).collect()
}

/// Rang d'un chemin : relais 1 < IPv4 publique 2 < IPv6 globale 3 < LAN 4 (le LAN reste le plus court et le moins
/// cher) ; aucun endpoint 0.
pub fn path_rank(ep: Option<SocketAddr>, relay_ep: Option<SocketAddr>) -> u8 {
    match ep {
        None => 0,
        Some(a) if Some(a) == relay_ep => 1,
        Some(a) => match a.ip() {
            ip if !is_global_ip(ip) => 4,
            IpAddr::V6(_) => 3,
            IpAddr::V4(_) => 2,
        },
    }
}

/// Faut-il remplacer l'endpoint courant par `cand` (reçu en direct, authentifié) ? Oui s'il est de meilleur rang
/// (IPv6 direct > IPv4 direct > relais), ou si l'endpoint courant ne répond plus.
pub fn better_path(cur: Option<SocketAddr>, cur_active: bool, relay_ep: Option<SocketAddr>, cand: SocketAddr) -> bool {
    if Some(cand) == relay_ep || cur == Some(cand) {
        return false;
    }
    let (rc, rn) = (path_rank(cur, relay_ep), path_rank(Some(cand), relay_ep));
    rn > rc || (!cur_active && rn >= 1)
}

/// Durée pendant laquelle un sondage ouvert reste actif (perçage : rafales à chaque tick de Hello).
pub const PROBE_WINDOW: Duration = Duration::from_secs(10);
pub const PROBE_GAP_MIN: Duration = Duration::from_secs(2);
pub const PROBE_GAP_MAX: Duration = Duration::from_secs(60);

/// Planification des sondages directs d'un pair resté sur le relais : fenêtre de [`PROBE_WINDOW`], puis écart
/// doublé de 2 s à 60 s (reprise périodique du direct sans boucle coûteuse).
#[derive(Clone, Debug)]
pub struct ProbeSchedule {
    next: Option<Instant>,
    open_until: Option<Instant>,
    gap: Duration,
}

impl Default for ProbeSchedule {
    fn default() -> Self {
        Self { next: None, open_until: None, gap: PROBE_GAP_MIN }
    }
}

impl ProbeSchedule {
    /// Vrai pendant une fenêtre de sondage (en ouvre une si l'échéance est passée).
    pub fn window(&mut self, now: Instant) -> bool {
        if self.open_until.is_some_and(|t| now < t) {
            return true;
        }
        if self.next.is_none_or(|t| now >= t) {
            self.open_until = Some(now + PROBE_WINDOW);
            self.next = Some(now + PROBE_WINDOW + self.gap);
            self.gap = (self.gap * 2).min(PROBE_GAP_MAX);
            return true;
        }
        false
    }
    /// Nouveau réseau, nouveaux endpoints ou direct retrouvé : on repart de zéro.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
    pub fn gap(&self) -> Duration {
        self.gap
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(i: u8) -> NodeId {
        NodeId([i; 16])
    }
    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classification_du_nat() {
        let lan = [a("192.168.1.5:51820")];
        let pub_local = [a("203.0.113.9:51820")];
        let pub_local = [pub_local[0], a("[2001:db8::1]:1")];
        // adresse publique locale : aucun NAT (203.0.113.0/24 est de la documentation : on prend une vraie plage)
        let vraie = [a("8.8.4.4:51820")];
        assert_eq!(classify(&vraie, &[]), NatKind::Aucun);
        assert_eq!(classify(&pub_local, &[]), NatKind::Inconnu, "documentation n'est pas globale");
        // moins de deux pairs : inconnu
        assert_eq!(classify(&lan, &[]), NatKind::Inconnu);
        assert_eq!(classify(&lan, &[(n(1), a("8.8.8.8:4000"))]), NatKind::Inconnu);
        assert_eq!(classify(&lan, &[(n(1), a("8.8.8.8:4000")), (n(1), a("8.8.8.8:4001"))]), NatKind::Inconnu, "un seul pair");
        // même ip:port : indépendant
        assert_eq!(classify(&lan, &[(n(1), a("8.8.8.8:4000")), (n(2), a("8.8.8.8:4000"))]), NatKind::Independant);
        // port différent : dépendant
        assert_eq!(classify(&lan, &[(n(1), a("8.8.8.8:4000")), (n(2), a("8.8.8.8:4007"))]), NatKind::Dependant);
        // observations privées ignorées
        assert_eq!(classify(&lan, &[(n(1), a("192.168.1.9:4000")), (n(2), a("10.0.0.2:4000"))]), NatKind::Inconnu);
    }

    #[test]
    fn observations_expirent_et_se_reinitialisent() {
        let mut o = NatObservations::default();
        let t0 = Instant::now();
        let lan = [a("192.168.1.5:51820")];
        o.note(n(1), a("8.8.8.8:4000"), t0);
        o.note(n(2), a("8.8.8.8:4000"), t0);
        assert_eq!(o.classify(&lan, t0), NatKind::Independant);
        assert_eq!(o.public_v4(t0), vec![a("8.8.8.8:4000")]);
        assert_eq!(o.classify(&lan, t0 + OBS_TTL + Duration::from_secs(1)), NatKind::Inconnu);
        o.clear();
        assert_eq!(o.classify(&lan, t0), NatKind::Inconnu);
        o.note(n(3), a("[2001:4860::1]:4000"), t0);
        assert!(o.public_v4(t0).is_empty(), "l'IPv6 ne compte pas pour le NAT IPv4");
    }

    #[test]
    fn adresses_globales() {
        for ok in ["8.8.8.8:1", "[2606:4700:e0a::1]:1", "[2600:1700::1]:1"] {
            assert!(is_global_ip(a(ok).ip()), "{ok}");
        }
        for ko in [
            "10.0.0.1:1",
            "192.168.1.1:1",
            "100.64.0.1:1",
            "169.254.1.1:1",
            "127.0.0.1:1",
            "192.0.0.4:1",
            "192.0.0.1:1",
            "[fe80::1]:1",
            "[fd12:3456:789a::1]:1",
            "[fc00::1]:1",
            "[::1]:1",
            "[2001:db8::1]:1",
            "[::ffff:8.8.8.8]:1",
            "0.0.0.0:1",
        ] {
            assert!(!is_global_ip(a(ko).ip()), "{ko}");
        }
        // RFC 7335 / 464XLAT CLAT (192.0.0.0/29) : local au téléphone, jamais global
        assert!(!is_global_ip("192.0.0.4".parse().unwrap()));
    }

    #[test]
    fn prediction_de_port_bornee() {
        let p = predict_ports(40000);
        assert!(p.len() <= MAX_SPRAY_PORTS);
        assert!(!p.contains(&40000));
        assert!(p.contains(&40001) && p.contains(&39995));
        let bas = predict_ports(1030);
        assert!(bas.iter().all(|p| *p >= 1024));
        let haut = predict_ports(65535);
        assert!(haut.len() <= MAX_SPRAY_PORTS && haut.iter().all(|p| *p != 65535));
        // nous indépendants, pair dépendant : rafale bornée vers l'IP publique du pair
        let t = spray_targets(NatKind::Independant, NatKind::Dependant, &[a("8.8.8.8:40000")]);
        assert!(!t.is_empty() && t.len() <= MAX_SPRAY_PORTS);
        assert!(t.iter().all(|x| x.ip() == a("8.8.8.8:1").ip()));
        assert!(!spray_targets(NatKind::Aucun, NatKind::Dependant, &[a("8.8.8.8:40000")]).is_empty());
        // deux dépendants : jamais ; pair indépendant : inutile ; nous dépendants : relais ; sans adresse : rien
        assert!(spray_targets(NatKind::Dependant, NatKind::Dependant, &[a("8.8.8.8:40000")]).is_empty());
        assert!(spray_targets(NatKind::Independant, NatKind::Independant, &[a("8.8.8.8:40000")]).is_empty());
        assert!(spray_targets(NatKind::Dependant, NatKind::Independant, &[a("8.8.8.8:40000")]).is_empty());
        assert!(spray_targets(NatKind::Inconnu, NatKind::Dependant, &[a("8.8.8.8:40000")]).is_empty());
        assert!(spray_targets(NatKind::Independant, NatKind::Dependant, &[a("192.168.1.2:40000"), a("[2606:4700::1]:1")]).is_empty());
    }

    #[test]
    fn meilleur_chemin_v6_puis_v4_puis_relais() {
        let relay = Some(a("127.0.0.1:50000"));
        let v6 = a("[2606:4700:e0a::1]:51820");
        let v4 = a("8.8.8.8:51820");
        let lan = a("192.168.1.9:51820");
        assert!(path_rank(Some(v6), relay) > path_rank(Some(v4), relay));
        assert!(path_rank(Some(v4), relay) > path_rank(relay, relay));
        assert!(path_rank(relay, relay) > path_rank(None, relay));
        assert!(path_rank(Some(lan), relay) > path_rank(Some(v6), relay));
        // v6 qui répond alors qu'on est en v4 : on change ; l'inverse non (v4 actif, v6 déjà en place)
        assert!(better_path(Some(v4), true, relay, v6));
        assert!(!better_path(Some(v6), true, relay, v4));
        // relais -> direct, v4 comme v6
        assert!(better_path(relay, true, relay, v4));
        assert!(better_path(relay, true, relay, v6));
        // le relais ne remplace jamais un direct, ni l'endpoint déjà choisi
        assert!(!better_path(Some(v4), true, relay, a("127.0.0.1:50000")));
        assert!(!better_path(Some(v4), true, relay, v4));
        // endpoint courant muet : n'importe quel direct le remplace
        assert!(better_path(Some(v6), false, relay, v4));
        assert!(better_path(None, false, relay, v4));
        // LAN pas supplanté par l'IPv6 globale
        assert!(!better_path(Some(lan), true, relay, v6));
    }

    #[test]
    fn reprise_du_direct_avec_recul_exponentiel_borne() {
        let mut s = ProbeSchedule::default();
        let t0 = Instant::now();
        assert!(s.window(t0), "premier sondage immédiat");
        assert!(s.window(t0 + Duration::from_secs(9)), "même fenêtre");
        assert!(!s.window(t0 + Duration::from_secs(11)), "silence entre deux fenêtres");
        assert!(s.window(t0 + PROBE_WINDOW + PROBE_GAP_MIN), "reprise après 2 s");
        // les écarts doublent puis plafonnent à 60 s
        let mut t = t0 + PROBE_WINDOW + PROBE_GAP_MIN;
        let mut gaps = Vec::new();
        for _ in 0..8 {
            gaps.push(s.gap());
            t += PROBE_WINDOW + s.gap();
            assert!(s.window(t), "la reprise périodique ne s'arrête jamais");
        }
        assert!(gaps.windows(2).all(|w| w[1] >= w[0]));
        assert_eq!(*gaps.last().unwrap(), PROBE_GAP_MAX);
        assert!(gaps.iter().all(|g| *g <= PROBE_GAP_MAX));
        // changement de réseau : repart de zéro
        s.reset();
        assert_eq!(s.gap(), PROBE_GAP_MIN);
        assert!(s.window(t));
    }

    #[test]
    fn codes_nat_aller_retour() {
        for k in [NatKind::Inconnu, NatKind::Aucun, NatKind::Independant, NatKind::Dependant] {
            assert_eq!(NatKind::from_u8(Some(k.as_u8())), k);
        }
        assert_eq!(NatKind::from_u8(None), NatKind::Inconnu);
        assert_eq!(NatKind::from_u8(Some(99)), NatKind::Inconnu);
    }
}
