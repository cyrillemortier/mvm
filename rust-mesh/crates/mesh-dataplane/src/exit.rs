//! Nœud de sortie (Contrats v12) : logique pure, sans E/S.
//!
//! - garde de rôle : une offre `exit` n'est retenue que si le certificat vérifié de l'émetteur porte le rôle `exit` ;
//! - décision « le trafic Internet passe-t-il par la route système du tunnel ? » (kill switch, repli direct) ;
//! - calcul des exclusions du réseau local (`allow_lan`) et du complémentaire pour Android < 13.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use ipnet::{Ipv4Net, Ipv6Net};
use mesh_core::{MemberCert, NodeId};
use mesh_proto::ExitOffer;

/// Sans pair de sortie joignable depuis ce délai (et sans kill switch), le trafic repasse en direct.
pub const EXIT_GRACE: Duration = Duration::from_secs(15);

/// Mode de choix parmi plusieurs sorties (Contrats v26).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExitMode {
    /// Une seule sortie fixe (la première du choix).
    #[default]
    Fixed,
    /// Élection de la meilleure sortie en ligne (plus petit RTT), avec hystérésis.
    Auto,
    /// Répartition de charge par flux sur les sorties en ligne.
    Balance,
}

impl ExitMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fixed => "fixe",
            Self::Auto => "auto",
            Self::Balance => "repartition",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fixe" | "fixed" => Some(Self::Fixed),
            "auto" | "automatique" => Some(Self::Auto),
            "repartition" | "répartition" | "balance" => Some(Self::Balance),
            _ => None,
        }
    }
}

/// Choix de l'utilisateur sur un client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitSelection {
    /// Ancien choix par `node_id` (repli compatible : utilisé seulement si `names` est vide et `all` faux).
    pub node: Option<NodeId>,
    /// Sortie injoignable : bloquer l'Internet au lieu de repasser en direct.
    pub kill_switch: bool,
    /// Les réseaux locaux restent hors du tunnel.
    pub allow_lan: bool,
    /// Noms des sorties choisies (l'identité d'un pod change à chaque redémarrage, son nom non).
    pub names: Vec<String>,
    /// Toutes les sorties connues.
    pub all: bool,
    pub mode: ExitMode,
}

impl Default for ExitSelection {
    fn default() -> Self {
        Self { node: None, kill_switch: false, allow_lan: true, names: Vec::new(), all: false, mode: ExitMode::Fixed }
    }
}

impl ExitSelection {
    /// Choix par id seul (ancien format) : sortie fixe.
    pub fn by_node(node: Option<NodeId>, kill_switch: bool, allow_lan: bool) -> Self {
        Self { node, kill_switch, allow_lan, ..Default::default() }
    }
    /// Une sortie (ou un ensemble) est demandée : le kill switch et la route par défaut en dépendent.
    pub fn wanted(&self) -> bool {
        self.node.is_some() || self.all || !self.names.is_empty()
    }
}

/// Calcule la sélection de sortie effective en combinant le choix utilisateur, la politique
/// [`mesh_core::EgressPolicy`] répliquée et le verrouillage MDM local (`kill_switch_locked`).
pub fn effective_exit_selection(
    user: &ExitSelection,
    egress: Option<&mesh_core::EgressPolicy>,
    mdm_kill_switch_locked: bool,
) -> ExitSelection {
    let mut out = user.clone();
    if let Some(ep) = egress {
        match ep.mode {
            mesh_core::EgressMode::ForcedExit => {
                if !ep.egress_gateways.is_empty() {
                    out.names = ep.egress_gateways.clone();
                    out.all = false;
                    out.node = None;
                    if ep.egress_gateways.len() > 1 {
                        out.mode = ExitMode::Auto;
                    }
                } else {
                    out.all = true;
                    out.names.clear();
                    out.node = None;
                    out.mode = ExitMode::Auto;
                }
                out.allow_lan = ep.allow_lan;
                out.kill_switch = true;
            }
            mesh_core::EgressMode::OptionalExit => {
                if ep.kill_switch_locked {
                    out.kill_switch = true;
                }
            }
            mesh_core::EgressMode::Direct => {
                if ep.kill_switch_locked {
                    out.kill_switch = true;
                }
            }
        }
    }
    if mdm_kill_switch_locked {
        out.kill_switch = true;
    }
    out
}

/// Une sortie candidate à l'élection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cand {
    pub id: NodeId,
    pub online: bool,
    pub rtt_ms: Option<u32>,
}

/// Écart minimal (relatif, en pour cent) et absolu (ms) pour qu'une autre sortie remplace l'élue, et durée à tenir.
pub const SWITCH_PCT: u64 = 20;
pub const SWITCH_MS: u64 = 10;
pub const SWITCH_HOLD: Duration = Duration::from_secs(30);

fn rtt_key(c: &Cand) -> u64 {
    c.rtt_ms.map_or(u64::MAX / 2, u64::from)
}

/// Élection de la meilleure sortie avec hystérésis.
#[derive(Clone, Debug, Default)]
pub struct Elector {
    current: Option<NodeId>,
    better: Option<(NodeId, Instant)>,
}

impl Elector {
    pub fn current(&self) -> Option<NodeId> {
        self.current
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Met l'élection à jour. L'élue tombe (hors ligne ou absente) : remplacement immédiat par la meilleure. Sinon une autre
    /// sortie ne la remplace que si elle est meilleure de plus de 20 % ET de plus de 10 ms pendant 30 s d'affilée.
    pub fn update(&mut self, cands: &[Cand], now: Instant) -> Option<NodeId> {
        let best = cands.iter().filter(|c| c.online).min_by_key(|c| (rtt_key(c), c.id));
        let cur = self.current.and_then(|id| cands.iter().find(|c| c.id == id && c.online));
        match (cur, best) {
            (_, None) => {
                // Aucune sortie en ligne : on garde l'élue (si encore connue), sinon la première candidate.
                if self.current.is_none_or(|id| !cands.iter().any(|c| c.id == id)) {
                    self.current = cands.iter().map(|c| c.id).min();
                }
                self.better = None;
            }
            (None, Some(b)) => {
                self.current = Some(b.id);
                self.better = None;
            }
            (Some(c), Some(b)) => {
                let (cr, br) = (rtt_key(c), rtt_key(b));
                let gap = cr.saturating_sub(br);
                if b.id != c.id && gap > SWITCH_MS && gap * 100 > cr * SWITCH_PCT {
                    match self.better {
                        Some((id, since)) if id == b.id => {
                            if now.saturating_duration_since(since) >= SWITCH_HOLD {
                                self.current = Some(b.id);
                                self.better = None;
                            }
                        }
                        _ => self.better = Some((b.id, now)),
                    }
                } else {
                    self.better = None;
                }
            }
        }
        self.current
    }
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

/// Hachage stable du 5-uplet (src, dst, protocole, ports) d'un paquet IP ; 0 si le paquet est illisible. Les fragments
/// non initiaux et les protocoles sans port sont hachés sans port.
pub fn flow_hash(pkt: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |b: &[u8]| {
        for x in b {
            h = (h ^ u64::from(*x)).wrapping_mul(0x0100_0000_01b3);
        }
    };
    match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 20 => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let proto = pkt[9];
            feed(&pkt[12..20]);
            feed(&[proto]);
            let first_frag = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff == 0;
            if matches!(proto, 6 | 17) && first_frag && ihl >= 20 && pkt.len() >= ihl + 4 {
                feed(&pkt[ihl..ihl + 4]);
            }
        }
        Some(6) if pkt.len() >= 40 => {
            let proto = pkt[6];
            feed(&pkt[8..40]);
            feed(&[proto]);
            if matches!(proto, 6 | 17) && pkt.len() >= 44 {
                feed(&pkt[40..44]);
            }
        }
        _ => return 0,
    }
    mix(h)
}

/// Sortie d'un flux parmi `ids` : hachage de rendez-vous (le flux garde sa sortie tant qu'elle existe ; quand elle
/// tombe, seuls ses flux migrent).
pub fn pick_flow(hash: u64, ids: impl Iterator<Item = NodeId>) -> Option<NodeId> {
    ids.max_by_key(|id| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&id.0[..8]);
        let mut c = [0u8; 8];
        c.copy_from_slice(&id.0[8..]);
        (mix(hash ^ u64::from_be_bytes(b) ^ mix(u64::from_be_bytes(c))), *id)
    })
}

/// Demande faite à la plateforme (routes système) ; `default_route == false` : trafic en direct.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitRouting {
    /// Route par défaut du système via l'interface du mesh.
    pub default_route: bool,
    /// La sortie (ou au moins une sortie active) porte aussi l'IPv6 vers Internet (NAT66, Contrats v36) ;
    /// faux : l'IPv6 Internet reste bloqué (`unreachable` sous Linux) quand `default_route` est vrai.
    pub v6: bool,
    /// Résolveur DNS à utiliser à travers le tunnel (annoncé par la sortie).
    pub dns: Option<IpAddr>,
    pub allow_lan: bool,
}

/// Garde de rôle : l'offre n'est retenue que si le certificat vérifié a le rôle `exit` et si elle relaie l'IPv4 ;
/// l'IPv6 est retenu si la sortie l'offre (Contrats v36).
pub fn accept_offer(cert: &MemberCert, offer: Option<&ExitOffer>) -> Option<ExitOffer> {
    let o = offer?;
    (cert.can_exit() && o.v4).then(|| ExitOffer {
        v4: true,
        v6: o.v6,
        dns: o.dns.filter(|ip| !ip.is_unspecified() && !ip.is_multicast()),
    })
}

/// Le trafic Internet doit-il suivre la route par défaut du tunnel ?
///
/// - rien de choisi : non ;
/// - kill switch : oui, toujours (une sortie injoignable bloque l'Internet) ;
/// - sinon : oui si la sortie est joignable, et on y reste `EXIT_GRACE` après sa disparition (évite le battement).
pub fn route_wanted(selected: bool, kill_switch: bool, exit_ok: bool, currently_on: bool, down_for: Option<Duration>) -> bool {
    selected && (kill_switch || exit_ok || (currently_on && down_for.is_some_and(|d| d < EXIT_GRACE)))
}

/// Réseaux qui restent hors du tunnel avec `allow_lan` : RFC 1918, lien local, CGNAT, multicast.
pub fn lan_ranges() -> Vec<Ipv4Net> {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4"]
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// Exclusions du tunnel pour une sortie : les réseaux locaux si `allow_lan`, MOINS ce qui doit rester dans le tunnel
/// (`keep` : espace d'adresses du mesh et routes de sous-réseaux des pairs, qui gardent leur pair par le plus long préfixe).
/// L'exclusion d'un réseau qui en contient un à garder est scindée pour ne pas l'avaler.
pub fn lan_exclusions(allow_lan: bool, keep: &[Ipv4Net]) -> Vec<Ipv4Net> {
    if !allow_lan {
        return Vec::new();
    }
    let mut out = Vec::new();
    for r in lan_ranges() {
        out.extend(subtract(r, keep));
    }
    out.sort();
    out.dedup();
    out
}

/// `net` privé des sous-réseaux de `holes` (résultat : liste de préfixes disjoints).
fn subtract(net: Ipv4Net, holes: &[Ipv4Net]) -> Vec<Ipv4Net> {
    if holes.iter().any(|h| h.contains(&net)) {
        return Vec::new();
    }
    if !holes.iter().any(|h| net.contains(h)) {
        return vec![net];
    }
    let Ok(mut halves) = net.subnets(net.prefix_len() + 1).map(|it| it.collect::<Vec<_>>()) else {
        return vec![net];
    };
    halves.drain(..).flat_map(|h| subtract(h, holes)).collect()
}

/// Complémentaire de `excluded` dans 0.0.0.0/0 : routes à ajouter pour tout envoyer dans le tunnel SAUF `excluded`
/// (Android < 13, sans `excludeRoute`). Préfixes disjoints, triés.
pub fn complement(excluded: &[Ipv4Net]) -> Vec<Ipv4Net> {
    fn go(net: Ipv4Net, excl: &[Ipv4Net], out: &mut Vec<Ipv4Net>) {
        if excl.iter().any(|e| e.contains(&net)) {
            return;
        }
        if !excl.iter().any(|e| net.contains(e)) {
            out.push(net);
            return;
        }
        if let Ok(it) = net.subnets(net.prefix_len() + 1) {
            for h in it {
                go(h, excl, out);
            }
        }
    }
    let mut out = Vec::new();
    go(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).expect("0.0.0.0/0"), excluded, &mut out);
    out.sort();
    out
}

/// `0.0.0.0/0`.
pub fn default_net() -> Ipv4Net {
    Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).expect("0.0.0.0/0")
}

/// `::/0`.
pub fn default_net6() -> Ipv6Net {
    Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0).expect("::/0")
}

/// Réseaux IPv6 qui restent hors du tunnel avec `allow_lan` : lien local, ULA, multicast.
pub fn lan_ranges6() -> Vec<Ipv6Net> {
    ["fe80::/10", "fc00::/7", "ff00::/8"]
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// Exclusions IPv6 du tunnel pour une sortie : les réseaux locaux si `allow_lan`, MOINS `keep` (ex. les préfixes ULA du
/// mesh local et des meshes voisins fédérés).
pub fn lan_exclusions6(allow_lan: bool, keep: &[Ipv6Net]) -> Vec<Ipv6Net> {
    if !allow_lan {
        return Vec::new();
    }
    let mut out = Vec::new();
    for r in lan_ranges6() {
        out.extend(subtract6(r, keep));
    }
    out.sort();
    out.dedup();
    out
}

fn subtract6(net: Ipv6Net, holes: &[Ipv6Net]) -> Vec<Ipv6Net> {
    if holes.iter().any(|h| h.contains(&net)) {
        return Vec::new();
    }
    if !holes.iter().any(|h| net.contains(h)) {
        return vec![net];
    }
    let Ok(mut halves) = net.subnets(net.prefix_len() + 1).map(|it| it.collect::<Vec<_>>()) else {
        return vec![net];
    };
    halves.drain(..).flat_map(|h| subtract6(h, holes)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::{Key32, MeshId};

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    fn cert(roles: &[&str]) -> MemberCert {
        MemberCert {
            version: 1,
            mesh_id: MeshId([1; 16]),
            node_id: NodeId([2; 16]),
            name: "n".into(),
            identity_key: Key32([3; 32]),
            wg_key: Key32([4; 32]),
            mesh_ip: "10.73.0.9".parse().unwrap(),
            routes: vec![],
            roles: roles.iter().map(|s| s.to_string()).collect(),
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: None,
            owner_sub: None,
        }
    }

    fn offer(dns: Option<&str>) -> ExitOffer {
        ExitOffer { v4: true, v6: true, dns: dns.map(|d| d.parse().unwrap()) }
    }

    #[test]
    fn garde_de_role() {
        let o = offer(Some("1.1.1.1"));
        assert!(accept_offer(&cert(&["member"]), Some(&o)).is_none(), "sans rôle exit, l'annonce est ignorée");
        assert!(accept_offer(&cert(&["admin", "authority", "invite"]), Some(&o)).is_none());
        let ok = accept_offer(&cert(&["member", "exit"]), Some(&o)).unwrap();
        assert!(ok.v4 && ok.v6, "IPv6 retenu s'il est offert");
        assert_eq!(ok.dns, Some("1.1.1.1".parse().unwrap()));
        let v4_only = accept_offer(&cert(&["exit"]), Some(&ExitOffer { v4: true, v6: false, dns: None })).unwrap();
        assert!(v4_only.v4 && !v4_only.v6, "IPv6 faux conservé");
        assert!(accept_offer(&cert(&["exit"]), None).is_none());
        assert!(accept_offer(&cert(&["exit"]), Some(&ExitOffer { v4: false, v6: false, dns: None })).is_none());
        assert_eq!(accept_offer(&cert(&["exit"]), Some(&offer(Some("0.0.0.0")))).unwrap().dns, None, "DNS invalide écarté");
    }

    #[test]
    fn kill_switch_et_repli() {
        let g = Some(Duration::from_secs(1));
        let late = Some(EXIT_GRACE + Duration::from_secs(1));
        // rien de choisi
        assert!(!route_wanted(false, true, true, true, None));
        // sortie joignable : route active
        assert!(route_wanted(true, false, true, false, None));
        // sortie perdue : on garde la route pendant le délai de grâce, puis repli direct
        assert!(route_wanted(true, false, false, true, g));
        assert!(!route_wanted(true, false, false, true, late));
        // pas encore établie (démarrage) et sans kill switch : trafic direct
        assert!(!route_wanted(true, false, false, false, g));
        // kill switch : la route reste, même sortie perdue ou jamais vue
        assert!(route_wanted(true, true, false, true, late));
        assert!(route_wanted(true, true, false, false, late));
    }

    #[test]
    fn exclusions_du_reseau_local() {
        assert!(lan_exclusions(false, &[]).is_empty());
        let all = lan_exclusions(true, &[]);
        assert!(all.contains(&net("192.168.0.0/16")) && all.contains(&net("10.0.0.0/8")));
        // l'espace du mesh (10.73.0.0/16) reste dans le tunnel : 10.0.0.0/8 est scindé autour de lui
        let ex = lan_exclusions(true, &[net("10.73.0.0/16")]);
        assert!(!ex.contains(&net("10.0.0.0/8")));
        assert!(ex.iter().all(|n| !n.contains(&"10.73.1.2".parse::<Ipv4Addr>().unwrap())));
        assert!(ex.iter().any(|n| n.contains(&"10.1.2.3".parse::<Ipv4Addr>().unwrap())));
        assert!(ex.iter().any(|n| n.contains(&"10.74.0.1".parse::<Ipv4Addr>().unwrap())));
        assert!(ex.iter().any(|n| n.contains(&"10.72.255.255".parse::<Ipv4Addr>().unwrap())));
        // un sous-réseau de pair dans le LAN reste aussi dans le tunnel
        let ex = lan_exclusions(true, &[net("192.168.100.0/24")]);
        assert!(ex.iter().any(|n| n.contains(&"192.168.1.1".parse::<Ipv4Addr>().unwrap())));
        assert!(ex.iter().all(|n| !n.contains(&"192.168.100.7".parse::<Ipv4Addr>().unwrap())));
    }

    #[test]
    fn exclusions_ipv6_du_reseau_local() {
        assert!(lan_exclusions6(false, &[]).is_empty());
        let ula: Ipv6Net = "fd12:3456:789a::/48".parse().unwrap();
        let ex = lan_exclusions6(true, &[ula]);
        assert!(!ex.contains(&"fc00::/7".parse::<Ipv6Net>().unwrap()), "fc00::/7 scindé autour du /48 ULA du mesh");
        assert!(ex.iter().all(|n| !n.contains(&"fd12:3456:789a::1".parse::<Ipv6Addr>().unwrap())));
        assert!(ex.iter().any(|n| n.contains(&"fd99::1".parse::<Ipv6Addr>().unwrap())));
        assert!(ex.iter().any(|n| n.contains(&"fe80::1".parse::<Ipv6Addr>().unwrap())));
    }

    #[test]
    fn complementaire_pour_android_ancien() {
        let ex = lan_exclusions(true, &[net("10.73.0.0/16")]);
        let comp = complement(&ex);
        let inside = |ip: &str| comp.iter().any(|n| n.contains(&ip.parse::<Ipv4Addr>().unwrap()));
        assert!(inside("8.8.8.8") && inside("1.1.1.1") && inside("10.73.4.4") && inside("172.15.0.1"));
        assert!(!inside("192.168.1.1") && !inside("10.1.1.1") && !inside("172.16.5.5") && !inside("169.254.1.1") && !inside("100.100.0.1"));
        // disjoint
        for (i, a) in comp.iter().enumerate() {
            for b in &comp[i + 1..] {
                assert!(!a.contains(b) && !b.contains(a), "{a} chevauche {b}");
            }
        }
        // sans exclusion : une seule route
        assert_eq!(complement(&[]), vec![default_net()]);
    }

    fn cand(n: u8, online: bool, rtt: Option<u32>) -> Cand {
        Cand { id: NodeId([n; 16]), online, rtt_ms: rtt }
    }

    #[test]
    fn election_avec_hysteresis() {
        let t0 = Instant::now();
        let mut e = Elector::default();
        // première élection : plus petit RTT
        assert_eq!(e.update(&[cand(1, true, Some(40)), cand(2, true, Some(30))], t0), Some(NodeId([2; 16])));
        // l'autre devient meilleure de 5 ms seulement : on ne bascule pas, même après des minutes
        let petit = [cand(1, true, Some(25)), cand(2, true, Some(30))];
        assert_eq!(e.update(&petit, t0 + Duration::from_secs(300)), Some(NodeId([2; 16])));
        // écart de 20 ms (> 10 ms et > 20 %) : attend 30 s
        let grand = [cand(1, true, Some(10)), cand(2, true, Some(30))];
        assert_eq!(e.update(&grand, t0 + Duration::from_secs(400)), Some(NodeId([2; 16])));
        assert_eq!(e.update(&grand, t0 + Duration::from_secs(420)), Some(NodeId([2; 16])), "20 s : trop tôt");
        // l'écart disparaît : le chronomètre repart de zéro
        assert_eq!(e.update(&petit, t0 + Duration::from_secs(425)), Some(NodeId([2; 16])));
        assert_eq!(e.update(&grand, t0 + Duration::from_secs(440)), Some(NodeId([2; 16])));
        assert_eq!(e.update(&grand, t0 + Duration::from_secs(469)), Some(NodeId([2; 16])));
        assert_eq!(e.update(&grand, t0 + Duration::from_secs(471)), Some(NodeId([1; 16])), "30 s tenus");
    }

    #[test]
    fn bascule_immediate_sur_panne() {
        let t0 = Instant::now();
        let mut e = Elector::default();
        assert_eq!(e.update(&[cand(1, true, Some(10)), cand(2, true, Some(80))], t0), Some(NodeId([1; 16])));
        // l'élue tombe : remplacement immédiat, sans attendre les 30 s
        assert_eq!(e.update(&[cand(1, false, Some(10)), cand(2, true, Some(80))], t0 + Duration::from_secs(1)), Some(NodeId([2; 16])));
        // plus rien en ligne : on garde l'élue connue (le kill switch décide du reste)
        assert_eq!(e.update(&[cand(1, false, None), cand(2, false, None)], t0 + Duration::from_secs(2)), Some(NodeId([2; 16])));
        // rien du tout
        assert_eq!(Elector::default().update(&[], t0), None);
    }

    #[test]
    fn hachage_de_flux_stable_et_migration_sur_panne() {
        let udp = |sp: u16| {
            let mut p = ipv4_pkt(6);
            p[20..22].copy_from_slice(&sp.to_be_bytes());
            p[22..24].copy_from_slice(&443u16.to_be_bytes());
            p
        };
        assert_eq!(flow_hash(&udp(5000)), flow_hash(&udp(5000)), "stable");
        assert_ne!(flow_hash(&udp(5000)), flow_hash(&udp(5001)), "un autre flux");
        let ids = [NodeId([1; 16]), NodeId([2; 16]), NodeId([3; 16])];
        let mut parts = [0usize; 3];
        let mut migres = 0;
        for sp in 1000..1600u16 {
            let h = flow_hash(&udp(sp));
            let a = pick_flow(h, ids.iter().copied()).unwrap();
            assert_eq!(a, pick_flow(h, ids.iter().copied()).unwrap(), "un flux reste sur sa sortie");
            parts[ids.iter().position(|x| *x == a).unwrap()] += 1;
            // la sortie 3 tombe : seuls SES flux migrent
            let b = pick_flow(h, ids[..2].iter().copied()).unwrap();
            if a != ids[2] {
                assert_eq!(a, b, "les flux des sorties saines ne bougent pas");
            } else {
                migres += 1;
            }
        }
        assert!(parts.iter().all(|n| *n > 120), "répartition équilibrée : {parts:?}");
        assert_eq!(migres, parts[2]);
    }

    fn ipv4_pkt(proto: u8) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[9] = proto;
        p[12..16].copy_from_slice(&[10, 73, 0, 1]);
        p[16..20].copy_from_slice(&[8, 8, 8, 8]);
        p
    }

    #[test]
    fn route_par_defaut_repartie_par_flux() {
        use crate::routing::RouteTable;
        let (a, b) = (NodeId([1; 16]), NodeId([2; 16]));
        let t = RouteTable::from_entries(vec![(net("0.0.0.0/0"), a), (net("0.0.0.0/0"), b), (net("10.73.0.0/16"), a)]);
        let dst: Ipv4Addr = "8.8.8.8".parse().unwrap();
        let mut seen = std::collections::HashSet::new();
        for h in 0..64u64 {
            let x = t.lookup_flow(dst, || mix(h)).unwrap();
            assert_eq!(x, t.lookup_flow(dst, || mix(h)).unwrap());
            seen.insert(x);
        }
        assert_eq!(seen.len(), 2, "les deux sorties sont utilisées");
        assert_eq!(t.lookup_flow("10.73.1.1".parse().unwrap(), || panic!("pas de hachage hors route par défaut")), Some(a));
    }

    #[test]
    fn choix_sans_sortie_et_modes() {
        assert!(!ExitSelection::default().wanted());
        assert!(ExitSelection { all: true, ..Default::default() }.wanted());
        assert!(ExitSelection { names: vec!["x".into()], ..Default::default() }.wanted());
        assert!(ExitSelection::by_node(Some(NodeId([1; 16])), false, true).wanted());
        assert_eq!(ExitMode::parse("repartition"), Some(ExitMode::Balance));
        assert_eq!(ExitMode::parse("auto"), Some(ExitMode::Auto));
        assert_eq!(ExitMode::parse("fixe"), Some(ExitMode::Fixed));
        assert_eq!(ExitMode::parse("?"), None);
    }

    #[test]
    fn effective_exit_selection_forced_et_verrouillage() {
        let user = ExitSelection::default();
        let forced = mesh_core::EgressPolicy {
            mode: mesh_core::EgressMode::ForcedExit,
            egress_gateways: vec!["gw-siege-1".into(), "gw-siege-2".into()],
            kill_switch_locked: true,
            allow_lan: false,
            ..Default::default()
        };
        let eff = effective_exit_selection(&user, Some(&forced), false);
        assert!(eff.kill_switch, "ForcedExit impose le kill-switch");
        assert!(!eff.allow_lan);
        assert_eq!(eff.names, vec!["gw-siege-1", "gw-siege-2"]);
        assert_eq!(eff.mode, ExitMode::Auto);

        // Verrouillage MDM seul
        let eff_mdm = effective_exit_selection(&user, None, true);
        assert!(eff_mdm.kill_switch, "MDM verrouille le kill-switch");
    }
}
