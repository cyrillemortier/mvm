//! Table de routage (plus long préfixe) et allowed IPs.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::Ipv4Net;
use mesh_core::{EgressPolicy, MemberCert, NodeId};

/// Allowed IPs d'un pair : mesh_ip/32 + routes de son certificat.
pub fn allowed_ips(cert: &MemberCert) -> Vec<Ipv4Net> {
    let mut v = Vec::with_capacity(1 + cert.routes.len());
    if let Ok(n) = Ipv4Net::new(cert.mesh_ip, 32) {
        v.push(n);
    }
    v.extend(cert.routes.iter().copied());
    v
}

pub fn ip_allowed(allowed: &[Ipv4Net], ip: Ipv4Addr) -> bool {
    allowed.iter().any(|n| n.contains(&ip))
}

/// Table triée par longueur de préfixe décroissante.
#[derive(Default, Debug, Clone)]
pub struct RouteTable {
    entries: Vec<(Ipv4Net, NodeId)>,
    /// IPv6 du mesh (Contrats v21) : une adresse (/128) par pair, déduite de son IPv4 ; pas de route IPv6 annoncée.
    v6: HashMap<Ipv6Addr, NodeId>,
    /// Pairs actifs portant la route par défaut IPv6 `::/0` (Contrats v36).
    v6_default: Vec<NodeId>,
    /// Préfixes ULA `/48` du mesh local et des meshes voisins fédérés : une destination dans ces préfixes qui n'est pas
    /// un pair `/128` connu ne part jamais vers la sortie Internet `::/0`.
    v6_local: Vec<ipnet::Ipv6Net>,
}

impl RouteTable {
    pub fn from_entries(mut entries: Vec<(Ipv4Net, NodeId)>) -> Self {
        entries.sort_by(|a, b| {
            b.0.prefix_len()
                .cmp(&a.0.prefix_len())
                .then(a.1.cmp(&b.1))
                .then(a.0.cmp(&b.0))
        });
        Self { entries, v6: HashMap::new(), v6_default: Vec::new(), v6_local: Vec::new() }
    }

    /// Ajoute les adresses IPv6 des pairs.
    pub fn with_v6(mut self, v6: impl IntoIterator<Item = (Ipv6Addr, NodeId)>) -> Self {
        self.v6 = v6.into_iter().collect();
        self
    }

    /// Ajoute les sorties IPv6 par défaut (`::/0`) et les préfixes ULA locaux/fédérés.
    pub fn with_v6_exit(mut self, exits: Vec<NodeId>, local_ulas: Vec<ipnet::Ipv6Net>) -> Self {
        self.v6_default = exits;
        self.v6_local = local_ulas;
        self
    }

    #[allow(dead_code)]
    pub fn v6_defaults(&self) -> &[NodeId] {
        &self.v6_default
    }

    #[allow(dead_code)]
    pub fn v6_locals(&self) -> &[ipnet::Ipv6Net] {
        &self.v6_local
    }

    #[allow(dead_code)]
    pub fn lookup6(&self, ip: Ipv6Addr) -> Option<NodeId> {
        self.lookup6_flow(ip, || 0)
    }

    /// Recherche IPv6 : d'abord le `/128` d'un pair du mesh ou fédéré ; sinon, pour une destination publique hors ULA
    /// locaux, la sortie IPv6 (ou répartition par flux entre plusieurs sorties IPv6, Contrats v36).
    pub fn lookup6_flow(&self, ip: Ipv6Addr, flow: impl FnOnce() -> u64) -> Option<NodeId> {
        if let Some(&id) = self.v6.get(&ip) {
            return Some(id);
        }
        if self.v6_local.iter().any(|n| n.contains(&ip)) || !crate::fedlink::is_public_v6(ip) {
            return None;
        }
        if self.v6_default.is_empty() {
            return None;
        }
        if self.v6_default.len() == 1 {
            return Some(self.v6_default[0]);
        }
        crate::exit::pick_flow(flow(), self.v6_default.iter().copied())
    }

    pub fn iter(&self) -> impl Iterator<Item = (Ipv4Net, NodeId)> + '_ {
        self.entries.iter().copied()
    }

    #[cfg(test)]
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<NodeId> {
        self.entries.iter().find(|(n, _)| n.contains(&ip)).map(|(_, id)| *id)
    }

    /// Comme `lookup`, mais la route par défaut portée par PLUSIEURS pairs (répartition de charge sur les sorties,
    /// Contrats v26) est départagée par le hachage du flux (`flow`, évalué seulement dans ce cas).
    pub fn lookup_flow(&self, ip: Ipv4Addr, flow: impl FnOnce() -> u64) -> Option<NodeId> {
        let (n, id) = self.entries.iter().find(|(n, _)| n.contains(&ip))?;
        if n.prefix_len() == 0 && self.entries.iter().filter(|(m, _)| m.prefix_len() == 0).nth(1).is_some() {
            return crate::exit::pick_flow(flow(), self.entries.iter().filter(|(m, _)| m.prefix_len() == 0).map(|(_, i)| *i));
        }
        Some(*id)
    }
}

/// Routes à installer dans l'OS : routes des pairs hors address_space et hors routes locales.
pub fn compute_sink_routes<'a>(
    peer_routes: impl Iterator<Item = &'a Ipv4Net>,
    space: &Ipv4Net,
    local: &[Ipv4Net],
) -> Vec<Ipv4Net> {
    let mut v: Vec<Ipv4Net> = peer_routes
        .filter(|r| !space.contains(*r) && !local.iter().any(|l| l.contains(*r)))
        .copied()
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Filtre des routes IPv4 candidates selon la visibilité inter-sites Hub & Spoke d'`EgressPolicy`.
///
/// - Si `local_site_id` est `None` (nœud du hub / réseau parent), toutes les routes restent visibles.
/// - Si `local_site_id` est `Some(site_id)`, toute route appartenant ou chevauchant un autre site
///   n'est conservée que si `policy.can_sites_communicate(site_id, &other.site_id)` est vrai.
#[allow(dead_code)]
pub fn filter_visible_site_routes(
    policy: &EgressPolicy,
    local_site_id: Option<&str>,
    routes: &[Ipv4Net],
) -> Vec<Ipv4Net> {
    let Some(src_site) = local_site_id else {
        return routes.to_vec();
    };
    routes
        .iter()
        .copied()
        .filter(|r| {
            if r.prefix_len() == 0 {
                return true;
            }
            policy.site_gateways.iter().all(|site| {
                let overlaps = site
                    .advertised_routes
                    .iter()
                    .any(|sr| sr.contains(r) || r.contains(sr));
                !overlaps || policy.can_sites_communicate(src_site, &site.site_id)
            })
        })
        .collect()
}

/// Vérifie si un paquet IPv4 ou IPv6 est autorisé vis-à-vis des ACL inter-sites d'`EgressPolicy`.
///
/// Décode l'IP de destination, le port L4 (TCP/UDP) et ICMP/ICMPv6, et bloque en *fail-closed*
/// tout routage vers un sous-réseau d'un autre centre non autorisé par `policy.evaluate_intersite_flow`.
#[allow(dead_code)]
pub fn allow_intersite_ipv4_or_ipv6_packet(
    policy: &EgressPolicy,
    local_site_id: Option<&str>,
    pkt: &[u8],
) -> bool {
    let Some((dst_ip, dst_port, is_icmp)) = decode_packet_dst(pkt) else {
        return false;
    };

    let belongs_to_any_site = policy.site_gateways.iter().any(|s| match dst_ip {
        IpAddr::V4(v4) => s.advertised_routes.iter().any(|r| r.contains(&v4)),
        IpAddr::V6(v6) => s.advertised_routes_v6.iter().any(|r| r.contains(&v6)),
    });

    if !belongs_to_any_site {
        return true;
    }

    match local_site_id {
        Some(src_site) => policy.evaluate_intersite_flow(src_site, dst_ip, dst_port, is_icmp),
        None => true,
    }
}

#[allow(dead_code)]
fn decode_packet_dst(pkt: &[u8]) -> Option<(IpAddr, Option<u16>, bool)> {
    let first = *pkt.first()?;
    match first >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if total_len < ihl {
                return None;
            }
            let end = total_len.min(pkt.len());
            let proto = pkt[9];
            let frag_offset = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let payload = &pkt[ihl..end];
            let (dst_port, is_icmp) = match proto {
                1 => (None, true),
                6 | 17 => {
                    let port = if frag_offset == 0 && payload.len() >= 4 {
                        Some(u16::from_be_bytes([payload[2], payload[3]]))
                    } else {
                        None
                    };
                    (port, false)
                }
                _ => (None, false),
            };
            Some((dst_ip, dst_port, is_icmp))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let dst_bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
            let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));
            let mut next_hdr = pkt[6];
            let mut offset = 40usize;
            let mut fragmented = false;
            for _ in 0..8 {
                match next_hdr {
                    0 | 43 | 60 => {
                        let ext_len = usize::from(*pkt.get(offset + 1)?).checked_add(1)? * 8;
                        next_hdr = *pkt.get(offset)?;
                        offset = offset.checked_add(ext_len)?;
                        if offset > pkt.len() {
                            return None;
                        }
                    }
                    44 => {
                        if offset + 8 > pkt.len() {
                            return None;
                        }
                        let frag_off =
                            u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]) >> 3;
                        next_hdr = pkt[offset];
                        offset += 8;
                        if frag_off != 0 {
                            fragmented = true;
                            break;
                        }
                    }
                    _ => break,
                }
            }
            let (dst_port, is_icmp) = match next_hdr {
                58 => (None, true),
                6 | 17 => {
                    let port = if !fragmented && offset + 4 <= pkt.len() {
                        Some(u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]))
                    } else {
                        None
                    };
                    (port, false)
                }
                _ => (None, false),
            };
            Some((dst_ip, dst_port, is_icmp))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    #[test]
    fn longest_prefix() {
        let a = NodeId([1; 16]);
        let b = NodeId([2; 16]);
        let t = RouteTable::from_entries(vec![
            (net("192.168.0.0/16"), a),
            (net("192.168.1.0/24"), b),
            (net("10.73.0.2/32"), a),
        ]);
        assert_eq!(t.lookup("192.168.1.5".parse().unwrap()), Some(b));
        assert_eq!(t.lookup("192.168.2.5".parse().unwrap()), Some(a));
        assert_eq!(t.lookup("10.73.0.2".parse().unwrap()), Some(a));
        assert_eq!(t.lookup("8.8.8.8".parse().unwrap()), None);
    }

    #[test]
    fn route_ipv6_par_adresse() {
        let (a, b) = (NodeId([1; 16]), NodeId([2; 16]));
        let (ia, ib): (Ipv6Addr, Ipv6Addr) = ("fd00::a49:2".parse().unwrap(), "fd00::a49:3".parse().unwrap());
        let t = RouteTable::default().with_v6([(ia, a), (ib, b)]);
        assert_eq!(t.lookup6(ia), Some(a));
        assert_eq!(t.lookup6(ib), Some(b));
        assert_eq!(t.lookup6("fd00::a49:4".parse().unwrap()), None);
        assert_eq!(t.lookup6("2001:db8::1".parse().unwrap()), None, "pas de route par défaut IPv6");
    }

    #[test]
    fn sortie_ipv6_par_defaut_et_repartition_par_flux() {
        let (peer, e1, e2) = (NodeId([1; 16]), NodeId([2; 16]), NodeId([3; 16]));
        let ip_peer: Ipv6Addr = "fd00::a49:2".parse().unwrap();
        let ula: ipnet::Ipv6Net = "fd00::/48".parse().unwrap();
        let pub_dst: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let t = RouteTable::default()
            .with_v6([(ip_peer, peer)])
            .with_v6_exit(vec![e1], vec![ula]);
        assert_eq!(t.v6_defaults(), &[e1]);
        assert_eq!(t.v6_locals(), &[ula]);
        assert_eq!(t.lookup6(ip_peer), Some(peer), "le pair /128 gagne toujours");
        assert_eq!(t.lookup6("fd00::9999".parse().unwrap()), None, "ULA inconnu : jamais vers la sortie");
        assert_eq!(t.lookup6("fd99::1".parse().unwrap()), None, "autre ULA : non public");
        assert_eq!(t.lookup6("fe80::1".parse().unwrap()), None, "lien-local : jamais vers la sortie");
        assert_eq!(t.lookup6("2001:db8::1".parse().unwrap()), None, "documentation : non public");
        assert_eq!(t.lookup6(pub_dst), Some(e1), "destination publique -> sortie IPv6");

        // Répartition par flux entre 2 sorties IPv6
        let t2 = RouteTable::default()
            .with_v6([(ip_peer, peer)])
            .with_v6_exit(vec![e1, e2], vec![ula]);
        let mut seen = std::collections::HashSet::new();
        for h in 0..64u64 {
            let x = t2.lookup6_flow(pub_dst, || h.wrapping_mul(0x9e37_79b9_7f4a_7c15)).unwrap();
            seen.insert(x);
        }
        assert_eq!(seen.len(), 2, "les deux sorties IPv6 sont utilisées");
    }

    #[test]
    fn sortie_par_defaut_et_routes_specifiques() {
        let (exit, sub, peer) = (NodeId([1; 16]), NodeId([2; 16]), NodeId([3; 16]));
        let t = RouteTable::from_entries(vec![
            (net("0.0.0.0/0"), exit),
            (net("10.73.0.0/16"), peer),
            (net("192.168.100.0/24"), sub),
        ]);
        assert_eq!(t.lookup("8.8.8.8".parse().unwrap()), Some(exit));
        assert_eq!(t.lookup("10.73.4.4".parse().unwrap()), Some(peer), "le mesh reste sur son pair");
        assert_eq!(t.lookup("192.168.100.9".parse().unwrap()), Some(sub), "le sous-réseau reste sur son routeur");
        // le 0.0.0.0/0 de la sortie n'est jamais une route système « sous-réseau de pair »
        let r = [net("0.0.0.0/0"), net("192.168.100.0/24")];
        let out = compute_sink_routes(r.iter().filter(|n| n.prefix_len() > 0), &net("10.73.0.0/16"), &[]);
        assert_eq!(out, vec![net("192.168.100.0/24")]);
    }

    #[test]
    fn sink_routes_filtering() {
        let space = net("10.73.0.0/16");
        let rs = [net("10.73.5.0/24"), net("192.168.1.0/24"), net("172.16.0.0/12"), net("192.168.1.0/24")];
        let out = compute_sink_routes(rs.iter(), &space, &[net("172.16.0.0/12")]);
        assert_eq!(out, vec![net("192.168.1.0/24")]);
    }

    fn make_ipv4_pkt(dst: Ipv4Addr, proto: u8, dst_port: u16) -> Vec<u8> {
        let total = if matches!(proto, 6 | 17) { 24u16 } else { 20u16 };
        let mut pkt = vec![0u8; usize::from(total)];
        pkt[0] = 0x45; // v4, IHL=5 (20B)
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&[192, 168, 10, 5]);
        pkt[16..20].copy_from_slice(&dst.octets());
        if matches!(proto, 6 | 17) {
            pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        }
        pkt
    }

    fn make_ipv6_pkt(dst: Ipv6Addr, next_hdr: u8, dst_port: u16) -> Vec<u8> {
        let l4_len = if matches!(next_hdr, 6 | 17) { 4usize } else { 0usize };
        let mut pkt = vec![0u8; 40 + l4_len];
        pkt[0] = 0x60; // v6
        pkt[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
        pkt[6] = next_hdr;
        pkt[8..24].copy_from_slice(&"fd10:1::5".parse::<Ipv6Addr>().unwrap().octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        if matches!(next_hdr, 6 | 17) {
            pkt[40..42].copy_from_slice(&12345u16.to_be_bytes());
            pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
        }
        pkt
    }

    #[test]
    fn filtrage_routes_et_paquets_intersites_v4_v6() {
        use mesh_core::egress::{InterSiteSubnetRule, SiteGatewayConfig};

        let pol = EgressPolicy {
            site_gateways: vec![
                SiteGatewayConfig {
                    site_id: "lyon".into(),
                    site_name: "Lyon".into(),
                    gateway_node: "gw-lyon".into(),
                    advertised_routes: vec![net("192.168.10.0/24")],
                    advertised_routes_v6: vec!["fd10:0:1::/48".parse().unwrap()],
                    allowed_peer_sites: vec!["grenoble".into()],
                    allow_egress_via_parent: true,
                    subnet_acls: vec![],
                },
                SiteGatewayConfig {
                    site_id: "grenoble".into(),
                    site_name: "Grenoble".into(),
                    gateway_node: "gw-grenoble".into(),
                    advertised_routes: vec![net("192.168.20.0/24")],
                    advertised_routes_v6: vec!["fd10:0:2::/48".parse().unwrap()],
                    allowed_peer_sites: vec!["lyon".into()],
                    allow_egress_via_parent: true,
                    subnet_acls: vec![
                        InterSiteSubnetRule {
                            dst_cidr: "192.168.20.10/32".parse().unwrap(),
                            allowed_ports: vec![443],
                            allow_icmp: true,
                        },
                        InterSiteSubnetRule {
                            dst_cidr: "fd10:0:2:1::/64".parse().unwrap(),
                            allowed_ports: vec![5432],
                            allow_icmp: false,
                        },
                    ],
                },
                SiteGatewayConfig {
                    site_id: "annecy".into(),
                    site_name: "Annecy".into(),
                    gateway_node: "gw-annecy".into(),
                    advertised_routes: vec![net("192.168.30.0/24")],
                    advertised_routes_v6: vec!["fd10:0:3::/48".parse().unwrap()],
                    allowed_peer_sites: vec![],
                    allow_egress_via_parent: true,
                    subnet_acls: vec![],
                },
            ],
            ..EgressPolicy::default()
        };

        let all = vec![
            net("0.0.0.0/0"),
            net("10.73.0.0/16"),
            net("192.168.10.0/24"),
            net("192.168.20.0/24"),
            net("192.168.30.0/24"),
        ];
        // Depuis Lyon : Annecy (192.168.30.0/24) est filtrée, les autres restent visibles
        assert_eq!(
            filter_visible_site_routes(&pol, Some("lyon"), &all),
            vec![
                net("0.0.0.0/0"),
                net("10.73.0.0/16"),
                net("192.168.10.0/24"),
                net("192.168.20.0/24"),
            ]
        );
        // Depuis le hub (None) : tout reste visible
        assert_eq!(filter_visible_site_routes(&pol, None, &all), all);

        // IPv4 : Lyon -> Grenoble 192.168.20.10:443 & ICMP autorisés, port 22 & Annecy bloqués
        assert!(allow_intersite_ipv4_or_ipv6_packet(
            &pol,
            Some("lyon"),
            &make_ipv4_pkt("192.168.20.10".parse().unwrap(), 6, 443)
        ));
        assert!(allow_intersite_ipv4_or_ipv6_packet(
            &pol,
            Some("lyon"),
            &make_ipv4_pkt("192.168.20.10".parse().unwrap(), 1, 0)
        ));
        assert!(!allow_intersite_ipv4_or_ipv6_packet(
            &pol,
            Some("lyon"),
            &make_ipv4_pkt("192.168.20.10".parse().unwrap(), 6, 22)
        ));
        assert!(!allow_intersite_ipv4_or_ipv6_packet(
            &pol,
            Some("lyon"),
            &make_ipv4_pkt("192.168.30.5".parse().unwrap(), 6, 443)
        ));
        // Destination hors site (egress/mesh) non bloquée par l'ACL inter-sites
        assert!(allow_intersite_ipv4_or_ipv6_packet(
            &pol,
            Some("lyon"),
            &make_ipv4_pkt("8.8.8.8".parse().unwrap(), 6, 443)
        ));

        // IPv6 : Lyon -> Grenoble fd10:0:2:1::5:5432 autorisé, ICMPv6 & Annecy bloqués
        assert!(allow_intersite_ipv4_or_ipv6_packet(
            &pol,
            Some("lyon"),
            &make_ipv6_pkt("fd10:0:2:1::5".parse().unwrap(), 6, 5432)
        ));
        assert!(!allow_intersite_ipv4_or_ipv6_packet(
            &pol,
            Some("lyon"),
            &make_ipv6_pkt("fd10:0:2:1::5".parse().unwrap(), 58, 0)
        ));
        assert!(!allow_intersite_ipv4_or_ipv6_packet(
            &pol,
            Some("lyon"),
            &make_ipv6_pkt("fd10:0:3::10".parse().unwrap(), 6, 443)
        ));
        // Hub (None) autorisé vers Annecy
        assert!(allow_intersite_ipv4_or_ipv6_packet(
            &pol,
            None,
            &make_ipv6_pkt("fd10:0:3::10".parse().unwrap(), 6, 443)
        ));
    }
}
