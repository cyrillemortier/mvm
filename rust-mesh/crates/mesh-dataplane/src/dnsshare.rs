//! DNS partagés annoncés par les nœuds (Contrats v25) : logique pure, sans E/S.
//!
//! - garde de rôle et de joignabilité : une annonce n'est retenue que si le certificat vérifié de l'émetteur porte le rôle `dns`
//!   et si chaque serveur est joignable par le mesh à travers CE nœud (son IP mesh, ou une IP d'une route qu'il annonce) ;
//! - choix : plus long suffixe, puis pair connecté, puis plus petit RTT, puis plus petit `node_id` (stable).

use std::net::IpAddr;

use mesh_core::dns::{DnsRoute, MAX_SHARE_DOMAINS, MAX_SHARE_SERVERS, domain_covers, normalize_domain};
use mesh_core::{MemberCert, NodeId};

/// Valide une annonce de `cert` : rend les routes retenues et les avertissements (rôle absent, serveur injoignable…).
/// Sert aussi à l'annonce locale (le nœud filtre ce qu'il émet comme le feront ses pairs).
pub fn validate(cert: &MemberCert, routes: &[DnsRoute]) -> (Vec<DnsRoute>, Vec<String>) {
    let mut warns = Vec::new();
    if routes.is_empty() {
        return (Vec::new(), warns);
    }
    if !cert.can_dns() {
        warns.push("DNS partagés ignorés : le certificat n'a pas le rôle `dns`".to_string());
        return (Vec::new(), warns);
    }
    let mut out: Vec<DnsRoute> = Vec::new();
    for r in routes.iter().take(MAX_SHARE_DOMAINS) {
        let Some(domain) = normalize_domain(&r.domain).filter(|d| *d == r.domain) else {
            warns.push(format!("DNS partagé ignoré : domaine invalide « {} »", r.domain));
            continue;
        };
        if out.iter().any(|o| o.domain == domain) {
            continue;
        }
        let mut servers = Vec::new();
        for s in r.servers.iter().take(MAX_SHARE_SERVERS) {
            match reachable(cert, *s) {
                Ok(()) => servers.push(*s),
                Err(why) => warns.push(format!("DNS partagé « {domain} » : serveur {s} ignoré ({why})")),
            }
        }
        if servers.is_empty() {
            warns.push(format!("DNS partagé « {domain} » ignoré : aucun serveur joignable par ce nœud"));
        } else {
            out.push(DnsRoute { domain, servers });
        }
    }
    (out, warns)
}

fn reachable(cert: &MemberCert, ip: IpAddr) -> Result<(), &'static str> {
    let IpAddr::V4(v4) = ip else { return Err("IPv4 seulement") };
    if v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast() {
        return Err("adresse inutilisable");
    }
    if v4 == cert.mesh_ip || cert.routes.iter().any(|n| n.contains(&v4)) {
        Ok(())
    } else {
        Err("ni l'IP mesh du nœud ni dans une route qu'il annonce")
    }
}

/// Une route DNS annoncée par un pair, avec son état de liaison (entrée du choix).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub node_id: NodeId,
    pub name: String,
    pub domain: String,
    pub servers: Vec<IpAddr>,
    pub connected: bool,
    pub rtt_ms: Option<u32>,
}

fn order(a: &Offer, b: &Offer) -> std::cmp::Ordering {
    (!a.connected, a.rtt_ms.unwrap_or(u32::MAX), a.node_id).cmp(&(!b.connected, b.rtt_ms.unwrap_or(u32::MAX), b.node_id))
}

/// Offres du plus long domaine couvrant `name` (minuscules, sans point final), de la meilleure à la moins bonne.
/// Vide : aucun domaine partagé ne couvre ce nom.
pub fn ranked<'a>(offers: &'a [Offer], name: &str) -> Vec<&'a Offer> {
    let best_len = offers.iter().filter(|o| domain_covers(&o.domain, name)).map(|o| if o.domain == "." { 0 } else { o.domain.len() }).max();
    let Some(best_len) = best_len else { return Vec::new() };
    let mut v: Vec<&Offer> = offers
        .iter()
        .filter(|o| domain_covers(&o.domain, name) && (if o.domain == "." { 0 } else { o.domain.len() }) == best_len)
        .collect();
    v.sort_by(|a, b| order(a, b));
    v
}

/// Serveurs à essayer pour `name`, dans l'ordre : ceux du meilleur nœud, puis des suivants (sans doublon).
pub fn servers_for(offers: &[Offer], name: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for o in ranked(offers, name) {
        for s in &o.servers {
            if !out.contains(s) {
                out.push(*s);
            }
        }
    }
    out
}

/// Pour chaque (domaine, nœud), l'offre est-elle celle utilisée (la première de son domaine) ? Rend les identifiants `(domain, node_id)` utilisés.
pub fn used(offers: &[Offer]) -> Vec<(String, NodeId)> {
    let mut domains: Vec<&str> = offers.iter().map(|o| o.domain.as_str()).collect();
    domains.sort_unstable();
    domains.dedup();
    domains
        .into_iter()
        .filter_map(|d| {
            let mut v: Vec<&Offer> = offers.iter().filter(|o| o.domain == d).collect();
            v.sort_by(|a, b| order(a, b));
            v.first().map(|o| (d.to_string(), o.node_id))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(roles: &[&str], mesh_ip: &str, routes: &[&str]) -> MemberCert {
        MemberCert {
            version: 1,
            mesh_id: mesh_core::MeshId([1; 16]),
            node_id: NodeId([2; 16]),
            name: "pod".into(),
            identity_key: mesh_core::Key32([0; 32]),
            wg_key: mesh_core::Key32([0; 32]),
            mesh_ip: mesh_ip.parse().unwrap(),
            routes: routes.iter().map(|s| s.parse().unwrap()).collect(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: None,
            owner_sub: None,
        }
    }

    fn route(s: &str) -> DnsRoute {
        mesh_core::dns::parse_dns_route(s).unwrap()
    }

    #[test]
    fn annonce_sans_role_dns_ignoree() {
        let (v, w) = validate(&cert(&["exit", "authority"], "10.73.0.1", &["192.168.100.0/24"]), &[route("priv.example.internal=192.168.100.200")]);
        assert!(v.is_empty());
        assert!(w[0].contains("rôle `dns`"), "{w:?}");
    }

    #[test]
    fn serveur_joignable_par_route_ou_ip_mesh() {
        let c = cert(&["dns"], "10.73.0.1", &["192.168.100.0/24"]);
        let (v, w) = validate(
            &c,
            &[
                route("priv.example.internal=192.168.100.200,8.8.8.8,10.73.0.1"),
                route("autre.lan=8.8.8.8"),
                route("PRIV.mortier.live=192.168.100.201"), // doublon : ignoré
            ],
        );
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].servers, ["192.168.100.200".parse::<IpAddr>().unwrap(), "10.73.0.1".parse().unwrap()]);
        assert!(w.iter().any(|x| x.contains("8.8.8.8")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("autre.lan") && x.contains("aucun serveur")), "{w:?}");
        // IPv6 et adresses inutilisables écartées
        let (v, _) = validate(&c, &[DnsRoute { domain: "a.b".into(), servers: vec!["fd00::1".parse().unwrap(), "0.0.0.0".parse().unwrap()] }]);
        assert!(v.is_empty());
        // domaine non normalisé par l'émetteur : refusé
        let (v, _) = validate(&c, &[DnsRoute { domain: "Priv.Example.Internal".into(), servers: vec!["192.168.100.200".parse().unwrap()] }]);
        assert!(v.is_empty());
    }

    #[test]
    fn annonce_bornee() {
        let c = cert(&["dns"], "10.73.0.1", &["192.168.0.0/16"]);
        let routes: Vec<DnsRoute> = (0..20).map(|i| DnsRoute { domain: format!("d{i}.lan"), servers: (1..=9).map(|n| format!("192.168.0.{n}").parse().unwrap()).collect() }).collect();
        let (v, _) = validate(&c, &routes);
        assert_eq!(v.len(), MAX_SHARE_DOMAINS);
        assert!(v.iter().all(|r| r.servers.len() == MAX_SHARE_SERVERS));
    }

    fn offer(n: u8, domain: &str, servers: &[&str], connected: bool, rtt: Option<u32>) -> Offer {
        Offer { node_id: NodeId([n; 16]), name: format!("n{n}"), domain: domain.into(), servers: servers.iter().map(|s| s.parse().unwrap()).collect(), connected, rtt_ms: rtt }
    }

    #[test]
    fn plus_long_suffixe_gagne() {
        let o = vec![
            offer(1, "mortier.live", &["10.0.0.1"], true, Some(5)),
            offer(2, "priv.example.internal", &["10.0.0.2"], false, None),
            offer(3, ".", &["10.0.0.3"], true, Some(1)),
        ];
        assert_eq!(servers_for(&o, "x.priv.example.internal"), ["10.0.0.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(servers_for(&o, "www.mortier.live"), ["10.0.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(servers_for(&o, "example.org"), ["10.0.0.3".parse::<IpAddr>().unwrap()], "le DNS par défaut passe en dernier");
        assert!(servers_for(&o[..2], "example.org").is_empty());
        assert!(servers_for(&o, "priv.example.internal.evil.org").iter().all(|s| *s == "10.0.0.3".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn pair_connecte_puis_plus_petit_rtt() {
        let o = vec![
            offer(1, "priv.lan", &["10.0.0.1"], false, Some(1)),
            offer(2, "priv.lan", &["10.0.0.2"], true, Some(80)),
            offer(3, "priv.lan", &["10.0.0.3"], true, Some(20)),
            offer(4, "priv.lan", &["10.0.0.3", "10.0.0.4"], true, None),
        ];
        let s = servers_for(&o, "a.priv.lan");
        let want: Vec<IpAddr> = ["10.0.0.3", "10.0.0.2", "10.0.0.4", "10.0.0.1"].iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(s, want, "connecté d'abord, RTT croissant, sans doublon de serveur");
        assert_eq!(used(&o), [("priv.lan".to_string(), NodeId([3; 16]))]);
    }
}
