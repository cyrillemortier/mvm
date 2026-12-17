//! IPv6 du mesh (Contrats v21) : adresses déduites, sans rien changer au certificat.
//!
//! Chaque mesh reçoit un préfixe ULA /48 (RFC 4193 : `fd` + 40 bits) dérivé de son `mesh_id` par SHA-256. L'adresse d'un nœud est
//! `<préfixe /48>:0:0:0:<IPv4 du nœud sur 32 bits>` : dans le sous-réseau 0 (le /64 du mesh), les 32 bits de poids faible portent
//! l'IPv4 (`fdXX:XXXX:XXXX::a49:5` pour `10.73.0.5`). Chaque nœud calcule donc l'IPv6 de tout pair depuis son certificat ; un nœud
//! ancien, qui ne connaît pas ce calcul, ignore simplement l'IPv6. Logique pure, sans E/S.

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::Ipv6Net;
use sha2::{Digest, Sha256};

use crate::MeshId;

/// Étiquette de séparation de domaine du hachage (le même `mesh_id` ne sert à rien d'autre ici).
const DOMAIN: &[u8] = b"rust-mesh/ula-prefix/v1";

/// Hôte (32 bits de poids faible) du résolveur du mesh dans le /64 : `<préfixe>::53`. Jamais une IPv4 de nœud (0.0.0.83).
const DNS_HOST: u32 = 0x53;

/// Préfixe ULA /48 du mesh : `fd` suivi de 40 bits tirés de `SHA-256("rust-mesh/ula-prefix/v1" || mesh_id)` (RFC 4193 §3.2.2,
/// qui prend les 40 derniers bits d'un hachage SHA-1 ; ici SHA-256, premiers 40 bits). Stable : ne dépend que du `mesh_id`.
pub fn mesh_prefix(mesh_id: &MeshId) -> Ipv6Net {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(mesh_id.0);
    let d = h.finalize();
    let mut o = [0u8; 16];
    o[0] = 0xfd;
    o[1..6].copy_from_slice(&d[..5]);
    Ipv6Net::new(Ipv6Addr::from(o), 48).expect("préfixe 48 valide")
}

/// Sous-réseau /64 du mesh (sous-réseau 0 du /48) : celui de l'adresse de l'interface.
pub fn mesh_subnet(prefix: &Ipv6Net) -> Ipv6Net {
    Ipv6Net::new(prefix.network(), 64).expect("préfixe 64 valide")
}

fn with_host(prefix: &Ipv6Net, host: u32) -> Ipv6Addr {
    let mut o = prefix.network().octets();
    o[12..16].copy_from_slice(&host.to_be_bytes());
    Ipv6Addr::from(o)
}

/// IPv6 d'un nœud : `<préfixe /48>::<IPv4 sur 32 bits>`.
pub fn node_ip6(prefix: &Ipv6Net, ip4: Ipv4Addr) -> Ipv6Addr {
    with_host(prefix, u32::from(ip4))
}

/// Raccourci : IPv6 du nœud d'IPv4 `ip4` dans le mesh `mesh_id`.
pub fn mesh_ip6(mesh_id: &MeshId, ip4: Ipv4Addr) -> Ipv6Addr {
    node_ip6(&mesh_prefix(mesh_id), ip4)
}

/// Adresse du résolveur du mesh en IPv6 : `<préfixe /48>::53`.
pub fn dns_ip6(prefix: &Ipv6Net) -> Ipv6Addr {
    with_host(prefix, DNS_HOST)
}

/// L'IPv4 qu'encode une adresse du mesh (réciproque de [`node_ip6`]) ; `None` hors du /64 du mesh.
pub fn ip4_of(prefix: &Ipv6Net, ip6: Ipv6Addr) -> Option<Ipv4Addr> {
    let (a, p) = (ip6.octets(), prefix.network().octets());
    (a[..12] == p[..12]).then(|| Ipv4Addr::new(a[12], a[13], a[14], a[15]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> MeshId {
        MeshId([n; 16])
    }

    #[test]
    fn prefixe_ula_rfc4193() {
        let p = mesh_prefix(&id(7));
        assert_eq!(p.prefix_len(), 48);
        assert_eq!(p.network().octets()[0], 0xfd, "fd00::/8 (L = 1)");
        // fc00::/7 : préfixe ULA localement attribué
        assert_eq!(p.network().segments()[0] & 0xfe00, 0xfc00);
        assert!(p.network().octets()[6..].iter().all(|b| *b == 0), "sous-réseau et hôte à zéro");
    }

    #[test]
    fn prefixe_stable_et_distinct() {
        assert_eq!(mesh_prefix(&id(1)), mesh_prefix(&id(1)));
        assert_ne!(mesh_prefix(&id(1)), mesh_prefix(&id(2)));
        // valeur de référence : un changement de dérivation casserait l'adressage de tous les meshes existants
        let mut h = Sha256::new();
        h.update(b"rust-mesh/ula-prefix/v1");
        h.update([1u8; 16]);
        let d = h.finalize();
        let o = mesh_prefix(&id(1)).network().octets();
        assert_eq!(&o[1..6], &d[..5]);
    }

    #[test]
    fn adresse_du_noeud() {
        let p = mesh_prefix(&id(3));
        let a = node_ip6(&p, Ipv4Addr::new(10, 73, 0, 5));
        let o = a.octets();
        assert_eq!(&o[..6], &p.network().octets()[..6]);
        assert_eq!(&o[6..12], &[0; 6]);
        assert_eq!(&o[12..], &[10, 73, 0, 5]);
        assert!(a.to_string().ends_with("::a49:5"), "{a}");
        assert!(mesh_subnet(&p).contains(&a));
        assert_eq!(ip4_of(&p, a), Some(Ipv4Addr::new(10, 73, 0, 5)));
        assert_eq!(ip4_of(&p, "fd00::1".parse().unwrap()), None);
        assert_ne!(a, node_ip6(&p, Ipv4Addr::new(10, 73, 0, 6)));
        assert_eq!(mesh_ip6(&id(3), Ipv4Addr::new(10, 73, 0, 5)), a);
    }

    #[test]
    fn resolveur_en_ipv6() {
        let p = mesh_prefix(&id(3));
        let d = dns_ip6(&p);
        assert!(d.to_string().ends_with("::53"), "{d}");
        assert!(mesh_subnet(&p).contains(&d));
        // jamais l'adresse d'un nœud (0.0.0.83 n'est pas dans un espace d'adresses de mesh)
        assert_eq!(ip4_of(&p, d), Some(Ipv4Addr::new(0, 0, 0, 83)));
    }
}
