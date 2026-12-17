//! Services protégés (Contrats v29 SSH, v30 écran) : le démon ne lance AUCUN serveur (SSH, VNC, RDP), il s'appuie sur celui du système
//! et filtre ici l'accès à son port TCP via l'interface mesh. Un paquet TCP à destination du port d'un service annoncé, sur une adresse
//! mesh de CE nœud, venant d'un pair non autorisé est abandonné (plan de données, avant l'écriture dans la TUN). Les autres ports et
//! les autres destinations (routage, sortie Internet) ne sont pas touchés. Chaque service a son numéro (`SVC_*`, un bit par pair).

use std::net::{Ipv4Addr, Ipv6Addr};

use mesh_core::{MemberCert, NodeRole, RemoteControlKind};
use crate::consent::ConsentManager;

/// Réglage SSH de ce nœud (décidé par `mesh-node`, `node.toml` `[capabilities]`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshConfig {
    /// Port du serveur SSH du système (défaut 22).
    pub port: u16,
    /// Clé d'hôte publique `ssh-ed25519 AAAA…` lue (fichier `.pub`), si elle a pu l'être.
    pub host_key: Option<String>,
    /// Noms de nœuds autorisés EN PLUS du même propriétaire (insensible à la casse), `*` = tout membre.
    pub allow: Vec<String>,
}

/// « Même propriétaire » : `owner_sub` identique si les deux certificats en ont un ; sinon `owner` identique si aucun n'a de `sub` ;
/// un nœud sans propriétaire n'est jamais du même propriétaire qu'un autre (même règle que le partage de fichiers).
pub fn same_owner(a: &MemberCert, b: &MemberCert) -> bool {
    match (&a.owner_sub, &b.owner_sub) {
        (Some(x), Some(y)) => x == y,
        (None, None) => matches!((&a.owner, &b.owner), (Some(x), Some(y)) if x == y),
        _ => false,
    }
}

/// Le pair `peer` peut-il joindre le service de `own` ? Même propriétaire, ou nommé dans `allow`, ou étiquette `tag:<nom>`, ou `*`.
pub fn peer_allowed(own: &MemberCert, peer: &MemberCert, allow: &[String]) -> bool {
    same_owner(own, peer)
        || allow.iter().any(|a| {
            let a = a.trim();
            a == "*"
                || a.eq_ignore_ascii_case(&peer.name)
                || (a.len() > 4
                    && a.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tag:"))
                    && peer.roles.iter().any(|r| r.eq_ignore_ascii_case(a)))
        })
}

/// Évaluation complète `v0.13.0` avec cloisonnement `mesh_id`, asymétrie `Admin` / `Endpoint`
/// et consentement explicite de l'`Endpoint` (mode fail-closed) :
///
/// 1. **Cloisonnement strict par réseau** : `own.mesh_id != peer.mesh_id` → toujours refusé.
/// 2. **`Endpoint → Admin`** : **toujours bloqué** (fail-closed), même avec `same_owner` ou `allow = ["*"]`.
/// 3. **`Endpoint → Endpoint`** : bloqué par défaut ; uniquement autorisé si explicitement nommé (ou par `tag:`) dans `allow` (jamais via `*`).
/// 4. **`Admin → Endpoint`** : autorisé uniquement si un consentement explicite actif existe pour `(peer.node_id, kind)` (ou si `consent.unattended == true`).
/// 5. **`Admin → Admin`** (inclut les certificats historiques sans rôle `endpoint`) : règle historique [`peer_allowed`].
pub fn peer_allowed_with_role_and_consent(
    own: &MemberCert,
    peer: &MemberCert,
    allow: &[String],
    kind: RemoteControlKind,
    consent: &ConsentManager,
    now: u64,
) -> bool {
    if own.mesh_id != peer.mesh_id {
        return false;
    }
    match (peer.node_role(), own.node_role()) {
        // Un Endpoint ne peut JAMAIS initier SSH / accès distant vers un Admin.
        (NodeRole::Endpoint, NodeRole::Admin) => false,
        // Un Endpoint vers un autre Endpoint : refusé par défaut sauf autorisation nominative ou par tag explicite.
        (NodeRole::Endpoint, NodeRole::Endpoint) => allow.iter().any(|a| {
            let a = a.trim();
            a != "*"
                && (a.eq_ignore_ascii_case(&peer.name)
                    || (a.len() > 4
                        && a.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tag:"))
                        && peer.roles.iter().any(|r| r.eq_ignore_ascii_case(a))))
        }),
        // Un Admin vers un Endpoint : autorisé uniquement avec consentement actif (ou mode unattended).
        (NodeRole::Admin, NodeRole::Endpoint) => consent.is_consented(&peer.node_id, kind, now),
        // Admin vers Admin (ou nœuds historiques rétrocompatibles) : règle existante.
        (NodeRole::Admin, NodeRole::Admin) => peer_allowed(own, peer, allow),
    }
}

/// Réglage « écran » de ce nœud (décidé par `mesh-node`, `node.toml` `[capabilities]`, Contrats v30).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScreenConfig {
    /// Protocole annoncé : `vnc` ou `rdp`.
    pub proto: String,
    /// Port TCP du serveur de bureau à distance du système (défaut 5900 pour vnc, 3389 pour rdp).
    pub port: u16,
    /// Noms de nœuds autorisés EN PLUS du même propriétaire, `*` = tout membre.
    pub allow: Vec<String>,
}

/// Numéros des services protégés (bit dans le masque d'un pair, case dans [`ServiceGuard::ports`]).
pub const SVC_SSH: usize = 0;
pub const SVC_SCREEN: usize = 1;
/// Nombre de services protégés possibles.
pub const SVC_COUNT: usize = 2;

/// Filtre du plan de données : adresses mesh de ce nœud et port TCP de chaque service annoncé (0 = service non annoncé).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceGuard {
    pub ports: [u16; SVC_COUNT],
    pub ip4: Ipv4Addr,
    pub ip6: Option<Ipv6Addr>,
}

impl ServiceGuard {
    /// Masque (bit `1 << SVC_*`) des services visés par `pkt` (paquet IP déchiffré : TCP vers un port de service, sur une adresse mesh de
    /// ce nœud). 0 si rien n'est visé, ou si le paquet est illisible ou d'un autre protocole.
    pub fn targets(&self, pkt: &[u8]) -> u8 {
        match pkt.first().map(|b| b >> 4) {
            Some(4) => self.v4(pkt),
            Some(6) => self.v6(pkt),
            _ => 0,
        }
    }

    /// Vrai si `pkt` vise au moins un service que le pair (masque `ok` des services autorisés) n'a pas le droit de joindre.
    pub fn denies(&self, ok: u8, pkt: &[u8]) -> bool {
        self.targets(pkt) & !ok != 0
    }

    fn mask(&self, port: u16) -> u8 {
        self.ports.iter().enumerate().filter(|(_, p)| **p != 0 && **p == port).fold(0, |m, (i, _)| m | (1 << i))
    }

    fn v4(&self, p: &[u8]) -> u8 {
        if p.len() < 20 {
            return 0;
        }
        let ihl = usize::from(p[0] & 0x0f) * 4;
        let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
        if dst != self.ip4 || p[9] != 6 || ihl < 20 {
            return 0;
        }
        // Fragment non initial : pas d'en-tête TCP, et le premier fragment (abandonné) empêche le réassemblage.
        let frag = u16::from_be_bytes([p[6], p[7]]);
        if frag & 0x1fff != 0 {
            return 0;
        }
        // Fail-closed : un fragment initial (MF=1) ou un paquet TCP vers notre IP trop court pour
        // exposer le port de destination (4 octets TCP) est bloqué afin d'empêcher tout contournement.
        if p.len() >= ihl + 4 { self.mask(u16::from_be_bytes([p[ihl + 2], p[ihl + 3]])) } else { u8::MAX }
    }

    fn v6(&self, p: &[u8]) -> u8 {
        if p.len() < 40 {
            return 0;
        }
        let mut d = [0u8; 16];
        d.copy_from_slice(&p[24..40]);
        if self.ip6 != Some(Ipv6Addr::from(d)) {
            return 0;
        }
        // Parcours des en-têtes d'extension en mode fail-closed : un en-tête tronqué, inconnu ou une
        // chaîne dépassant 8 en-têtes ne doit jamais contourner le filtre des services protégés.
        let (mut nh, mut off) = (p[6], 40usize);
        for _ in 0..8 {
            match nh {
                6 => return if p.len() >= off + 4 { self.mask(u16::from_be_bytes([p[off + 2], p[off + 3]])) } else { u8::MAX },
                // Protocoles non-TCP légitimes (ICMPv6, UDP, No Next Header) : non filtrés par ServiceGuard.
                17 | 58 | 59 => return 0,
                0 | 43 | 60 => {
                    // Hop-by-hop, routage, options de destination : longueur en unités de 8 octets hors le premier.
                    if p.len() < off + 8 {
                        return u8::MAX;
                    }
                    nh = p[off];
                    off += (usize::from(p[off + 1]) + 1) * 8;
                }
                44 => {
                    // Fragment : un fragment non initial n'a pas d'en-tête TCP (le premier est abandonné).
                    if p.len() < off + 8 {
                        return u8::MAX;
                    }
                    if u16::from_be_bytes([p[off + 2], p[off + 3]]) & 0xfff8 != 0 {
                        return 0;
                    }
                    nh = p[off];
                    off += 8;
                }
                _ => return u8::MAX,
            }
        }
        u8::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME4: Ipv4Addr = Ipv4Addr::new(10, 73, 0, 1);
    fn me6() -> Ipv6Addr {
        "fd12:3456:789a::1".parse().unwrap()
    }
    fn guard() -> ServiceGuard {
        ServiceGuard { ports: [22, 0], ip4: ME4, ip6: Some(me6()) }
    }
    fn ssh(g: &ServiceGuard, pkt: &[u8]) -> bool {
        g.targets(pkt) & (1 << SVC_SSH) != 0
    }

    fn v4(dst: Ipv4Addr, proto: u8, port: u16, frag: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[6..8].copy_from_slice(&frag.to_be_bytes());
        p[9] = proto;
        p[12..16].copy_from_slice(&[10, 73, 0, 2]);
        p[16..20].copy_from_slice(&dst.octets());
        p[22..24].copy_from_slice(&port.to_be_bytes());
        p
    }

    fn v6(dst: Ipv6Addr, nh: u8, port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[6] = nh;
        p[24..40].copy_from_slice(&dst.octets());
        p[42..44].copy_from_slice(&port.to_be_bytes());
        p
    }

    #[test]
    fn ipv4_port_ssh_vers_ce_noeud() {
        let g = guard();
        assert!(ssh(&g, &v4(ME4, 6, 22, 0)), "TCP/22 vers nous");
        assert!(!ssh(&g, &v4(ME4, 6, 8090, 0)), "autre port : non affecté");
        assert!(!ssh(&g, &v4(ME4, 6, 2222, 0)));
        assert!(!ssh(&g, &v4(ME4, 17, 22, 0)), "UDP/22 : non affecté");
        assert!(!ssh(&g, &v4(Ipv4Addr::new(8, 8, 8, 8), 6, 22, 0)), "trafic routé par ce nœud : non affecté");
        assert!(!ssh(&g, &v4(ME4, 6, 22, 0x00b9)), "fragment non initial : pas d'en-tête TCP");
        assert!(ssh(&g, &v4(ME4, 6, 22, 0x2000)), "premier fragment (MF) : abandonné");
        assert!(!ssh(&g, &[0x45, 0, 0]), "paquet tronqué");
        assert!(!ssh(&g, &[]));
        let mut court = v4(ME4, 6, 22, 0);
        court.truncate(22);
        // Fail-closed : un paquet TCP vers notre IP tronqué avant le port de destination est bloqué.
        assert!(ssh(&g, &court));
    }

    #[test]
    fn ipv4_options_ip_decalent_l_en_tete_tcp() {
        let g = guard();
        let mut p = vec![0u8; 48];
        p[0] = 0x46; // IHL 6 : 4 octets d'options
        p[9] = 6;
        p[16..20].copy_from_slice(&ME4.octets());
        p[26..28].copy_from_slice(&22u16.to_be_bytes());
        assert!(ssh(&g, &p));
    }

    #[test]
    fn ipv6_port_ssh_et_en_tetes_d_extension() {
        let g = guard();
        assert!(ssh(&g, &v6(me6(), 6, 22)));
        assert!(!ssh(&g, &v6(me6(), 6, 443)));
        assert!(!ssh(&g, &v6(me6(), 17, 22)));
        assert!(!ssh(&g, &v6("fd12:3456:789a::99".parse().unwrap(), 6, 22)), "autre destination");
        let sans_v6 = ServiceGuard { ip6: None, ..g };
        assert!(!ssh(&sans_v6, &v6(me6(), 6, 22)), "IPv6 coupé : rien à filtrer");
        // en-tête d'options de destination (8 octets) avant le TCP : le contournement ne marche pas
        let mut p = vec![0u8; 68];
        p[0] = 0x60;
        p[6] = 60;
        p[24..40].copy_from_slice(&me6().octets());
        p[40] = 6; // prochain en-tête : TCP
        p[50..52].copy_from_slice(&22u16.to_be_bytes());
        assert!(ssh(&g, &p));
        // en-tête de fragment, offset 0 : filtré ; offset non nul : non
        let mut f = p.clone();
        f[6] = 44;
        assert!(ssh(&g, &f));
        f[42..44].copy_from_slice(&0x00b8u16.to_be_bytes());
        assert!(!ssh(&g, &f));
        // chaîne d'en-têtes dépassant la limite : fail-closed (bloqué sans panique)
        let mut boucle = vec![0u8; 40 + 8 * 10];
        boucle[0] = 0x60;
        boucle[6] = 0;
        boucle[24..40].copy_from_slice(&me6().octets());
        assert!(ssh(&g, &boucle));
    }

    /// Contrats v30 : ssh et écran filtrés en même temps, sur des ports distincts, en IPv4 et IPv6 ; autorisation par service.
    #[test]
    fn plusieurs_services_ports_distincts() {
        let g = ServiceGuard { ports: [22, 5900], ip4: ME4, ip6: Some(me6()) };
        let (ssh_bit, ecran_bit) = (1u8 << SVC_SSH, 1u8 << SVC_SCREEN);
        assert_eq!(g.targets(&v4(ME4, 6, 22, 0)), ssh_bit);
        assert_eq!(g.targets(&v4(ME4, 6, 5900, 0)), ecran_bit);
        assert_eq!(g.targets(&v6(me6(), 6, 5900)), ecran_bit);
        assert_eq!(g.targets(&v4(ME4, 6, 8090, 0)), 0);
        assert_eq!(g.targets(&v4(ME4, 17, 5900, 0)), 0, "UDP : non affecté");
        assert_eq!(g.targets(&v4(Ipv4Addr::new(8, 8, 8, 8), 6, 5900, 0)), 0, "trafic routé : non affecté");
        // pair autorisé pour ssh seulement : l'écran lui est refusé, et inversement
        assert!(!g.denies(ssh_bit, &v4(ME4, 6, 22, 0)));
        assert!(g.denies(ssh_bit, &v4(ME4, 6, 5900, 0)));
        assert!(g.denies(ssh_bit, &v6(me6(), 6, 5900)));
        assert!(!g.denies(ecran_bit, &v6(me6(), 6, 5900)));
        assert!(g.denies(ecran_bit, &v6(me6(), 6, 22)));
        assert!(!g.denies(ssh_bit | ecran_bit, &v4(ME4, 6, 5900, 0)));
        assert!(g.denies(0, &v4(ME4, 6, 22, 0)) && !g.denies(0, &v4(ME4, 6, 80, 0)), "aucun droit : seuls les ports de service sont fermés");
        // un seul service annoncé : l'autre port reste libre (0 = non annoncé, jamais confondu avec un port 0)
        let seul = ServiceGuard { ports: [0, 3389], ..g };
        assert_eq!(seul.targets(&v4(ME4, 6, 3389, 0)), ecran_bit);
        assert_eq!(seul.targets(&v4(ME4, 6, 22, 0)), 0);
        assert_eq!(seul.targets(&v4(ME4, 6, 0, 0)), 0);
        // même port pour les deux : il faut les deux droits
        let deux = ServiceGuard { ports: [5900, 5900], ..g };
        assert!(deux.denies(ssh_bit, &v4(ME4, 6, 5900, 0)) && !deux.denies(ssh_bit | ecran_bit, &v4(ME4, 6, 5900, 0)));
    }

    fn cert(name: &str, owner: Option<&str>, sub: Option<&str>) -> MemberCert {
        let mut c = MemberCert {
            version: 1,
            mesh_id: mesh_core::MeshId([0; 16]),
            node_id: mesh_core::NodeId([1; 16]),
            name: name.into(),
            identity_key: mesh_core::Key32([0; 32]),
            wg_key: mesh_core::Key32([0; 32]),
            mesh_ip: Ipv4Addr::new(10, 73, 0, 9),
            routes: vec![],
            roles: vec![],
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: owner.map(Into::into),
            owner_sub: sub.map(Into::into),
        };
        c.version = 1;
        c
    }

    #[test]
    fn politique_meme_proprietaire_et_liste() {
        let me = cert("serveur", Some("alice"), Some("s-1"));
        let s = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(peer_allowed(&me, &cert("portable", Some("alice"), Some("s-1")), &[]), "même sub");
        assert!(!peer_allowed(&me, &cert("autre", Some("alice"), Some("s-2")), &[]), "même nom, autre sub");
        assert!(!peer_allowed(&me, &cert("bob", Some("bob"), Some("s-9")), &[]));
        assert!(peer_allowed(&me, &cert("bob", Some("bob"), Some("s-9")), &s(&["BOB"])), "liste, insensible à la casse");
        assert!(!peer_allowed(&me, &cert("eve", Some("eve"), None), &s(&["bob"])));
        assert!(peer_allowed(&me, &cert("eve", None, None), &s(&["*"])), "* = tout membre");
        // sans sub des deux côtés : comparaison du nom du propriétaire
        let a = cert("a", Some("Alice"), None);
        assert!(peer_allowed(&a, &cert("b", Some("Alice"), None), &[]));
        assert!(!peer_allowed(&a, &cert("b", Some("alice"), None), &[]), "comparaison exacte, comme pour les fichiers");
        assert!(!peer_allowed(&a, &cert("b", Some("alice"), Some("s-1")), &[]), "un seul des deux a un sub");
        // sans propriétaire : jamais du même
        assert!(!peer_allowed(&cert("a", None, None), &cert("b", None, None), &[]));
    }

    #[test]
    fn politique_etiquette_tag() {
        let me = cert("poste", Some("alice"), Some("s-1"));
        let mut srv = cert("nas", Some("bob"), Some("s-2"));
        srv.roles = vec!["tag:serveur".into(), "exit".into()];
        let s = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(peer_allowed(&me, &srv, &s(&["tag:serveur"])));
        assert!(peer_allowed(&me, &srv, &s(&["TAG:SERVEUR"])), "insensible à la casse");
        assert!(!peer_allowed(&me, &srv, &s(&["tag:autre"])));
        assert!(!peer_allowed(&me, &srv, &s(&["tag:"])));
        assert!(!peer_allowed(&me, &srv, &s(&["exit"])), "un rôle non-tag n'est pas confondu avec un nom");
    }

    #[test]
    fn asymetrie_admin_endpoint_consentement_et_cross_mesh() {
        let mesh_a = mesh_core::MeshId([1; 16]);
        let mesh_b = mesh_core::MeshId([2; 16]);
        let mut admin = cert("admin-it", Some("alice"), Some("s-1"));
        admin.mesh_id = mesh_a;
        admin.node_id = mesh_core::NodeId([10; 16]);
        admin.roles = vec!["admin".into()];

        let mut ep1 = cert("poste-1", Some("alice"), Some("s-1"));
        ep1.mesh_id = mesh_a;
        ep1.node_id = mesh_core::NodeId([20; 16]);
        ep1.roles = vec!["endpoint".into()];

        let mut ep2 = cert("poste-2", Some("bob"), Some("s-2"));
        ep2.mesh_id = mesh_a;
        ep2.node_id = mesh_core::NodeId([21; 16]);
        ep2.roles = vec!["endpoint".into()];

        let mut admin_b = admin.clone();
        admin_b.mesh_id = mesh_b;
        admin_b.node_id = mesh_core::NodeId([99; 16]);

        let star = vec!["*".to_string()];
        let mut consent = ConsentManager::new(false, 1800);

        // 1. Endpoint → Admin : TOUJOURS bloqué (même avec same_owner et allow = ["*"])
        assert!(
            !peer_allowed_with_role_and_consent(&admin, &ep1, &star, RemoteControlKind::Ssh, &consent, 1000),
            "un Endpoint ne peut jamais initier SSH vers un Admin"
        );
        assert!(
            !peer_allowed_with_role_and_consent(&admin, &ep1, &star, RemoteControlKind::Screen, &consent, 1000),
            "un Endpoint ne peut jamais initier Screen vers un Admin"
        );

        // 2. Endpoint → Endpoint : bloqué même avec "*"
        assert!(!peer_allowed_with_role_and_consent(&ep1, &ep2, &star, RemoteControlKind::Ssh, &consent, 1000));
        // Autorisé uniquement si nominatif
        assert!(peer_allowed_with_role_and_consent(&ep1, &ep2, &["poste-2".into()], RemoteControlKind::Ssh, &consent, 1000));

        // 3. Admin → Endpoint : bloqué sans consentement actif (fail-closed)
        assert!(!peer_allowed_with_role_and_consent(&ep1, &admin, &star, RemoteControlKind::Ssh, &consent, 1000));

        // Après demande + acceptation : autorisé uniquement pour SSH pendant la durée accordée
        let req = mesh_core::RemoteControlRequest {
            request_id: "r1".into(),
            mesh_id: mesh_a,
            admin_node_id: admin.node_id,
            admin_name: admin.name.clone(),
            target_node_id: ep1.node_id,
            kind: RemoteControlKind::Ssh,
            requested_ttl_secs: 600,
            created_at: 1000,
            expires_at: 1300,
        };
        consent.receive_request(&ep1, &admin, req, 1000).unwrap();
        consent.accept(&ep1, "r1", Some(600), 1005).unwrap();
        assert!(peer_allowed_with_role_and_consent(&ep1, &admin, &[], RemoteControlKind::Ssh, &consent, 1100));
        assert!(!peer_allowed_with_role_and_consent(&ep1, &admin, &[], RemoteControlKind::Screen, &consent, 1100));
        // Expiration : bloqué de nouveau
        assert!(!peer_allowed_with_role_and_consent(&ep1, &admin, &[], RemoteControlKind::Ssh, &consent, 1700));

        // 4. Cross-mesh_id : bloqué même en mode unattended
        let unattended = ConsentManager::new(true, 1800);
        assert!(!peer_allowed_with_role_and_consent(&ep1, &admin_b, &star, RemoteControlKind::Ssh, &unattended, 1000));
        assert!(peer_allowed_with_role_and_consent(&ep1, &admin, &[], RemoteControlKind::Ssh, &unattended, 1000));
    }
}
