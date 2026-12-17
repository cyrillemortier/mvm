//! Confiance croisée entre meshes fédérés (Contrats v33) : logique pure, sans E/S.
//!
//! Un accord de fédération actif (signé des deux côtés, non expiré, non révoqué, vérifié par le moteur) devient un [`Link`] :
//! il donne la clé d'autorité du mesh voisin (la SEULE avec laquelle les certificats de ce mesh sont vérifiés), sa plage, ce
//! qu'il exporte vers nous (`exports_in`) et ce que nous exportons vers lui (`exports_out`). La politique du plan de données
//! ([`Policy`]) en découle : un pair étranger n'atteint que les nœuds locaux exportés, jamais le reste du mesh local.

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use mesh_core::federation::{Exports, FederationState, MeshRef};
use mesh_core::federation::SignedAgreement;
use mesh_core::{Key32, MemberCert, MeshId, RevocationList, SignedCert};
use mesh_crypto::federation::{AgreementStatus, agreement_status, local_side};

/// Accord actif vu depuis le mesh local.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub peer: MeshRef,
    pub serial: u64,
    pub not_after: u64,
    /// Ce que le mesh voisin exporte vers nous.
    pub exports_in: Exports,
    /// Ce que nous exportons vers lui.
    pub exports_out: Exports,
    /// URL du relais WSS de NOTRE côté dans l'accord (Contrats v35 E) : vide, ce mesh n'héberge pas de relais pour ce voisin.
    pub own_relay_url: String,
}

impl Link {
    pub fn mesh_id(&self) -> MeshId {
        self.peer.mesh_id
    }
}

/// Accords ACTIFS de `state` pour le mesh `me` (clé d'autorité `my_key`), à l'instant `now` : les deux signatures sont
/// revérifiées (le moteur ne se fie pas à la seule signature du contexte), le côté local doit porter notre clé d'autorité,
/// la révocation (de l'un ou l'autre côté) et l'expiration sont appliquées. Un seul accord par mesh voisin (le plus récent),
/// et jamais deux meshes voisins avec la même clé d'autorité.
pub fn links(state: &FederationState, me: &MeshId, my_key: &Key32, now: u64) -> Vec<Link> {
    let mut v: Vec<Link> = Vec::new();
    for s in &state.agreements {
        let ag = &s.agreement;
        if local_side(ag, me, my_key).is_none() || agreement_status(state, s, now) != AgreementStatus::Active {
            continue;
        }
        let Some(peer) = ag.peer_of(me) else { continue };
        let (out, inn) = if &ag.a.mesh_id == me { (&ag.exports_a, &ag.exports_b) } else { (&ag.exports_b, &ag.exports_a) };
        let own = if &ag.a.mesh_id == me { &ag.a } else { &ag.b };
        let l = Link {
            peer: peer.clone(),
            serial: ag.serial,
            not_after: ag.not_after,
            exports_in: inn.clone(),
            exports_out: out.clone(),
            own_relay_url: own.relay_url.clone(),
        };
        match v.iter().position(|o| o.peer.mesh_id == l.peer.mesh_id) {
            Some(i) if v[i].serial >= l.serial => {}
            Some(i) => v[i] = l,
            None => v.push(l),
        }
    }
    // clés d'autorité distinctes : en cas de doublon, on n'en garde aucun (accord ambigu, refus)
    let keys: Vec<Key32> = v.iter().map(|l| l.peer.authority_key).collect();
    v.retain(|l| keys.iter().filter(|k| **k == l.peer.authority_key).count() == 1);
    v
}

/// Pourquoi le relais refuse un pair d'un autre mesh (Contrats v35 E).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayRefusal {
    /// Pas d'accord actif avec ce mesh sur ce relais (absent, révoqué, expiré, autre numéro) ou relais non offert dans l'accord.
    NoAgreement,
    /// Accord présenté invalide (signatures, forme) ou différent de l'accord actif.
    BadAgreement,
    /// Certificat non signé par l'autorité de l'accord, ou expiré.
    BadCert,
    /// Liste de révocation du mesh du pair inconnue : on ne peut pas prouver qu'il n'est pas révoqué.
    NoCrl,
    Revoked,
    NotExported,
}

/// Vue de la fédération publiée par le moteur au relais WSS de CE nœud (Contrats v35 E) : accords actifs, listes de révocation
/// des voisins et nœuds locaux exportés vers chacun. Le relais ne se fie qu'à cette vue (jamais à ce que le client affirme).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FedView {
    pub own_mesh: Option<MeshId>,
    pub own_key: Option<Key32>,
    pub links: Vec<Link>,
    /// Dernière liste de révocation connue de chaque mesh voisin.
    pub crls: Vec<(MeshId, RevocationList)>,
    /// Nœuds de CE mesh que l'accord exporte vers chaque voisin (par accord actif).
    pub exported: Vec<(MeshId, std::collections::BTreeSet<mesh_core::NodeId>)>,
}

impl FedView {
    fn link(&self, mesh: &MeshId) -> Option<&Link> {
        self.links.iter().find(|l| &l.peer.mesh_id == mesh)
    }

    /// Admission d'un pair étranger au relais : accord présenté valide (deux signatures, période) ET identique à l'accord actif
    /// connu du relais (donc non révoqué), accord offrant un relais pour ce voisin, certificat vérifié avec la clé d'autorité de
    /// l'accord (jamais celle du mesh local), liste de révocation du voisin connue et ne citant pas le nœud, nœud exporté vers
    /// nous. Ordre : du moins coûteux au plus coûteux. Le défi signé par le nœud reste à vérifier par l'appelant.
    pub fn admit_relay(&self, ag: &SignedAgreement, cert: &SignedCert, now: u64) -> Result<MemberCert, RelayRefusal> {
        let (Some(me), Some(my_key)) = (self.own_mesh, self.own_key) else { return Err(RelayRefusal::NoAgreement) };
        mesh_crypto::federation::local_side(&ag.agreement, &me, &my_key).ok_or(RelayRefusal::BadAgreement)?;
        let peer = ag.agreement.peer_of(&me).ok_or(RelayRefusal::BadAgreement)?;
        let l = self.link(&peer.mesh_id).ok_or(RelayRefusal::NoAgreement)?;
        if l.own_relay_url.is_empty() {
            return Err(RelayRefusal::NoAgreement);
        }
        if l.serial != ag.agreement.serial || l.not_after != ag.agreement.not_after || l.peer != *peer {
            return Err(RelayRefusal::BadAgreement);
        }
        mesh_crypto::federation::verify_agreement(ag, Some(now)).map_err(|_| RelayRefusal::BadAgreement)?;
        let cert = mesh_crypto::verify_cert(&l.peer.authority_key, &l.peer.mesh_id, cert, now).map_err(|_| RelayRefusal::BadCert)?;
        self.recheck(l, &cert)?;
        Ok(cert)
    }

    fn recheck(&self, l: &Link, cert: &MemberCert) -> Result<(), RelayRefusal> {
        let crl = self.crls.iter().find(|(m, _)| *m == l.peer.mesh_id).map(|(_, c)| c).ok_or(RelayRefusal::NoCrl)?;
        match admit(l, Some(crl), cert) {
            Ok(()) => Ok(()),
            Err(Refusal::NoCrl) => Err(RelayRefusal::NoCrl),
            Err(Refusal::Revoked) => Err(RelayRefusal::Revoked),
            Err(Refusal::OutOfRange) => Err(RelayRefusal::BadCert),
            Err(Refusal::NotExported) => Err(RelayRefusal::NotExported),
        }
    }

    /// Un pair admis le reste-t-il ? (accord toujours actif, nœud ni révoqué ni retiré de l'export) : vérifié chaque seconde par
    /// le relais et sur chaque trame ; sinon la session est coupée.
    pub fn still_admitted(&self, mesh: &MeshId, cert: &MemberCert, serial: u64) -> bool {
        self.link(mesh).is_some_and(|l| !l.own_relay_url.is_empty() && l.serial == serial && self.recheck(l, cert).is_ok())
    }

    /// Une trame d'un pair du mesh `mesh` peut-elle atteindre le nœud local `dest` ? Seuls les nœuds exportés (jamais un autre).
    pub fn may_reach(&self, mesh: &MeshId, dest: &mesh_core::NodeId) -> bool {
        self.exported.iter().any(|(m, s)| m == mesh && s.contains(dest))
    }

    /// Un nœud local `src` peut-il envoyer une trame à un pair du mesh `mesh` ? Seulement s'il est exporté vers ce mesh.
    pub fn may_send(&self, mesh: &MeshId, src: &mesh_core::NodeId) -> bool {
        self.may_reach(mesh, src)
    }
}

/// Points d'entrée des meshes voisins à résoudre (hôte:port), partagés entre le moteur et la tâche de résolution.
#[derive(Default)]
pub struct FedSeeds {
    pub list: std::sync::RwLock<Vec<(MeshId, String)>>,
    pub changed: tokio::sync::Notify,
}

/// Pourquoi un certificat étranger est refusé (journal et tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Pas de liste de révocation du mesh voisin : on ne peut pas prouver que le nœud n'est pas révoqué.
    NoCrl,
    Revoked,
    OutOfRange,
    NotExported,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoCrl => "liste de révocation du mesh voisin inconnue",
            Self::Revoked => "nœud révoqué par son mesh",
            Self::OutOfRange => "adresse hors de la plage du mesh voisin",
            Self::NotExported => "nœud non exporté par l'accord",
        })
    }
}

/// Un nœud est-il exporté par ce lien ? Par nom ou par rôle (`exports_in`), ou, si les sorties sont exportées, par le rôle `exit`.
pub fn node_exported(l: &Link, cert: &MemberCert) -> bool {
    l.exports_in.covers_node(&cert.name, &cert.roles) || (l.exports_in.exits && cert.can_exit())
}

/// Admission d'un certificat étranger (déjà vérifié avec la clé d'autorité de l'accord) : liste de révocation du voisin connue
/// et ne le citant pas, adresse dans la plage du voisin, nœud exporté. Le moindre doute refuse.
pub fn admit(l: &Link, crl: Option<&RevocationList>, cert: &MemberCert) -> Result<(), Refusal> {
    let crl = crl.filter(|c| c.mesh_id == l.peer.mesh_id).ok_or(Refusal::NoCrl)?;
    if crl.is_revoked(&cert.node_id) {
        return Err(Refusal::Revoked);
    }
    if cert.mesh_id != l.peer.mesh_id || !l.peer.ipv4_range.contains(&cert.mesh_ip) {
        return Err(Refusal::OutOfRange);
    }
    if !node_exported(l, cert) {
        return Err(Refusal::NotExported);
    }
    Ok(())
}

/// Routes d'un certificat étranger qui restent routées : seulement celles contenues dans un sous-réseau exporté, jamais dans
/// notre propre plage ni (pour la route par défaut) à la place d'une sortie choisie.
pub fn kept_routes(l: &Link, own_space: &Ipv4Net, cert: &MemberCert) -> Vec<Ipv4Net> {
    cert.routes
        .iter()
        .filter(|r| r.prefix_len() > 0 && !own_space.contains(*r) && !r.contains(&own_space.network()) && l.exports_in.covers_subnet(r))
        .copied()
        .collect()
}

/// IPv6 d'un pair étranger : déduite de l'IPv4 de son certificat et du préfixe ULA de SON mesh.
pub fn peer_ip6(l: &Link, ip4: Ipv4Addr) -> Ipv6Addr {
    mesh_core::ipv6::node_ip6(&l.peer.ula_prefix, ip4)
}

/// Adresse publique : ni privée, ni locale, ni multicast, ni CGNAT. Seules ces destinations sont servies à un pair étranger par
/// une sortie (jamais le réseau interne du mesh exportateur).
pub fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 192 && o[1] == 0 && o[2] == 0))
}

/// Adresse IPv6 publique : globale unicast (`2000::/3`), hors documentation (`2001:db8::/32`), ni bouclage, ni non
/// spécifiée, ni multicast, ni lien-local, ni ULA (Contrats v36).
pub fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

/// Filtre appliqué par CE nœud aux paquets reçus d'un pair étranger (une instance par pair, partagée avec les threads de données).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub own_ip4: Ipv4Addr,
    pub own_ip6: Option<Ipv6Addr>,
    pub own_space: Ipv4Net,
    pub own_ula: Option<Ipv6Net>,
    /// Ce nœud est exporté vers ce mesh (par nom ou par rôle).
    pub local_ok: bool,
    /// Ce nœud est une sortie Internet ET l'accord exporte les sorties : les destinations publiques sont servies.
    pub exit_ok: bool,
    /// Sous-réseaux annoncés par ce nœud ET exportés par l'accord.
    pub subnets: Vec<Ipv4Net>,
}

impl Policy {
    pub fn new(l: &Link, own: &MemberCert, own_space: Ipv4Net, own_ip6: Option<Ipv6Addr>, own_ula: Option<Ipv6Net>, exit_offering: bool) -> Self {
        Self {
            own_ip4: own.mesh_ip,
            own_ip6,
            own_space,
            own_ula,
            local_ok: l.exports_out.covers_node(&own.name, &own.roles),
            exit_ok: l.exports_out.exits && exit_offering && own.can_exit(),
            subnets: own.routes.iter().filter(|r| l.exports_out.covers_subnet(r)).copied().collect(),
        }
    }

    /// Vrai si le paquet IP déchiffré, venu d'un pair étranger, doit être abandonné. Autorisé : vers l'adresse mesh de ce nœud
    /// s'il est exporté ; vers un sous-réseau annoncé et exporté ; vers une destination publique si ce nœud est une sortie
    /// exportée. Tout le reste (autres nœuds du mesh local, réseaux internes, paquet illisible) est abandonné.
    pub fn denies(&self, pkt: &[u8]) -> bool {
        match pkt.first().map(|b| b >> 4) {
            Some(4) if pkt.len() >= 20 => {
                let d = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                if d == self.own_ip4 {
                    return !self.local_ok;
                }
                if self.own_space.contains(&d) {
                    return true; // un autre nœud du mesh local : jamais joignable par le voisin
                }
                if self.subnets.iter().any(|n| n.contains(&d)) {
                    return false;
                }
                !(self.exit_ok && is_public_v4(d))
            }
            Some(6) if pkt.len() >= 40 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&pkt[24..40]);
                let d = Ipv6Addr::from(b);
                if self.own_ip6 == Some(d) {
                    return !self.local_ok;
                }
                if self.own_ula.is_some_and(|u| u.contains(&d)) {
                    return true; // un autre nœud du mesh local : jamais joignable par le voisin
                }
                !(self.exit_ok && self.own_ip6.is_some() && is_public_v6(d))
            }
            _ => true,
        }
    }
}

/// Service protégé (SSH, écran) : un pair étranger n'est JAMAIS « du même propriétaire » ; il n'est autorisé que par une entrée
/// explicite `nom@mesh` de la liste (le joker `*` et les noms nus ne visent que le mesh local).
pub fn foreign_service_allowed(peer: &MemberCert, peer_mesh: &str, allow: &[String]) -> bool {
    let full = format!("{}@{}", peer.name, peer_mesh);
    allow.iter().any(|a| a.trim().eq_ignore_ascii_case(&full))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::federation::{FederationAgreement, SignedAgreement};
    use mesh_crypto::DeviceIdentity;
    use mesh_crypto::federation::{sign_agreement, sign_agreement_revocation};

    fn mref(seed: u8, name: &str, v4: &str, ula: &str) -> (MeshRef, DeviceIdentity) {
        let id = DeviceIdentity::from_seed([seed; 32]);
        (MeshRef { mesh_id: MeshId([seed; 16]), name: name.into(), authority_key: id.public(), ipv4_range: v4.parse().unwrap(), ula_prefix: ula.parse().unwrap(), seeds: vec![], relay_url: String::new() }, id)
    }

    pub fn signed(a: &(MeshRef, DeviceIdentity), b: &(MeshRef, DeviceIdentity), ea: Exports, eb: Exports, nb: u64, na: u64) -> SignedAgreement {
        let ag = FederationAgreement { serial: 1, a: a.0.clone(), b: b.0.clone(), exports_a: ea, exports_b: eb, not_before: nb, not_after: na, signed_by_a: None, signed_by_b: None };
        let sig_a = Some(sign_agreement(&a.1, &ag).unwrap());
        let sig_b = Some(sign_agreement(&b.1, &ag).unwrap());
        SignedAgreement::from_parts(ag, sig_a, sig_b).unwrap()
    }

    fn two() -> ((MeshRef, DeviceIdentity), (MeshRef, DeviceIdentity)) {
        (mref(1, "a", "10.70.0.0/16", "fd00:1::/48"), mref(2, "b", "10.71.0.0/16", "fd00:2::/48"))
    }

    fn roles(r: &[&str]) -> Exports {
        Exports { roles: r.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn accord_actif_seulement() {
        let (a, b) = two();
        let s = signed(&a, &b, roles(&["x"]), roles(&["y"]), 100, 1000);
        let st = FederationState { agreements: vec![s.clone()], revocations: vec![], ..Default::default() };
        // vu depuis a : exports_in = ce que b exporte
        let l = links(&st, &a.0.mesh_id, &a.0.authority_key, 500);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].exports_in.roles, vec!["y".to_string()]);
        assert_eq!(l[0].exports_out.roles, vec!["x".to_string()]);
        // vu depuis b
        let l = links(&st, &b.0.mesh_id, &b.0.authority_key, 500);
        assert_eq!(l[0].exports_in.roles, vec!["x".to_string()]);
        // pas encore valide, expiré
        assert!(links(&st, &a.0.mesh_id, &a.0.authority_key, 50).is_empty());
        assert!(links(&st, &a.0.mesh_id, &a.0.authority_key, 1000).is_empty());
        // mauvaise clé d'autorité locale : refus
        assert!(links(&st, &a.0.mesh_id, &b.0.authority_key, 500).is_empty());
        // mesh tiers
        assert!(links(&st, &MeshId([9; 16]), &a.0.authority_key, 500).is_empty());
        // révoqué par l'un ou l'autre côté
        for who in [&a.1, &b.1] {
            let r = sign_agreement_revocation(who, &s.agreement, 600).unwrap();
            let st = FederationState { agreements: vec![s.clone()], revocations: vec![r], ..Default::default() };
            assert!(links(&st, &a.0.mesh_id, &a.0.authority_key, 700).is_empty());
        }
        // signature d'un côté falsifiée : ignoré
        let mut bad = s.clone();
        bad.agreement.exports_b.exits = true;
        let st = FederationState { agreements: vec![bad], revocations: vec![], ..Default::default() };
        assert!(links(&st, &a.0.mesh_id, &a.0.authority_key, 500).is_empty());
    }

    fn cert(mesh: u8, name: &str, ip: &str, roles: &[&str]) -> MemberCert {
        let mut c = test_cert(name, ip);
        c.mesh_id = MeshId([mesh; 16]);
        c.roles = roles.iter().map(|s| s.to_string()).collect();
        c
    }

    fn test_cert(name: &str, ip: &str) -> MemberCert {
        MemberCert {
            version: 1,
            mesh_id: MeshId([1; 16]),
            node_id: mesh_core::NodeId([name.len() as u8; 16]),
            name: name.into(),
            mesh_ip: ip.parse().unwrap(),
            identity_key: Key32([3; 32]),
            wg_key: Key32([4; 32]),
            roles: vec![],
            routes: vec![],
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: None,
            owner_sub: None,
        }
    }

    #[test]
    fn admission_et_refus() {
        let (a, b) = two();
        let s = signed(&a, &b, Exports::default(), Exports { roles: vec!["web".into()], nodes: vec!["Bob".into()], ..Default::default() }, 0, 1000);
        let st = FederationState { agreements: vec![s], revocations: vec![], ..Default::default() };
        let l = &links(&st, &a.0.mesh_id, &a.0.authority_key, 500)[0];
        let crl = RevocationList { mesh_id: l.peer.mesh_id, version: 1, entries: vec![], issued_at: 0 };
        let ok = cert(2, "srv", "10.71.0.5", &["web"]);
        assert_eq!(admit(l, Some(&crl), &ok), Ok(()));
        assert_eq!(admit(l, Some(&crl), &cert(2, "bob", "10.71.0.6", &[])), Ok(()), "par le nom, sans casse");
        assert_eq!(admit(l, None, &ok), Err(Refusal::NoCrl));
        let other = RevocationList { mesh_id: MeshId([7; 16]), version: 9, entries: vec![], issued_at: 0 };
        assert_eq!(admit(l, Some(&other), &ok), Err(Refusal::NoCrl), "liste d'un autre mesh : ignorée");
        assert_eq!(admit(l, Some(&crl), &cert(2, "srv", "10.70.0.5", &["web"])), Err(Refusal::OutOfRange));
        assert_eq!(admit(l, Some(&crl), &cert(2, "autre", "10.71.0.7", &["db"])), Err(Refusal::NotExported));
        let mut revoked = crl.clone();
        revoked.entries.push(mesh_core::RevokedEntry { node_id: ok.node_id, reason: "x".into(), revoked_at: 1 });
        assert_eq!(admit(l, Some(&revoked), &ok), Err(Refusal::Revoked));
    }

    #[test]
    fn sorties_exportees_et_routes() {
        let (a, b) = two();
        let eb = Exports { exits: true, subnets: vec!["192.168.50.0/24".parse().unwrap()], ..Default::default() };
        let s = signed(&a, &b, Exports::default(), eb, 0, 1000);
        let st = FederationState { agreements: vec![s], revocations: vec![], ..Default::default() };
        let l = &links(&st, &a.0.mesh_id, &a.0.authority_key, 500)[0];
        let mut e = cert(2, "gw", "10.71.0.9", &["exit"]);
        assert!(node_exported(l, &e), "une sortie exportée est joignable par son rôle exit");
        assert!(!node_exported(l, &cert(2, "x", "10.71.0.9", &["web"])));
        e.routes = vec!["192.168.50.0/25".parse().unwrap(), "192.168.100.0/24".parse().unwrap(), "0.0.0.0/0".parse().unwrap(), "10.70.1.0/24".parse().unwrap()];
        let own: Ipv4Net = "10.70.0.0/16".parse().unwrap();
        assert_eq!(kept_routes(l, &own, &e), vec!["192.168.50.0/25".parse().unwrap()]);
    }

    fn pkt4(dst: &str) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[16..20].copy_from_slice(&dst.parse::<Ipv4Addr>().unwrap().octets());
        p
    }

    fn pkt6(dst: &str) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[24..40].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
        p
    }

    #[test]
    fn filtre_des_destinations() {
        let own = cert(1, "moi", "10.70.0.2", &["web"]);
        let mut p = Policy {
            own_ip4: own.mesh_ip,
            own_ip6: Some("fd00:1::a46:2".parse().unwrap()),
            own_space: "10.70.0.0/16".parse().unwrap(),
            own_ula: Some("fd00:1::/48".parse().unwrap()),
            local_ok: true,
            exit_ok: false,
            subnets: vec!["192.168.1.0/24".parse().unwrap()],
        };
        assert!(!p.denies(&pkt4("10.70.0.2")), "ce nœud, exporté");
        assert!(p.denies(&pkt4("10.70.0.3")), "un autre nœud du mesh local");
        assert!(!p.denies(&pkt4("192.168.1.9")), "sous-réseau exporté");
        assert!(p.denies(&pkt4("192.168.2.9")), "sous-réseau non exporté");
        assert!(p.denies(&pkt4("8.8.8.8")), "pas une sortie");
        assert!(!p.denies(&pkt6("fd00:1::a46:2")), "ce nœud en IPv6, exporté");
        assert!(p.denies(&pkt6("fd00:1::a46:3")), "un autre nœud du mesh local en IPv6");
        assert!(p.denies(&pkt6("2606:4700:4700::1111")), "pas une sortie IPv6");
        p.exit_ok = true;
        assert!(!p.denies(&pkt4("8.8.8.8")), "sortie exportée : destination publique");
        assert!(p.denies(&pkt4("192.168.2.9")), "sortie : jamais le réseau interne");
        assert!(p.denies(&pkt4("10.70.0.3")), "sortie : jamais le mesh local");
        assert!(!p.denies(&pkt6("2606:4700:4700::1111")), "sortie exportée : destination publique IPv6");
        assert!(p.denies(&pkt6("fd00:1::a46:3")), "sortie : jamais le mesh local en IPv6");
        assert!(p.denies(&pkt6("fd00:9::1")), "sortie : jamais une ULA");
        p.local_ok = false;
        assert!(p.denies(&pkt4("10.70.0.2")), "nœud non exporté (sortie seule)");
        assert!(p.denies(&pkt6("fd00:1::a46:2")), "nœud non exporté en IPv6 (sortie seule)");
        assert!(p.denies(&[0x45, 0, 0]), "paquet tronqué");
    }

    #[test]
    fn adresses_publiques() {
        for ip in ["8.8.8.8", "1.1.1.1", "93.184.216.34"] {
            assert!(is_public_v4(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["10.1.1.1", "172.16.0.1", "192.168.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.1", "0.0.0.0", "255.255.255.255", "240.0.0.1"] {
            assert!(!is_public_v4(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["2606:4700:4700::1111", "2606:4700:e0a::1"] {
            assert!(is_public_v6(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["fd00::1", "fe80::1", "::1", "::", "2001:db8::1", "ff02::1"] {
            assert!(!is_public_v6(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn services_etrangers_par_nom_explicite() {
        let c = cert(2, "bob", "10.71.0.6", &[]);
        assert!(!foreign_service_allowed(&c, "b", &["*".into(), "bob".into()]));
        assert!(foreign_service_allowed(&c, "b", &["Bob@B".into()]));
        assert!(!foreign_service_allowed(&c, "b", &["bob@autre".into()]));
    }
}
