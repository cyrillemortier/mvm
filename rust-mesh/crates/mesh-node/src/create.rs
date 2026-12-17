//! Création d'un mesh autonome depuis un appareil (application Android, Contrats v27) : plage d'adresses tirée au hasard,
//! autorité locale à un seul votant (fichiers, sans Raft), réglages du mesh lus et modifiés par l'autorité.

use std::path::Path;

use anyhow::{Result, bail};
use ipnet::Ipv4Net;
use mesh_core::MemberCert;

use super::{InitOptions, NodeConfig, NODE_FILE, NodeRecord, init_mesh_with_roles, read_toml, write_toml};

/// Plage dans laquelle les meshes créés depuis un appareil tirent leur /16 : `10.64.0.0/10` (10.64 à 10.127).
pub const RANDOM_RANGE_POOL: &str = "10.64.0.0/10";
/// /16 jamais tirés : le mesh du homelab.
pub const RESERVED_RANGES: [&str; 1] = ["10.73.0.0/16"];

/// Choisit un /16 de `10.64.0.0/10` d'après `rand` (déterministe, pour les tests), en évitant `RESERVED_RANGES` et `avoid`.
pub fn pick_range(rand: u64, avoid: &[Ipv4Net]) -> Result<Ipv4Net> {
    let reserved: Vec<Ipv4Net> = RESERVED_RANGES.iter().filter_map(|r| r.parse().ok()).collect();
    let free: Vec<Ipv4Net> = (64u8..=127)
        .filter_map(|o| Ipv4Net::new(std::net::Ipv4Addr::new(10, o, 0, 0), 16).ok())
        .filter(|n| !reserved.iter().chain(avoid).any(|r| r.contains(n) || n.contains(r)))
        .collect();
    if free.is_empty() {
        bail!("aucune plage /16 libre dans {RANDOM_RANGE_POOL}");
    }
    Ok(free[(rand % free.len() as u64) as usize])
}

/// Tire au hasard un /16 de `10.64.0.0/10` (jamais `10.73.0.0/16`).
pub fn random_range(avoid: &[Ipv4Net]) -> Result<Ipv4Net> {
    pick_range(u64::from_le_bytes(mesh_core::random_bytes::<8>()?), avoid)
}

#[derive(Clone, Debug)]
pub struct CreateOptions {
    pub mesh_name: String,
    pub node_name: String,
    /// `None` : plage tirée au hasard.
    pub cidr: Option<Ipv4Net>,
    pub listen_port: u16,
    /// Rôles donnés par défaut aux invités (`member` ou `member,invite`).
    pub default_roles: Vec<String>,
}

fn clean_name(what: &str, s: &str) -> Result<String> {
    let s: String = s.trim().chars().filter(|c| !c.is_control()).collect();
    if s.is_empty() || s.chars().count() > 64 {
        bail!("{what} : 1 à 64 caractères attendus");
    }
    Ok(s)
}

/// Crée un mesh dans `dir` : l'appareil en est le fondateur et l'unique autorité (clé d'autorité = identité du nœud, fichiers dans `dir`,
/// jamais de Raft). Rôles du certificat : `member`, `authority`, `invite`.
pub fn create_mesh(dir: &Path, o: &CreateOptions) -> Result<MemberCert> {
    let mesh_name = clean_name("nom du réseau", &o.mesh_name)?;
    let node_name = clean_name("nom de l'appareil", &o.node_name)?;
    let cidr = match o.cidr {
        Some(c) => {
            if c.prefix_len() > 24 || c.addr() != c.network() {
                bail!("plage {c} invalide : un réseau aligné d'au plus /24 est attendu");
            }
            if RESERVED_RANGES.iter().filter_map(|r| r.parse::<Ipv4Net>().ok()).any(|r| r.contains(&c) || c.contains(&r)) {
                bail!("plage {c} réservée (mesh du homelab)");
            }
            c
        }
        None => random_range(&[])?,
    };
    let cert = init_mesh_with_roles(
        dir,
        &InitOptions { mesh_name, cidr, node_name, listen_port: o.listen_port, routes: vec![] },
        &["member", "authority", mesh_core::ROLE_INVITE],
    )?;
    set_default_roles(dir, &o.default_roles)?;
    Ok(cert)
}

/// Fixe les rôles donnés par défaut aux appareils enrôlés par code (`member`, `invite` ; autres rôles ignorés). Autorité seulement.
pub fn set_default_roles(dir: &Path, roles: &[String]) -> Result<Vec<String>> {
    if !super::is_authority(dir) {
        bail!("ce nœud n'est pas l'autorité du mesh");
    }
    let roles = super::parse_default_roles(&roles.join(","));
    let path = dir.join(NODE_FILE);
    let mut cfg: NodeConfig = read_toml(&path)?;
    cfg.default_roles = roles.clone();
    write_toml(&path, &cfg)?;
    Ok(roles)
}

/// Réglages et membres du mesh vus par l'autorité (écran « Ce réseau »).
#[derive(Clone, Debug)]
pub struct MeshSummary {
    pub name: String,
    pub cidr: Ipv4Net,
    pub self_node_id: String,
    pub default_roles: Vec<String>,
    pub members: Vec<NodeRecord>,
}

pub fn mesh_summary(dir: &Path) -> Result<MeshSummary> {
    if !super::is_authority(dir) {
        bail!("ce nœud n'est pas l'autorité du mesh");
    }
    let node = super::load(dir)?;
    let default_roles = parse_roles(&node.config);
    Ok(MeshSummary {
        name: node.mesh.name.clone(),
        cidr: node.mesh.address_space,
        self_node_id: node.config.node_id.to_string(),
        default_roles,
        members: super::list_nodes(dir)?,
    })
}

fn parse_roles(cfg: &NodeConfig) -> Vec<String> {
    let r = super::parse_default_roles(&cfg.default_roles.join(","));
    if r.is_empty() { vec!["member".to_string()] } else { r }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::NodeId;

    fn tmp() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-create-test-{}", NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn opts(name: &str) -> CreateOptions {
        CreateOptions { mesh_name: name.into(), node_name: "tablette".into(), cidr: None, listen_port: 51820, default_roles: vec![] }
    }

    #[test]
    fn plage_tiree_dans_le_pool_jamais_le_homelab_et_alignee() {
        let pool: Ipv4Net = RANDOM_RANGE_POOL.parse().unwrap();
        let homelab: Ipv4Net = "10.73.0.0/16".parse().unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for r in 0..2000u64 {
            let n = pick_range(r.wrapping_mul(0x9E37_79B9_7F4A_7C15), &[]).unwrap();
            assert_eq!(n.prefix_len(), 16);
            assert_eq!(n.addr(), n.network(), "aligné");
            assert!(pool.contains(&n), "{n} hors de {pool}");
            assert!(!n.contains(&homelab) && !homelab.contains(&n), "{n} chevauche le homelab");
            seen.insert(n);
        }
        assert_eq!(seen.len(), 63, "les 64 /16 du pool sauf 10.73");
        for _ in 0..200 {
            let n = random_range(&[]).unwrap();
            assert!(pool.contains(&n) && n != homelab);
        }
        // une plage à éviter n'est jamais retirée
        let avoid: Ipv4Net = "10.64.0.0/16".parse().unwrap();
        for r in 0..200u64 {
            assert_ne!(pick_range(r, &[avoid]).unwrap(), avoid);
        }
    }

    #[test]
    fn creation_d_un_mesh_autonome_avec_les_roles_attendus() {
        let dir = tmp();
        let cert = create_mesh(&dir, &opts(" maison ")).unwrap();
        let node = super::super::load(&dir).unwrap();
        assert_eq!(node.mesh.name, "maison");
        assert_eq!(cert.roles, ["member", "authority", "invite"]);
        assert!(cert.can_invite());
        assert!(node.is_authority(), "la clé d'autorité est celle de l'appareil (fichier, un seul votant)");
        assert!(!dir.join("authority/authority.key").exists() && !dir.join("authority/authority.key.sealed").exists());
        let cidr = node.mesh.address_space;
        assert!(RANDOM_RANGE_POOL.parse::<Ipv4Net>().unwrap().contains(&cidr));
        assert_eq!(cert.mesh_ip, cidr.hosts().next().unwrap());
        let s = mesh_summary(&dir).unwrap();
        assert_eq!((s.name.as_str(), s.members.len()), ("maison", 1));
        assert_eq!(s.default_roles, ["member"]);
        // un second appel dans le même répertoire est refusé
        assert!(create_mesh(&dir, &opts("autre")).is_err());
    }

    #[test]
    fn plage_choisie_validee_et_noms_controles() {
        let dir = tmp();
        let mut o = opts("x");
        o.cidr = Some("10.73.0.0/16".parse().unwrap());
        assert!(create_mesh(&dir, &o).is_err(), "homelab refusé");
        o.cidr = Some("10.80.0.5/16".parse().unwrap());
        assert!(create_mesh(&dir, &o).is_err(), "non alignée");
        o.cidr = Some("10.80.0.0/16".parse().unwrap());
        o.mesh_name = "  ".into();
        assert!(create_mesh(&dir, &o).is_err(), "nom vide");
        o.mesh_name = "salon".into();
        create_mesh(&dir, &o).unwrap();
    }

    #[test]
    fn roles_par_defaut_des_invites_appliques_a_l_admission() {
        let dir = tmp();
        let mut o = opts("maison");
        o.cidr = Some("10.90.0.0/16".parse().unwrap());
        create_mesh(&dir, &o).unwrap();
        let admit = |name: &str| {
            let req = super::super::create_join_request(&tmp(), name, 51820).unwrap();
            super::super::admit_portal(&dir, &req, ("proprio".into(), "proprio".into()), false).unwrap().0
        };
        assert_eq!(admit("t1").roles, ["member"]);
        assert_eq!(set_default_roles(&dir, &["member".into(), "invite".into(), "exit".into(), "authority".into()]).unwrap(), ["member", "invite"]);
        assert_eq!(admit("t2").roles, ["member", "invite"], "exit et authority ne sont jamais donnés par défaut");
        assert_eq!(mesh_summary(&dir).unwrap().default_roles, ["member", "invite"]);
        assert_eq!(set_default_roles(&dir, &[]).unwrap(), Vec::<String>::new());
        assert_eq!(admit("t3").roles, ["member"]);
    }

    #[test]
    fn invitation_locale_revocation_et_droits_accordes() {
        let dir = tmp();
        let mut o = opts("maison");
        o.cidr = Some("10.91.0.0/16".parse().unwrap());
        create_mesh(&dir, &o).unwrap();
        // invitation en ligne créée localement par l'autorité (sans réseau)
        let inv = super::super::create_invite(
            &dir,
            &super::super::InviteOptions { ttl_secs: 900, max_uses: 1, roles: vec!["member".into()], routes: vec![], seeds: vec![], cert_ttl_secs: None, require_oidc: None },
        )
        .unwrap();
        assert!(inv.starts_with("rminv1."));
        let req = super::super::create_join_request(&tmp(), "oneplus", 51820).unwrap();
        let (cert, _, _) = super::super::admit_portal(&dir, &req, ("p".into(), "p".into()), false).unwrap();
        assert_eq!(mesh_summary(&dir).unwrap().members.len(), 2);
        // accorder invite / exit puis retirer
        let r = super::super::set_role(&dir, "oneplus", "invite", true).unwrap();
        assert!(r.roles.iter().any(|x| x == "invite"));
        let r = super::super::set_role(&dir, "oneplus", "exit", true).unwrap();
        assert!(r.roles.iter().any(|x| x == "exit") && r.roles.iter().any(|x| x == "invite"));
        let r = super::super::set_role(&dir, "oneplus", "exit", false).unwrap();
        assert!(!r.roles.iter().any(|x| x == "exit"));
        // révocation
        super::super::revoke(&dir, "oneplus", "perdu").unwrap();
        let m = mesh_summary(&dir).unwrap().members;
        assert!(m.iter().find(|n| n.node_id == cert.node_id).unwrap().revoked);
        assert!(super::super::revoke(&dir, "tablette", "x").is_err(), "l'autorité ne se révoque pas");
    }

    #[test]
    fn lien_sans_url_publique_analyse_et_utilisable() {
        let ak = "ab".repeat(32);
        let addr: std::net::SocketAddr = "192.168.1.23:8099".parse().unwrap();
        let l = super::super::local_join_link(addr, "ABCD1234", &ak, 51820);
        assert_eq!(l, format!("http://192.168.1.23:8099/j/ABCD1234#ak={ak}&lan=192.168.1.23:8099"));
        assert!(super::super::is_join_url(&l));
        let u = super::super::parse_join_url(&l).unwrap();
        assert_eq!((u.base.as_str(), u.code.as_str(), u.lan, u.lan_udp_port, u.public), ("http://192.168.1.23:8099", "ABCD1234", Some(addr), 51820, None));
        let l = super::super::local_join_link(addr, "ABCD1234", &ak, 51999);
        assert_eq!(super::super::parse_join_url(&l).unwrap().lan_udp_port, 51999);
        // sans `lan=` (lien réduit à la base locale) : toujours valide, l'entrée est la base
        let u = super::super::parse_join_url(&format!("http://192.168.1.23:8099/j/ABCD1234#ak={ak}")).unwrap();
        assert_eq!((u.lan, u.public), (None, None));
        assert!(super::super::is_lan_base(&u.base));
        assert!(!super::super::is_lan_base("https://mesh.mortier.live") && !super::super::is_lan_base("http://exemple.org"));
    }
}
