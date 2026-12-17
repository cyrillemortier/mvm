//! DNS du mesh (Contrats v20) : adresse « magique », noms et politique du mesh. Logique pure, sans E/S.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

/// Politique DNS décidée par l'autorité et transmise dans le contexte du mesh (`MESH_DNS`, `MESH_DNS_SUFFIX`).
/// `Default` : DNS activé, suffixe par défaut (un contexte ancien, sans ce champ, donne donc le même résultat).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsPolicy {
    /// Le DNS du mesh est désactivé pour tout le mesh.
    #[serde(default)]
    pub off: bool,
    /// Suffixe imposé (sinon `<nom-du-mesh>.mesh`).
    #[serde(default)]
    pub suffix: Option<String>,
}

/// Adresse du résolveur du mesh : la dernière adresse hôte de l'espace d'adresses (`10.73.255.254` pour `10.73.0.0/16`).
/// Jamais attribuée à un nœud. `None` si l'espace est trop petit (moins de 4 adresses).
pub fn dns_ip(space: &Ipv4Net) -> Option<Ipv4Addr> {
    if space.prefix_len() > 30 {
        return None;
    }
    Some(Ipv4Addr::from(u32::from(space.broadcast()) - 1))
}

/// Un libellé DNS : minuscules, `[a-z0-9-]`, tout autre caractère devient `-`, sans `-` en bordure, 63 caractères au plus.
/// Un libellé vide après nettoyage devient `noeud`.
pub fn normalize_label(s: &str) -> String {
    let mapped: String = s
        .trim()
        .chars()
        .flat_map(|c| c.to_lowercase())
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' { c } else { '-' })
        .collect();
    let t = mapped.trim_matches('-');
    let t: String = t.chars().take(63).collect();
    let t = t.trim_end_matches('-');
    if t.is_empty() { "noeud".to_string() } else { t.to_string() }
}

/// Un suffixe (`homelab.mesh`) : libellés normalisés, sans point en bordure. `None` si vide.
pub fn normalize_suffix(s: &str) -> Option<String> {
    let labels: Vec<String> = s
        .split('.')
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(normalize_label)
        .collect();
    if labels.is_empty() || labels.join(".").len() > 200 { None } else { Some(labels.join(".")) }
}

/// Suffixe par défaut : `<nom-du-mesh>.mesh`.
pub fn default_suffix(mesh_name: &str) -> String {
    format!("{}.mesh", normalize_label(mesh_name))
}

/// Suffixe effectif : l'appareil l'emporte, puis le mesh, puis le défaut.
pub fn effective_suffix(mesh_name: &str, device: Option<&str>, policy: &DnsPolicy) -> String {
    device
        .and_then(normalize_suffix)
        .or_else(|| policy.suffix.as_deref().and_then(normalize_suffix))
        .unwrap_or_else(|| default_suffix(mesh_name))
}

// ---------------------------------------------------------------------------------------------------------------------
// DNS partagés annoncés par les nœuds (Contrats v25)
// ---------------------------------------------------------------------------------------------------------------------

/// Nombre maximal de domaines partagés par nœud, et de serveurs par domaine (l'annonce tient dans un Hello).
pub const MAX_SHARE_DOMAINS: usize = 8;
pub const MAX_SHARE_SERVERS: usize = 4;
/// Domaine « par défaut » : tout ce que le mesh et les autres domaines partagés ne couvrent pas.
pub const DEFAULT_DOMAIN: &str = ".";

/// Une « route DNS » annoncée par un nœud : les noms finissant par `domain` se résolvent auprès de `servers`
/// (joignables par le mesh : IP mesh du nœud ou IP d'une route qu'il annonce).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRoute {
    /// Domaine en minuscules, sans point en bordure ; `.` : DNS par défaut.
    pub domain: String,
    pub servers: Vec<std::net::IpAddr>,
}

/// Normalise un domaine partagé : minuscules, sans point en bordure, libellés `[a-z0-9_-]` de 1 à 63 caractères sans `-`
/// en bordure, 253 caractères au plus. `.` (ou vide) : DNS par défaut. `None` si invalide.
pub fn normalize_domain(s: &str) -> Option<String> {
    let t = s.trim().trim_matches('.').to_ascii_lowercase();
    if t.is_empty() {
        return Some(DEFAULT_DOMAIN.to_string());
    }
    let ok = t.len() <= 253
        && t.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        });
    ok.then_some(t)
}

/// Le nom (minuscules, sans point final) est-il sous le domaine (ou le domaine lui-même) ? `.` couvre tout.
pub fn domain_covers(domain: &str, name: &str) -> bool {
    domain == DEFAULT_DOMAIN || name == domain || name.strip_suffix(domain).is_some_and(|p| p.ends_with('.'))
}

/// Analyse `domaine=serveur[,serveur…]` (une route).
pub fn parse_dns_route(s: &str) -> Result<DnsRoute, String> {
    let (d, rest) = s.split_once('=').ok_or_else(|| format!("« {s} » : attendu domaine=serveur[,serveur…]"))?;
    let domain = normalize_domain(d).ok_or_else(|| format!("domaine invalide : « {d} »"))?;
    let mut servers = Vec::new();
    for x in rest.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()) {
        let ip: std::net::IpAddr = x.parse().map_err(|_| format!("serveur DNS invalide : « {x} »"))?;
        if !servers.contains(&ip) {
            servers.push(ip);
        }
    }
    if servers.is_empty() {
        return Err(format!("domaine « {d} » sans serveur"));
    }
    Ok(DnsRoute { domain, servers })
}

/// Analyse `MESH_DNS_SHARE` : `domaine=serveur[,serveur];domaine=serveur…` (routes vides ignorées ; même domaine répété : fusion).
pub fn parse_dns_share(s: &str) -> Result<Vec<DnsRoute>, String> {
    let mut out: Vec<DnsRoute> = Vec::new();
    for part in s.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let r = parse_dns_route(part)?;
        match out.iter_mut().find(|o| o.domain == r.domain) {
            Some(o) => {
                for ip in r.servers {
                    if !o.servers.contains(&ip) {
                        o.servers.push(ip);
                    }
                }
            }
            None => out.push(r),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_magique_derniere_adresse_hote() {
        let n: Ipv4Net = "10.73.0.0/16".parse().unwrap();
        assert_eq!(dns_ip(&n), Some("10.73.255.254".parse().unwrap()));
        assert_eq!(dns_ip(&"10.0.0.0/30".parse().unwrap()), Some("10.0.0.2".parse().unwrap()));
        assert_eq!(dns_ip(&"10.0.0.0/31".parse().unwrap()), None);
    }

    #[test]
    fn normalisation_des_noms() {
        assert_eq!(normalize_label("Latitude7330"), "latitude7330");
        assert_eq!(normalize_label("Mon PC_perso"), "mon-pc-perso");
        assert_eq!(normalize_label("é.t"), "t");
        assert_eq!(normalize_label("--a--"), "a");
        assert_eq!(normalize_label("!!!"), "noeud");
        assert_eq!(normalize_label(&"a".repeat(100)).len(), 63);
        assert_eq!(normalize_suffix(".Homelab.Mesh."), Some("homelab.mesh".into()));
        assert_eq!(normalize_suffix(" . "), None);
        assert_eq!(default_suffix("Mon Mesh"), "mon-mesh.mesh");
    }

    #[test]
    fn suffixe_effectif_priorites() {
        let p = DnsPolicy { off: false, suffix: Some("corp.lan".into()) };
        assert_eq!(effective_suffix("homelab", None, &DnsPolicy::default()), "homelab.mesh");
        assert_eq!(effective_suffix("homelab", None, &p), "corp.lan");
        assert_eq!(effective_suffix("homelab", Some("Dev.Mesh"), &p), "dev.mesh");
    }

    #[test]
    fn domaines_partages() {
        assert_eq!(normalize_domain(" Priv.Example.Internal. ").as_deref(), Some("priv.example.internal"));
        assert_eq!(normalize_domain(".").as_deref(), Some("."));
        assert_eq!(normalize_domain("").as_deref(), Some("."));
        assert_eq!(normalize_domain("a..b"), None);
        assert_eq!(normalize_domain("-a.b"), None);
        assert_eq!(normalize_domain("a b.c"), None);
        assert!(domain_covers("priv.example.internal", "x.priv.example.internal"));
        assert!(domain_covers("priv.example.internal", "priv.example.internal"));
        assert!(!domain_covers("priv.example.internal", "xpriv.example.internal"));
        assert!(domain_covers(".", "n'importe.quoi"));
    }

    #[test]
    fn analyse_de_mesh_dns_share() {
        let v = parse_dns_share("priv.example.internal=192.168.100.200 ; Lab.Home=10.0.0.1,10.0.0.2;priv.example.internal=192.168.100.201;").unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].domain, "priv.example.internal");
        assert_eq!(v[0].servers, ["192.168.100.200".parse::<std::net::IpAddr>().unwrap(), "192.168.100.201".parse().unwrap()]);
        assert_eq!(v[1].domain, "lab.home");
        assert_eq!(v[1].servers.len(), 2);
        assert!(parse_dns_share("").unwrap().is_empty());
        assert_eq!(parse_dns_share(".=1.1.1.1").unwrap()[0].domain, ".");
        assert!(parse_dns_share("pasdegal").is_err());
        assert!(parse_dns_share("a.b=pas-une-ip").is_err());
        assert!(parse_dns_share("a.b=").is_err());
    }
}
