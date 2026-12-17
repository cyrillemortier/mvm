//! Intégration OS du DNS du mesh (Contrats v20) : DNS « fractionné », seul le suffixe du mesh est envoyé au résolveur
//! intégré au moteur (adresse magique). Les générateurs de commandes sont purs (testés sur tous les OS) ; l'exécution
//! dépend de l'OS : `resolvectl` (Linux), règle NRPT (Windows), `/etc/resolver/<suffixe>` (macOS), rien sur Android
//! (`VpnService.Builder.addDnsServer` + `addSearchDomain` côté Kotlin).

use std::net::{IpAddr, Ipv4Addr};

#[allow(unused_imports)]
use crate::run_cmd;

/// DNS du mesh à installer sur le système.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshDns {
    /// Adresse du résolveur du moteur.
    pub ip: Ipv4Addr,
    /// Suffixe du mesh (`homelab.mesh`).
    pub suffix: String,
    /// Domaines partagés par des pairs (Contrats v25), triés : leurs requêtes vont aussi au résolveur du moteur, qui les relaie
    /// aux serveurs annoncés à travers le tunnel. `.` : DNS par défaut d'un pair.
    pub shared: Vec<String>,
}

impl MeshDns {
    /// Le même DNS avec d'autres domaines partagés.
    pub fn with_shared(&self, shared: &[String]) -> Self {
        Self { shared: shared.to_vec(), ..self.clone() }
    }

    /// Domaines de routage (`~domaine`) du lien : le suffixe du mesh, puis les domaines partagés (hors `.`, géré à part).
    fn routing_domains(&self) -> Vec<String> {
        let mut v = vec![format!("~{}", self.suffix)];
        v.extend(self.shared.iter().filter(|d| *d != "." && **d != self.suffix).map(|d| format!("~{d}")));
        v
    }

    /// Un pair partage un DNS par défaut : tout le DNS passe par le moteur.
    fn shares_default(&self) -> bool {
        self.shared.iter().any(|d| d == ".")
    }
}

fn v(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// Commandes `resolvectl` sur l'interface du mesh (systemd-resolved).
///
/// - mesh seul : `dns <magique>`, `domain ~<suffixe>` (domaine de routage : seules les requêtes du suffixe y vont), `default-route no` ;
/// - avec la DNS d'une sortie Internet active : le seul serveur du lien reste l'adresse magique (un lien ne sait pas router
///   par domaine entre deux serveurs), `domain ~. ~<suffixe>` et `default-route yes` ; c'est le moteur qui répond au suffixe
///   et relaie le reste vers la DNS de la sortie, à travers le tunnel ;
/// - rien : `revert` (retour à la configuration d'origine du lien).
pub fn resolvectl_cmds(ifname: &str, exit_dns: Option<IpAddr>, mesh: Option<&MeshDns>) -> Vec<Vec<String>> {
    match (exit_dns, mesh) {
        (Some(ip), None) => vec![
            v(&["resolvectl", "dns", ifname, &ip.to_string()]),
            v(&["resolvectl", "domain", ifname, "~."]),
            v(&["resolvectl", "default-route", ifname, "yes"]),
        ],
        (Some(_), Some(m)) => {
            let mut domain = vec!["resolvectl".to_string(), "domain".into(), ifname.to_string(), "~.".into()];
            domain.extend(m.routing_domains());
            vec![v(&["resolvectl", "dns", ifname, &m.ip.to_string()]), domain, v(&["resolvectl", "default-route", ifname, "yes"])]
        }
        (None, Some(m)) => {
            // Un DNS par défaut partagé par un pair se comporte comme la DNS d'une sortie : `~.` et route par défaut.
            let dflt = m.shares_default();
            let mut domain = vec!["resolvectl".to_string(), "domain".into(), ifname.to_string()];
            if dflt {
                domain.push("~.".into());
            }
            domain.extend(m.routing_domains());
            vec![
                v(&["resolvectl", "dns", ifname, &m.ip.to_string()]),
                domain,
                v(&["resolvectl", "default-route", ifname, if dflt { "yes" } else { "no" }]),
            ]
        }
        (None, None) => vec![v(&["resolvectl", "revert", ifname])],
    }
}

/// Commentaire des règles NRPT du mesh (pour les retrouver et les retirer).
pub const NRPT_COMMENT: &str = "rust-mesh";

/// Valide strictement un nom de domaine DNS (hors `.`) avant toute interpolation PowerShell ou chemin `/etc/resolver/`.
fn is_safe_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Windows : une règle NRPT par domaine (`.<suffixe>` du mesh puis `.<domaine>` de chaque DNS partagé, Contrats v25 ; `.` pour
/// le DNS par défaut) -> adresse magique (PowerShell). Les règles précédentes du mesh sont retirées d'abord (idempotent) ;
/// `None` : retrait seul.
pub fn nrpt_cmds(mesh: Option<&MeshDns>) -> Vec<Vec<String>> {
    let ps = |script: String| vec!["powershell".to_string(), "-NoProfile".into(), "-NonInteractive".into(), "-Command".into(), script];
    let mut out = vec![ps(format!(
        "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{NRPT_COMMENT}' }} | Remove-DnsClientNrptRule -Force"
    ))];
    if let Some(m) = mesh {
        let mut spaces = Vec::new();
        if is_safe_domain(&m.suffix) {
            spaces.push(format!(".{}", m.suffix));
        }
        spaces.extend(
            m.shared
                .iter()
                .filter(|d| **d != m.suffix && (**d == "." || is_safe_domain(d)))
                .map(|d| if d == "." { ".".to_string() } else { format!(".{d}") }),
        );
        for ns in spaces {
            out.push(ps(format!("Add-DnsClientNrptRule -Namespace '{ns}' -NameServers '{}' -Comment '{NRPT_COMMENT}'", m.ip)));
        }
    }
    out
}

/// Marque du fichier `/etc/resolver/<suffixe>` écrit par le mesh (on ne supprime que ce qu'on a écrit).
pub const RESOLVER_MARK: &str = "# rust-mesh : DNS du mesh (supprimé à l'arrêt)";

/// macOS : (chemin, contenu) du fichier de résolveur du suffixe.
pub fn macos_resolver_file(mesh: &MeshDns) -> (String, String) {
    (format!("/etc/resolver/{}", mesh.suffix), format!("{RESOLVER_MARK}\nnameserver {}\n", mesh.ip))
}

/// macOS : un fichier `/etc/resolver/<domaine>` par domaine (suffixe du mesh, puis DNS partagés, Contrats v25). Le DNS par défaut
/// (`.`) n'a pas d'équivalent dans `/etc/resolver` : ignoré (avertissement à l'installation).
pub fn macos_resolver_files(mesh: &MeshDns) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if is_safe_domain(&mesh.suffix) {
        v.push(macos_resolver_file(mesh));
    }
    for d in mesh.shared.iter().filter(|d| **d != "." && **d != mesh.suffix && is_safe_domain(d)) {
        v.push(macos_resolver_file(&MeshDns { suffix: d.clone(), shared: Vec::new(), ip: mesh.ip }));
    }
    v
}

/// Installe le DNS du mesh sur le système (hors Linux : là, `SystemRoutes` compose avec la DNS de la sortie).
/// Sans effet sur Android. Un échec est journalisé, jamais fatal.
pub fn install(_ifname: &str, _mesh: &MeshDns) {
    #[cfg(target_os = "linux")]
    crate::linux::dns_apply(_ifname, None, Some(_mesh));
    #[cfg(windows)]
    for c in nrpt_cmds(Some(_mesh)) {
        let a: Vec<&str> = c[1..].iter().map(String::as_str).collect();
        run_cmd(&c[0], &a);
    }
    #[cfg(target_os = "macos")]
    {
        if _mesh.shares_default() {
            tracing::warn!("DNS partagé par défaut (`.`) : non pris en charge sur macOS (/etc/resolver ne sait pas le dire), ignoré");
        }
        for (path, content) in macos_resolver_files(_mesh) {
            let res = std::fs::create_dir_all("/etc/resolver").and_then(|_| std::fs::write(&path, content));
            if let Err(e) = res {
                tracing::warn!("DNS du mesh : écriture de {path} impossible : {e}");
            }
        }
    }
}

/// Réapplique le DNS du mesh quand l'ensemble des domaines partagés change (Contrats v25) : `prev` -> `new`.
/// `exit_dns` : DNS de la sortie Internet active (Linux : se compose avec les domaines du mesh). Sans effet sur Android.
pub fn update(_ifname: &str, _exit_dns: Option<IpAddr>, _prev: &MeshDns, _new: &MeshDns) {
    #[cfg(target_os = "linux")]
    crate::linux::dns_apply(_ifname, _exit_dns, Some(_new));
    #[cfg(windows)]
    install(_ifname, _new);
    #[cfg(target_os = "macos")]
    {
        let keep: Vec<String> = macos_resolver_files(_new).into_iter().map(|(p, _)| p).collect();
        for (path, _) in macos_resolver_files(_prev) {
            if !keep.contains(&path) && std::fs::read_to_string(&path).is_ok_and(|s| s.starts_with(RESOLVER_MARK)) {
                let _ = std::fs::remove_file(&path);
            }
        }
        install(_ifname, _new);
    }
}

/// Retire le DNS du mesh du système.
pub fn remove(_ifname: &str, _mesh: &MeshDns) {
    #[cfg(target_os = "linux")]
    crate::linux::dns_apply(_ifname, None, None);
    #[cfg(windows)]
    for c in nrpt_cmds(None) {
        let a: Vec<&str> = c[1..].iter().map(String::as_str).collect();
        run_cmd(&c[0], &a);
    }
    #[cfg(target_os = "macos")]
    for (path, _) in macos_resolver_files(_mesh) {
        if std::fs::read_to_string(&path).is_ok_and(|s| s.starts_with(RESOLVER_MARK)) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mesh() -> MeshDns {
        MeshDns { ip: "10.73.255.254".parse().unwrap(), suffix: "homelab.mesh".into(), shared: Vec::new() }
    }

    fn j(c: &[Vec<String>]) -> Vec<String> {
        c.iter().map(|x| x.join(" ")).collect()
    }

    #[test]
    fn linux_dns_fractionne() {
        let c = j(&resolvectl_cmds("mesh0", None, Some(&mesh())));
        assert_eq!(c[0], "resolvectl dns mesh0 10.73.255.254");
        assert_eq!(c[1], "resolvectl domain mesh0 ~homelab.mesh");
        assert_eq!(c[2], "resolvectl default-route mesh0 no");
    }

    #[test]
    fn linux_coexiste_avec_la_dns_de_la_sortie() {
        let exit: IpAddr = "1.1.1.1".parse().unwrap();
        let c = j(&resolvectl_cmds("mesh0", Some(exit), Some(&mesh())));
        assert_eq!(c[0], "resolvectl dns mesh0 10.73.255.254", "le moteur relaie vers la sortie");
        assert_eq!(c[1], "resolvectl domain mesh0 ~. ~homelab.mesh");
        assert_eq!(c[2], "resolvectl default-route mesh0 yes");
        // sans DNS du mesh : comportement v12 inchangé
        let c = j(&resolvectl_cmds("mesh0", Some(exit), None));
        assert_eq!(c, ["resolvectl dns mesh0 1.1.1.1", "resolvectl domain mesh0 ~.", "resolvectl default-route mesh0 yes"]);
        assert_eq!(j(&resolvectl_cmds("mesh0", None, None)), ["resolvectl revert mesh0"]);
    }

    #[test]
    fn windows_nrpt() {
        let c = nrpt_cmds(Some(&mesh()));
        assert_eq!(c.len(), 2);
        assert!(c[0].last().unwrap().contains("Remove-DnsClientNrptRule") && c[0].last().unwrap().contains("'rust-mesh'"));
        assert_eq!(
            c[1].last().unwrap(),
            "Add-DnsClientNrptRule -Namespace '.homelab.mesh' -NameServers '10.73.255.254' -Comment 'rust-mesh'"
        );
        assert_eq!(nrpt_cmds(None).len(), 1, "arrêt : retrait seul");
    }

    #[test]
    fn macos_fichier_de_resolveur() {
        let (p, c) = macos_resolver_file(&mesh());
        assert_eq!(p, "/etc/resolver/homelab.mesh");
        assert!(c.starts_with(RESOLVER_MARK) && c.ends_with("nameserver 10.73.255.254\n"));
    }

    fn shared(d: &[&str]) -> MeshDns {
        mesh().with_shared(&d.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn linux_domaines_partages() {
        let c = j(&resolvectl_cmds("mesh0", None, Some(&shared(&["priv.example.internal", "lab.home"]))));
        assert_eq!(c[0], "resolvectl dns mesh0 10.73.255.254", "le moteur relaie vers les serveurs annoncés");
        assert_eq!(c[1], "resolvectl domain mesh0 ~homelab.mesh ~priv.example.internal ~lab.home");
        assert_eq!(c[2], "resolvectl default-route mesh0 no");
        // avec la DNS d'une sortie : `~.` déjà présent
        let c = j(&resolvectl_cmds("mesh0", Some("1.1.1.1".parse().unwrap()), Some(&shared(&["priv.example.internal"]))));
        assert_eq!(c[1], "resolvectl domain mesh0 ~. ~homelab.mesh ~priv.example.internal");
        assert_eq!(c[2], "resolvectl default-route mesh0 yes");
        // DNS par défaut partagé : `~.` et route par défaut du lien
        let c = j(&resolvectl_cmds("mesh0", None, Some(&shared(&["."]))));
        assert_eq!(c[1], "resolvectl domain mesh0 ~. ~homelab.mesh");
        assert_eq!(c[2], "resolvectl default-route mesh0 yes");
        assert_eq!(mesh().with_shared(&[]), mesh(), "sans domaine partagé : commandes inchangées");
    }

    #[test]
    fn windows_nrpt_domaines_partages() {
        let c = nrpt_cmds(Some(&shared(&["priv.example.internal", "."])));
        assert_eq!(c.len(), 4, "retrait + suffixe + 2 domaines partagés");
        assert!(c[2].last().unwrap().contains("-Namespace '.priv.example.internal' -NameServers '10.73.255.254'"));
        assert!(c[3].last().unwrap().contains("-Namespace '.' -NameServers"));
    }

    #[test]
    fn macos_fichiers_de_resolveur_partages() {
        let f = macos_resolver_files(&shared(&["priv.example.internal", "."]));
        let paths: Vec<&str> = f.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(paths, ["/etc/resolver/homelab.mesh", "/etc/resolver/priv.example.internal"], "`.` n'a pas de fichier");
        assert!(f[1].1.starts_with(RESOLVER_MARK) && f[1].1.ends_with("nameserver 10.73.255.254\n"));
    }
}
