use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use ipnet::{Ipv4Net, Ipv6Net};

use crate::{ForwardingGuard, run_cmd};

const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
const IP6_FORWARD: &str = "/proc/sys/net/ipv6/conf/all/forwarding";

pub fn state_dir() -> PathBuf {
    PathBuf::from("/var/lib/rust-mesh")
}
pub fn interface_name() -> Option<String> {
    Some("mesh0".into())
}
pub fn is_privileged() -> bool {
    // SAFETY: geteuid n'a pas de précondition.
    unsafe { libc::geteuid() == 0 }
}
/// Marque (SO_MARK) du socket UDP du mesh et table de routage des sous-réseaux des pairs.
///
/// Routage par politique, comme wg-quick et Tailscale : une route de sous-réseau dans la table
/// principale capturerait aussi les paquets WireGuard vers un pair situé DANS ce sous-réseau
/// (ex. l'autorité sur 192.168.100.207 qui annonce 192.168.100.0/24) : boucle, handshake impossible.
/// Ici les routes vont dans ROUTE_TABLE, consultée seulement par le trafic NON marqué ; le socket
/// du mesh est marqué et suit donc la table principale. La règle `suppress_prefixlength 0` laisse
/// gagner les routes spécifiques de la table principale (hôte déjà sur le sous-réseau : accès direct).
///
/// Important (Kubernetes / kube-proxy) : le bit `0x4000` est réservé à `KUBE-MARK-MASQ` (`MASQUERADE --random-fully`
/// dans `KUBE-POSTROUTING`, qui réécrirait le port source UDP 51820 des pods en `hostNetwork`) et `0x8000` à
/// `KUBE-MARK-DROP`. `0x1274` garde les bits 14..31 à zéro pour ne jamais entrer en collision avec k3s/kube-router.
pub const FWMARK: u32 = 0x1274;
pub const ROUTE_TABLE: u32 = 5274;
const RULE_PRIO_MAIN: u32 = 5273;
const RULE_PRIO_MESH: u32 = 5274;

fn ensure_rules() {
    ensure_rules_family("-4", true);
}

/// Règles de politique pour une famille (`-4` / `-6`) : voir la note sur `FWMARK`.
fn ensure_rules_family(fam: &str, allow_lan: bool) {
    let out = Command::new("ip").args([fam, "rule", "show"]).output();
    let rules = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let table = ROUTE_TABLE.to_string();
    let has_main = rules.lines().any(|l| l.starts_with(&format!("{RULE_PRIO_MAIN}:")));
    if allow_lan && !has_main {
        run_cmd("ip", &[fam, "rule", "add", "priority", &RULE_PRIO_MAIN.to_string(), "table", "main", "suppress_prefixlength", "0"]);
    } else if !allow_lan && has_main {
        // allow_lan = false : tout le trafic (LAN inclus, hors sockets marqués SO_MARK) passe par le tunnel.
        run_cmd("ip", &[fam, "rule", "del", "priority", &RULE_PRIO_MAIN.to_string()]);
    }
    let mark_hex = format!("{FWMARK:#x}");
    let prio_prefix = format!("{RULE_PRIO_MESH}:");
    if rules.lines().any(|l| l.starts_with(&prio_prefix) && !l.contains(&mark_hex)) {
        run_cmd("ip", &[fam, "rule", "del", "priority", &RULE_PRIO_MESH.to_string()]);
    }
    if !rules.lines().any(|l| l.starts_with(&prio_prefix) && l.contains(&mark_hex)) {
        run_cmd("ip", &[fam, "rule", "add", "priority", &RULE_PRIO_MESH.to_string(), "not", "fwmark", &mark_hex, "table", &table]);
    }
}

fn drop_rules_if_unused() {
    drop_rules_family_if_unused("-4");
    drop_rules_family_if_unused("-6");
}

fn drop_rules_family_if_unused(fam: &str) {
    let out = Command::new("ip").args([fam, "route", "show", "table", &ROUTE_TABLE.to_string()]).output();
    let empty = out.map(|o| o.stdout.iter().all(|b| b.is_ascii_whitespace())).unwrap_or(false);
    if empty {
        run_cmd("ip", &[fam, "rule", "del", "priority", &RULE_PRIO_MESH.to_string()]);
        run_cmd("ip", &[fam, "rule", "del", "priority", &RULE_PRIO_MAIN.to_string()]);
    }
}

// ---------------------------------------------------------------------------
// Sortie Internet côté client (Contrats v12, v36)
// ---------------------------------------------------------------------------

/// Commandes de la route par défaut dans la table 5274, sans les règles de politique (déjà posées par
/// `ensure_rules*`). IPv4 : défaut via l'interface du mesh. IPv6 : défaut via l'interface du mesh si la sortie offre IPv6
/// (`v6 = true`, Contrats v36), sinon route `unreachable` pour éviter toute fuite IPv6 en clair hors du tunnel. Les sockets
/// marqués (`SO_MARK`) ne passent jamais par là.
pub(crate) fn exit_route_cmds(ifname: &str, on: bool, v6: bool) -> Vec<Vec<String>> {
    let table = ROUTE_TABLE.to_string();
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    if on {
        let v6_cmd = if v6 {
            v(&["ip", "-6", "route", "replace", "default", "dev", ifname, "table", &table])
        } else {
            v(&["ip", "-6", "route", "replace", "unreachable", "default", "table", &table])
        };
        vec![
            v(&["ip", "-4", "route", "replace", "default", "dev", ifname, "table", &table]),
            v6_cmd,
        ]
    } else {
        vec![
            v(&["ip", "-4", "route", "del", "default", "dev", ifname, "table", &table]),
            v(&["ip", "-6", "route", "del", "default", "table", &table]),
        ]
    }
}

/// Commandes `resolvectl` : DNS de la sortie sur l'interface du mesh, domaine `~.` (toutes les requêtes) ; `None` : retour
/// à la configuration d'origine (`revert`).
pub(crate) fn dns_cmds(ifname: &str, dns: Option<std::net::IpAddr>, mesh: Option<&crate::MeshDns>) -> Vec<Vec<String>> {
    crate::dns::resolvectl_cmds(ifname, dns, mesh)
}

/// Applique la configuration DNS du lien (DNS de la sortie et/ou du mesh) si systemd-resolved est présent ; sinon
/// avertissement, jamais d'échec.
pub(crate) fn dns_apply(ifname: &str, exit_dns: Option<std::net::IpAddr>, mesh: Option<&crate::MeshDns>) {
    if have_resolvectl() {
        run_all(&dns_cmds(ifname, exit_dns, mesh));
    } else if mesh.is_some() {
        tracing::warn!("systemd-resolved absent (resolvectl) : le DNS du mesh n'est pas installé, les noms du mesh ne se résolvent pas depuis cet appareil");
    }
}

fn run_all(cmds: &[Vec<String>]) -> bool {
    let mut ok = true;
    for c in cmds {
        let args: Vec<&str> = c[1..].iter().map(String::as_str).collect();
        ok &= run_cmd(&c[0], &args);
    }
    ok
}

/// `resolvectl` est-il disponible (systemd-resolved) ?
fn have_resolvectl() -> bool {
    Command::new("resolvectl").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Applique le passage à `new` depuis `prev` : route par défaut (IPv4 via mesh0, IPv6 via mesh0 ou bloqué selon `new.v6`) et DNS.
/// L'option `allow_lan` n'a pas de coût ici : les routes plus spécifiques de la table principale (réseaux locaux
/// connectés) l'emportent déjà sur le défaut grâce à la règle `suppress_prefixlength 0`.
pub fn exit_apply(ifname: &str, prev: &crate::ExitRouting, new: &crate::ExitRouting, mesh: Option<&crate::MeshDns>) {
    if new.default_route && (!prev.default_route || new.v6 != prev.v6 || new.allow_lan != prev.allow_lan) {
        ensure_rules_family("-4", new.allow_lan);
        ensure_rules_family("-6", new.allow_lan);
        if prev.default_route && new.v6 != prev.v6 {
            run_cmd("ip", &["-6", "route", "del", "default", "table", &ROUTE_TABLE.to_string()]);
        }
        run_all(&exit_route_cmds(ifname, true, new.v6));
    } else if !new.default_route && prev.default_route {
        for c in exit_route_cmds(ifname, false, prev.v6) {
            let args: Vec<&str> = c[1..].iter().map(String::as_str).collect();
            run_cmd(&c[0], &args);
        }
        drop_rules_if_unused();
        drop_rules_family_if_unused("-6");
    }
    if new.dns != prev.dns {
        if new.dns.is_none() && prev.dns.is_some() {
            // retour à la configuration d'origine, en gardant le DNS du mesh s'il est actif
            if have_resolvectl() {
                run_all(&dns_cmds(ifname, None, mesh));
            }
        } else if new.dns.is_some() {
            if have_resolvectl() {
                run_all(&dns_cmds(ifname, new.dns, mesh));
            } else {
                tracing::warn!("systemd-resolved absent (resolvectl) : le DNS de la sortie n'est pas appliqué, vos requêtes DNS passent par le tunnel avec votre résolveur actuel");
            }
        }
    }
}

pub fn add_route(ifname: &str, _idx: u32, net: Ipv4Net) -> bool {
    ensure_rules();
    // Ancienne version : route dans la table principale (boucle possible), retirée au passage.
    let _ = Command::new("ip").args(["route", "del", &net.to_string(), "dev", ifname]).output();
    run_cmd("ip", &["route", "replace", &net.to_string(), "dev", ifname, "table", &ROUTE_TABLE.to_string()])
}
pub fn del_route(ifname: &str, _idx: u32, net: Ipv4Net) -> bool {
    let ok = run_cmd("ip", &["route", "del", &net.to_string(), "dev", ifname, "table", &ROUTE_TABLE.to_string()]);
    drop_rules_if_unused();
    ok
}

pub fn add_route6(ifname: &str, _idx: u32, net: Ipv6Net) -> bool {
    ensure_rules_family("-6", true);
    run_cmd("ip", &["-6", "route", "replace", &net.to_string(), "dev", ifname, "table", &ROUTE_TABLE.to_string()])
}
pub fn del_route6(ifname: &str, _idx: u32, net: Ipv6Net) -> bool {
    let ok = run_cmd("ip", &["-6", "route", "del", &net.to_string(), "dev", ifname, "table", &ROUTE_TABLE.to_string()]);
    drop_rules_family_if_unused("-6");
    ok
}

/// Marque le socket UDP du mesh (exige CAP_NET_ADMIN ; sans elle, avertissement et pas de marque).
pub fn mark_socket(fd: std::os::fd::RawFd) -> bool {
    let mark: libc::c_int = FWMARK as libc::c_int;
    // SAFETY: fd est un socket valide le temps de l'appel ; option entière de taille correcte.
    let r = unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_MARK, (&mark as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t)
    };
    if r != 0 {
        tracing::warn!("SO_MARK impossible ({}) : un pair situé dans un sous-réseau routé pourrait être injoignable", std::io::Error::last_os_error());
    }
    r == 0
}

/// Script nft idempotent : `table` (crée si absente) puis `delete table` puis recréation.
pub(crate) fn nft_script(ifname: &str, mesh_cidr: Ipv4Net, routes: &[Ipv4Net], exit: bool) -> String {
    let mut s = String::new();
    s.push_str("table inet rust_mesh\ndelete table inet rust_mesh\n");
    s.push_str("table inet rust_mesh {\n");
    s.push_str("  chain forward {\n    type filter hook forward priority filter; policy accept;\n");
    s.push_str(&format!("    iifname \"{ifname}\" accept\n    oifname \"{ifname}\" accept\n  }}\n"));
    s.push_str("  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n");
    if exit {
        // Nœud de sortie : tout le trafic entré par l'interface du mesh qui ne repart pas dans le tunnel est masqueradé (IP source
        // du lien montant). Cette règle englobe celle des sous-réseaux annoncés. Elle vise l'interface et non la plage du mesh :
        // les clients d'un mesh voisin fédéré (Contrats v33) ont une autre plage ; le moteur ne laisse passer que des sources
        // légitimes (allowed IPs du pair, destinations publiques seulement pour un pair étranger).
        let _ = mesh_cidr;
        s.push_str(&format!("    iifname \"{ifname}\" oifname != \"{ifname}\" masquerade\n"));
    } else if !routes.is_empty() {
        let list: Vec<String> = routes.iter().map(|r| r.to_string()).collect();
        s.push_str(&format!(
            "    ip saddr {mesh_cidr} ip daddr {{ {} }} masquerade\n",
            list.join(", ")
        ));
    }
    s.push_str("  }\n}\n");
    s
}

fn nft_apply(script: &str) -> anyhow::Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("lancement de nft")?;
    child.stdin.take().context("stdin nft")?.write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("nft a échoué ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// Active ip_forward (+ forwarding IPv6 si `exit`) + table nft `inet rust_mesh` (forward accept sur IF, masquerade
/// du trafic mesh vers les routes annoncées ou vers Internet en IPv4/IPv6). Retiré au Drop du guard.
///
/// Attention : Docker positionne la policy iptables FORWARD à DROP ; cette table nft
/// (accept) ne l'emporte pas sur un drop d'une autre table : les paquets forwardés
/// peuvent rester bloqués (ajouter une règle DOCKER-USER si besoin).
pub fn enable_subnet_router(
    ifname: &str,
    mesh_cidr: Ipv4Net,
    routes: &[Ipv4Net],
    exit: bool,
) -> anyhow::Result<ForwardingGuard> {
    if ifname.is_empty()
        || ifname.len() > 15
        || ifname.starts_with('-')
        || !ifname.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("nom d'interface invalide: {ifname:?}");
    }
    let prev = std::fs::read_to_string(IP_FORWARD).ok().map(|s| s.trim().to_string());
    // Déjà actif (pod k8s : espace réseau hérité du nœud, /proc/sys en lecture seule) :
    // on n'écrit pas et on ne restaure rien.
    let prev = if prev.as_deref() == Some("1") {
        None
    } else {
        std::fs::write(IP_FORWARD, "1").context("écriture de ip_forward")?;
        prev
    };
    let prev_ip6_forward = if exit {
        let prev6 = std::fs::read_to_string(IP6_FORWARD).ok().map(|s| s.trim().to_string());
        match prev6.as_deref() {
            Some("1") | None => None,
            Some(_) => match std::fs::write(IP6_FORWARD, "1") {
                Ok(()) => prev6,
                Err(e) => {
                    tracing::warn!("activation du routage IPv6 ({IP6_FORWARD}) impossible ({e}) : sortie IPv4 seule");
                    None
                }
            },
        }
    } else {
        None
    };
    let guard = ForwardingGuard { ifname: ifname.to_string(), prev_ip_forward: prev, prev_ip6_forward };
    // en cas d'erreur nft, le guard est droppé et restaure ip_forward
    nft_apply(&nft_script(ifname, mesh_cidr, routes, exit))?;
    // Docker et certains CNI positionnent la policy iptables FORWARD à DROP dans `table ip filter` / `table ip6 filter` :
    // un `accept` dans `table inet rust_mesh` ne suffit pas si une autre table filtre le même hook avec DROP.
    ensure_iptables_forward(ifname, true);
    Ok(guard)
}

fn ensure_iptables_forward(ifname: &str, add: bool) {
    for bin in ["iptables", "ip6tables"] {
        for dir in ["-i", "-o"] {
            if add {
                let present = Command::new(bin)
                    .args(["-C", "FORWARD", dir, ifname, "-j", "ACCEPT"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                if !present {
                    let _ = Command::new(bin)
                        .args(["-I", "FORWARD", "1", dir, ifname, "-j", "ACCEPT"])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            } else {
                let _ = Command::new(bin)
                    .args(["-D", "FORWARD", dir, ifname, "-j", "ACCEPT"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

pub fn drop_guard(g: &mut ForwardingGuard) {
    let _ = run_cmd("nft", &["delete", "table", "inet", "rust_mesh"]);
    if !g.ifname.is_empty() {
        ensure_iptables_forward(&g.ifname, false);
    }
    if let Some(prev) = g.prev_ip_forward.take()
        && let Err(e) = std::fs::write(IP_FORWARD, prev)
    {
        tracing::warn!("restauration ip_forward: {e}");
    }
    if let Some(prev) = g.prev_ip6_forward.take()
        && let Err(e) = std::fs::write(IP6_FORWARD, prev)
    {
        tracing::warn!("restauration forwarding IPv6: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn script() {
        let s = nft_script(
            "mesh0",
            "100.64.0.0/10".parse().unwrap(),
            &["192.168.1.0/24".parse().unwrap(), "10.0.0.0/8".parse().unwrap()],
            false,
        );
        assert!(s.starts_with("table inet rust_mesh\ndelete table inet rust_mesh\n"));
        assert!(s.contains("iifname \"mesh0\" accept"));
        assert!(s.contains("oifname \"mesh0\" accept"));
        assert!(s.contains("ip saddr 100.64.0.0/10 ip daddr { 192.168.1.0/24, 10.0.0.0/8 } masquerade"));
        let e = nft_script("mesh0", "100.64.0.0/10".parse().unwrap(), &[], false);
        assert!(!e.contains("masquerade"));
    }

    #[test]
    fn script_nœud_de_sortie() {
        let s = nft_script("mesh0", "10.73.0.0/16".parse().unwrap(), &["192.168.1.0/24".parse().unwrap()], true);
        // jeu minimal et idempotent : table recréée, forward accepté, une seule règle de masquerade
        assert!(s.starts_with("table inet rust_mesh\ndelete table inet rust_mesh\n"));
        assert!(s.contains("iifname \"mesh0\" accept") && s.contains("oifname \"mesh0\" accept"));
        assert!(s.contains("iifname \"mesh0\" oifname != \"mesh0\" masquerade"));
        assert_eq!(s.matches("masquerade").count(), 1);
        assert!(!s.contains("daddr"));
    }

    #[test]
    fn commandes_route_et_dns_de_la_sortie() {
        let on = exit_route_cmds("mesh0", true, false);
        assert_eq!(on[0].join(" "), "ip -4 route replace default dev mesh0 table 5274");
        assert_eq!(on[1].join(" "), "ip -6 route replace unreachable default table 5274");
        let on_v6 = exit_route_cmds("mesh0", true, true);
        assert_eq!(on_v6[0].join(" "), "ip -4 route replace default dev mesh0 table 5274");
        assert_eq!(on_v6[1].join(" "), "ip -6 route replace default dev mesh0 table 5274");
        let off = exit_route_cmds("mesh0", false, true);
        assert_eq!(off[0].join(" "), "ip -4 route del default dev mesh0 table 5274");
        assert_eq!(off[1].join(" "), "ip -6 route del default table 5274");
        let d = dns_cmds("mesh0", Some("1.1.1.1".parse().unwrap()), None);
        assert_eq!(d[0].join(" "), "resolvectl dns mesh0 1.1.1.1");
        assert_eq!(d[1].join(" "), "resolvectl domain mesh0 ~.");
        assert_eq!(dns_cmds("mesh0", None, None)[0].join(" "), "resolvectl revert mesh0");
    }
}
