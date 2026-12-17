//! Adresse et routes IPv6 de l'interface du mesh (Contrats v21, v36) et routes de sortie cliente multi-OS. Les générateurs de
//! commandes sont purs (testés sur tous les OS) ; l'exécution dépend de l'OS : `ip -6` (Linux), `netsh interface ipv6` (Windows),
//! `ifconfig inet6` / `route -inet6` (macOS). Android : `VpnService.Builder.addAddress` / `addRoute` côté Kotlin, rien ici.
//!
//! L'adresse est posée avec un préfixe /64 (le sous-réseau du mesh) : le système crée la route « sur le lien » du /64, donc tout
//! `ping -6 <ip6 d'un pair>` part dans la TUN, sans route supplémentaire.

use std::net::Ipv6Addr;

use ipnet::Ipv6Net;

/// Longueur de préfixe de l'adresse de l'interface (le /64 du mesh).
pub const PREFIX_LEN: u8 = 64;

/// OS visé par un générateur de commandes (tous compilés partout pour être testés).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetOs {
    Linux,
    Windows,
    MacOs,
}

fn v(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// Commandes qui posent l'adresse `addr`/64 sur l'interface. `if_index` : indice système (Windows).
/// - Linux : `ip -6 addr replace <a>/64 dev <if> nodad` (idempotent, sans attente de la détection de doublon) ;
/// - Windows : `netsh interface ipv6 add address interface=<indice> address=<a>/64 store=active` ;
/// - macOS : `ifconfig <if> inet6 <a> prefixlen 64 alias`.
pub fn addr_cmds(os: TargetOs, ifname: &str, if_index: u32, addr: Ipv6Addr) -> Vec<Vec<String>> {
    match os {
        TargetOs::Linux => vec![v(&["ip", "-6", "addr", "replace", &format!("{addr}/{PREFIX_LEN}"), "dev", ifname, "nodad"])],
        TargetOs::Windows => vec![v(&[
            "netsh",
            "interface",
            "ipv6",
            "add",
            "address",
            &format!("interface={if_index}"),
            &format!("address={addr}/{PREFIX_LEN}"),
            "store=active",
        ])],
        TargetOs::MacOs => vec![v(&["ifconfig", ifname, "inet6", &addr.to_string(), "prefixlen", &PREFIX_LEN.to_string(), "alias"])],
    }
}

/// Commande qui ajoute (`add = true`) ou retire (`add = false`) une route IPv6 vers `net` (sous-réseau `/64` d'un mesh fédéré
/// voisin, Contrats v36).
pub fn route6_cmd(os: TargetOs, add: bool, ifname: &str, if_index: u32, net: Ipv6Net) -> Vec<String> {
    match os {
        TargetOs::Linux => v(&["ip", "-6", "route", if add { "replace" } else { "del" }, &net.to_string(), "dev", ifname, "table", "5274"]),
        TargetOs::Windows => v(&[
            "netsh",
            "interface",
            "ipv6",
            if add { "add" } else { "delete" },
            "route",
            &format!("prefix={net}"),
            &format!("interface={if_index}"),
            "store=active",
        ]),
        TargetOs::MacOs => v(&["route", "-n", if add { "add" } else { "delete" }, "-inet6", &net.to_string(), "-interface", ifname]),
    }
}

/// Commandes de route par défaut côté client vers une sortie Internet (`on = true` : activer, `on = false` : retirer ; `v6` : la
/// sortie porte aussi l'IPv6, Contrats v36).
/// - Linux : table 5274 (`default dev <if>` ou `unreachable default` en IPv6 si `v6 = false`) ;
/// - Windows / macOS : paires `0.0.0.0/1` + `128.0.0.0/1` (et `::/1` + `8000::/1` si `v6`) qui recouvrent la passerelle par défaut
///   sans la supprimer.
pub fn client_exit_cmds(os: TargetOs, ifname: &str, if_index: u32, on: bool, v6: bool) -> Vec<Vec<String>> {
    match os {
        TargetOs::Linux => {
            if on {
                let v6_cmd = if v6 {
                    v(&["ip", "-6", "route", "replace", "default", "dev", ifname, "table", "5274"])
                } else {
                    v(&["ip", "-6", "route", "replace", "unreachable", "default", "table", "5274"])
                };
                vec![v(&["ip", "-4", "route", "replace", "default", "dev", ifname, "table", "5274"]), v6_cmd]
            } else {
                vec![
                    v(&["ip", "-4", "route", "del", "default", "dev", ifname, "table", "5274"]),
                    v(&["ip", "-6", "route", "del", "default", "table", "5274"]),
                ]
            }
        }
        TargetOs::Windows => {
            let mut out = Vec::new();
            let iface = format!("interface={if_index}");
            for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
                let pfx = format!("prefix={cidr}");
                if on {
                    out.push(v(&["netsh", "interface", "ipv4", "add", "route", &pfx, &iface, "metric=0", "store=active"]));
                } else {
                    out.push(v(&["netsh", "interface", "ipv4", "delete", "route", &pfx, &iface, "store=active"]));
                }
            }
            // Toujours capturer ::/1 et 8000::/1 (y compris quand v6=false) afin d'éviter toute fuite IPv6 en clair.
            let _ = v6;
            for cidr in ["::/1", "8000::/1"] {
                let pfx = format!("prefix={cidr}");
                if on {
                    out.push(v(&["netsh", "interface", "ipv6", "add", "route", &pfx, &iface, "metric=0", "store=active"]));
                } else {
                    out.push(v(&["netsh", "interface", "ipv6", "delete", "route", &pfx, &iface, "store=active"]));
                }
            }
            out
        }
        TargetOs::MacOs => {
            let act = if on { "add" } else { "delete" };
            let mut out = Vec::new();
            for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
                out.push(v(&["route", "-n", act, "-net", cidr, "-interface", ifname]));
            }
            // Toujours capturer ::/1 et 8000::/1 (anti-fuite IPv6 en clair en mode exit/kill-switch).
            let _ = v6;
            for cidr in ["::/1", "8000::/1"] {
                out.push(v(&["route", "-n", act, "-inet6", cidr, "-interface", ifname]));
            }
            out
        }
    }
}

/// Linux : pourquoi l'IPv6 est inutilisable sur `ifname` (`None` : utilisable). `read` lit un fichier sous `/proc/sys/net/ipv6`.
/// `disable_ipv6 = 1` (sysctl global, `default` hérité par la nouvelle interface, ou propre à l'interface) ou module absent.
pub fn linux_disabled_reason(read: &dyn Fn(&str) -> Option<String>, ifname: &str) -> Option<String> {
    let v = |p: &str| read(p).map(|s| s.trim().to_string());
    match v(&format!("conf/{ifname}/disable_ipv6")).as_deref() {
        Some("1") => Some(format!("sysctl net.ipv6.conf.{ifname}.disable_ipv6 = 1")),
        Some(_) => None,
        None if v("conf/all/disable_ipv6").is_none() => Some("IPv6 absent du noyau (/proc/sys/net/ipv6)".to_string()),
        None => v("conf/all/disable_ipv6").filter(|s| s == "1").map(|_| "sysctl net.ipv6.conf.all.disable_ipv6 = 1".to_string()),
    }
}

/// Pose l'adresse IPv6 sur l'interface. `false` : IPv6 inutilisable ou commande en échec, avec un avertissement ; l'appelant
/// continue alors en IPv4 seul (et coupe l'IPv6 du moteur).
#[allow(unused_variables)]
pub fn configure(ifname: &str, if_index: u32, addr: Ipv6Addr) -> bool {
    #[cfg(target_os = "linux")]
    {
        let read = |p: &str| std::fs::read_to_string(std::path::Path::new("/proc/sys/net/ipv6").join(p)).ok();
        if let Some(why) = linux_disabled_reason(&read, ifname) {
            tracing::warn!("IPv6 désactivé sur cette machine ({why}) : le mesh continue en IPv4 seul (`ipv6 = false` dans node.toml pour ne plus avertir)");
            return false;
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        let os = if cfg!(target_os = "linux") {
            TargetOs::Linux
        } else if cfg!(windows) {
            TargetOs::Windows
        } else {
            TargetOs::MacOs
        };
        let mut ok = true;
        for c in addr_cmds(os, ifname, if_index, addr) {
            let a: Vec<&str> = c[1..].iter().map(String::as_str).collect();
            ok &= crate::run_cmd(&c[0], &a);
        }
        if !ok {
            tracing::warn!("adresse IPv6 {addr} non posée sur {ifname} : le mesh continue en IPv4 seul");
        }
        ok
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        true // Android : adresse posée par VpnService.Builder.addAddress
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a() -> Ipv6Addr {
        "fd12:3456:789a::a49:5".parse().unwrap()
    }

    fn j(c: &[Vec<String>]) -> Vec<String> {
        c.iter().map(|x| x.join(" ")).collect()
    }

    #[test]
    fn commandes_par_os() {
        assert_eq!(j(&addr_cmds(TargetOs::Linux, "mesh0", 7, a())), ["ip -6 addr replace fd12:3456:789a::a49:5/64 dev mesh0 nodad"]);
        assert_eq!(
            j(&addr_cmds(TargetOs::Windows, "rust-mesh", 12, a())),
            ["netsh interface ipv6 add address interface=12 address=fd12:3456:789a::a49:5/64 store=active"]
        );
        assert_eq!(j(&addr_cmds(TargetOs::MacOs, "utun4", 0, a())), ["ifconfig utun4 inet6 fd12:3456:789a::a49:5 prefixlen 64 alias"]);
    }

    #[test]
    fn commandes_route6_par_os() {
        let net: Ipv6Net = "fd99:8877:6655::/64".parse().unwrap();
        assert_eq!(route6_cmd(TargetOs::Linux, true, "mesh0", 7, net).join(" "), "ip -6 route replace fd99:8877:6655::/64 dev mesh0 table 5274");
        assert_eq!(route6_cmd(TargetOs::Linux, false, "mesh0", 7, net).join(" "), "ip -6 route del fd99:8877:6655::/64 dev mesh0 table 5274");
        assert_eq!(
            route6_cmd(TargetOs::Windows, true, "rust-mesh", 12, net).join(" "),
            "netsh interface ipv6 add route prefix=fd99:8877:6655::/64 interface=12 store=active"
        );
        assert_eq!(
            route6_cmd(TargetOs::Windows, false, "rust-mesh", 12, net).join(" "),
            "netsh interface ipv6 delete route prefix=fd99:8877:6655::/64 interface=12 store=active"
        );
        assert_eq!(route6_cmd(TargetOs::MacOs, true, "utun4", 0, net).join(" "), "route -n add -inet6 fd99:8877:6655::/64 -interface utun4");
        assert_eq!(route6_cmd(TargetOs::MacOs, false, "utun4", 0, net).join(" "), "route -n delete -inet6 fd99:8877:6655::/64 -interface utun4");
    }

    #[test]
    fn commandes_sortie_cliente_par_os() {
        assert_eq!(
            j(&client_exit_cmds(TargetOs::Linux, "mesh0", 0, true, false)),
            ["ip -4 route replace default dev mesh0 table 5274", "ip -6 route replace unreachable default table 5274"]
        );
        assert_eq!(
            j(&client_exit_cmds(TargetOs::Linux, "mesh0", 0, true, true)),
            ["ip -4 route replace default dev mesh0 table 5274", "ip -6 route replace default dev mesh0 table 5274"]
        );
        assert_eq!(
            j(&client_exit_cmds(TargetOs::Linux, "mesh0", 0, false, true)),
            ["ip -4 route del default dev mesh0 table 5274", "ip -6 route del default table 5274"]
        );
        assert_eq!(
            j(&client_exit_cmds(TargetOs::Windows, "rust-mesh", 12, true, false)),
            [
                "netsh interface ipv4 add route prefix=0.0.0.0/1 interface=12 metric=0 store=active",
                "netsh interface ipv4 add route prefix=128.0.0.0/1 interface=12 metric=0 store=active",
                "netsh interface ipv6 add route prefix=::/1 interface=12 metric=0 store=active",
                "netsh interface ipv6 add route prefix=8000::/1 interface=12 metric=0 store=active",
            ]
        );
        assert_eq!(
            j(&client_exit_cmds(TargetOs::Windows, "rust-mesh", 12, true, true)),
            [
                "netsh interface ipv4 add route prefix=0.0.0.0/1 interface=12 metric=0 store=active",
                "netsh interface ipv4 add route prefix=128.0.0.0/1 interface=12 metric=0 store=active",
                "netsh interface ipv6 add route prefix=::/1 interface=12 metric=0 store=active",
                "netsh interface ipv6 add route prefix=8000::/1 interface=12 metric=0 store=active",
            ]
        );
        assert_eq!(
            j(&client_exit_cmds(TargetOs::Windows, "rust-mesh", 12, false, true)),
            [
                "netsh interface ipv4 delete route prefix=0.0.0.0/1 interface=12 store=active",
                "netsh interface ipv4 delete route prefix=128.0.0.0/1 interface=12 store=active",
                "netsh interface ipv6 delete route prefix=::/1 interface=12 store=active",
                "netsh interface ipv6 delete route prefix=8000::/1 interface=12 store=active",
            ]
        );
        assert_eq!(
            j(&client_exit_cmds(TargetOs::MacOs, "utun4", 0, true, true)),
            [
                "route -n add -net 0.0.0.0/1 -interface utun4",
                "route -n add -net 128.0.0.0/1 -interface utun4",
                "route -n add -inet6 ::/1 -interface utun4",
                "route -n add -inet6 8000::/1 -interface utun4",
            ]
        );
        assert_eq!(
            j(&client_exit_cmds(TargetOs::MacOs, "utun4", 0, false, false)),
            [
                "route -n delete -net 0.0.0.0/1 -interface utun4",
                "route -n delete -net 128.0.0.0/1 -interface utun4",
                "route -n delete -inet6 ::/1 -interface utun4",
                "route -n delete -inet6 8000::/1 -interface utun4",
            ]
        );
    }

    #[test]
    fn linux_ipv6_desactive() {
        let files = |pairs: &'static [(&'static str, &'static str)]| {
            move |p: &str| pairs.iter().find(|(k, _)| *k == p).map(|(_, v)| v.to_string())
        };
        // utilisable
        assert_eq!(linux_disabled_reason(&files(&[("conf/mesh0/disable_ipv6", "0\n")]), "mesh0"), None);
        // coupé sur l'interface (hérité de `default`) ou globalement
        assert!(linux_disabled_reason(&files(&[("conf/mesh0/disable_ipv6", "1\n")]), "mesh0").unwrap().contains("mesh0.disable_ipv6"));
        assert!(linux_disabled_reason(&files(&[("conf/all/disable_ipv6", "1\n")]), "mesh0").unwrap().contains("all.disable_ipv6"));
        // module IPv6 absent du noyau
        assert!(linux_disabled_reason(&files(&[]), "mesh0").unwrap().contains("absent"));
        // interface pas encore visible mais IPv6 présent et actif
        assert_eq!(linux_disabled_reason(&files(&[("conf/all/disable_ipv6", "0\n")]), "mesh0"), None);
    }
}
