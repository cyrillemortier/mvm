//! Planificateur multiplateforme de Kill-Switch (`nftables`, WFP Windows, `pf` macOS)
//! et calcul des routes `ForcedExit` (`0.0.0.0/0`, `::/0`) & `SiteGateway`.
//!
//! Ce module produit des plans purement déterministes et testables en unitaire sans privilèges root.

use std::fmt;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use ipnet::{Ipv4Net, Ipv6Net};
use mesh_core::{EgressMode, EgressPolicy};
use serde::{Deserialize, Serialize};

/// Nom de la table `nftables` dédiée au Kill-Switch Linux (atomique).
pub const LINUX_NFT_TABLE: &str = "rustmesh_killswitch";
/// Nom de la table `nftables` dédiée au verrouillage LAN physique (`Strict Mesh Firewall`).
pub const LINUX_STRICT_LAN_NFT_TABLE: &str = "rust_mesh_strict_lan";
/// Nom de l'ancre `pf` dédiée au Kill-Switch macOS.
pub const MACOS_PF_ANCHOR: &str = "com.rustmesh.killswitch";
/// Nom de l'ancre `pf` dédiée au verrouillage LAN physique macOS (`Strict Mesh Firewall`).
pub const MACOS_STRICT_LAN_PF_ANCHOR: &str = "com.rustmesh.strictlan";

/// Plateforme cible pour la génération des règles Kill-Switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetOs {
    Linux,
    Windows,
    MacOs,
}

impl TargetOs {
    pub fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

impl fmt::Display for TargetOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Linux => f.write_str("linux"),
            Self::Windows => f.write_str("windows"),
            Self::MacOs => f.write_str("macos"),
        }
    }
}

impl FromStr for TargetOs {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "linux" => Ok(Self::Linux),
            "windows" | "win" => Ok(Self::Windows),
            "macos" | "darwin" | "osx" => Ok(Self::MacOs),
            other => Err(format!("OS inconnu « {other} » (attendu : linux, windows ou macos)")),
        }
    }
}

/// Plan de routage calculé depuis [`EgressPolicy`] pour un nœud ou une `SiteGateway`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRoutePlan {
    /// Route par défaut IPv4 (`0.0.0.0/0`) imposée vers l'`EgressGateway`.
    pub default_v4: bool,
    /// Route par défaut IPv6 (`::/0`) imposée vers l'`EgressGateway`.
    pub default_v6: bool,
    /// Routes IPv4 des `SiteGateway` autorisées par les ACL inter-sites.
    pub site_routes_v4: Vec<Ipv4Net>,
    /// Routes IPv6 des `SiteGateway` autorisées par les ACL inter-sites.
    pub site_routes_v6: Vec<Ipv6Net>,
}

/// Calcule les routes `ForcedExit` (`0.0.0.0/0`, `::/0`) et les routes `SiteGateway` visibles.
///
/// - Si `local_site_id` est `Some(id)` (cas d'une `SiteGateway`), seules les routes des autres sites
///   explicitement autorisés par les ACL inter-sites sont incluses.
/// - Si `local_site_id` est `None` (nœud du réseau parent Groupe), toutes les routes de sites sont incluses.
pub fn compute_egress_routes(policy: &EgressPolicy, local_site_id: Option<&str>) -> EgressRoutePlan {
    let forced = policy.mode == EgressMode::ForcedExit;
    let mut site_routes_v4 = Vec::new();
    let mut site_routes_v6 = Vec::new();

    for sg in &policy.site_gateways {
        let allowed = match local_site_id {
            Some(local) => sg.site_id != local && policy.can_sites_communicate(local, &sg.site_id),
            None => true,
        };
        if allowed {
            for r in &sg.advertised_routes {
                if !site_routes_v4.contains(r) {
                    site_routes_v4.push(*r);
                }
            }
            for r6 in &sg.advertised_routes_v6 {
                if !site_routes_v6.contains(r6) {
                    site_routes_v6.push(*r6);
                }
            }
        }
    }

    EgressRoutePlan {
        default_v4: forced,
        default_v6: forced,
        site_routes_v4,
        site_routes_v6,
    }
}

/// Paramètres de génération du Kill-Switch OS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchConfig {
    /// Nom de l'interface tunnel (ex. `mesh0`, `utun3`, `RustMesh`).
    pub tunnel_interface: String,
    /// Marque fwmark Linux utilisée par le socket WireGuard / relais (`0x1274`).
    pub linux_fwmark: u32,
    /// Port UDP WireGuard local.
    pub wg_port: u16,
    /// Endpoints underlay autorisés hors tunnel (IP:port des pairs/relais).
    pub underlay_endpoints: Vec<SocketAddr>,
    /// Adresse IP du résolveur DNS de la passerelle Egress (seule IP autorisée sur le port 53).
    pub gateway_dns: Option<IpAddr>,
    /// Autoriser le LAN local (RFC 1918) hors tunnel.
    pub allow_lan: bool,
    /// Bloquer DNS direct (`53/udp,tcp`) hors passerelle.
    pub block_direct_dns: bool,
    /// Bloquer DoT (`853/tcp,udp`).
    pub block_dot: bool,
    /// Verrouillage Kill-Switch actif.
    pub locked: bool,
}

impl Default for KillSwitchConfig {
    fn default() -> Self {
        Self {
            tunnel_interface: "mesh0".into(),
            linux_fwmark: 0x1274,
            wg_port: 51820,
            underlay_endpoints: Vec::new(),
            gateway_dns: None,
            allow_lan: true,
            block_direct_dns: true,
            block_dot: true,
            locked: true,
        }
    }
}

/// Plan de Kill-Switch généré pour une plateforme cible.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchPlan {
    pub os: TargetOs,
    pub backend: String,
    pub ruleset: String,
    pub cleanup_commands: Vec<String>,
}

impl KillSwitchPlan {
    /// Génère le plan Kill-Switch adapté à `os` à partir de `cfg`.
    pub fn build(os: TargetOs, cfg: &KillSwitchConfig) -> Self {
        match os {
            TargetOs::Linux => build_linux_nftables(cfg),
            TargetOs::Windows => build_windows_wfp(cfg),
            TargetOs::MacOs => build_macos_pf(cfg),
        }
    }

    /// Génère le plan **Strict Mesh Firewall** (verrouillage LAN physique hors tunnel,
    /// utilisable indépendamment de `ForcedExit`).
    pub fn build_strict_lan_lock(
        os: TargetOs,
        tun_iface: &str,
        underlay_wg_port: u16,
        allow_dhcp_ndp: bool,
    ) -> Self {
        StrictLanFirewallPlan::build(os, tun_iface, underlay_wg_port, allow_dhcp_ndp)
    }
}

/// Planificateur dédié au **Strict Mesh Firewall** (verrouillage du LAN physique hors tunnel),
/// indépendant de `ForcedExit` et utilisable sans passerelle Egress Internet.
pub struct StrictLanFirewallPlan;

impl StrictLanFirewallPlan {
    /// Construit le plan de verrouillage LAN physique pour `os` tout en autorisant loopback,
    /// le tunnel `tun_iface`, le port UDP WireGuard underlay `underlay_wg_port`, et optionnellement
    /// DHCPv4/v6 + NDP ICMPv6 (`allow_dhcp_ndp`).
    pub fn build(
        os: TargetOs,
        tun_iface: &str,
        underlay_wg_port: u16,
        allow_dhcp_ndp: bool,
    ) -> KillSwitchPlan {
        match os {
            TargetOs::Linux => build_strict_lan_linux(tun_iface, underlay_wg_port, allow_dhcp_ndp),
            TargetOs::Windows => {
                build_strict_lan_windows(tun_iface, underlay_wg_port, allow_dhcp_ndp)
            }
            TargetOs::MacOs => build_strict_lan_macos(tun_iface, underlay_wg_port, allow_dhcp_ndp),
        }
    }
}

fn build_strict_lan_linux(
    tun_iface: &str,
    underlay_wg_port: u16,
    allow_dhcp_ndp: bool,
) -> KillSwitchPlan {
    let mut lines = vec![
        format!("table inet {LINUX_STRICT_LAN_NFT_TABLE}"),
        format!("delete table inet {LINUX_STRICT_LAN_NFT_TABLE}"),
        format!("table inet {LINUX_STRICT_LAN_NFT_TABLE} {{"),
        "  chain input {".to_string(),
        "    type filter hook input priority 0; policy accept;".to_string(),
        "    iifname \"lo\" accept".to_string(),
        format!("    iifname \"{tun_iface}\" accept"),
        format!("    udp dport {underlay_wg_port} accept"),
        format!("    udp sport {underlay_wg_port} accept"),
    ];
    if allow_dhcp_ndp {
        lines.push("    udp sport 67 udp dport 68 accept".to_string());
        lines.push("    udp sport 547 udp dport 546 accept".to_string());
        lines.push("    icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } accept".to_string());
    }
    lines.push("    ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } drop".to_string());
    lines.push("    ip6 saddr { fe80::/10, fc00::/7 } drop".to_string());
    lines.push("  }".to_string());

    lines.push("  chain output {".to_string());
    lines.push("    type filter hook output priority 0; policy accept;".to_string());
    lines.push("    oifname \"lo\" accept".to_string());
    lines.push(format!("    oifname \"{tun_iface}\" accept"));
    lines.push(format!("    udp sport {underlay_wg_port} accept"));
    lines.push(format!("    udp dport {underlay_wg_port} accept"));
    if allow_dhcp_ndp {
        lines.push("    udp sport 68 udp dport 67 accept".to_string());
        lines.push("    udp sport 546 udp dport 547 accept".to_string());
        lines.push("    icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } accept".to_string());
    }
    lines.push("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } drop".to_string());
    lines.push("    ip6 daddr { fe80::/10, fc00::/7 } drop".to_string());
    lines.push("  }".to_string());
    lines.push("}".to_string());

    KillSwitchPlan {
        os: TargetOs::Linux,
        backend: "nftables".into(),
        ruleset: lines.join("\n"),
        cleanup_commands: vec![format!("nft delete table inet {LINUX_STRICT_LAN_NFT_TABLE}")],
    }
}

fn build_strict_lan_windows(
    tun_iface: &str,
    underlay_wg_port: u16,
    allow_dhcp_ndp: bool,
) -> KillSwitchPlan {
    let mut rule_names = Vec::new();
    let mut cmds = vec!["# Plan Strict Mesh Firewall Windows (verrouillage LAN physique)".to_string()];

    let mut add_rule = |name: &str, args: String| {
        rule_names.push(name.to_string());
        cmds.push(format!("netsh advfirewall firewall add rule name=\"{name}\" {args}"));
    };

    add_rule(
        "RustMesh-StrictLanLock-AllowLoopback-In",
        "dir=in action=allow remoteip=127.0.0.0/8,::1 enable=yes".to_string(),
    );
    add_rule(
        "RustMesh-StrictLanLock-AllowLoopback-Out",
        "dir=out action=allow remoteip=127.0.0.0/8,::1 enable=yes".to_string(),
    );
    add_rule(
        "RustMesh-StrictLanLock-AllowTunnel-In",
        format!("dir=in action=allow interface=\"{tun_iface}\" enable=yes"),
    );
    add_rule(
        "RustMesh-StrictLanLock-AllowTunnel-Out",
        format!("dir=out action=allow interface=\"{tun_iface}\" enable=yes"),
    );
    add_rule(
        "RustMesh-StrictLanLock-AllowWG-In",
        format!("dir=in action=allow protocol=UDP localport={underlay_wg_port} enable=yes"),
    );
    add_rule(
        "RustMesh-StrictLanLock-AllowWG-Out",
        format!("dir=out action=allow protocol=UDP localport={underlay_wg_port} enable=yes"),
    );

    if allow_dhcp_ndp {
        add_rule(
            "RustMesh-StrictLanLock-AllowDHCPv4-Out",
            "dir=out action=allow protocol=UDP localport=68 remoteport=67 enable=yes".to_string(),
        );
        add_rule(
            "RustMesh-StrictLanLock-AllowDHCPv4-In",
            "dir=in action=allow protocol=UDP localport=68 remoteport=67 enable=yes".to_string(),
        );
        add_rule(
            "RustMesh-StrictLanLock-AllowDHCPv6-Out",
            "dir=out action=allow protocol=UDP localport=546 remoteport=547 enable=yes".to_string(),
        );
        add_rule(
            "RustMesh-StrictLanLock-AllowDHCPv6-In",
            "dir=in action=allow protocol=UDP localport=546 remoteport=547 enable=yes".to_string(),
        );
        add_rule(
            "RustMesh-StrictLanLock-AllowNDP-In",
            "dir=in action=allow protocol=icmpv6 enable=yes".to_string(),
        );
        add_rule(
            "RustMesh-StrictLanLock-AllowNDP-Out",
            "dir=out action=allow protocol=icmpv6 enable=yes".to_string(),
        );
    }

    add_rule(
        "RustMesh-StrictLanLock-BlockLAN-In",
        "dir=in action=block remoteip=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fe80::/10,fc00::/7 enable=yes".to_string(),
    );
    add_rule(
        "RustMesh-StrictLanLock-BlockLAN-Out",
        "dir=out action=block remoteip=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fe80::/10,fc00::/7 enable=yes".to_string(),
    );

    let cleanup_commands = rule_names
        .into_iter()
        .rev()
        .map(|name| format!("netsh advfirewall firewall delete rule name=\"{name}\""))
        .collect();

    KillSwitchPlan {
        os: TargetOs::Windows,
        backend: "wfp-netsh".into(),
        ruleset: cmds.join("\n"),
        cleanup_commands,
    }
}

fn build_strict_lan_macos(
    tun_iface: &str,
    underlay_wg_port: u16,
    allow_dhcp_ndp: bool,
) -> KillSwitchPlan {
    let mut lines = vec![
        format!("# Anchor pf : {MACOS_STRICT_LAN_PF_ANCHOR}"),
        "pass quick on lo0 all".to_string(),
        format!("pass quick on {tun_iface} all"),
        format!("pass in quick proto udp from any to any port {underlay_wg_port}"),
        format!("pass out quick proto udp from any port {underlay_wg_port} to any"),
        format!("pass out quick proto udp from any to any port {underlay_wg_port}"),
    ];
    if allow_dhcp_ndp {
        lines.push("pass out quick proto udp from any port 68 to any port 67".to_string());
        lines.push("pass in quick proto udp from any port 67 to any port 68".to_string());
        lines.push("pass out quick proto udp from any port 546 to any port 547".to_string());
        lines.push("pass in quick proto udp from any port 547 to any port 546".to_string());
        lines.push("pass quick inet6 proto ipv6-icmp icmp6-type { routersol, routeradv, neighbrsol, neighbradv, redir } all".to_string());
    }
    lines.push("block drop in quick from { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } to any".to_string());
    lines.push("block drop out quick from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }".to_string());
    lines.push("block drop in quick inet6 from { fe80::/10, fc00::/7 } to any".to_string());
    lines.push("block drop out quick inet6 from any to { fe80::/10, fc00::/7 }".to_string());

    KillSwitchPlan {
        os: TargetOs::MacOs,
        backend: "pf".into(),
        ruleset: lines.join("\n"),
        cleanup_commands: vec![format!("pfctl -a {MACOS_STRICT_LAN_PF_ANCHOR} -F all")],
    }
}

fn build_linux_nftables(cfg: &KillSwitchConfig) -> KillSwitchPlan {
    let mut lines = vec![
        format!("table inet {LINUX_NFT_TABLE}"),
        format!("delete table inet {LINUX_NFT_TABLE}"),
        format!("table inet {LINUX_NFT_TABLE} {{"),
        "  chain output {".to_string(),
        "    type filter hook output priority 0; policy drop;".to_string(),
        "    oifname \"lo\" accept".to_string(),
        format!("    meta mark {:#x} accept", cfg.linux_fwmark),
    ];

    if cfg.block_dot {
        lines.push("    tcp dport 853 reject with tcp reset".to_string());
        lines.push("    udp dport 853 drop".to_string());
    }

    if cfg.block_direct_dns {
        if let Some(gw_dns) = cfg.gateway_dns {
            let fam = if gw_dns.is_ipv4() { "ip" } else { "ip6" };
            lines.push(format!(
                "    oifname \"{}\" {fam} daddr {gw_dns} udp dport 53 accept",
                cfg.tunnel_interface
            ));
            lines.push(format!(
                "    oifname \"{}\" {fam} daddr {gw_dns} tcp dport 53 accept",
                cfg.tunnel_interface
            ));
        }
        lines.push("    udp dport 53 drop".to_string());
        lines.push("    tcp dport 53 drop".to_string());
    }

    lines.push(format!("    oifname \"{}\" accept", cfg.tunnel_interface));

    if cfg.allow_lan {
        lines.push("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept".to_string());
        lines.push("    ip6 daddr { fe80::/10, fc00::/7 } accept".to_string());
    }

    for ep in &cfg.underlay_endpoints {
        let fam = if ep.is_ipv4() { "ip" } else { "ip6" };
        lines.push(format!("    {fam} daddr {} udp dport {} accept", ep.ip(), ep.port()));
    }

    lines.push("  }".to_string());
    lines.push("}".to_string());

    KillSwitchPlan {
        os: TargetOs::Linux,
        backend: "nftables".into(),
        ruleset: lines.join("\n"),
        cleanup_commands: vec![format!("nft delete table inet {LINUX_NFT_TABLE}")],
    }
}

fn build_windows_wfp(cfg: &KillSwitchConfig) -> KillSwitchPlan {
    let mut cmds = vec![
        "# Plan Kill-Switch Windows (WFP / Pare-feu Windows + routes)".to_string(),
        "netsh advfirewall firewall delete rule name=\"RustMesh-Egress-KillSwitch\"".to_string(),
        format!(
            "netsh advfirewall firewall add rule name=\"RustMesh-Egress-AllowTunnel\" dir=out action=allow interface=\"{}\" enable=yes",
            cfg.tunnel_interface
        ),
        format!(
            "netsh advfirewall firewall add rule name=\"RustMesh-Egress-AllowWG\" dir=out action=allow protocol=UDP localport={} enable=yes",
            cfg.wg_port
        ),
    ];

    if cfg.block_dot {
        cmds.push("netsh advfirewall firewall add rule name=\"RustMesh-Egress-BlockDoT\" dir=out action=block protocol=TCP remoteport=853 enable=yes".to_string());
    }
    if cfg.block_direct_dns {
        cmds.push("netsh advfirewall firewall add rule name=\"RustMesh-Egress-BlockDirectDNS-UDP\" dir=out action=block protocol=UDP remoteport=53 enable=yes".to_string());
        cmds.push("netsh advfirewall firewall add rule name=\"RustMesh-Egress-BlockDirectDNS-TCP\" dir=out action=block protocol=TCP remoteport=53 enable=yes".to_string());
    }
    if cfg.allow_lan {
        cmds.push("netsh advfirewall firewall add rule name=\"RustMesh-Egress-AllowLAN\" dir=out action=allow remoteip=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 enable=yes".to_string());
    }
    cmds.push("netsh advfirewall firewall add rule name=\"RustMesh-Egress-KillSwitch\" dir=out action=block remoteip=any enable=yes".to_string());

    KillSwitchPlan {
        os: TargetOs::Windows,
        backend: "wfp-netsh".into(),
        ruleset: cmds.join("\n"),
        cleanup_commands: vec![
            "netsh advfirewall firewall delete rule name=\"RustMesh-Egress-KillSwitch\"".into(),
            "netsh advfirewall firewall delete rule name=\"RustMesh-Egress-AllowTunnel\"".into(),
            "netsh advfirewall firewall delete rule name=\"RustMesh-Egress-AllowWG\"".into(),
            "netsh advfirewall firewall delete rule name=\"RustMesh-Egress-BlockDoT\"".into(),
            "netsh advfirewall firewall delete rule name=\"RustMesh-Egress-BlockDirectDNS-UDP\"".into(),
            "netsh advfirewall firewall delete rule name=\"RustMesh-Egress-BlockDirectDNS-TCP\"".into(),
            "netsh advfirewall firewall delete rule name=\"RustMesh-Egress-AllowLAN\"".into(),
        ],
    }
}

fn build_macos_pf(cfg: &KillSwitchConfig) -> KillSwitchPlan {
    let mut lines = vec![
        format!("# Anchor pf : {MACOS_PF_ANCHOR}"),
        "block drop out all".to_string(),
        "pass quick on lo0 all".to_string(),
    ];

    if cfg.block_dot {
        lines.push("block drop out quick proto { tcp, udp } to any port 853".to_string());
    }
    if cfg.block_direct_dns {
        if let Some(gw_dns) = cfg.gateway_dns {
            lines.push(format!(
                "pass out quick on {} proto {{ tcp, udp }} to {gw_dns} port 53",
                cfg.tunnel_interface
            ));
        }
        lines.push("block drop out quick proto { tcp, udp } to any port 53".to_string());
    }

    lines.push(format!("pass quick on {} all", cfg.tunnel_interface));

    if cfg.allow_lan {
        lines.push("pass out quick to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }".to_string());
    }

    for ep in &cfg.underlay_endpoints {
        lines.push(format!("pass out quick proto udp to {} port {}", ep.ip(), ep.port()));
    }

    KillSwitchPlan {
        os: TargetOs::MacOs,
        backend: "pf".into(),
        ruleset: lines.join("\n"),
        cleanup_commands: vec![format!("pfctl -a {MACOS_PF_ANCHOR} -F all")],
    }
}

/// Résultat d'une commande système exécutée par [`CommandRunner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Enregistrement d'une commande exécutée (utile pour `dry_run` et les tests unitaires).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedCommand {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}

/// Abstraction d'exécution de commandes OS (sans shell), injectable pour les tests unitaires et `dry_run`.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&str>) -> std::io::Result<CommandOutput>;
}

/// Exécuteur système réel (`std::process::Command`, jamais via un shell).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&str>) -> std::io::Result<CommandOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn()?;
        if let Some(input) = stdin
            && let Some(mut pipe) = child.stdin.take()
        {
            pipe.write_all(input.as_bytes())?;
            if !input.ends_with('\n') {
                pipe.write_all(b"\n")?;
            }
        }
        let out = child.wait_with_output()?;
        Ok(CommandOutput {
            success: out.status.success(),
            exit_code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Exécuteur simulé (`dry_run`) qui enregistre chaque invocation sans toucher au système.
#[derive(Default)]
pub struct DryRunCommandRunner {
    recorded: Mutex<Vec<RecordedCommand>>,
}

impl DryRunCommandRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded(&self) -> Vec<RecordedCommand> {
        self.recorded.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn clear(&self) {
        self.recorded.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

impl CommandRunner for DryRunCommandRunner {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&str>) -> std::io::Result<CommandOutput> {
        self.recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedCommand {
                program: program.to_string(),
                args: args.iter().map(|s| (*s).to_string()).collect(),
                stdin: stdin.map(String::from),
            });
        Ok(CommandOutput {
            success: true,
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

/// Découpe une ligne de commande `netsh` en jetons sans invoquer de shell (gère les guillemets doubles).
fn split_command_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn linux_nft_table_for(plan: &KillSwitchPlan) -> &'static str {
    if plan.ruleset.contains(LINUX_STRICT_LAN_NFT_TABLE) {
        LINUX_STRICT_LAN_NFT_TABLE
    } else {
        LINUX_NFT_TABLE
    }
}

fn macos_pf_anchor_for(plan: &KillSwitchPlan) -> &'static str {
    if plan.ruleset.contains(MACOS_STRICT_LAN_PF_ANCHOR) {
        MACOS_STRICT_LAN_PF_ANCHOR
    } else {
        MACOS_PF_ANCHOR
    }
}

/// Applique un [`KillSwitchPlan`] sur le système via `runner`.
///
/// - **Linux** : `nft -f -` (transaction atomique sur `table inet rustmesh_killswitch` ou `rust_mesh_strict_lan`).
/// - **macOS** : `pfctl -a <anchor> -f -`.
/// - **Windows** : nettoyage préalable puis ajout des règles `netsh advfirewall firewall`,
///   avec rollback automatique en cas d'échec partiel.
pub fn apply_kill_switch(plan: &KillSwitchPlan, runner: &dyn CommandRunner) -> Result<(), String> {
    match plan.os {
        TargetOs::Linux => {
            let out = runner
                .run("nft", &["-f", "-"], Some(&plan.ruleset))
                .map_err(|e| format!("exécution `nft -f -` impossible : {e}"))?;
            if !out.success {
                return Err(format!("échec `nft -f -` : {}", out.stderr.trim()));
            }
            Ok(())
        }
        TargetOs::MacOs => {
            let anchor = macos_pf_anchor_for(plan);
            let out = runner
                .run("pfctl", &["-a", anchor, "-f", "-"], Some(&plan.ruleset))
                .map_err(|e| format!("exécution `pfctl` impossible : {e}"))?;
            if !out.success {
                return Err(format!("échec `pfctl -a {anchor} -f -` : {}", out.stderr.trim()));
            }
            Ok(())
        }
        TargetOs::Windows => {
            // Nettoyage idempotent des règles précédentes avant réapplication atomique.
            let _ = remove_kill_switch(plan, runner);
            for raw_line in plan.ruleset.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let tokens = split_command_tokens(line);
                if tokens.is_empty() {
                    continue;
                }
                let prog = &tokens[0];
                let args: Vec<&str> = tokens[1..].iter().map(String::as_str).collect();
                let is_pre_delete = args.windows(2).any(|w| w == ["delete", "rule"]);
                match runner.run(prog, &args, None) {
                    Ok(out) if out.success || is_pre_delete => {}
                    Ok(out) => {
                        let _ = remove_kill_switch(plan, runner);
                        return Err(format!("échec `{line}` (rollback effectué) : {}", out.stderr.trim()));
                    }
                    Err(e) => {
                        let _ = remove_kill_switch(plan, runner);
                        return Err(format!("exécution `{line}` impossible (rollback effectué) : {e}"));
                    }
                }
            }
            Ok(())
        }
    }
}

/// Supprime proprement les règles appliquées par un [`KillSwitchPlan`] via `runner` (idempotent).
pub fn remove_kill_switch(plan: &KillSwitchPlan, runner: &dyn CommandRunner) -> Result<(), String> {
    match plan.os {
        TargetOs::Linux => {
            let table = linux_nft_table_for(plan);
            let out = runner
                .run("nft", &["delete", "table", "inet", table], None)
                .map_err(|e| format!("exécution `nft delete table` impossible : {e}"))?;
            if !out.success && !out.stderr.contains("No such file or directory") {
                return Err(format!(
                    "échec `nft delete table inet {table}` : {}",
                    out.stderr.trim()
                ));
            }
            Ok(())
        }
        TargetOs::MacOs => {
            let anchor = macos_pf_anchor_for(plan);
            let out = runner
                .run("pfctl", &["-a", anchor, "-F", "all"], None)
                .map_err(|e| format!("exécution `pfctl -F all` impossible : {e}"))?;
            if !out.success {
                return Err(format!("échec `pfctl -a {anchor} -F all` : {}", out.stderr.trim()));
            }
            Ok(())
        }
        TargetOs::Windows => {
            let mut first_err: Option<String> = None;
            for cmd in &plan.cleanup_commands {
                let tokens = split_command_tokens(cmd);
                if tokens.is_empty() {
                    continue;
                }
                let prog = &tokens[0];
                let args: Vec<&str> = tokens[1..].iter().map(String::as_str).collect();
                match runner.run(prog, &args, None) {
                    Ok(_) => {}
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(format!("exécution `{cmd}` impossible : {e}"));
                        }
                    }
                }
            }
            if let Some(err) = first_err {
                return Err(err);
            }
            Ok(())
        }
    }
}

/// Gestionnaire avec état de l'application et du rollback du Kill-Switch OS.
pub struct KillSwitchApplier {
    runner: Arc<dyn CommandRunner>,
    dry_run: bool,
    active: Mutex<Option<KillSwitchPlan>>,
}

impl KillSwitchApplier {
    /// Crée un applier qui exécute les commandes réelles sur l'OS courant.
    pub fn system() -> Self {
        Self {
            runner: Arc::new(SystemCommandRunner),
            dry_run: false,
            active: Mutex::new(None),
        }
    }

    /// Crée un applier en mode `dry_run` (n'exécute aucune commande système réelle).
    pub fn dry_run() -> Self {
        Self {
            runner: Arc::new(DryRunCommandRunner::new()),
            dry_run: true,
            active: Mutex::new(None),
        }
    }

    /// Crée un applier avec un [`CommandRunner`] injectable (tests unitaires / simulation).
    pub fn with_runner(runner: Arc<dyn CommandRunner>, dry_run: bool) -> Self {
        Self {
            runner,
            dry_run,
            active: Mutex::new(None),
        }
    }

    pub fn is_dry_run(&self) -> bool {
        self.dry_run
    }

    /// Vrai si un plan Kill-Switch est actuellement appliqué.
    pub fn is_applied(&self) -> bool {
        self.active.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Retourne le plan actuellement appliqué, le cas échéant.
    pub fn active_plan(&self) -> Option<KillSwitchPlan> {
        self.active.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Applique `plan` (idempotent si le plan identique est déjà actif).
    pub fn apply(&self, plan: &KillSwitchPlan) -> Result<(), String> {
        {
            let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            if guard.as_ref() == Some(plan) {
                return Ok(());
            }
        }
        apply_kill_switch(plan, self.runner.as_ref())?;
        *self.active.lock().unwrap_or_else(|e| e.into_inner()) = Some(plan.clone());
        Ok(())
    }

    /// Retire proprement le plan actuellement appliqué (no-op si aucun plan n'est actif).
    pub fn remove(&self) -> Result<(), String> {
        let plan = self.active.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(p) = plan else {
            return Ok(());
        };
        remove_kill_switch(&p, self.runner.as_ref())?;
        *self.active.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::SiteGatewayConfig;

    #[test]
    fn generation_kill_switch_linux_windows_macos() {
        let cfg = KillSwitchConfig {
            tunnel_interface: "mesh0".into(),
            linux_fwmark: 0x1274,
            wg_port: 51820,
            underlay_endpoints: vec!["203.0.113.10:51820".parse().unwrap()],
            gateway_dns: Some("10.73.0.1".parse().unwrap()),
            allow_lan: true,
            block_direct_dns: true,
            block_dot: true,
            locked: true,
        };

        let linux = KillSwitchPlan::build(TargetOs::Linux, &cfg);
        assert_eq!(linux.backend, "nftables");
        assert!(linux.ruleset.contains("table inet rustmesh_killswitch"));
        assert!(linux.ruleset.contains("policy drop;"));
        assert!(linux.ruleset.contains("meta mark 0x1274 accept"));
        assert!(linux.ruleset.contains("tcp dport 853"));
        assert!(linux.ruleset.contains("10.73.0.1 udp dport 53 accept"));
        assert_eq!(linux.cleanup_commands, vec!["nft delete table inet rustmesh_killswitch"]);

        let win = KillSwitchPlan::build(TargetOs::Windows, &cfg);
        assert_eq!(win.backend, "wfp-netsh");
        assert!(win.ruleset.contains("RustMesh-Egress-KillSwitch"));
        assert!(win.ruleset.contains("remoteport=853"));

        let mac = KillSwitchPlan::build(TargetOs::MacOs, &cfg);
        assert_eq!(mac.backend, "pf");
        assert!(mac.ruleset.contains("com.rustmesh.killswitch"));
        assert!(mac.ruleset.contains("block drop out all"));
        assert!(mac.ruleset.contains("pass quick on mesh0 all"));
        assert!(mac.ruleset.contains("port 853"));
        assert_eq!(mac.cleanup_commands, vec!["pfctl -a com.rustmesh.killswitch -F all"]);
    }

    #[test]
    fn apply_et_rollback_mock_linux_macos_windows() {
        let cfg = KillSwitchConfig {
            tunnel_interface: "mesh0".into(),
            gateway_dns: Some("10.73.0.1".parse().unwrap()),
            ..Default::default()
        };

        // 1. Linux : nft -f - puis nft delete table inet rustmesh_killswitch
        let runner = Arc::new(DryRunCommandRunner::new());
        let applier = KillSwitchApplier::with_runner(runner.clone(), true);
        let linux = KillSwitchPlan::build(TargetOs::Linux, &cfg);
        assert!(!applier.is_applied());
        applier.apply(&linux).unwrap();
        assert!(applier.is_applied());
        // Idempotent : un second apply du même plan ne réexécute rien
        applier.apply(&linux).unwrap();
        assert_eq!(runner.recorded().len(), 1);
        assert_eq!(runner.recorded()[0].program, "nft");
        assert_eq!(runner.recorded()[0].args, vec!["-f", "-"]);
        assert!(runner.recorded()[0].stdin.as_deref().unwrap().contains("table inet rustmesh_killswitch"));
        applier.remove().unwrap();
        assert!(!applier.is_applied());
        assert_eq!(runner.recorded().len(), 2);
        assert_eq!(runner.recorded()[1].args, vec!["delete", "table", "inet", "rustmesh_killswitch"]);

        // 2. macOS : pfctl -a com.rustmesh.killswitch -f - puis -F all
        runner.clear();
        let mac = KillSwitchPlan::build(TargetOs::MacOs, &cfg);
        applier.apply(&mac).unwrap();
        assert!(applier.is_applied());
        assert_eq!(runner.recorded()[0].program, "pfctl");
        assert_eq!(runner.recorded()[0].args, vec!["-a", "com.rustmesh.killswitch", "-f", "-"]);
        assert!(runner.recorded()[0].stdin.as_deref().unwrap().contains("block drop out all"));
        applier.remove().unwrap();
        assert!(!applier.is_applied());
        assert_eq!(runner.recorded()[1].args, vec!["-a", "com.rustmesh.killswitch", "-F", "all"]);

        // 3. Windows : netsh advfirewall firewall add/delete rule sans shell
        runner.clear();
        let win = KillSwitchPlan::build(TargetOs::Windows, &cfg);
        applier.apply(&win).unwrap();
        assert!(applier.is_applied());
        assert!(runner.recorded().iter().all(|c| c.program == "netsh"));
        assert!(runner.recorded().iter().any(|c| c.args.contains(&"name=RustMesh-Egress-KillSwitch".to_string())));
        runner.clear();
        applier.remove().unwrap();
        assert!(!applier.is_applied());
        assert_eq!(runner.recorded().len(), win.cleanup_commands.len());
        assert!(runner.recorded().iter().all(|c| c.program == "netsh" && c.args.contains(&"delete".to_string())));
    }

    #[test]
    fn windows_rollback_automatique_sur_echec_partiel() {
        struct FailOnKillSwitchRule {
            calls: Mutex<Vec<Vec<String>>>,
        }
        impl CommandRunner for FailOnKillSwitchRule {
            fn run(&self, _program: &str, args: &[&str], _stdin: Option<&str>) -> std::io::Result<CommandOutput> {
                let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
                let fail = owned.contains(&"add".to_string())
                    && owned.contains(&"name=RustMesh-Egress-KillSwitch".to_string());
                self.calls.lock().unwrap().push(owned);
                Ok(CommandOutput {
                    success: !fail,
                    exit_code: Some(if fail { 1 } else { 0 }),
                    stdout: String::new(),
                    stderr: if fail { "accès refusé".into() } else { String::new() },
                })
            }
        }

        let runner = Arc::new(FailOnKillSwitchRule { calls: Mutex::new(Vec::new()) });
        let applier = KillSwitchApplier::with_runner(runner.clone(), false);
        let win = KillSwitchPlan::build(TargetOs::Windows, &KillSwitchConfig::default());
        let err = applier.apply(&win).unwrap_err();
        assert!(err.contains("rollback effectué"), "erreur inattendue : {err}");
        assert!(!applier.is_applied());
        let calls = runner.calls.lock().unwrap();
        // La dernière commande exécutée doit être un nettoyage `delete rule`
        assert!(calls.last().unwrap().contains(&"delete".to_string()));
    }

    #[test]
    fn calcul_routes_forced_exit_et_site_gateway() {
        let pol = EgressPolicy {
            mode: EgressMode::ForcedExit,
            site_gateways: vec![
                SiteGatewayConfig {
                    site_id: "lyon".into(),
                    site_name: "Lyon".into(),
                    gateway_node: "gw-lyon".into(),
                    advertised_routes: vec!["192.168.10.0/24".parse().unwrap()],
                    advertised_routes_v6: vec![],
                    allowed_peer_sites: vec!["paris".into()],
                    allow_egress_via_parent: true,
                    subnet_acls: vec![],
                },
                SiteGatewayConfig {
                    site_id: "paris".into(),
                    site_name: "Paris".into(),
                    gateway_node: "gw-paris".into(),
                    advertised_routes: vec!["192.168.20.0/24".parse().unwrap()],
                    advertised_routes_v6: vec![],
                    allowed_peer_sites: vec!["lyon".into()],
                    allow_egress_via_parent: true,
                    subnet_acls: vec![],
                },
            ],
            ..Default::default()
        };

        // Vue réseau parent Groupe : ForcedExit + toutes les routes de sites
        let hub = compute_egress_routes(&pol, None);
        assert!(hub.default_v4 && hub.default_v6);
        assert_eq!(hub.site_routes_v4.len(), 2);

        // Vue depuis site Lyon : voit uniquement Paris (autorisé par ACL)
        let lyon = compute_egress_routes(&pol, Some("lyon"));
        assert!(lyon.default_v4 && lyon.default_v6);
        assert_eq!(lyon.site_routes_v4, vec!["192.168.20.0/24".parse::<Ipv4Net>().unwrap()]);
    }

    #[test]
    fn strict_lan_lock_linux_windows_macos() {
        // Linux avec DHCP/NDP
        let linux = StrictLanFirewallPlan::build(TargetOs::Linux, "mesh0", 51820, true);
        assert_eq!(linux.backend, "nftables");
        assert!(linux.ruleset.contains("table inet rust_mesh_strict_lan"));
        assert!(linux.ruleset.contains("iifname \"lo\" accept"));
        assert!(linux.ruleset.contains("iifname \"mesh0\" accept"));
        assert!(linux.ruleset.contains("oifname \"mesh0\" accept"));
        assert!(linux.ruleset.contains("udp dport 51820 accept"));
        assert!(linux.ruleset.contains("udp sport 67 udp dport 68 accept"));
        assert!(linux.ruleset.contains("udp sport 546 udp dport 547 accept"));
        assert!(linux.ruleset.contains("nd-neighbor-solicit"));
        assert!(linux.ruleset.contains("192.168.0.0/16"));
        assert!(linux.ruleset.contains("fe80::/10"));
        assert_eq!(linux.cleanup_commands, vec!["nft delete table inet rust_mesh_strict_lan"]);

        // Linux sans DHCP/NDP
        let linux_no_dhcp = KillSwitchPlan::build_strict_lan_lock(TargetOs::Linux, "mesh0", 51821, false);
        assert!(!linux_no_dhcp.ruleset.contains("udp sport 67"));
        assert!(!linux_no_dhcp.ruleset.contains("nd-neighbor-solicit"));
        assert!(linux_no_dhcp.ruleset.contains("udp dport 51821 accept"));

        // Windows
        let win = StrictLanFirewallPlan::build(TargetOs::Windows, "RustMesh", 51820, true);
        assert_eq!(win.backend, "wfp-netsh");
        assert!(win.ruleset.contains("RustMesh-StrictLanLock-AllowLoopback-In"));
        assert!(win.ruleset.contains("RustMesh-StrictLanLock-AllowTunnel-Out"));
        assert!(win.ruleset.contains("RustMesh-StrictLanLock-AllowWG-Out"));
        assert!(win.ruleset.contains("RustMesh-StrictLanLock-AllowDHCPv4-Out"));
        assert!(win.ruleset.contains("RustMesh-StrictLanLock-AllowDHCPv6-Out"));
        assert!(win.ruleset.contains("RustMesh-StrictLanLock-AllowNDP-In"));
        assert!(win.ruleset.contains("RustMesh-StrictLanLock-BlockLAN-In"));
        assert!(win.ruleset.contains("RustMesh-StrictLanLock-BlockLAN-Out"));
        assert!(win.cleanup_commands.iter().all(|c| c.contains("RustMesh-StrictLanLock-")));

        // macOS
        let mac = StrictLanFirewallPlan::build(TargetOs::MacOs, "utun4", 51820, true);
        assert_eq!(mac.backend, "pf");
        assert!(mac.ruleset.contains("com.rustmesh.strictlan"));
        assert!(mac.ruleset.contains("pass quick on lo0 all"));
        assert!(mac.ruleset.contains("pass quick on utun4 all"));
        assert!(mac.ruleset.contains("port 51820"));
        assert!(mac.ruleset.contains("neighbrsol"));
        assert!(mac.ruleset.contains("block drop in quick from { 10.0.0.0/8"));
        assert_eq!(mac.cleanup_commands, vec!["pfctl -a com.rustmesh.strictlan -F all"]);

        // Application & rollback sur table/ancre dédiées via DryRunCommandRunner
        let runner = Arc::new(DryRunCommandRunner::new());
        let applier = KillSwitchApplier::with_runner(runner.clone(), true);
        applier.apply(&linux).unwrap();
        applier.remove().unwrap();
        assert_eq!(runner.recorded()[1].args, vec!["delete", "table", "inet", "rust_mesh_strict_lan"]);

        runner.clear();
        applier.apply(&mac).unwrap();
        applier.remove().unwrap();
        assert_eq!(runner.recorded()[0].args, vec!["-a", "com.rustmesh.strictlan", "-f", "-"]);
        assert_eq!(runner.recorded()[1].args, vec!["-a", "com.rustmesh.strictlan", "-F", "all"]);
    }
}
