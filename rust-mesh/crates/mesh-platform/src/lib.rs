//! Intégration OS du mesh : TUN, socket UDP, routes système, subnet router.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

use ipnet::{Ipv4Net, Ipv6Net};
use mesh_dataplane::{ExitRouting, RouteSink};

pub mod dns;
pub mod ipv6;
pub mod killswitch;
pub use dns::MeshDns;
pub use killswitch::{KillSwitchGuard, apply_kill_switch, remove_kill_switch};

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "android")]
use android as os;
#[cfg(target_os = "linux")]
use linux as os;
#[cfg(target_os = "macos")]
use macos as os;
#[cfg(windows)]
use windows as os;

// Fallback (iOS, BSD, ...) : tout est no-op.
#[cfg(not(any(target_os = "android", target_os = "linux", target_os = "macos", windows)))]
mod os {
    use super::*;
    pub fn state_dir() -> PathBuf {
        PathBuf::from("./rust-mesh-state")
    }
    pub fn interface_name() -> Option<String> {
        None
    }
    pub fn is_privileged() -> bool {
        false
    }
    pub fn add_route(_: &str, _: u32, _: Ipv4Net) -> bool {
        true
    }
    pub fn del_route(_: &str, _: u32, _: Ipv4Net) -> bool {
        true
    }
    pub fn add_route6(_: &str, _: u32, _: Ipv6Net) -> bool {
        true
    }
    pub fn del_route6(_: &str, _: u32, _: Ipv6Net) -> bool {
        true
    }
    pub fn enable_subnet_router(_: &str, _: Ipv4Net, _: &[Ipv4Net], _: bool) -> anyhow::Result<ForwardingGuard> {
        tracing::warn!("subnet router non supporté sur cet OS");
        Ok(ForwardingGuard { _private: () })
    }
    pub fn drop_guard(_: &mut ForwardingGuard) {}
}

/// Répertoire d'état. `RUST_MESH_DIR` prioritaire.
pub fn default_state_dir() -> PathBuf {
    match std::env::var_os("RUST_MESH_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => os::state_dir(),
    }
}

/// Nom d'interface par défaut (None = choisi par l'OS).
pub fn default_interface_name() -> Option<String> {
    os::interface_name()
}

/// root (Unix) / administrateur (Windows, best effort).
pub fn is_privileged() -> bool {
    os::is_privileged()
}

#[derive(Debug, Clone)]
pub struct TunParams {
    pub name: Option<String>,
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub mtu: u16,
}

/// Crée l'interface TUN (à appeler dans un runtime tokio).
/// tun-rs ajoute lui-même l'adresse et la route connectée du préfixe
/// (kernel Linux, associate_route sur macOS, netconfig sur Windows).
///
/// Sous Linux le TUN est créé en mode offload (`IFF_VNET_HDR`, TSO/GSO/GRO côté TUN) pour le
/// chemin rapide du moteur ; en cas d'échec (noyau ancien, droits) ou avec
/// `RUST_MESH_NO_OFFLOAD=1`, repli sur un TUN classique (le moteur utilise alors le chemin portable).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn create_tun(p: &TunParams) -> anyhow::Result<tun_rs::AsyncDevice> {
    use anyhow::Context;
    let builder = || {
        let mut b = tun_rs::DeviceBuilder::new().ipv4(p.address, p.prefix_len, None).mtu(p.mtu);
        if let Some(n) = &p.name {
            b = b.name(n.clone());
        }
        b
    };
    #[cfg(target_os = "linux")]
    if std::env::var_os("RUST_MESH_NO_OFFLOAD").is_none() {
        match builder().offload(true).build_async() {
            Ok(d) if d.tcp_gso() => return Ok(d),
            Ok(d) => {
                tracing::warn!("offload TUN indisponible, chemin portable");
                drop(d);
            }
            Err(e) => tracing::warn!("TUN offload refusé ({e}), repli sur le chemin portable"),
        }
    }
    builder().build_async().context("création du périphérique TUN")
}

/// Socket UDP double pile `[::]:port` (IPV6_V6ONLY = 0, Contrats v22) : un seul socket pour l'IPv4 et l'IPv6 de
/// l'underlay ; repli sur `0.0.0.0:port` si l'IPv6 est indisponible (noyau sans IPv6, `ipv6.disable=1`).
/// Non bloquant, buffers 4 MiB si possible. Les adresses IPv4 y sont vues IPv4-mappées (le moteur les canonise).
pub fn bind_udp(port: u16) -> anyhow::Result<std::net::UdpSocket> {
    use anyhow::Context;
    use socket2::{Domain, Protocol, Socket, Type};
    fn tune(s: &Socket) {
        const BUF: usize = 4 * 1024 * 1024;
        if let Err(e) = s.set_recv_buffer_size(BUF) {
            tracing::debug!("SO_RCVBUF: {e}");
        }
        if let Err(e) = s.set_send_buffer_size(BUF) {
            tracing::debug!("SO_SNDBUF: {e}");
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let _ = linux::mark_socket(s.as_raw_fd());
        }
    }
    let dual = (|| -> std::io::Result<Socket> {
        let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_only_v6(false)?;
        tune(&s);
        s.bind(&SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into())?;
        Ok(s)
    })();
    let s = match dual {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("socket double pile [::]:{port} indisponible ({e}) : IPv4 seul");
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).context("socket UDP")?;
            tune(&s);
            s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())
                .with_context(|| format!("bind UDP 0.0.0.0:{port}"))?;
            s
        }
    };
    s.set_nonblocking(true).context("set_nonblocking")?;
    Ok(s.into())
}

/// Un nœud peut-il offrir une sortie Internet (ip_forward + NAT44/NAT66) sur cet OS ?
/// Linux seulement.
pub fn exit_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Un client peut-il choisir une sortie Internet sur cet OS ? Linux, Windows et macOS (Android : géré par `VpnService`).
pub fn exit_client_supported() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos", windows))
}

/// Fait contourner le tunnel à un socket sortant du démon (relais WSS) : `SO_MARK` sous Linux, sinon sans effet.
/// À installer avec `mesh_dataplane::set_socket_protect`.
#[cfg(unix)]
pub fn protect_socket(fd: std::os::fd::RawFd) -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::mark_socket(fd)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        true
    }
}

/// Exécute une commande (sans shell) ; log en cas d'échec. Renvoie true si succès.
pub(crate) fn run_cmd(prog: &str, args: &[&str]) -> bool {
    tracing::debug!("exec: {prog} {args:?}");
    match Command::new(prog).args(args).output() {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            tracing::warn!(
                "commande échouée ({}): {prog} {args:?}: {}",
                o.status,
                String::from_utf8_lossy(&o.stderr).trim()
            );
            false
        }
        Err(e) => {
            tracing::warn!("impossible de lancer {prog} {args:?}: {e}");
            false
        }
    }
}

/// Diff pur : (à ajouter, à supprimer) pour passer de `current` à `wanted`.
pub(crate) fn diff_routes<T: Ord + Copy>(
    current: &BTreeSet<T>,
    wanted: &BTreeSet<T>,
) -> (Vec<T>, Vec<T>) {
    (
        wanted.difference(current).copied().collect(),
        current.difference(wanted).copied().collect(),
    )
}

/// Routes système vers l'interface mesh. Supprime tout au Drop.
pub struct SystemRoutes {
    ifname: String,
    if_index: u32,
    routes: Mutex<BTreeSet<Ipv4Net>>,
    routes6: Mutex<BTreeSet<Ipv6Net>>,
    exit: Mutex<ExitRouting>,
    mesh_dns: Mutex<Option<MeshDns>>,
}

impl SystemRoutes {
    pub fn new(ifname: String, if_index: u32) -> Self {
        Self {
            ifname,
            if_index,
            routes: Mutex::new(BTreeSet::new()),
            routes6: Mutex::new(BTreeSet::new()),
            exit: Mutex::new(ExitRouting::default()),
            mesh_dns: Mutex::new(None),
        }
    }

    /// Installe le DNS du mesh (Contrats v20) sur le système ; retiré au Drop. Sous Linux il se compose avec la DNS
    /// d'une sortie Internet (voir `dns::resolvectl_cmds`).
    pub fn with_mesh_dns(mut self, dns: Option<MeshDns>) -> Self {
        if let Some(d) = &dns {
            dns::install(&self.ifname, d);
        }
        *self.mesh_dns.get_mut().unwrap_or_else(|e| e.into_inner()) = dns;
        self
    }
}

impl RouteSink for SystemRoutes {
    fn set_exit(&self, routing: &ExitRouting) {
        self.apply_exit(routing);
    }

    /// DNS partagés des pairs (Contrats v25) : réapplique le DNS du mesh avec ces domaines en plus (Linux : `resolvectl`,
    /// Windows : règles NRPT, macOS : fichiers `/etc/resolver`). Sans DNS du mesh installé : rien.
    fn set_dns_domains(&self, domains: &[String]) {
        let mut cur = self.mesh_dns.lock().unwrap_or_else(|e| e.into_inner());
        let Some(prev) = cur.clone() else { return };
        if prev.shared == domains {
            return;
        }
        let new = prev.with_shared(domains);
        let exit_dns = self.exit.lock().unwrap_or_else(|e| e.into_inner()).dns;
        dns::update(&self.ifname, exit_dns, &prev, &new);
        *cur = Some(new);
    }

    fn set_routes(&self, routes: &[Ipv4Net]) {
        let wanted: BTreeSet<Ipv4Net> = routes.iter().copied().collect();
        let mut cur = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        let (add, del) = diff_routes(&cur, &wanted);
        for n in del {
            os::del_route(&self.ifname, self.if_index, n);
            cur.remove(&n); // même en cas d'échec : on ne réessaie pas indéfiniment
        }
        for n in add {
            if os::add_route(&self.ifname, self.if_index, n) {
                cur.insert(n);
            }
        }
    }

    fn set_routes6(&self, routes: &[Ipv6Net]) {
        let wanted: BTreeSet<Ipv6Net> = routes.iter().copied().collect();
        let mut cur = self.routes6.lock().unwrap_or_else(|e| e.into_inner());
        let (add, del) = diff_routes(&cur, &wanted);
        for n in del {
            os::del_route6(&self.ifname, self.if_index, n);
            cur.remove(&n);
        }
        for n in add {
            if os::add_route6(&self.ifname, self.if_index, n) {
                cur.insert(n);
            }
        }
    }
}

impl SystemRoutes {
    fn apply_exit(&self, routing: &ExitRouting) {
        let mut cur = self.exit.lock().unwrap_or_else(|e| e.into_inner());
        if *cur == *routing {
            return;
        }
        #[cfg(target_os = "linux")]
        os::exit_apply(&self.ifname, &cur, routing, self.mesh_dns.lock().unwrap_or_else(|e| e.into_inner()).as_ref());
        #[cfg(any(target_os = "macos", windows))]
        os::exit_apply(&self.ifname, self.if_index, &cur, routing);
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        if routing.default_route {
            tracing::warn!("sortie Internet : non pris en charge sur cet OS");
        }
        *cur = routing.clone();
    }
}

impl Drop for SystemRoutes {
    fn drop(&mut self) {
        self.apply_exit(&ExitRouting::default());
        if let Some(d) = self.mesh_dns.get_mut().unwrap_or_else(|e| e.into_inner()).as_ref() {
            dns::remove(&self.ifname, d);
        }
        let cur = self.routes.get_mut().unwrap_or_else(|e| e.into_inner());
        for n in std::mem::take(cur) {
            os::del_route(&self.ifname, self.if_index, n);
        }
        let cur6 = self.routes6.get_mut().unwrap_or_else(|e| e.into_inner());
        for n in std::mem::take(cur6) {
            os::del_route6(&self.ifname, self.if_index, n);
        }
    }
}

/// Garde du rôle subnet router ; restaure l'état au Drop (Linux).
pub struct ForwardingGuard {
    #[cfg(target_os = "linux")]
    pub(crate) ifname: String,
    #[cfg(target_os = "linux")]
    pub(crate) prev_ip_forward: Option<String>,
    #[cfg(target_os = "linux")]
    pub(crate) prev_ip6_forward: Option<String>,
    #[cfg(not(target_os = "linux"))]
    pub(crate) _private: (),
}

impl Drop for ForwardingGuard {
    fn drop(&mut self) {
        os::drop_guard(self);
    }
}

/// Active le rôle subnet router (voir `linux::enable_subnet_router`).
///
/// `exit` : ce nœud offre aussi une sortie Internet (Contrats v12) : NAT de tout le trafic du mesh vers l'extérieur.
/// Erreur claire hors Linux. Idempotent (table nft `rust_mesh` recréée), retiré au Drop du guard.
pub fn enable_subnet_router(
    ifname: &str,
    mesh_cidr: Ipv4Net,
    routes: &[Ipv4Net],
    exit: bool,
) -> anyhow::Result<ForwardingGuard> {
    if exit && !exit_supported() {
        anyhow::bail!("offrir une sortie Internet n'est pas pris en charge sur cet OS (Linux seulement)");
    }
    os::enable_subnet_router(ifname, mesh_cidr, routes, exit)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn n(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }
    #[test]
    fn diff() {
        let cur: BTreeSet<_> = [n("10.0.0.0/24"), n("10.1.0.0/16")].into();
        let want: BTreeSet<_> = [n("10.1.0.0/16"), n("192.168.0.0/24")].into();
        let (add, del) = diff_routes(&cur, &want);
        assert_eq!(add, vec![n("192.168.0.0/24")]);
        assert_eq!(del, vec![n("10.0.0.0/24")]);
        let (a, d) = diff_routes(&want, &want);
        assert!(a.is_empty() && d.is_empty());
    }
}
