use std::path::PathBuf;

use ipnet::{Ipv4Net, Ipv6Net};

use crate::ipv6::{TargetOs, client_exit_cmds, route6_cmd};
use crate::{ForwardingGuard, run_cmd};

pub fn state_dir() -> PathBuf {
    PathBuf::from("/Library/Application Support/rust-mesh")
}
pub fn interface_name() -> Option<String> {
    None // utunN attribué par le système
}
pub fn is_privileged() -> bool {
    // SAFETY: geteuid n'a pas de précondition.
    unsafe { libc::geteuid() == 0 }
}
fn run_vec(c: &[String]) -> bool {
    let args: Vec<&str> = c[1..].iter().map(String::as_str).collect();
    run_cmd(&c[0], &args)
}
pub fn add_route(ifname: &str, _idx: u32, net: Ipv4Net) -> bool {
    run_cmd("route", &["-n", "add", "-net", &net.to_string(), "-interface", ifname])
}
pub fn del_route(_ifname: &str, _idx: u32, net: Ipv4Net) -> bool {
    run_cmd("route", &["-n", "delete", "-net", &net.to_string()])
}
pub fn add_route6(ifname: &str, idx: u32, net: Ipv6Net) -> bool {
    run_vec(&route6_cmd(TargetOs::MacOs, true, ifname, idx, net))
}
pub fn del_route6(ifname: &str, idx: u32, net: Ipv6Net) -> bool {
    run_vec(&route6_cmd(TargetOs::MacOs, false, ifname, idx, net))
}
pub fn exit_apply(ifname: &str, idx: u32, prev: &crate::ExitRouting, new: &crate::ExitRouting) {
    if new.default_route && (!prev.default_route || new.v6 != prev.v6) {
        if prev.default_route {
            for c in client_exit_cmds(TargetOs::MacOs, ifname, idx, false, prev.v6) {
                run_vec(&c);
            }
        }
        for c in client_exit_cmds(TargetOs::MacOs, ifname, idx, true, new.v6) {
            run_vec(&c);
        }
    } else if !new.default_route && prev.default_route {
        for c in client_exit_cmds(TargetOs::MacOs, ifname, idx, false, prev.v6) {
            run_vec(&c);
        }
    }
}
pub fn enable_subnet_router(_: &str, _: Ipv4Net, _: &[Ipv4Net], _: bool) -> anyhow::Result<ForwardingGuard> {
    tracing::warn!("subnet router non supporté sur macOS");
    Ok(ForwardingGuard { _private: () })
}
pub fn drop_guard(_: &mut ForwardingGuard) {}
