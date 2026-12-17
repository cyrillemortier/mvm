use std::path::PathBuf;

use ipnet::{Ipv4Net, Ipv6Net};

use crate::ipv6::{TargetOs, client_exit_cmds, route6_cmd};
use crate::{ForwardingGuard, run_cmd};

pub fn state_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("rust-mesh")
}
pub fn interface_name() -> Option<String> {
    Some("rust-mesh".into())
}
/// Best effort : `net session` n'aboutit qu'avec des droits administrateur.
pub fn is_privileged() -> bool {
    std::process::Command::new("net")
        .arg("session")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
fn run_vec(c: &[String]) -> bool {
    let args: Vec<&str> = c[1..].iter().map(String::as_str).collect();
    run_cmd(&c[0], &args)
}
pub fn add_route(_ifname: &str, idx: u32, net: Ipv4Net) -> bool {
    run_cmd("netsh", &["interface", "ipv4", "add", "route", &format!("prefix={net}"), &format!("interface={idx}"), "store=active"])
}
pub fn del_route(_ifname: &str, idx: u32, net: Ipv4Net) -> bool {
    run_cmd("netsh", &["interface", "ipv4", "delete", "route", &format!("prefix={net}"), &format!("interface={idx}"), "store=active"])
}
pub fn add_route6(ifname: &str, idx: u32, net: Ipv6Net) -> bool {
    run_vec(&route6_cmd(TargetOs::Windows, true, ifname, idx, net))
}
pub fn del_route6(ifname: &str, idx: u32, net: Ipv6Net) -> bool {
    run_vec(&route6_cmd(TargetOs::Windows, false, ifname, idx, net))
}
pub fn exit_apply(ifname: &str, idx: u32, prev: &crate::ExitRouting, new: &crate::ExitRouting) {
    if new.default_route && (!prev.default_route || new.v6 != prev.v6) {
        if prev.default_route {
            for c in client_exit_cmds(TargetOs::Windows, ifname, idx, false, prev.v6) {
                run_vec(&c);
            }
        }
        for c in client_exit_cmds(TargetOs::Windows, ifname, idx, true, new.v6) {
            run_vec(&c);
        }
    } else if !new.default_route && prev.default_route {
        for c in client_exit_cmds(TargetOs::Windows, ifname, idx, false, prev.v6) {
            run_vec(&c);
        }
    }
}
pub fn enable_subnet_router(_: &str, _: Ipv4Net, _: &[Ipv4Net], _: bool) -> anyhow::Result<ForwardingGuard> {
    tracing::warn!("subnet router non supporté sur Windows");
    Ok(ForwardingGuard { _private: () })
}
pub fn drop_guard(_: &mut ForwardingGuard) {}
