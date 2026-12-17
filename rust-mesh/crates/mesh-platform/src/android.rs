//! Android : VpnService configure les routes ; tout est no-op.
use std::path::PathBuf;

use ipnet::{Ipv4Net, Ipv6Net};

use crate::ForwardingGuard;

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
    tracing::warn!("subnet router non supporté sur Android");
    Ok(ForwardingGuard { _private: () })
}
pub fn drop_guard(_: &mut ForwardingGuard) {}
