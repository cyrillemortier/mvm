//! Moteur de centralisation de la sortie Internet (Ceinture Egress) & Kill-Switch (`v0.15.0`).
//!
//! Zéro code `unsafe`, zéro MITM TLS :
//! - [`matcher`] : filtrage de domaines compatible AdGuard / `/etc/hosts` / wildcards (`whitelist` > `blacklist`).
//! - [`doh`] : catalogue anti-contournement des résolveurs DNS-over-HTTPS publics (domaines et IP).
//! - [`sni`] : parseur passif et sûr du SNI TLS ClientHello (sans aucun déchiffrement).
//! - [`exfiltration`] : suivi du volume d'upload par `Endpoint` sur fenêtre glissante d'1 heure.
//! - [`engine`] : moteur [`EgressFilterEngine`] unifié avec événements d'audit structurés.
//! - [`dns_proxy`] : proxy DNS UDP léger pour l'`EgressGateway` (filtrage + relais vers Unbound DNSSEC).
//! - [`killswitch`] : planificateur multiplateforme de règles Kill-Switch (`nftables`, WFP, `pf`) et routes `ForcedExit` / `SiteGateway`.

#![forbid(unsafe_code)]

pub mod audit;
pub mod dns_proxy;
pub mod doh;
pub mod engine;
pub mod exfiltration;
pub mod killswitch;
pub mod matcher;
pub mod sni;

pub use audit::{
    AuditWriterHandle, DEFAULT_AUDIT_MAX_BYTES, EGRESS_AUDIT_LOG_FILE, append_audit_event_rotating,
    spawn_egress_audit_writer,
};
pub use dns_proxy::EgressDnsProxy;
pub use engine::{EgressDecision, EgressFilterEngine};
pub use exfiltration::{ExfiltrationAlert, ExfiltrationTracker};
pub use killswitch::{
    CommandOutput, CommandRunner, DryRunCommandRunner, EgressRoutePlan, KillSwitchApplier,
    KillSwitchConfig, KillSwitchPlan, LINUX_NFT_TABLE, MACOS_PF_ANCHOR, RecordedCommand,
    SystemCommandRunner, TargetOs, apply_kill_switch, compute_egress_routes, remove_kill_switch,
};
pub use matcher::{DomainListResult, DomainMatcher};
pub use sni::{extract_sni_from_ip_packet, parse_tls_client_hello_sni};
