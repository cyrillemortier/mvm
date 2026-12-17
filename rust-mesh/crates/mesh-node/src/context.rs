//! Contexte du mesh partagé par tous les appareils (Contrats v13).
//!
//! L'autorité (chaque réplique, de façon déterministe) reconstruit et signe le contexte après chaque commande qui
//! change les membres, la liste de révocation, les votants ou les points d'entrée ; les appareils le propagent de
//! pair à pair (voir `mesh-dataplane`) et le persistent dans `context.toml` (données publiques).

use std::path::Path;

use anyhow::{anyhow, bail, Result};
use mesh_core::{ContextMember, EntryPoints, MemberCert, MeshContext, MeshParams, SignedContext};
use serde::{Deserialize, Serialize};

use super::{load_ipam, load_revocations, read_toml, write_toml, MESH_FILE};

/// Contexte signé, chez tous les appareils.
pub const CONTEXT_FILE: &str = "context.toml";
/// Votants et points d'entrée décidés par le quorum (état de l'autorité, répliqué).
pub const CONTEXT_INFO_FILE: &str = "authority/ctxinfo.toml";

/// Informations de contexte que l'IPAM ne contient pas (écrites par `AuthCmd::SetContext`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContextInfo {
    #[serde(default)]
    pub voters: Vec<String>,
    #[serde(default)]
    pub entry_points: EntryPoints,
    /// Politique DNS répliquée de façon déterministe (prioritaire sur l'environnement local).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<mesh_core::DnsPolicy>,
}

pub fn load_context_info(dir: &Path) -> ContextInfo {
    read_toml(&dir.join(CONTEXT_INFO_FILE)).unwrap_or_default()
}

/// Contexte courant de ce répertoire, vérifié ; `None` si absent ou invalide.
pub fn load_context(dir: &Path) -> Option<(MeshContext, SignedContext)> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE)).ok()?;
    let signed: SignedContext = read_toml(&dir.join(CONTEXT_FILE)).ok()?;
    let ctx = mesh_crypto::verify_context(&mesh, &signed).ok()?;
    Some((ctx, signed))
}

/// Version du contexte local (0 si aucun).
pub fn context_version(dir: &Path) -> u64 {
    load_context(dir).map(|(c, _)| c.version).unwrap_or(0)
}

/// Vérifie puis écrit un contexte reçu ; `false` s'il n'est pas strictement plus récent que le courant.
/// Une liste de révocation embarquée plus récente que la locale est aussi enregistrée.
pub fn save_context(dir: &Path, signed: &SignedContext) -> Result<bool> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let ctx = mesh_crypto::verify_context(&mesh, signed).map_err(|e| anyhow!("contexte invalide : {e}"))?;
    if ctx.version <= context_version(dir) {
        return Ok(false);
    }
    write_toml(&dir.join(CONTEXT_FILE), signed)?;
    if let Some(crl) = &ctx.crl {
        let _ = super::save_revocations(dir, crl);
    }
    Ok(true)
}

/// Reconstruit et signe le contexte de l'autorité si son contenu a changé (version + 1). Déterministe :
/// `now` vient de la commande. Sans clé d'autorité (appareil ordinaire), ne fait rien.
pub(crate) fn rebuild_context(dir: &Path, now: u64) -> Result<Option<SignedContext>> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    if !super::frost::has_authority_capability(dir, &mesh) {
        bail!("ce nœud n'est pas l'autorité du mesh « {} »", mesh.name);
    }
    let ipam = load_ipam(dir)?;
    let (crl, crl_signed) = load_revocations(dir, &mesh);
    let mut members: Vec<ContextMember> = ipam
        .nodes
        .iter()
        .filter_map(|(id, r)| {
            let node_id = id.parse().ok()?;
            (!crl.is_revoked(&node_id)).then(|| ContextMember {
                node_id,
                name: r.name.clone(),
                mesh_ip: r.mesh_ip,
                identity_key: r.identity_key,
                roles: r.roles.clone(),
                serial: r.serial,
            })
        })
        .collect();
    members.sort_by_key(|m| m.node_id);
    let info = load_context_info(dir);
    let prev = load_context(dir);
    let mut ctx = MeshContext {
        mesh: mesh.clone(),
        version: prev.as_ref().map(|(c, _)| c.version).unwrap_or(0) + 1,
        issued_at: now,
        members,
        crl_version: crl.version,
        crl: crl_signed,
        voters: info.voters,
        entry_points: info.entry_points,
        dns: info.dns.unwrap_or_else(dns_policy_from_env),
        federation: crate::federation::load_federation(dir),
        policy: crate::policy::load_network_policy(dir),
    };
    if let Some((p, signed)) = &prev
        && p.same_content(&ctx)
    {
        return Ok(Some(signed.clone()));
    }
    // Un contexte embarquant une liste trop grosse pour tenir : sans liste (les appareils la reçoivent à part).
    let mut signed = super::frost::sign_context_with(dir, &mesh, &ctx);
    if signed.is_err() {
        ctx.crl = None;
        signed = super::frost::sign_context_with(dir, &mesh, &ctx);
    }
    let signed = signed?;
    write_toml(&dir.join(CONTEXT_FILE), &signed)?;
    Ok(Some(signed))
}

/// Un membre est-il actuel d'après le contexte local ? (série du certificat au moins égale, non révoqué)
/// `None` : contexte absent ou membre inconnu du contexte.
pub fn verify_member_in_context(dir: &Path, cert: &MemberCert) -> Option<bool> {
    let (ctx, _) = load_context(dir)?;
    if let Some(crl) = &ctx.crl
        && let Ok(l) = mesh_crypto::verify_revocations(&ctx.mesh.authority_key, &ctx.mesh.mesh_id, crl)
        && l.is_revoked(&cert.node_id)
    {
        return Some(false);
    }
    ctx.member(&cert.node_id)
        .map(|m| m.identity_key == cert.identity_key && cert.serial >= m.serial)
}

/// Politique DNS de l'autorité (Contrats v20) : `MESH_DNS=on|off` (défaut `on`), `MESH_DNS_SUFFIX` optionnel.
/// Lue à chaque reconstruction du contexte ; un changement est pris en compte à la prochaine reconstruction
/// (prochain changement de membres, ou redémarrage de l'autorité si le contenu diffère).
pub(crate) fn dns_policy_from_env() -> mesh_core::DnsPolicy {
    parse_dns_policy(std::env::var("MESH_DNS").ok().as_deref(), std::env::var("MESH_DNS_SUFFIX").ok().as_deref())
}

pub(crate) fn parse_dns_policy(dns: Option<&str>, suffix: Option<&str>) -> mesh_core::DnsPolicy {
    let off = matches!(dns.map(|s| s.trim().to_ascii_lowercase()).as_deref(), Some("off" | "0" | "false" | "non" | "no"));
    mesh_core::DnsPolicy { off, suffix: suffix.and_then(mesh_core::dns::normalize_suffix) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn politique_dns_de_l_autorite() {
        assert_eq!(parse_dns_policy(None, None), mesh_core::DnsPolicy::default());
        assert!(parse_dns_policy(Some("OFF"), None).off);
        assert!(!parse_dns_policy(Some("on"), None).off);
        assert_eq!(parse_dns_policy(Some("on"), Some(" Corp.LAN ")).suffix.as_deref(), Some("corp.lan"));
    }
}
