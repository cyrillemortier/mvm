//! Purge des identités révoquées (Contrats v26, chantier C).
//!
//! Chaque redémarrage d'un pod révoque son ancienne identité (même IP, même nom) : sans purge, `ipam.nodes` et la
//! console s'encombrent. `AuthCmd::PruneRevoked` est appliquée par Raft comme les autres commandes : `now` et le
//! délai viennent de la commande (jamais de l'horloge ni de l'environnement de la réplique), donc le résultat est
//! identique partout.
//!
//! - Une identité révoquée depuis au moins `days` jours est retirée de `ipam.nodes` (et de `ipam.assigned` si une
//!   révocation manuelle l'y avait laissée). L'adresse IP d'une identité ACTIVE n'est jamais touchée : seule la clé de
//!   l'identité purgée est supprimée, et la purge refuse de libérer une adresse que porte une identité active.
//! - L'entrée de la liste de révocation reste tant que le certificat peut encore être présenté. Si le certificat a une
//!   date d'expiration dépassée (marge d'un jour pour les horloges), l'entrée est retirée de la liste (nouvelle
//!   version signée) : un certificat expiré est de toute façon refusé. Sans expiration (cas des pods), l'entrée reste ;
//!   la liste est plafonnée par `MAX_CRL_ENTRIES`.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Result;
use mesh_core::{MAX_CRL_ENTRIES, NodeId, RevocationList, SignedRevocationList};
use serde::{Deserialize, Serialize};

use super::{IPAM_FILE, REVOCATIONS_FILE, authority_identity, load_ipam, load_revocations, write_toml};

/// Marge sur l'expiration d'un certificat avant de retirer son entrée de la liste de révocation.
const EXPIRY_MARGIN_SECS: u64 = 86_400;
/// Délai par défaut (`MESH_PRUNE_REVOKED_DAYS`).
pub const DEFAULT_PRUNE_DAYS: u64 = 7;

/// Résultat d'une purge.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneReport {
    /// Identités retirées de l'IPAM.
    pub nodes: Vec<NodeId>,
    /// Entrées retirées de la liste de révocation (certificat expiré).
    pub crl_entries: usize,
}

/// Analyse `MESH_PRUNE_REVOKED_DAYS` : nombre de jours (0 = immédiat), `off`/`never`/`non` = jamais.
pub fn parse_prune_days(v: Option<&str>) -> Option<u64> {
    match v.map(|s| s.trim().to_ascii_lowercase()) {
        None => Some(DEFAULT_PRUNE_DAYS),
        Some(s) if s.is_empty() => Some(DEFAULT_PRUNE_DAYS),
        Some(s) if matches!(s.as_str(), "off" | "never" | "no" | "non" | "false") => None,
        Some(s) => Some(s.parse().unwrap_or(DEFAULT_PRUNE_DAYS)),
    }
}

/// Cœur déterministe : modifie l'IPAM et la liste de révocation sur disque.
pub(crate) fn prune_core(dir: &Path, days: u64, now: u64) -> Result<(PruneReport, Option<SignedRevocationList>)> {
    let (mesh, identity) = authority_identity(dir)?;
    let mut ipam = load_ipam(dir)?;
    let (crl, _) = load_revocations(dir, &mesh);
    let max_age = days.saturating_mul(86_400);
    let mut report = PruneReport::default();
    let mut drop_crl: BTreeSet<NodeId> = BTreeSet::new();
    // Adresses portées par une identité active (non révoquée) : jamais libérées.
    let active_ips: BTreeSet<_> =
        ipam.nodes.iter().filter(|(k, _)| k.parse::<NodeId>().is_ok_and(|id| !crl.is_revoked(&id))).map(|(_, r)| r.mesh_ip).collect();
    let candidates: Vec<(String, NodeId)> = ipam
        .nodes
        .iter()
        .filter_map(|(k, rec)| {
            let id = k.parse::<NodeId>().ok()?;
            let e = crl.get(&id)?;
            let due = now.saturating_sub(e.revoked_at) >= max_age;
            // Une autorité (rôle `authority`) n'est jamais purgée : sa clé peut encore signer.
            (due && !rec.roles.iter().any(|r| r == "authority") && rec.identity_key != mesh.authority_key).then(|| (k.clone(), id))
        })
        .collect();
    for (k, id) in candidates {
        let Some(rec) = ipam.nodes.remove(&k) else { continue };
        // Une révocation manuelle laisse l'adresse dans `assigned` : on la libère, sauf si une identité active la porte.
        if ipam.assigned.get(&k).is_some_and(|ip| !active_ips.contains(ip)) {
            ipam.assigned.remove(&k);
        }
        if rec.expires_at.is_some_and(|t| t.saturating_add(EXPIRY_MARGIN_SECS) < now) {
            drop_crl.insert(id);
        }
        report.nodes.push(id);
    }
    if report.nodes.is_empty() {
        return Ok((report, None));
    }
    write_toml(&dir.join(IPAM_FILE), &ipam)?;
    if drop_crl.is_empty() {
        return Ok((report, None));
    }
    let entries: Vec<_> = crl.entries.iter().filter(|e| !drop_crl.contains(&e.node_id)).cloned().collect();
    report.crl_entries = crl.entries.len() - entries.len();
    debug_assert!(entries.len() <= MAX_CRL_ENTRIES);
    let list = RevocationList { mesh_id: mesh.mesh_id, version: crl.version + 1, entries, issued_at: now };
    let signed = mesh_crypto::sign_revocations(&identity, &list)?;
    write_toml(&dir.join(REVOCATIONS_FILE), &signed)?;
    Ok((report, Some(signed)))
}

/// Une purge changerait-elle quelque chose ? (évite d'écrire une commande Raft inutile.)
pub fn prune_due(dir: &Path, days: u64, now: u64) -> bool {
    let Ok((mesh, _)) = authority_identity(dir) else { return false };
    let Ok(ipam) = load_ipam(dir) else { return false };
    let (crl, _) = load_revocations(dir, &mesh);
    let max_age = days.saturating_mul(86_400);
    ipam.nodes.iter().any(|(k, rec)| {
        k.parse::<NodeId>().ok().and_then(|id| crl.get(&id)).is_some_and(|e| {
            now.saturating_sub(e.revoked_at) >= max_age && !rec.roles.iter().any(|r| r == "authority") && rec.identity_key != mesh.authority_key
        })
    })
}

/// Soumet une purge (répliquée par Raft, appliquée localement sur une autorité unique).
pub fn prune_revoked(dir: &Path, days: u64) -> Result<PruneReport> {
    let reply = super::authority::submit(dir, super::authority::AuthCmd::PruneRevoked { days, now: mesh_core::now_secs() })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(e) = &reply.error {
        anyhow::bail!("{e}");
    }
    Ok(serde_json::from_slice(&reply.ext).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-prune-test-{}", NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn authority() -> PathBuf {
        let a = tmp();
        crate::init_mesh(&a, &crate::InitOptions { mesh_name: "m".into(), cidr: "10.73.0.0/16".parse().unwrap(), node_name: "rust-mesh-0".into(), listen_port: 51820, routes: vec![] }).unwrap();
        a
    }

    /// Admet un pod de ce nom (remplace les identités précédentes du même nom) ; rend (node_id, ip).
    fn pod(a: &Path, name: &str, ttl: Option<u64>) -> (NodeId, std::net::Ipv4Addr) {
        let d = tmp();
        let r = crate::create_join_request(&d, name, 51820).unwrap();
        let o = crate::AdmitOptions { replace_name: Some(name.into()), ttl_secs: ttl, ..Default::default() };
        let (c, _) = crate::admit(a, &r, &o).unwrap();
        (c.node_id, c.mesh_ip)
    }

    fn crl_ids(a: &Path) -> Vec<NodeId> {
        let mesh = crate::mesh_params(a).unwrap();
        load_revocations(a, &mesh).0.entries.iter().map(|e| e.node_id).collect()
    }

    #[test]
    fn purge_apres_n_jours_ip_conservee_crl_coherente() {
        let a = authority();
        let (old, ip) = pod(&a, "rust-mesh-1", None);
        let (new, ip2) = pod(&a, "rust-mesh-1", None);
        assert_eq!(ip, ip2);
        assert_eq!(crl_ids(&a), vec![old]);
        let now = mesh_core::now_secs();
        // trop tôt (7 jours demandés, révoqué à l'instant) : rien
        assert!(!prune_due(&a, 7, now));
        let (r, crl) = prune_core(&a, 7, now).unwrap();
        assert!(r.nodes.is_empty() && crl.is_none());
        assert!(load_ipam(&a).unwrap().nodes.contains_key(&old.to_string()));
        // après 8 jours : l'ancienne identité disparaît, la nouvelle et son IP restent
        let later = now + 8 * 86_400;
        assert!(prune_due(&a, 7, later));
        let (r, crl) = prune_core(&a, 7, later).unwrap();
        assert_eq!(r.nodes, vec![old]);
        assert!(crl.is_none(), "certificat sans expiration : l'entrée de révocation reste");
        let ipam = load_ipam(&a).unwrap();
        assert!(!ipam.nodes.contains_key(&old.to_string()));
        assert_eq!(ipam.nodes[&new.to_string()].mesh_ip, ip);
        assert_eq!(ipam.assigned.get(&new.to_string()), Some(&ip), "IP de l'identité active conservée");
        assert_eq!(crl_ids(&a), vec![old], "l'identité purgée ne peut toujours pas se représenter");
        // idempotent
        assert!(!prune_due(&a, 7, later));
        // 0 = immédiat
        let (_n3, _) = pod(&a, "rust-mesh-1", None);
        let (r, _) = prune_core(&a, 0, mesh_core::now_secs()).unwrap();
        assert_eq!(r.nodes, vec![new]);
        assert_eq!(load_ipam(&a).unwrap().nodes.len(), 2, "autorité + pod actif");
    }

    #[test]
    fn certificat_expire_retire_l_entree_de_revocation() {
        let a = authority();
        let (old, _) = pod(&a, "rust-mesh-2", Some(3600));
        let (_new, _) = pod(&a, "rust-mesh-2", Some(3600));
        let mesh = crate::mesh_params(&a).unwrap();
        let v0 = load_revocations(&a, &mesh).0.version;
        let later = mesh_core::now_secs() + 3 * 86_400;
        let (r, crl) = prune_core(&a, 1, later).unwrap();
        assert_eq!((r.nodes.clone(), r.crl_entries), (vec![old], 1));
        assert!(crl.is_some());
        let (list, _) = load_revocations(&a, &mesh);
        assert_eq!(list.version, v0 + 1);
        assert!(list.entries.is_empty());
    }

    #[test]
    fn variable_d_environnement() {
        assert_eq!(parse_prune_days(None), Some(7));
        assert_eq!(parse_prune_days(Some("0")), Some(0));
        assert_eq!(parse_prune_days(Some(" 30 ")), Some(30));
        assert_eq!(parse_prune_days(Some("off")), None);
    }
}
