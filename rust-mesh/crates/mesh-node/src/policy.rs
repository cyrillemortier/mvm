//! Politique réseau distribuée (`NetworkPolicy`), journal d'audit et élévation de rôle par SSO
//! (Microsoft Entra ID / Keycloak / OIDC, `v0.13.0`).
//!
//! La politique est répliquée sur toutes les répliques d'autorité via le journal Raft chiffré
//! AEAD hybride post-quantique (`X25519 + ML-KEM-768 + XChaCha20-Poly1305`) et propagée aux
//! membres dans le [`mesh_core::MeshContext`] signé.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use mesh_audit::{
    AuditEventKind, AuditStore, RetentionPolicy, SignedAuditEntry, VerificationReport,
};
use mesh_core::{
    EgressAuditEvent, EgressPolicy, HealthAclPolicy, HealthProfile, MeshId, NetworkPolicy, NodeId,
    NodeRole, SignedNetworkPolicy,
};
use serde::{Deserialize, Serialize};

use super::{
    MESH_FILE, NODE_FILE, NodeConfig, NodeRecord, authority, frost, load_identity, read_toml,
    require_authority, write_toml,
};

/// Politique réseau répliquée par Raft (dans `authority/`).
pub const NETWORK_POLICY_FILE: &str = "authority/network-policy.toml";
/// Version signée de la politique réseau.
pub const NETWORK_POLICY_SIGNED_FILE: &str = "authority/network-policy.signed.toml";
/// Journal d'audit append-only (élévations SSO, changements de politique, déblocages tableau de bord).
pub const AUDIT_LOG_FILE: &str = "authority/audit.jsonl";
/// Journal d'audit chaîné SHA-256 et signé Ed25519 (`v0.14.0`, rétention 365 jours par défaut).
pub const SIGNED_AUDIT_LOG_FILE: &str = "authority/signed-audit.jsonl";
/// Journal d'audit Egress append-only (`Allow`/`Deny`/`Alert` DNS, SNI, L4, exfiltration).
pub const EGRESS_AUDIT_LOG_FILE: &str = "egress-audit.jsonl";

/// Entrée du journal d'audit de l'autorité.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: u64,
    pub action: String,
    pub actor: String,
    pub target: String,
    pub mesh_id: String,
    pub detail: String,
}

/// Ajoute une entrée JSONL au journal d'audit de l'autorité (meilleur effort, crée `authority/` si besoin).
pub fn append_audit(dir: &Path, entry: &AuditEntry) -> Result<()> {
    let path = dir.join(AUDIT_LOG_FILE);
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    let line = serde_json::to_string(entry)?;
    writeln!(f, "{line}")?;
    Ok(())
}

/// Lit les `limit` dernières entrées du journal d'audit (ordre antéchronologique).
pub fn read_audit(dir: &Path, limit: usize) -> Vec<AuditEntry> {
    let Ok(text) = std::fs::read_to_string(dir.join(AUDIT_LOG_FILE)) else {
        return Vec::new();
    };
    let mut entries: Vec<AuditEntry> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<AuditEntry>(l).ok())
        .collect();
    entries.reverse();
    entries.truncate(limit);
    entries
}

/// Retourne le magasin de journal d'audit chaîné et signé Ed25519 (`v0.14.0`).
pub fn signed_audit_store(dir: &Path) -> AuditStore {
    AuditStore::open(dir.join(SIGNED_AUDIT_LOG_FILE), RetentionPolicy::default())
}

/// Ajoute un événement typé dans le journal d'audit chaîné SHA-256 et signé par la clé Ed25519 du nœud.
pub fn append_signed_audit(
    dir: &Path,
    actor: &str,
    target: &str,
    event: AuditEventKind,
    now: u64,
) -> Result<SignedAuditEntry> {
    let identity = load_identity(dir)?;
    let mesh_id = read_toml::<mesh_core::MeshParams>(&dir.join(MESH_FILE))
        .map(|m| m.mesh_id.uuid())
        .unwrap_or_else(|_| "unknown".into());
    let node_id = read_toml::<NodeConfig>(&dir.join(NODE_FILE))
        .map(|n| n.node_id.short())
        .unwrap_or_else(|_| "node".into());
    let store = signed_audit_store(dir);
    let entry = store.append_signed(&identity, mesh_id, node_id, actor, target, event, now)?;
    Ok(entry)
}

/// Vérifie l'intégrité cryptographique complète de la chaîne d'audit signée.
pub fn verify_signed_audit(
    dir: &Path,
) -> std::result::Result<VerificationReport, mesh_audit::AuditError> {
    let expected_pk = load_identity(dir).ok().map(|id| id.public());
    signed_audit_store(dir).verify(expected_pk.as_ref())
}

/// Exporte la chaîne d'audit signée au format JSON Lines (SIEM).
pub fn export_signed_audit_jsonl(
    dir: &Path,
) -> std::result::Result<String, mesh_audit::AuditError> {
    signed_audit_store(dir).export_jsonl()
}

/// Exporte la chaîne d'audit signée au format Syslog RFC 5424.
pub fn export_signed_audit_syslog(
    dir: &Path,
    hostname: &str,
) -> std::result::Result<String, mesh_audit::AuditError> {
    signed_audit_store(dir).export_syslog_rfc5424(hostname, "rust-mesh")
}

/// Exporte la chaîne d'audit signée au format SIEM **CEF** (`Common Event Format`).
pub fn export_signed_audit_cef(
    dir: &Path,
    device_version: &str,
) -> std::result::Result<String, mesh_audit::AuditError> {
    signed_audit_store(dir).export_cef(device_version)
}

/// Parse une destination SIEM (`udp://host:514`, `tcp://host:514` ou `file:///chemin.jsonl`).
pub fn parse_siem_sink(raw: &str) -> Result<mesh_audit::SiemSink> {
    use std::net::ToSocketAddrs;
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("udp://") {
        let addr = rest
            .to_socket_addrs()
            .map_err(|e| anyhow!("adresse UDP SIEM invalide « {rest} » : {e}"))?
            .next()
            .ok_or_else(|| anyhow!("aucune adresse résolue pour « {rest} »"))?;
        Ok(mesh_audit::SiemSink::SyslogUdp(addr))
    } else if let Some(rest) = s.strip_prefix("tcp://") {
        let addr = rest
            .to_socket_addrs()
            .map_err(|e| anyhow!("adresse TCP SIEM invalide « {rest} » : {e}"))?
            .next()
            .ok_or_else(|| anyhow!("aucune adresse résolue pour « {rest} »"))?;
        Ok(mesh_audit::SiemSink::SyslogTcp(addr))
    } else if let Some(rest) = s.strip_prefix("file://") {
        if rest.trim().is_empty() {
            bail!("chemin de fichier SIEM vide");
        }
        Ok(mesh_audit::SiemSink::JsonlFile(std::path::PathBuf::from(
            rest,
        )))
    } else {
        bail!(
            "schéma SIEM invalide « {s} » (attendu : udp://host:port, tcp://host:port ou file:///chemin)"
        )
    }
}

/// Expédie la dernière entrée du journal d'audit signé vers un collecteur SIEM/Syslog.
/// Renvoie `Ok(false)` si le journal est vide.
pub fn forward_latest_audit_siem(
    dir: &Path,
    sink: &mesh_audit::SiemSink,
    hostname: &str,
) -> Result<bool> {
    let store = signed_audit_store(dir);
    let entries = store.load_entries()?;
    let Some(last) = entries.last() else {
        return Ok(false);
    };
    store.forward_entry(last, sink, hostname)?;
    Ok(true)
}

/// Charge la politique App & Fleet Manager courante (autorité locale, sinon contexte signé).
pub fn load_app_fleet_policy(dir: &Path) -> mesh_core::AppFleetPolicy {
    load_network_policy(dir)
        .map(|p| p.app_fleet)
        .or_else(|| {
            super::load_context(dir)
                .and_then(|(c, _)| c.policy)
                .map(|p| p.app_fleet)
        })
        .unwrap_or_default()
}

/// Applique un profil ACL métier Santé (`soignant`, `secretariat`, `imagerie`, `serveurs`)
/// dans la `NetworkPolicy` de l'autorité et enregistre l'opération dans le journal d'audit signé.
pub fn apply_health_preset(
    dir: &Path,
    preset: HealthProfile,
    actor_mesh_id: MeshId,
    updated_by: Option<NodeId>,
) -> Result<NetworkPolicy> {
    let acl = HealthAclPolicy::for_preset(preset);
    acl.validate().map_err(|e| anyhow!("{e}"))?;

    let mut pol = load_network_policy(dir).unwrap_or_default();
    if let Some(rules) = acl.profile_rules(preset) {
        pol.require_remote_consent = rules.require_remote_consent;
        pol.consent_ttl_secs = rules.max_remote_ttl_secs;
    }
    pol.health_acl = Some(acl);
    pol.updated_by = updated_by;

    set_network_policy(dir, pol, actor_mesh_id)?;
    let updated = load_network_policy(dir).unwrap_or_default();
    let actor = updated_by
        .map(|id| id.short())
        .unwrap_or_else(|| "authority".into());
    let _ = append_signed_audit(
        dir,
        &actor,
        &format!("preset:{preset}"),
        AuditEventKind::HealthPresetApplied {
            preset: preset.as_str().into(),
            policy_version: updated.version,
        },
        mesh_core::now_secs(),
    );
    Ok(updated)
}

/// Charge la politique réseau locale de l'autorité, si définie.
pub fn load_network_policy(dir: &Path) -> Option<NetworkPolicy> {
    read_toml(&dir.join(NETWORK_POLICY_FILE)).ok()
}

/// Charge la politique réseau signée, si présente et valide pour l'autorité du mesh.
pub fn load_signed_network_policy(dir: &Path) -> Option<(NetworkPolicy, SignedNetworkPolicy)> {
    let mesh: mesh_core::MeshParams = read_toml(&dir.join(MESH_FILE)).ok()?;
    let signed: SignedNetworkPolicy = read_toml(&dir.join(NETWORK_POLICY_SIGNED_FILE)).ok()?;
    let policy = mesh_crypto::verify_network_policy(&mesh.authority_key, &signed).ok()?;
    Some((policy, signed))
}

/// Cœur déterministe de `AuthCmd::SetNetworkPolicy` : vérifie le cloisonnement `mesh_id`,
/// la monotonie de version, persiste et signe la politique.
pub(crate) fn apply_set_network_policy(
    dir: &Path,
    mut policy: NetworkPolicy,
    actor_mesh_id: MeshId,
    now: u64,
) -> authority::AuthReply {
    match set_network_policy_core(dir, &mut policy, actor_mesh_id, now) {
        Ok(()) => authority::AuthReply::default(),
        Err(e) => authority::AuthReply::err(e),
    }
}

fn set_network_policy_core(
    dir: &Path,
    policy: &mut NetworkPolicy,
    actor_mesh_id: MeshId,
    now: u64,
) -> Result<()> {
    if let Some(ref mut eg) = policy.egress {
        eg.filter.sync_dnssec();
    }
    let mesh = require_authority(dir)?;
    if actor_mesh_id != mesh.mesh_id {
        bail!(
            "accès refusé : un Admin d'un autre réseau ({actor_mesh_id}) ne peut pas modifier la politique de {}",
            mesh.mesh_id
        );
    }
    let prev_ver = load_network_policy(dir).map(|p| p.version).unwrap_or(0);
    if policy.version <= prev_ver {
        policy.version = prev_ver + 1;
    }
    policy.updated_at = now;
    if policy.consent_ttl_secs == 0 {
        policy.consent_ttl_secs = 1800;
    }
    write_toml(&dir.join(NETWORK_POLICY_FILE), policy)?;
    if let Ok(body) = mesh_core::to_cbor(policy)
        && let Ok(sig) =
            frost::sign_authority(dir, &mesh, mesh_core::sig_context::NETWORK_POLICY, &body)
    {
        let signed = SignedNetworkPolicy {
            body: mesh_core::ByteBuf(body),
            signature: sig,
        };
        let _ = write_toml(&dir.join(NETWORK_POLICY_SIGNED_FILE), &signed);
    }
    let actor_str = policy
        .updated_by
        .map(|id| id.short())
        .unwrap_or_else(|| "authority".into());
    let detail_str = format!(
        "version={}, default_role={}, require_consent={}, sso={}",
        policy.version,
        policy.default_role,
        policy.require_remote_consent,
        policy
            .sso
            .as_ref()
            .map(|s| s.provider.to_string())
            .unwrap_or_else(|| "none".into())
    );
    let _ = append_audit(
        dir,
        &AuditEntry {
            ts: now,
            action: "network_policy_update".into(),
            actor: actor_str.clone(),
            target: mesh.name.clone(),
            mesh_id: mesh.mesh_id.uuid(),
            detail: detail_str.clone(),
        },
    );
    let _ = append_signed_audit(
        dir,
        &actor_str,
        &mesh.name,
        AuditEventKind::NetworkPolicyUpdated {
            policy_version: policy.version,
            summary: detail_str,
        },
        now,
    );
    Ok(())
}

/// Met à jour la politique réseau via le backend d'autorité (réplication Raft AEAD PQ si actif).
pub fn set_network_policy(dir: &Path, policy: NetworkPolicy, actor_mesh_id: MeshId) -> Result<()> {
    let reply = authority::submit(
        dir,
        authority::AuthCmd::SetNetworkPolicy {
            policy: Box::new(policy),
            actor_mesh_id,
            now: mesh_core::now_secs(),
        },
    )
    .map_err(|e| anyhow!("{e}"))?;
    if let Some(e) = reply.error {
        bail!("{e}");
    }
    Ok(())
}

/// Charge la politique Egress courante (depuis la politique d'autorité locale, sinon le contexte signé reçu).
pub fn load_egress_policy(dir: &Path) -> Option<EgressPolicy> {
    load_network_policy(dir).and_then(|p| p.egress).or_else(|| {
        super::load_context(dir)
            .and_then(|(c, _)| c.policy)
            .and_then(|p| p.egress)
    })
}

/// Charge la politique Ingress anti-ransomware courante (autorité locale, sinon contexte signé).
pub fn load_ingress_policy(dir: &Path) -> Option<mesh_core::IngressPolicy> {
    load_network_policy(dir)
        .and_then(|p| p.ingress)
        .or_else(|| {
            super::load_context(dir)
                .and_then(|(c, _)| c.policy)
                .and_then(|p| p.ingress)
        })
}

/// Met à jour la politique Ingress anti-ransomware via le backend d'autorité (réplication Raft PQ).
pub fn set_ingress_policy(
    dir: &Path,
    ingress: mesh_core::IngressPolicy,
    actor_mesh_id: MeshId,
    updated_by: Option<NodeId>,
) -> Result<()> {
    let mut pol = load_network_policy(dir).unwrap_or_default();
    pol.ingress = Some(ingress);
    pol.updated_by = updated_by;
    set_network_policy(dir, pol, actor_mesh_id)
}

/// Charge la politique de déploiement des sidecars sur la flotte (autorité locale, sinon contexte signé).
pub fn load_modules_fleet_policy(dir: &Path) -> Option<mesh_core::ModulesFleetPolicy> {
    load_network_policy(dir)
        .and_then(|p| p.modules_fleet)
        .or_else(|| {
            super::load_context(dir)
                .and_then(|(c, _)| c.policy)
                .and_then(|p| p.modules_fleet)
        })
}

/// Met à jour la politique de déploiement des sidecars sur la flotte via Raft PQ.
pub fn set_modules_fleet_policy(
    dir: &Path,
    fleet: mesh_core::ModulesFleetPolicy,
    actor_mesh_id: MeshId,
    updated_by: Option<NodeId>,
) -> Result<()> {
    let mut pol = load_network_policy(dir).unwrap_or_default();
    pol.modules_fleet = Some(fleet);
    pol.updated_by = updated_by;
    set_network_policy(dir, pol, actor_mesh_id)
}

/// Cœur déterministe de `AuthCmd::SetEgressPolicy` : met à jour `NetworkPolicy.egress`,
/// incrémente la version, re-signe la politique et journalise dans l'audit.
pub(crate) fn apply_set_egress_policy(
    dir: &Path,
    mut egress: EgressPolicy,
    actor_mesh_id: MeshId,
    updated_by: Option<NodeId>,
    now: u64,
) -> authority::AuthReply {
    egress.filter.sync_dnssec();
    let mut pol = load_network_policy(dir).unwrap_or_default();
    pol.egress = Some(egress.clone());
    pol.updated_by = updated_by;
    match set_network_policy_core(dir, &mut pol, actor_mesh_id, now) {
        Ok(()) => {
            let actor_str = updated_by
                .map(|id| id.short())
                .unwrap_or_else(|| "authority".into());
            let _ = append_audit(
                dir,
                &AuditEntry {
                    ts: now,
                    action: "egress_policy_update".into(),
                    actor: actor_str.clone(),
                    target: "egress".into(),
                    mesh_id: actor_mesh_id.uuid(),
                    detail: format!(
                        "mode={}, kill_switch_locked={}, filter={}, sites={}",
                        egress.mode,
                        egress.kill_switch_locked,
                        egress.filter.enabled,
                        egress.site_gateways.len()
                    ),
                },
            );
            let _ = append_signed_audit(
                dir,
                &actor_str,
                "egress",
                AuditEventKind::EgressPolicyUpdated {
                    mode: egress.mode.to_string(),
                    kill_switch_locked: egress.kill_switch_locked,
                    filter_enabled: egress.filter.enabled,
                    sites_count: egress.site_gateways.len(),
                },
                now,
            );
            authority::AuthReply::default()
        }
        Err(e) => authority::AuthReply::err(e),
    }
}

/// Met à jour la politique Egress & Multi-Sites via le backend d'autorité (réplication Raft AEAD PQ si actif).
pub fn set_egress_policy(
    dir: &Path,
    egress: EgressPolicy,
    actor_mesh_id: MeshId,
    updated_by: Option<NodeId>,
) -> Result<()> {
    let reply = authority::submit(
        dir,
        authority::AuthCmd::SetEgressPolicy {
            egress: Box::new(egress),
            actor_mesh_id,
            updated_by,
            now: mesh_core::now_secs(),
        },
    )
    .map_err(|e| anyhow!("{e}"))?;
    if let Some(e) = reply.error {
        bail!("{e}");
    }
    Ok(())
}

/// Ajoute un événement d'audit Egress structuré dans `egress-audit.jsonl` (permissions `0600`).
pub fn append_egress_event(dir: &Path, event: &EgressAuditEvent) -> Result<()> {
    let path = dir.join(EGRESS_AUDIT_LOG_FILE);
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    let line = serde_json::to_string(event)?;
    writeln!(f, "{line}")?;
    Ok(())
}

/// Lit les `limit` derniers événements d'audit Egress (ordre antéchronologique).
pub fn read_egress_events(dir: &Path, limit: usize) -> Vec<EgressAuditEvent> {
    let Ok(text) = std::fs::read_to_string(dir.join(EGRESS_AUDIT_LOG_FILE)) else {
        return Vec::new();
    };
    let mut events: Vec<EgressAuditEvent> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<EgressAuditEvent>(l).ok())
        .collect();
    events.reverse();
    events.truncate(limit);
    events
}

/// Élévation ou rétrogradation de rôle (`Endpoint → Admin` ou `Admin → Endpoint`) autorisée par un
/// jeton ID OIDC (Microsoft Entra ID / Keycloak) dont l'utilisateur appartient à `sso.admin_groups`.
///
/// Enregistre systématiquement une entrée dans `authority/audit.jsonl`.
pub fn elevate_role_with_oidc(
    dir: &Path,
    target: &str,
    new_role: NodeRole,
    id_token: &str,
    jwks_override: Option<&[mesh_oidc::Jwk]>,
    now: u64,
) -> Result<(NodeRecord, mesh_oidc::Identity)> {
    let mesh = require_authority(dir)?;
    let policy = load_network_policy(dir)
        .ok_or_else(|| anyhow!("aucune NetworkPolicy configurée sur cette autorité"))?;
    let sso = policy
        .sso
        .as_ref()
        .ok_or_else(|| anyhow!("aucune politique SSO configurée dans NetworkPolicy"))?;

    let identity = match jwks_override {
        Some(keys) => mesh_oidc::verify_admin_elevation_with_keys(id_token, sso, keys, now)
            .map_err(|e| anyhow!("vérification SSO refusée : {e}"))?,
        None => {
            let cache = mesh_oidc::JwksCache::new();
            mesh_oidc::verify_admin_elevation(id_token, sso, &cache, now)
                .map_err(|e| anyhow!("vérification SSO refusée : {e}"))?
        }
    };

    let prev_role = super::list_nodes(dir)
        .ok()
        .and_then(|nodes| {
            nodes
                .into_iter()
                .find(|n| n.name == target || n.node_id.to_string().starts_with(target))
                .map(|n| n.node_role())
        })
        .unwrap_or(NodeRole::Endpoint);
    let rec = super::set_role(dir, target, new_role.as_str(), true)?;
    let actor_str = format!("{} ({})", identity.owner, sso.provider);
    let target_str = format!("{} ({})", rec.name, rec.node_id.short());
    let _ = append_audit(
        dir,
        &AuditEntry {
            ts: now,
            action: "role_elevation".into(),
            actor: actor_str.clone(),
            target: target_str.clone(),
            mesh_id: mesh.mesh_id.uuid(),
            detail: format!("nouveau rôle : {new_role}"),
        },
    );
    let _ = append_signed_audit(
        dir,
        &actor_str,
        &target_str,
        AuditEventKind::RoleChanged {
            previous_role: prev_role.to_string(),
            new_role: new_role.to_string(),
            promoted: new_role.is_admin() && !prev_role.is_admin(),
            auth_method: sso.provider.to_string(),
        },
        now,
    );
    Ok((rec, identity))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use mesh_core::{SsoPolicy, SsoProvider};
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    #[test]
    fn politique_reseau_et_elevation_sso_entra_audit() {
        let dir = std::env::temp_dir().join(format!(
            "rm-policy-test-{}",
            mesh_core::NodeId::random().unwrap().short()
        ));
        let auth_dir = dir.join("auth");
        let ep_dir = dir.join("ep");
        std::fs::create_dir_all(&auth_dir).unwrap();
        std::fs::create_dir_all(&ep_dir).unwrap();

        let auth_cert = crate::init_mesh(
            &auth_dir,
            &crate::InitOptions {
                mesh_name: "corp".into(),
                node_name: "admin-1".into(),
                cidr: "10.73.0.0/16".parse().unwrap(),
                listen_port: 51820,
                routes: vec![],
            },
        )
        .unwrap();

        // Enrôler un Endpoint
        let req_tok = crate::create_join_request(&ep_dir, "poste-alice", 51821).unwrap();
        let (ep_cert, _) = crate::admit(
            &auth_dir,
            &req_tok,
            &crate::AdmitOptions {
                roles: vec!["endpoint".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(ep_cert.node_role(), NodeRole::Endpoint);

        // Refus cross-mesh_id
        let other_mesh = MeshId([0xee; 16]);
        let mut pol = NetworkPolicy {
            version: 1,
            anchor_urls: vec!["https://vpn.acme.corp".into()],
            default_role: NodeRole::Endpoint,
            require_remote_consent: true,
            consent_ttl_secs: 1800,
            sso: Some(SsoPolicy {
                provider: SsoProvider::EntraId,
                issuer: "https://login.microsoftonline.com/tenant-1/v2.0".into(),
                client_id: "rust-mesh-app".into(),
                admin_groups: vec!["Mesh.Admin".into()],
                allow_role_elevation: true,
                allow_dashboard_unlock: true,
            }),
            egress: None,
            ingress: None,
            health_acl: None,
            modules_fleet: None,
            app_fleet: mesh_core::AppFleetPolicy::default(),
            updated_by: Some(auth_cert.node_id),
            updated_at: 0,
        };
        assert!(set_network_policy(&auth_dir, pol.clone(), other_mesh).is_err());

        // Application légitime sur le bon mesh_id → propagée dans MeshContext
        set_network_policy(&auth_dir, pol.clone(), auth_cert.mesh_id).unwrap();
        let (ctx, _) = crate::load_context(&auth_dir).expect("contexte généré");
        assert_eq!(
            ctx.policy.as_ref().unwrap().anchor_urls,
            vec!["https://vpn.acme.corp"]
        );
        assert!(load_signed_network_policy(&auth_dir).is_some());

        // Générer un JWT Entra ID valide pour élévation Endpoint → Admin
        let rng = SystemRandom::new();
        let pk = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pk.as_ref(), &rng).unwrap();
        let jwk = mesh_oidc::Jwk::Ec {
            kid: Some("k1".into()),
            point: kp.public_key().as_ref().to_vec(),
        };
        let sign_jwt = |claims: serde_json::Value| {
            let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"k1"}"#);
            let p = URL_SAFE_NO_PAD.encode(claims.to_string());
            let sig = kp.sign(&rng, format!("{h}.{p}").as_bytes()).unwrap();
            format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        };
        let now = mesh_core::now_secs();
        let non_admin_tok = sign_jwt(serde_json::json!({
            "iss": "https://login.microsoftonline.com/tenant-1/v2.0",
            "aud": "rust-mesh-app",
            "sub": "u-user",
            "preferred_username": "bob@acme.corp",
            "groups": ["Mesh.Users"],
            "exp": now + 300,
            "iat": now
        }));
        assert!(
            elevate_role_with_oidc(
                &auth_dir,
                "poste-alice",
                NodeRole::Admin,
                &non_admin_tok,
                Some(std::slice::from_ref(&jwk)),
                now
            )
            .is_err(),
            "hors admin_groups : refusé"
        );

        let admin_tok = sign_jwt(serde_json::json!({
            "iss": "https://login.microsoftonline.com/tenant-1/v2.0",
            "aud": "rust-mesh-app",
            "sub": "u-admin",
            "preferred_username": "alice@acme.corp",
            "roles": ["Mesh.Admin"],
            "exp": now + 300,
            "iat": now
        }));
        let (rec, id) = elevate_role_with_oidc(
            &auth_dir,
            "poste-alice",
            NodeRole::Admin,
            &admin_tok,
            Some(&[jwk]),
            now,
        )
        .unwrap();
        assert_eq!(rec.node_role(), NodeRole::Admin);
        assert_eq!(id.owner, "alice@acme.corp");

        // Vérifier le journal d'audit
        let audits = read_audit(&auth_dir, 10);
        assert!(
            audits
                .iter()
                .any(|a| a.action == "role_elevation" && a.actor.contains("alice@acme.corp"))
        );
        assert!(audits.iter().any(|a| a.action == "network_policy_update"));

        // Vérifier aussi l'incrément automatique de version
        pol.consent_ttl_secs = 900;
        set_network_policy(&auth_dir, pol, auth_cert.mesh_id).unwrap();
        assert_eq!(load_network_policy(&auth_dir).unwrap().version, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
