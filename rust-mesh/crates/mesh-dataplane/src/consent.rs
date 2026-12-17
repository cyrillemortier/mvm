//! Gestionnaire de consentement explicite de l'`Endpoint` pour la prise de contrôle à distance
//! (`Ssh` ou `Screen`, `v0.13.0`).
//!
//! Par défaut (`unattended = false`), `ServiceGuard` fonctionne en **fail-closed** : aucune session
//! de prise de contrôle initiée par un `Admin` vers un `Endpoint` n'est autorisée tant que
//! l'utilisateur de l'`Endpoint` n'a pas accepté la demande (et uniquement pendant la durée accordée).

use std::collections::{BTreeMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use mesh_core::health_acl::{AclDecision, HealthAclPolicy, HealthProfile};
use mesh_core::{
    MemberCert, NodeId, NodeRole, RemoteControlDecision, RemoteControlKind, RemoteControlRequest,
};
use serde::{Deserialize, Serialize};

/// Durée par défaut d'un consentement accepté (30 minutes).
pub const DEFAULT_CONSENT_TTL_SECS: u64 = 1800;
/// Durée maximale d'un consentement (4 heures).
pub const MAX_CONSENT_TTL_SECS: u64 = 4 * 3600;
/// Nombre maximal de demandes en attente conservées simultanément (anti-DoS).
const MAX_PENDING_CONSENTS: usize = 32;
/// Capacité maximale du journal local d'événements de consentement (`VecDeque` bornée).
pub const MAX_CONSENT_AUDIT_EVENTS: usize = 256;

/// Type d'événement de consentement horodaté destiné à alimenter `AuditStore`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentEventKind {
    Requested,
    Accepted,
    Denied,
    Revoked,
    Expired,
    PolicyDenied,
}

/// Événement local horodaté du cycle de vie d'un consentement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentAuditEvent {
    pub timestamp_secs: u64,
    pub request_id: String,
    pub admin_node_id: NodeId,
    pub kind: RemoteControlKind,
    pub event: ConsentEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Demande de prise de contrôle en attente de validation par l'utilisateur de l'`Endpoint`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingConsent {
    pub request_id: String,
    pub admin_node_id: NodeId,
    pub admin_name: String,
    pub kind: RemoteControlKind,
    pub requested_ttl_secs: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

/// Consentement actif accordé par l'`Endpoint` à un `Admin` pour un type de session donné.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveConsent {
    pub request_id: String,
    pub admin_node_id: NodeId,
    pub admin_name: String,
    pub kind: RemoteControlKind,
    pub granted_at: u64,
    pub expires_at: u64,
}

/// Vue sérialisable des consentements (exposée par IPC `mesh consent list` et `mesh-tray`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentSnapshot {
    pub unattended: bool,
    #[serde(default)]
    pub pending: Vec<PendingConsent>,
    #[serde(default)]
    pub active: Vec<ActiveConsent>,
}

/// Machine à états des consentements côté `Endpoint`.
#[derive(Clone, Debug)]
pub struct ConsentManager {
    pub unattended: bool,
    pub default_ttl_secs: u64,
    pending: BTreeMap<String, PendingConsent>,
    active: BTreeMap<(NodeId, RemoteControlKind), ActiveConsent>,
    health_acl: Option<HealthAclPolicy>,
    audit_log: VecDeque<ConsentAuditEvent>,
}

impl Default for ConsentManager {
    fn default() -> Self {
        Self {
            unattended: false,
            default_ttl_secs: DEFAULT_CONSENT_TTL_SECS,
            pending: BTreeMap::new(),
            active: BTreeMap::new(),
            health_acl: None,
            audit_log: VecDeque::new(),
        }
    }
}

impl ConsentManager {
    pub fn new(unattended: bool, default_ttl_secs: u64) -> Self {
        Self {
            unattended,
            default_ttl_secs: default_ttl_secs.clamp(60, MAX_CONSENT_TTL_SECS),
            pending: BTreeMap::new(),
            active: BTreeMap::new(),
            health_acl: None,
            audit_log: VecDeque::new(),
        }
    }

    /// Attache une politique ACL Santé (`HealthAclPolicy`) pour la vérification des sessions.
    pub fn with_health_acl(mut self, policy: Option<HealthAclPolicy>) -> Self {
        self.health_acl = policy;
        self
    }

    /// Met à jour la politique ACL Santé en place.
    pub fn set_health_acl(&mut self, policy: Option<HealthAclPolicy>) {
        self.health_acl = policy;
    }

    /// Politique ACL Santé actuellement active, le cas échéant.
    pub fn health_acl(&self) -> Option<&HealthAclPolicy> {
        self.health_acl.as_ref()
    }

    /// Retourne les derniers événements de consentement conservés dans le tampon borné.
    pub fn recent_events(&self) -> &VecDeque<ConsentAuditEvent> {
        &self.audit_log
    }

    /// Extrait et vide les événements en attente pour versement dans `AuditStore`.
    pub fn drain_events(&mut self) -> Vec<ConsentAuditEvent> {
        self.audit_log.drain(..).collect()
    }

    fn push_event(&mut self, ev: ConsentAuditEvent) {
        while self.audit_log.len() >= MAX_CONSENT_AUDIT_EVENTS {
            self.audit_log.pop_front();
        }
        self.audit_log.push_back(ev);
    }

    /// Évalue la politique [`HealthAclPolicy::evaluate_remote_control`] si une politique Santé
    /// est active et que `own` porte un profil Santé (`tag:soignant`, `tag:imagerie`, etc.).
    pub fn evaluate_health_remote_control(
        &self,
        actor_role: NodeRole,
        own: &MemberCert,
        consent_granted: bool,
        file_transfer: bool,
    ) -> Option<AclDecision> {
        let policy = self.health_acl.as_ref()?;
        let target = HealthProfile::from_tags(&own.roles).into_iter().next()?;
        Some(policy.evaluate_remote_control(actor_role, target, consent_granted, file_transfer))
    }

    fn max_health_ttl(&self, own: &MemberCert) -> Option<u64> {
        let policy = self.health_acl.as_ref()?;
        let target = HealthProfile::from_tags(&own.roles).into_iter().next()?;
        policy.profile_rules(target).map(|r| r.max_remote_ttl_secs)
    }

    /// Enregistre une demande de prise de contrôle vérifiée en provenance d'un `Admin`.
    pub fn receive_request(
        &mut self,
        own: &MemberCert,
        admin_cert: &MemberCert,
        req: RemoteControlRequest,
        now: u64,
    ) -> Result<PendingConsent, String> {
        if !admin_cert.can_admin_mesh(&own.mesh_id) {
            return Err("seul un Admin du même réseau peut demander une prise de contrôle".into());
        }
        if req.mesh_id != own.mesh_id {
            return Err("demande provenant d'un autre réseau (mesh_id différent)".into());
        }
        if req.target_node_id != own.node_id {
            return Err("demande adressée à un autre nœud".into());
        }
        if req.admin_node_id != admin_cert.node_id {
            return Err("identifiant Admin incohérent avec le certificat".into());
        }
        if req.expires_at <= now {
            return Err("demande de prise de contrôle déjà expirée".into());
        }
        if let Some(decision) =
            self.evaluate_health_remote_control(admin_cert.node_role(), own, true, false)
            && !decision.allowed
        {
            self.push_event(ConsentAuditEvent {
                timestamp_secs: now,
                request_id: req.request_id,
                admin_node_id: req.admin_node_id,
                kind: req.kind,
                event: ConsentEventKind::PolicyDenied,
                ttl_secs: None,
                detail: Some(decision.reason.clone()),
            });
            return Err(decision.reason);
        }
        self.purge_expired(now);
        if let Some(existing) = self.pending.get(&req.request_id).cloned() {
            return Ok(existing);
        }
        if let Some(active) = self
            .active
            .values()
            .find(|a| a.request_id == req.request_id)
        {
            return Ok(PendingConsent {
                request_id: active.request_id.clone(),
                admin_node_id: active.admin_node_id,
                admin_name: active.admin_name.clone(),
                kind: active.kind,
                requested_ttl_secs: active.expires_at.saturating_sub(active.granted_at),
                created_at: active.granted_at,
                expires_at: active.expires_at,
            });
        }
        if self.pending.len() >= MAX_PENDING_CONSENTS && !self.pending.contains_key(&req.request_id)
        {
            return Err("trop de demandes de consentement en attente".into());
        }
        let max_ttl = self
            .max_health_ttl(own)
            .map_or(MAX_CONSENT_TTL_SECS, |m| m.min(MAX_CONSENT_TTL_SECS))
            .max(60);
        let item = PendingConsent {
            request_id: req.request_id.clone(),
            admin_node_id: req.admin_node_id,
            admin_name: req.admin_name,
            kind: req.kind,
            requested_ttl_secs: req.requested_ttl_secs.clamp(60, max_ttl),
            created_at: req.created_at,
            expires_at: req.expires_at,
        };
        self.pending.insert(req.request_id, item.clone());
        self.push_event(ConsentAuditEvent {
            timestamp_secs: now,
            request_id: item.request_id.clone(),
            admin_node_id: item.admin_node_id,
            kind: item.kind,
            event: ConsentEventKind::Requested,
            ttl_secs: Some(item.requested_ttl_secs),
            detail: None,
        });
        Ok(item)
    }

    /// Accepte une demande en attente et active la session pour `ttl_override` (ou la durée demandée).
    pub fn accept(
        &mut self,
        own: &MemberCert,
        request_id: &str,
        ttl_override: Option<u64>,
        now: u64,
    ) -> Result<(ActiveConsent, RemoteControlDecision), String> {
        self.purge_expired(now);
        if let Some(decision) =
            self.evaluate_health_remote_control(NodeRole::Admin, own, true, false)
            && !decision.allowed
        {
            return Err(decision.reason);
        }
        let p = self.pending.remove(request_id).ok_or_else(|| {
            format!("demande de consentement « {request_id} » introuvable ou expirée")
        })?;
        let max_ttl = self
            .max_health_ttl(own)
            .map_or(MAX_CONSENT_TTL_SECS, |m| m.min(MAX_CONSENT_TTL_SECS))
            .max(60);
        let ttl = ttl_override
            .unwrap_or(if p.requested_ttl_secs > 0 {
                p.requested_ttl_secs
            } else {
                self.default_ttl_secs
            })
            .clamp(60, max_ttl);
        let expires_at = now.saturating_add(ttl);
        let active = ActiveConsent {
            request_id: p.request_id.clone(),
            admin_node_id: p.admin_node_id,
            admin_name: p.admin_name,
            kind: p.kind,
            granted_at: now,
            expires_at,
        };
        self.active
            .insert((p.admin_node_id, p.kind), active.clone());
        self.push_event(ConsentAuditEvent {
            timestamp_secs: now,
            request_id: p.request_id.clone(),
            admin_node_id: p.admin_node_id,
            kind: p.kind,
            event: ConsentEventKind::Accepted,
            ttl_secs: Some(ttl),
            detail: None,
        });
        let dec = RemoteControlDecision {
            request_id: p.request_id,
            mesh_id: own.mesh_id,
            target_node_id: own.node_id,
            admin_node_id: p.admin_node_id,
            kind: p.kind,
            accepted: true,
            granted_ttl_secs: ttl,
            decided_at: now,
            expires_at,
        };
        Ok((active, dec))
    }

    /// Refuse une demande en attente.
    pub fn deny(
        &mut self,
        own: &MemberCert,
        request_id: &str,
        now: u64,
    ) -> Result<RemoteControlDecision, String> {
        let p = self
            .pending
            .remove(request_id)
            .ok_or_else(|| format!("demande de consentement « {request_id} » introuvable"))?;
        self.push_event(ConsentAuditEvent {
            timestamp_secs: now,
            request_id: p.request_id.clone(),
            admin_node_id: p.admin_node_id,
            kind: p.kind,
            event: ConsentEventKind::Denied,
            ttl_secs: None,
            detail: None,
        });
        Ok(RemoteControlDecision {
            request_id: p.request_id,
            mesh_id: own.mesh_id,
            target_node_id: own.node_id,
            admin_node_id: p.admin_node_id,
            kind: p.kind,
            accepted: false,
            granted_ttl_secs: 0,
            decided_at: now,
            expires_at: now,
        })
    }

    /// Révoque un consentement actif précis (par `request_id`) ou tous les consentements actifs (`None`).
    /// Retourne le nombre de sessions révoquées.
    pub fn revoke(&mut self, request_id: Option<&str>) -> usize {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.revoke_at(request_id, now)
    }

    /// Révoque un ou tous les consentements actifs à l'horodatage explicite `now`.
    pub fn revoke_at(&mut self, request_id: Option<&str>, now: u64) -> usize {
        let mut revoked_items = Vec::new();
        match request_id {
            Some(id) => {
                self.active.retain(|_, v| {
                    if v.request_id == id {
                        revoked_items.push((v.request_id.clone(), v.admin_node_id, v.kind));
                        false
                    } else {
                        true
                    }
                });
            }
            None => {
                for v in self.active.values() {
                    revoked_items.push((v.request_id.clone(), v.admin_node_id, v.kind));
                }
                self.active.clear();
            }
        }
        let count = revoked_items.len();
        for (req_id, admin_node_id, kind) in revoked_items {
            self.push_event(ConsentAuditEvent {
                timestamp_secs: now,
                request_id: req_id,
                admin_node_id,
                kind,
                event: ConsentEventKind::Revoked,
                ttl_secs: None,
                detail: None,
            });
        }
        count
    }

    /// Révoque un ou tous les consentements actifs et génère les décisions `accepted = false`
    /// destinées à notifier immédiatement chaque `Admin` distant concerné.
    pub fn revoke_decisions(
        &mut self,
        own: &MemberCert,
        request_id: Option<&str>,
        now: u64,
    ) -> Vec<RemoteControlDecision> {
        let mut decisions = Vec::new();
        match request_id {
            Some(id) => {
                self.active.retain(|_, v| {
                    if v.request_id == id {
                        decisions.push(RemoteControlDecision {
                            request_id: v.request_id.clone(),
                            mesh_id: own.mesh_id,
                            target_node_id: own.node_id,
                            admin_node_id: v.admin_node_id,
                            kind: v.kind,
                            accepted: false,
                            granted_ttl_secs: 0,
                            decided_at: now,
                            expires_at: now,
                        });
                        false
                    } else {
                        true
                    }
                });
            }
            None => {
                for v in self.active.values() {
                    decisions.push(RemoteControlDecision {
                        request_id: v.request_id.clone(),
                        mesh_id: own.mesh_id,
                        target_node_id: own.node_id,
                        admin_node_id: v.admin_node_id,
                        kind: v.kind,
                        accepted: false,
                        granted_ttl_secs: 0,
                        decided_at: now,
                        expires_at: now,
                    });
                }
                self.active.clear();
            }
        }
        for dec in &decisions {
            self.push_event(ConsentAuditEvent {
                timestamp_secs: now,
                request_id: dec.request_id.clone(),
                admin_node_id: dec.admin_node_id,
                kind: dec.kind,
                event: ConsentEventKind::Revoked,
                ttl_secs: None,
                detail: None,
            });
        }
        decisions
    }

    /// Vrai si `admin` dispose d'un consentement actif et non expiré pour `kind` (ou si `unattended` est actif).
    pub fn is_consented(&self, admin: &NodeId, kind: RemoteControlKind, now: u64) -> bool {
        if self.unattended {
            return true;
        }
        self.active
            .get(&(*admin, kind))
            .is_some_and(|c| c.expires_at > now)
    }

    /// Purge les demandes et consentements expirés. Retourne `true` si au moins un consentement actif a expiré.
    pub fn purge_expired(&mut self, now: u64) -> bool {
        let mut expired_events = Vec::new();
        self.pending.retain(|_, p| {
            if p.expires_at <= now {
                expired_events.push((
                    p.request_id.clone(),
                    p.admin_node_id,
                    p.kind,
                    Some("demande en attente expirée".to_string()),
                ));
                false
            } else {
                true
            }
        });
        let before = self.active.len();
        self.active.retain(|_, a| {
            if a.expires_at <= now {
                expired_events.push((
                    a.request_id.clone(),
                    a.admin_node_id,
                    a.kind,
                    Some("session consentie expirée".to_string()),
                ));
                false
            } else {
                true
            }
        });
        let any_active_expired = self.active.len() != before;
        for (request_id, admin_node_id, kind, detail) in expired_events {
            self.push_event(ConsentAuditEvent {
                timestamp_secs: now,
                request_id,
                admin_node_id,
                kind,
                event: ConsentEventKind::Expired,
                ttl_secs: None,
                detail,
            });
        }
        any_active_expired
    }

    /// Instantané sérialisable (après purge logique à `now`).
    pub fn snapshot(&self, now: u64) -> ConsentSnapshot {
        ConsentSnapshot {
            unattended: self.unattended,
            pending: self
                .pending
                .values()
                .filter(|p| p.expires_at > now)
                .cloned()
                .collect(),
            active: self
                .active
                .values()
                .filter(|a| a.expires_at > now)
                .cloned()
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::{Key32, MeshId};
    use std::net::Ipv4Addr;

    fn mk_cert(mesh_id: MeshId, node_id: NodeId, name: &str, roles: &[&str]) -> MemberCert {
        MemberCert {
            version: 1,
            mesh_id,
            node_id,
            name: name.into(),
            identity_key: Key32([0; 32]),
            wg_key: Key32([0; 32]),
            mesh_ip: Ipv4Addr::new(10, 73, 0, 10),
            routes: vec![],
            roles: roles.iter().map(|s| s.to_string()).collect(),
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: None,
            owner_sub: None,
        }
    }

    #[test]
    fn flux_consentement_demande_acceptation_expiration_revocation() {
        let mesh_a = MeshId([1; 16]);
        let mesh_b = MeshId([2; 16]);
        let admin_id = NodeId([10; 16]);
        let ep_id = NodeId([20; 16]);
        let admin = mk_cert(mesh_a, admin_id, "admin-it", &["admin"]);
        let ep = mk_cert(mesh_a, ep_id, "poste-alice", &["endpoint"]);
        let other_admin = mk_cert(mesh_b, NodeId([30; 16]), "admin-ext", &["admin"]);

        let mut mgr = ConsentManager::new(false, 1800);
        assert!(!mgr.is_consented(&admin_id, RemoteControlKind::Screen, 1000));

        // Refus cross-mesh_id
        let bad_req = RemoteControlRequest {
            request_id: "req-x".into(),
            mesh_id: mesh_b,
            admin_node_id: other_admin.node_id,
            admin_name: "admin-ext".into(),
            target_node_id: ep_id,
            kind: RemoteControlKind::Ssh,
            requested_ttl_secs: 600,
            created_at: 1000,
            expires_at: 1300,
        };
        assert!(
            mgr.receive_request(&ep, &other_admin, bad_req, 1000)
                .is_err()
        );

        // Refus Endpoint → Endpoint
        let ep_req = RemoteControlRequest {
            request_id: "req-ep".into(),
            mesh_id: mesh_a,
            admin_node_id: ep_id,
            admin_name: "poste-alice".into(),
            target_node_id: ep_id,
            kind: RemoteControlKind::Ssh,
            requested_ttl_secs: 600,
            created_at: 1000,
            expires_at: 1300,
        };
        assert!(mgr.receive_request(&ep, &ep, ep_req, 1000).is_err());

        // Demande légitime Admin → Endpoint
        let req = RemoteControlRequest {
            request_id: "req-1".into(),
            mesh_id: mesh_a,
            admin_node_id: admin_id,
            admin_name: "admin-it".into(),
            target_node_id: ep_id,
            kind: RemoteControlKind::Screen,
            requested_ttl_secs: 1800,
            created_at: 1000,
            expires_at: 1300,
        };
        mgr.receive_request(&ep, &admin, req, 1000).unwrap();
        assert_eq!(mgr.snapshot(1000).pending.len(), 1);
        assert!(
            !mgr.is_consented(&admin_id, RemoteControlKind::Screen, 1000),
            "fail-closed avant acceptation"
        );

        // Acceptation pour 600 s
        let (active, dec) = mgr.accept(&ep, "req-1", Some(600), 1010).unwrap();
        assert!(dec.accepted);
        assert_eq!(active.expires_at, 1610);
        assert!(mgr.is_consented(&admin_id, RemoteControlKind::Screen, 1500));
        assert!(
            !mgr.is_consented(&admin_id, RemoteControlKind::Ssh, 1500),
            "le consentement Screen n'ouvre pas SSH"
        );

        // Expiration automatique
        assert!(!mgr.is_consented(&admin_id, RemoteControlKind::Screen, 1610));
        assert!(mgr.purge_expired(1610));
        assert!(mgr.snapshot(1610).active.is_empty());

        // Révocation immédiate
        let req2 = RemoteControlRequest {
            request_id: "req-2".into(),
            mesh_id: mesh_a,
            admin_node_id: admin_id,
            admin_name: "admin-it".into(),
            target_node_id: ep_id,
            kind: RemoteControlKind::Ssh,
            requested_ttl_secs: 1800,
            created_at: 2000,
            expires_at: 2300,
        };
        mgr.receive_request(&ep, &admin, req2, 2000).unwrap();
        mgr.accept(&ep, "req-2", None, 2005).unwrap();
        assert!(mgr.is_consented(&admin_id, RemoteControlKind::Ssh, 2010));
        assert_eq!(mgr.revoke(Some("req-2")), 1);
        assert!(!mgr.is_consented(&admin_id, RemoteControlKind::Ssh, 2010));
    }

    #[test]
    fn mode_unattended_pour_serveurs_sans_ecran() {
        let mgr = ConsentManager::new(true, 1800);
        assert!(mgr.is_consented(&NodeId([1; 16]), RemoteControlKind::Ssh, 1000));
    }

    #[test]
    fn health_acl_et_journal_local_borne_des_consentements() {
        let mesh_a = MeshId([1; 16]);
        let admin_id = NodeId([10; 16]);
        let img_id = NodeId([20; 16]);
        let admin = mk_cert(mesh_a, admin_id, "admin-it", &["admin"]);
        let imagerie = mk_cert(mesh_a, img_id, "irm-1", &["endpoint", "tag:imagerie"]);

        let mut health = HealthAclPolicy::for_preset(HealthProfile::ImagerieIotMedical);
        let mut mgr = ConsentManager::new(false, 1800).with_health_acl(Some(health.clone()));

        // Plafond TTL Santé sur Imagerie = 900s même si 1800s demandés
        let req = RemoteControlRequest {
            request_id: "req-img-1".into(),
            mesh_id: mesh_a,
            admin_node_id: admin_id,
            admin_name: "admin-it".into(),
            target_node_id: img_id,
            kind: RemoteControlKind::Screen,
            requested_ttl_secs: 1800,
            created_at: 1000,
            expires_at: 1300,
        };
        let pending = mgr.receive_request(&imagerie, &admin, req, 1000).unwrap();
        assert_eq!(pending.requested_ttl_secs, 900);
        let (active, _) = mgr
            .accept(&imagerie, "req-img-1", Some(3600), 1010)
            .unwrap();
        assert_eq!(active.expires_at, 1910);

        // Transfert de fichiers interdit sur Imagerie via evaluate_health_remote_control
        let ft_dec = mgr
            .evaluate_health_remote_control(NodeRole::Admin, &imagerie, true, true)
            .unwrap();
        assert!(!ft_dec.allowed);

        // Si allow_remote_control est désactivé sur Imagerie, la demande est bloquée et tracée PolicyDenied
        health
            .profiles
            .iter_mut()
            .find(|p| p.profile == HealthProfile::ImagerieIotMedical)
            .unwrap()
            .allow_remote_control = false;
        mgr.set_health_acl(Some(health));
        let req_blocked = RemoteControlRequest {
            request_id: "req-img-2".into(),
            mesh_id: mesh_a,
            admin_node_id: admin_id,
            admin_name: "admin-it".into(),
            target_node_id: img_id,
            kind: RemoteControlKind::Ssh,
            requested_ttl_secs: 600,
            created_at: 1100,
            expires_at: 1400,
        };
        assert!(
            mgr.receive_request(&imagerie, &admin, req_blocked, 1100)
                .is_err()
        );

        // Expiration + vérification de la séquence d'événements horodatés
        assert!(mgr.purge_expired(2000));
        let events = mgr.drain_events();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].event, ConsentEventKind::Requested);
        assert_eq!(events[1].event, ConsentEventKind::Accepted);
        assert_eq!(events[2].event, ConsentEventKind::PolicyDenied);
        assert_eq!(events[3].event, ConsentEventKind::Expired);
        assert!(mgr.recent_events().is_empty());

        // Borne MAX_CONSENT_AUDIT_EVENTS respectée lors d'un flot massif de refus
        let mut bounded_mgr = ConsentManager::new(false, 1800);
        for i in 0..(MAX_CONSENT_AUDIT_EVENTS + 20) {
            let rid = format!("req-{i}");
            let r = RemoteControlRequest {
                request_id: rid.clone(),
                mesh_id: mesh_a,
                admin_node_id: admin_id,
                admin_name: "admin-it".into(),
                target_node_id: img_id,
                kind: RemoteControlKind::Ssh,
                requested_ttl_secs: 300,
                created_at: 3000 + i as u64,
                expires_at: 3500 + i as u64,
            };
            bounded_mgr
                .receive_request(&imagerie, &admin, r, 3000 + i as u64)
                .unwrap();
            bounded_mgr.deny(&imagerie, &rid, 3000 + i as u64).unwrap();
        }
        assert_eq!(bounded_mgr.recent_events().len(), MAX_CONSENT_AUDIT_EVENTS);
    }
}
