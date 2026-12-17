//! Politique de réseau distribuée, rôles `Admin` / `Endpoint` et protocole de consentement
//! pour la prise de contrôle à distance (`v0.13.0` Entreprise / MDM / SSO).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{ByteBuf, MeshId, NodeId, Result, Sig64, from_cbor};

/// Rôle explicite d'administration dans `MemberCert.roles` (portée limitée à son réseau / bâtiment).
pub const ROLE_ADMIN: &str = "admin";
/// Rôle explicite de super-administration multi-réseaux (portée Groupe : tous les bâtiments fédérés).
pub const ROLE_GROUP_ADMIN: &str = "group-admin";
/// Rôle explicite de poste client / endpoint dans `MemberCert.roles`.
pub const ROLE_ENDPOINT: &str = "endpoint";

/// Portée d'administration effective d'un nœud dans un groupe de réseaux (Mesh de Meshes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminScope {
    /// Poste client standard (`Endpoint`) : aucun droit d'administration.
    #[default]
    None,
    /// Administrateur local (`admin` / `authority`) : portée limitée à son réseau/bâtiment (`mesh_id`).
    Mesh,
    /// Super-Administrateur Groupe (`group-admin`) : vue large et administration de tous les réseaux/bâtiments reliés.
    Group,
}

impl AdminScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Mesh => "mesh",
            Self::Group => "group",
        }
    }
}

/// Déduit la portée d'administration hiérarchique depuis la liste de rôles d'un certificat.
pub fn admin_scope_from_roles(roles: &[String]) -> AdminScope {
    if roles.iter().any(|r| r == ROLE_GROUP_ADMIN) {
        AdminScope::Group
    } else if roles.iter().any(|r| matches!(r.as_str(), "admin" | "authority")) {
        AdminScope::Mesh
    } else {
        AdminScope::None
    }
}

/// Rôle structurel d'un nœud au sein d'un réseau (`mesh_id`).
///
/// Par défaut rétrocompatible : `Admin` pour les autorités et nœuds historiques sans rôle
/// `endpoint` explicite ; les déploiements Entreprise / MDM / Intune enrôlent les postes
/// utilisateurs en `Endpoint`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    #[default]
    Admin,
    Endpoint,
}

impl NodeRole {
    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }

    pub fn is_endpoint(self) -> bool {
        matches!(self, Self::Endpoint)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => ROLE_ADMIN,
            Self::Endpoint => ROLE_ENDPOINT,
        }
    }
}

impl fmt::Display for NodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NodeRole {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "admin" | "authority" | "administrateur" => Ok(Self::Admin),
            "endpoint" | "poste" | "client" => Ok(Self::Endpoint),
            other => Err(format!("rôle inconnu « {other} » (attendu : admin ou endpoint)")),
        }
    }
}

/// Déduit le [`NodeRole`] effectif depuis la liste de rôles d'un certificat ou d'un membre.
///
/// - Si `admin` ou `authority` est présent → [`NodeRole::Admin`] (prioritaire).
/// - Sinon, si `endpoint` est présent → [`NodeRole::Endpoint`].
/// - Sinon (certificat historique sans étiquette de rôle) → [`NodeRole::Admin`] (rétrocompatible).
pub fn node_role_from_roles(roles: &[String]) -> NodeRole {
    if roles.iter().any(|r| matches!(r.as_str(), "admin" | "group-admin" | "authority")) {
        NodeRole::Admin
    } else if roles.iter().any(|r| r == ROLE_ENDPOINT) {
        NodeRole::Endpoint
    } else {
        NodeRole::Admin
    }
}

/// Applique un [`NodeRole`] sur un vecteur de rôles en retirant le rôle antagoniste.
pub fn apply_node_role(roles: &mut Vec<String>, role: NodeRole) {
    match role {
        NodeRole::Admin => {
            roles.retain(|r| r != ROLE_ENDPOINT);
            if !roles.iter().any(|r| r == ROLE_ADMIN || r == "authority") {
                roles.push(ROLE_ADMIN.to_string());
            }
        }
        NodeRole::Endpoint => {
            roles.retain(|r| r != ROLE_ADMIN && r != "authority");
            if !roles.iter().any(|r| r == ROLE_ENDPOINT) {
                roles.push(ROLE_ENDPOINT.to_string());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Prise de contrôle à distance avec consentement explicite
// ---------------------------------------------------------------------------

/// Type de session de prise de contrôle à distance demandée par un `Admin` vers un `Endpoint`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteControlKind {
    Ssh,
    Screen,
}

impl RemoteControlKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Screen => "screen",
        }
    }
}

impl fmt::Display for RemoteControlKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RemoteControlKind {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ssh" => Ok(Self::Ssh),
            "screen" | "ecran" | "écran" | "rdp" | "vnc" => Ok(Self::Screen),
            other => Err(format!("type de prise de contrôle inconnu « {other} » (attendu : ssh ou screen)")),
        }
    }
}

/// Demande de prise de contrôle émise par un `Admin` vers un `Endpoint` de son réseau.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteControlRequest {
    /// Identifiant unique de la demande (ex. hex 16 car.).
    pub request_id: String,
    pub mesh_id: MeshId,
    pub admin_node_id: NodeId,
    pub admin_name: String,
    pub target_node_id: NodeId,
    pub kind: RemoteControlKind,
    /// Durée demandée en secondes (ex. 1800 = 30 min).
    pub requested_ttl_secs: u64,
    pub created_at: u64,
    /// Expiration de la demande en attente si non répondue (ex. `created_at + 300`).
    pub expires_at: u64,
}

/// Demande de prise de contrôle signée par la clé d'identité Ed25519 de l'`Admin`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRemoteControlRequest {
    pub body: ByteBuf,
    pub signature: Sig64,
}

impl SignedRemoteControlRequest {
    pub fn decode_unverified(&self) -> Result<RemoteControlRequest> {
        from_cbor(&self.body.0)
    }
}

/// Décision de l'`Endpoint` (acceptation avec TTL accordé, refus ou révocation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteControlDecision {
    pub request_id: String,
    pub mesh_id: MeshId,
    pub target_node_id: NodeId,
    pub admin_node_id: NodeId,
    pub kind: RemoteControlKind,
    pub accepted: bool,
    pub granted_ttl_secs: u64,
    pub decided_at: u64,
    pub expires_at: u64,
}

/// Décision signée par la clé d'identité Ed25519 de l'`Endpoint`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRemoteControlDecision {
    pub body: ByteBuf,
    pub signature: Sig64,
}

impl SignedRemoteControlDecision {
    pub fn decode_unverified(&self) -> Result<RemoteControlDecision> {
        from_cbor(&self.body.0)
    }
}

// ---------------------------------------------------------------------------
// Politique réseau distribuée (`NetworkPolicy`) + SSO Entra ID / Keycloak
// ---------------------------------------------------------------------------

/// Fournisseur d'identité SSO d'entreprise supporté.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SsoProvider {
    EntraId,
    Keycloak,
    #[default]
    GenericOidc,
}

impl fmt::Display for SsoProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntraId => f.write_str("entra-id"),
            Self::Keycloak => f.write_str("keycloak"),
            Self::GenericOidc => f.write_str("generic-oidc"),
        }
    }
}

impl FromStr for SsoProvider {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "entra" | "entra-id" | "azure" | "azure-ad" | "microsoft" => Ok(Self::EntraId),
            "keycloak" | "kc" => Ok(Self::Keycloak),
            "oidc" | "generic" | "generic-oidc" => Ok(Self::GenericOidc),
            other => Err(format!("fournisseur SSO inconnu « {other} » (attendu : entra-id, keycloak ou generic-oidc)")),
        }
    }
}

/// Politique SSO OIDC / OAuth 2.1 + PKCE répliquée dans le réseau.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoPolicy {
    #[serde(default)]
    pub provider: SsoProvider,
    pub issuer: String,
    pub client_id: String,
    /// Groupes ou rôles applicatifs autorisant l'élévation `Endpoint → Admin` et le déblocage du tableau de bord.
    #[serde(default)]
    pub admin_groups: Vec<String>,
    /// Autorise l'élévation de rôle `Endpoint → Admin` par jeton OIDC vérifié.
    #[serde(default)]
    pub allow_role_elevation: bool,
    /// Autorise le déblocage du tableau de bord web par jeton OIDC vérifié.
    #[serde(default)]
    pub allow_dashboard_unlock: bool,
}

/// Action par défaut du pare-feu Ingress distribué sur chaque nœud récepteur.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressDefaultAction {
    /// Autorise par défaut (rétrocompatible ; seules les règles `allow = false`, l'isolement et la quarantaine bloquent).
    #[default]
    Allow,
    /// Refus par défaut (Zero-Trust strict : seuls les flux explicitement autorisés par une règle passent).
    Deny,
}

/// Protocole L4 ciblé par une règle de filtrage Ingress.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressProto {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
}

/// Règle de micro-segmentation Ingress évaluée localement sur chaque nœud récepteur.
///
/// Les sélecteurs `src` et `dst` acceptent : `"*"`, `"role:admin"`, `"role:endpoint"`,
/// `"tag:<nom>"` ou le nom exact d'un nœud (insensible à la casse).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressRule {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub src: Vec<String>,
    #[serde(default)]
    pub dst: Vec<String>,
    #[serde(default)]
    pub proto: IngressProto,
    /// Ports de destination autorisés/bloqués (vide = tous les ports pour ce protocole).
    #[serde(default)]
    pub ports: Vec<u16>,
    /// `true` = autoriser le flux, `false` = bloquer explicitement.
    #[serde(default = "default_true")]
    pub allow: bool,
}

/// Entrée de quarantaine instantanée (« Bouton Rouge » anti-ransomware) répliquée via Raft PQ.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub node_id: NodeId,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined_by: Option<NodeId>,
    #[serde(default)]
    pub quarantined_at: u64,
    /// Si `true`, les nœuds `Admin` peuvent encore initier un accès vers ce nœud pour l'investigation forensic.
    #[serde(default = "default_true")]
    pub allow_admin_forensic: bool,
}

/// Politique de micro-segmentation Ingress distribuée et quarantaine anti-ransomware.
///
/// Gouvernée en central via la `NetworkPolicy` (signée et répliquée par Raft PQ), mais
/// appliquée localement **côté récepteur (Ingress)** sur chaque nœud avant l'injection TUN :
/// un poste compromis (même `root`/`SYSTEM`) ne peut pas contourner le filtrage des autres pairs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressPolicy {
    #[serde(default)]
    pub default_action: IngressDefaultAction,
    /// Bloque automatiquement tout trafic latéral `Endpoint → Endpoint` (anti-cryptolocker),
    /// sauf règle `allow = true` explicite.
    #[serde(default)]
    pub isolate_endpoints: bool,
    /// Verrouillage strict du LAN physique hors tunnel (`Strict Mesh Firewall`, `false` par défaut).
    #[serde(default)]
    pub strict_lan_lock: bool,
    /// Règles évaluées dans l'ordre (première correspondance gagnante).
    #[serde(default)]
    pub rules: Vec<IngressRule>,
    /// Nœuds placés en quarantaine instantanée : tous les autres pairs coupent immédiatement leur trafic.
    #[serde(default)]
    pub quarantined: Vec<QuarantineEntry>,
}

impl IngressPolicy {
    /// Renvoie l'entrée de quarantaine active pour `node_id`, s'il est isolé.
    pub fn quarantine_entry(&self, node_id: &NodeId) -> Option<&QuarantineEntry> {
        self.quarantined.iter().find(|q| &q.node_id == node_id)
    }

    /// Place un nœud en quarantaine (idempotent : met à jour la raison si déjà isolé).
    pub fn quarantine_node(&mut self, entry: QuarantineEntry) {
        if let Some(existing) = self.quarantined.iter_mut().find(|q| q.node_id == entry.node_id) {
            *existing = entry;
        } else {
            self.quarantined.push(entry);
        }
    }

    /// Lève la quarantaine d'un nœud. Renvoie `true` s'il était effectivement isolé.
    pub fn unquarantine_node(&mut self, node_id: &NodeId) -> bool {
        let before = self.quarantined.len();
        self.quarantined.retain(|q| &q.node_id != node_id);
        self.quarantined.len() != before
    }
}

fn default_true() -> bool {
    true
}

fn default_consent_ttl() -> u64 {
    1800
}

/// Portée d'activation d'un module sidecar sur une flotte hiérarchique (Groupe → Bâtiment/Réseau → Sous-réseau → Machine).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum ModuleDeploymentScope {
    /// Tous les réseaux / bâtiments du groupe (Super-Admin Groupe).
    Group,
    /// Un réseau / bâtiment entier (nom ou UUID du mesh).
    Mesh(String),
    /// Un sous-réseau ou une zone (`tag:<zone>` ou préfixe CIDR `/24` comme `10.73.1.0/24`).
    Subnet(String),
    /// Une machine précise (nom ou `node_id`).
    Node(String),
}

/// Stratégie de propagation des binaires sidecars signés Ed25519 sur le mesh.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModulePropagationMode {
    /// Déploiement organique P2P Mesh-First : cache local → pairs du bâtiment (gossip) →
    /// passerelle d'un bâtiment voisin relié (fédération) → Control Tower PQ (1 seul pull externe puis seeding).
    #[default]
    OrganicMeshFirst,
    /// Strictement local / air-gapped : uniquement pairs du bâtiment et bâtiments voisins reliés (jamais Internet).
    BuildingPeersOnly,
    /// Téléchargement direct depuis la Control Tower (enveloppe PQ ML-KEM-768).
    TowerDirect,
}

/// Règle d'activation d'un sidecar (`remote`, `fleet`, `egress-gw`, `admin-gui`) sur une portée donnée.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleRolloutRule {
    pub module_id: String,
    pub scope: ModuleDeploymentScope,
    pub enabled: bool,
    #[serde(default)]
    pub propagation: ModulePropagationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<NodeId>,
    #[serde(default)]
    pub updated_at: u64,
}

/// Politique déclarative de déploiement des sidecars sur la flotte (répliquée par Raft PQ).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModulesFleetPolicy {
    #[serde(default)]
    pub default_propagation: ModulePropagationMode,
    /// Règles d'activation évaluées par spécificité décroissante (`Node` > `Subnet` > `Mesh` > `Group`).
    #[serde(default)]
    pub rules: Vec<ModuleRolloutRule>,
}

impl ModulesFleetPolicy {
    /// Ajoute ou met à jour (idempotent) la règle pour `(module_id, scope)`.
    pub fn upsert_rule(&mut self, rule: ModuleRolloutRule) {
        if let Some(ex) = self
            .rules
            .iter_mut()
            .find(|r| r.module_id == rule.module_id && r.scope == rule.scope)
        {
            *ex = rule;
        } else {
            self.rules.push(rule);
        }
    }

    /// Évalue si `module_id` est activé pour une machine donnée selon la hiérarchie
    /// `Node` > `Subnet` > `Mesh` > `Group`.
    pub fn is_enabled_for(
        &self,
        module_id: &str,
        mesh_name: &str,
        subnets: &[String],
        node_name: &str,
        node_id: &str,
    ) -> Option<bool> {
        let mut best: Option<(u8, bool)> = None;
        for r in &self.rules {
            if r.module_id != module_id {
                continue;
            }
            let prio = match &r.scope {
                ModuleDeploymentScope::Node(t)
                    if t.eq_ignore_ascii_case(node_name) || t.eq_ignore_ascii_case(node_id) =>
                {
                    4
                }
                ModuleDeploymentScope::Subnet(s)
                    if subnets.iter().any(|sub| sub.eq_ignore_ascii_case(s)) =>
                {
                    3
                }
                ModuleDeploymentScope::Mesh(m) if m.eq_ignore_ascii_case(mesh_name) => 2,
                ModuleDeploymentScope::Group => 1,
                _ => continue,
            };
            if best.is_none_or(|(p, _)| prio >= p) {
                best = Some((prio, r.enabled));
            }
        }
        best.map(|(_, en)| en)
    }
}

/// Configuration réseau distribuée et versionnée, répliquée par le quorum Raft chiffré AEAD PQ
/// (`X25519 + ML-KEM-768 + XChaCha20-Poly1305`) et signée par l'autorité.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    #[serde(default = "default_one")]
    pub version: u64,
    /// Point(s) d'accroche officiels du réseau habilités à délivrer les liens/coordonnées.
    #[serde(default)]
    pub anchor_urls: Vec<String>,
    /// Rôle par défaut attribué aux nouveaux nœuds enrôlés.
    #[serde(default)]
    pub default_role: NodeRole,
    /// Exige un consentement explicite de l'`Endpoint` avant toute session SSH ou écran.
    #[serde(default = "default_true")]
    pub require_remote_consent: bool,
    /// Durée par défaut d'un consentement de prise de contrôle (secondes, défaut 1800 = 30 min).
    #[serde(default = "default_consent_ttl")]
    pub consent_ttl_secs: u64,
    /// Politique SSO Entra ID / Keycloak / OIDC pour l'élévation de rôle et le tableau de bord.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso: Option<SsoPolicy>,
    /// Politique de centralisation Egress & Topologie Multi-Sites (`v0.15.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<crate::egress::EgressPolicy>,
    /// Politique de micro-segmentation Ingress distribuée et quarantaine anti-ransomware.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress: Option<IngressPolicy>,
    /// Profils ACL métiers Santé (`v0.14.0`, segmentation *fail-closed*).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_acl: Option<crate::health_acl::HealthAclPolicy>,
    /// Politique de déploiement des modules sidecars par Groupe / Bâtiment / Sous-réseau / Machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modules_fleet: Option<ModulesFleetPolicy>,
    /// Politique déclarative de gestion applicative et de flotte (`App & Fleet Manager`, `v0.16.0`).
    #[serde(default)]
    pub app_fleet: crate::app_fleet::AppFleetPolicy,
    /// Identifiant du nœud `Admin` ayant effectué la dernière mise à jour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<NodeId>,
    /// Horodatage UNIX (secondes) de la dernière mise à jour.
    #[serde(default)]
    pub updated_at: u64,
}

fn default_one() -> u64 {
    1
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            version: 1,
            anchor_urls: Vec::new(),
            default_role: NodeRole::Admin,
            require_remote_consent: true,
            consent_ttl_secs: default_consent_ttl(),
            sso: None,
            egress: None,
            ingress: None,
            health_acl: None,
            modules_fleet: None,
            app_fleet: crate::app_fleet::AppFleetPolicy::default(),
            updated_by: None,
            updated_at: 0,
        }
    }
}

/// Politique réseau signée par l'autorité (contexte `NETWORK_POLICY`), sur les octets CBOR exacts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNetworkPolicy {
    pub body: ByteBuf,
    pub signature: Sig64,
}

impl SignedNetworkPolicy {
    pub fn decode_unverified(&self) -> Result<NetworkPolicy> {
        from_cbor(&self.body.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{from_cbor, to_cbor};

    #[test]
    fn node_role_deduction_et_application() {
        assert_eq!(node_role_from_roles(&[]), NodeRole::Admin, "défaut rétrocompatible");
        assert_eq!(node_role_from_roles(&["member".into()]), NodeRole::Admin);
        assert_eq!(node_role_from_roles(&["endpoint".into()]), NodeRole::Endpoint);
        assert_eq!(node_role_from_roles(&["endpoint".into(), "admin".into()]), NodeRole::Admin);
        assert_eq!(node_role_from_roles(&["authority".into()]), NodeRole::Admin);

        let mut roles = vec!["member".to_string(), "admin".to_string()];
        apply_node_role(&mut roles, NodeRole::Endpoint);
        assert_eq!(node_role_from_roles(&roles), NodeRole::Endpoint);
        assert!(!roles.contains(&"admin".to_string()));

        apply_node_role(&mut roles, NodeRole::Admin);
        assert_eq!(node_role_from_roles(&roles), NodeRole::Admin);
        assert!(!roles.contains(&"endpoint".to_string()));
    }

    #[test]
    fn network_policy_cbor_roundtrip() {
        let p = NetworkPolicy {
            version: 3,
            anchor_urls: vec!["https://vpn.acme.corp".into()],
            default_role: NodeRole::Endpoint,
            require_remote_consent: true,
            consent_ttl_secs: 1800,
            sso: Some(SsoPolicy {
                provider: SsoProvider::EntraId,
                issuer: "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0".into(),
                client_id: "rust-mesh-client".into(),
                admin_groups: vec!["grp-it-admins".into()],
                allow_role_elevation: true,
                allow_dashboard_unlock: true,
            }),
            egress: None,
            ingress: Some(IngressPolicy {
                default_action: IngressDefaultAction::Deny,
                isolate_endpoints: true,
                strict_lan_lock: true,
                rules: vec![IngressRule {
                    name: "HTTPS métier".into(),
                    src: vec!["role:endpoint".into()],
                    dst: vec!["tag:serveur".into()],
                    proto: IngressProto::Tcp,
                    ports: vec![443],
                    allow: true,
                }],
                quarantined: vec![QuarantineEntry {
                    node_id: NodeId([9; 16]),
                    reason: "suspicion ransomware".into(),
                    quarantined_by: Some(NodeId([7; 16])),
                    quarantined_at: 1_700_000_000,
                    allow_admin_forensic: true,
                }],
            }),
            health_acl: Some(crate::health_acl::HealthAclPolicy::for_preset(
                crate::health_acl::HealthProfile::Soignant,
            )),
            modules_fleet: Some(ModulesFleetPolicy {
                default_propagation: ModulePropagationMode::OrganicMeshFirst,
                rules: vec![ModuleRolloutRule {
                    module_id: "remote".into(),
                    scope: ModuleDeploymentScope::Mesh("batiment-a".into()),
                    enabled: true,
                    propagation: ModulePropagationMode::OrganicMeshFirst,
                    updated_by: Some(NodeId([7; 16])),
                    updated_at: 1_700_000_000,
                }],
            }),
            app_fleet: crate::app_fleet::AppFleetPolicy::default(),
            updated_by: Some(NodeId([7; 16])),
            updated_at: 1_700_000_000,
        };
        let bytes = to_cbor(&p).unwrap();
        let back: NetworkPolicy = from_cbor(&bytes).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn hierarchie_admin_scope_et_modules_fleet() {
        assert_eq!(admin_scope_from_roles(&["endpoint".into()]), AdminScope::None);
        assert_eq!(admin_scope_from_roles(&["admin".into()]), AdminScope::Mesh);
        assert_eq!(admin_scope_from_roles(&["group-admin".into()]), AdminScope::Group);

        let mut fp = ModulesFleetPolicy::default();
        fp.upsert_rule(ModuleRolloutRule {
            module_id: "remote".into(),
            scope: ModuleDeploymentScope::Group,
            enabled: true,
            propagation: ModulePropagationMode::OrganicMeshFirst,
            updated_by: None,
            updated_at: 1,
        });
        fp.upsert_rule(ModuleRolloutRule {
            module_id: "remote".into(),
            scope: ModuleDeploymentScope::Subnet("tag:sensible".into()),
            enabled: false,
            propagation: ModulePropagationMode::BuildingPeersOnly,
            updated_by: None,
            updated_at: 2,
        });
        // Un poste standard hérite de Group (true), un poste du sous-réseau tag:sensible est surchargé (false).
        assert_eq!(
            fp.is_enabled_for("remote", "bat-a", &["tag:bureaux".into()], "pc-1", "abcd"),
            Some(true)
        );
        assert_eq!(
            fp.is_enabled_for("remote", "bat-a", &["tag:sensible".into()], "pc-2", "ef01"),
            Some(false)
        );
    }

    #[test]
    fn ingress_policy_strict_lan_lock_retrocompatible_serde() {
        let legacy_json = r#"{"default_action":"deny","isolate_endpoints":true,"rules":[],"quarantined":[]}"#;
        let parsed: IngressPolicy = serde_json::from_str(legacy_json).unwrap();
        assert!(!parsed.strict_lan_lock);
        assert!(parsed.isolate_endpoints);
        assert_eq!(parsed.default_action, IngressDefaultAction::Deny);

        let strict_json = r#"{"strict_lan_lock":true}"#;
        let parsed_strict: IngressPolicy = serde_json::from_str(strict_json).unwrap();
        assert!(parsed_strict.strict_lan_lock);
        assert_eq!(parsed_strict.default_action, IngressDefaultAction::Allow);
    }
}
