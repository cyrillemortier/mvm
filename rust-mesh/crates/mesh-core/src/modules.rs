//! Modèle de données des modules sidecars signés Ed25519 et de leur enveloppe Post-Quantique.
//!
//! L'architecture **Core léger + Sidecars** isole les capacités avancées (`remote`, `fleet`,
//! `egress-gw`) dans des binaires optionnels, signés hors ligne par la clé de release Ed25519
//! (contexte [`crate::sig_context::MODULE_MANIFEST`]) et exécutés avec un socket IPC scopé
//! suivant le principe du moindre privilège (aucun accès aux clés privées WireGuard/Raft).

use std::fmt;
use std::str::FromStr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{ByteBuf, CoreError, Result, Sig64, from_cbor};

/// Identifiants officiels des sidecars rust-mesh.
pub const MODULE_REMOTE: &str = "remote";
pub const MODULE_FLEET: &str = "fleet";
pub const MODULE_EGRESS_GW: &str = "egress-gw";
pub const MODULE_ADMIN_GUI: &str = "admin-gui";

/// Scopes strictement interdits aux sidecars (principe du moindre privilège).
pub const FORBIDDEN_SIDECAR_SCOPES: &[&str] = &[
    "wg:private-key",
    "raft:private-key",
    "identity:seed",
    "authority:sign",
    "secrets:raw",
];

/// Version courante du format [`PqArtifactEnvelope`].
pub const PQ_ENVELOPE_VERSION: u8 = 1;

/// Domaine AAD liant l'enveloppe PQ aux métadonnées du manifeste.
pub const PQ_ARTIFACT_AAD_DOMAIN: &[u8] = b"rust-mesh/pq-artifact-aad/v1\0";

// ---------------------------------------------------------------------------
// ModuleId
// ---------------------------------------------------------------------------

/// Identifiant de module sidecar validé (`[a-z0-9-]`, 1..=32 caractères, sans tiret en bord).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ModuleId(String);

impl ModuleId {
    /// Valide et construit un [`ModuleId`].
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if !(1..=32).contains(&s.len()) {
            return Err(CoreError::Token(format!(
                "identifiant de module invalide (longueur 1..=32 attendue) : « {raw} »"
            )));
        }
        if s.starts_with('-') || s.ends_with('-') {
            return Err(CoreError::Token(format!(
                "identifiant de module invalide (tiret en début/fin interdit) : « {raw} »"
            )));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CoreError::Token(format!(
                "identifiant de module invalide (seuls [a-z0-9-] sont autorisés) : « {raw} »"
            )));
        }
        Ok(Self(s.to_string()))
    }

    pub fn remote() -> Self {
        Self(MODULE_REMOTE.to_string())
    }

    pub fn fleet() -> Self {
        Self(MODULE_FLEET.to_string())
    }

    pub fn egress_gw() -> Self {
        Self(MODULE_EGRESS_GW.to_string())
    }

    pub fn admin_gui() -> Self {
        Self(MODULE_ADMIN_GUI.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ModuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ModuleId {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for ModuleId {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ModuleId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::parse(&raw).map_err(D::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// ModuleScope (moindre privilège IPC)
// ---------------------------------------------------------------------------

/// Scope IPC accordé à un sidecar. Aucune variante ne donne accès aux clés privées
/// WireGuard, aux secrets Raft ou à la graine Ed25519 du nœud.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModuleScope {
    /// Lecture du statut du démon (`status:read`).
    StatusRead,
    /// Lecture de la topologie des pairs (`peers:read`).
    PeersRead,
    /// Gestion des sessions de prise en main à distance (`remote:session`).
    RemoteSession,
    /// Inventaire et télémétrie flotte (`fleet:inventory`).
    FleetInventory,
    /// Pilotage de la passerelle de sortie (`egress:control`).
    EgressControl,
    /// Administration des nœuds, rôles, invitations et révocations (`admin:nodes`, sans clés privées).
    AdminNodes,
    /// Administration des politiques Ingress, Quarantaine et Egress (`admin:policy`).
    AdminPolicy,
    /// Écriture d'événements dans le journal d'audit (`audit:write`).
    AuditWrite,
}

impl ModuleScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::StatusRead => "status:read",
            Self::PeersRead => "peers:read",
            Self::RemoteSession => "remote:session",
            Self::FleetInventory => "fleet:inventory",
            Self::EgressControl => "egress:control",
            Self::AdminNodes => "admin:nodes",
            Self::AdminPolicy => "admin:policy",
            Self::AuditWrite => "audit:write",
        }
    }
}

impl fmt::Display for ModuleScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Retourne `true` si un nom de scope demande un secret cœur strictement interdit aux sidecars.
pub fn is_forbidden_sidecar_scope(scope: &str) -> bool {
    let lower = scope.trim().to_ascii_lowercase();
    FORBIDDEN_SIDECAR_SCOPES.contains(&lower.as_str())
        || lower.contains("private-key")
        || lower.contains("private_key")
        || lower.contains("wg:key")
        || lower.contains("raft:key")
        || lower.contains("identity:seed")
        || lower.contains("authority:sign")
}

/// Parse un scope IPC textuel en refusant explicitement tout scope interdit aux sidecars.
pub fn parse_ipc_scope_str(raw: &str) -> Result<ModuleScope> {
    let norm = raw.trim().to_ascii_lowercase();
    if is_forbidden_sidecar_scope(&norm) {
        return Err(CoreError::Token(format!(
            "scope IPC strictement interdit à un sidecar : « {raw} »"
        )));
    }
    match norm.as_str() {
        "status:read" => Ok(ModuleScope::StatusRead),
        "peers:read" => Ok(ModuleScope::PeersRead),
        "remote:session" => Ok(ModuleScope::RemoteSession),
        "fleet:inventory" => Ok(ModuleScope::FleetInventory),
        "egress:control" => Ok(ModuleScope::EgressControl),
        "admin:nodes" => Ok(ModuleScope::AdminNodes),
        "admin:policy" => Ok(ModuleScope::AdminPolicy),
        "audit:write" => Ok(ModuleScope::AuditWrite),
        _ => Err(CoreError::Token(format!("scope IPC inconnu : « {raw} »"))),
    }
}

/// Scopes IPC par défaut (moindre privilège) attribués à un module officiel.
pub fn default_scopes_for(module: &ModuleId) -> Vec<ModuleScope> {
    match module.as_str() {
        MODULE_REMOTE => vec![
            ModuleScope::StatusRead,
            ModuleScope::PeersRead,
            ModuleScope::RemoteSession,
            ModuleScope::AuditWrite,
        ],
        MODULE_FLEET => vec![
            ModuleScope::StatusRead,
            ModuleScope::PeersRead,
            ModuleScope::FleetInventory,
            ModuleScope::AuditWrite,
        ],
        MODULE_EGRESS_GW => vec![
            ModuleScope::StatusRead,
            ModuleScope::PeersRead,
            ModuleScope::EgressControl,
            ModuleScope::AuditWrite,
        ],
        MODULE_ADMIN_GUI => vec![
            ModuleScope::StatusRead,
            ModuleScope::PeersRead,
            ModuleScope::AdminNodes,
            ModuleScope::AdminPolicy,
            ModuleScope::RemoteSession,
            ModuleScope::FleetInventory,
            ModuleScope::EgressControl,
            ModuleScope::AuditWrite,
        ],
        _ => vec![ModuleScope::StatusRead],
    }
}

/// Formate une liste de scopes pour la variable d'environnement `RUSTMESH_IPC_SCOPES`.
pub fn format_ipc_scopes(scopes: &[ModuleScope]) -> String {
    scopes
        .iter()
        .map(ModuleScope::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

// ---------------------------------------------------------------------------
// Sérialisation hex (JSON/TOML) vs bytes (CBOR) pour [u8; 32] et [u8; 12]
// ---------------------------------------------------------------------------

pub mod serde_sha256 {
    use super::*;

    pub fn serialize<S: Serializer>(val: &[u8; 32], s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&hex::encode(val))
        } else {
            s.serialize_bytes(val)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<[u8; 32], D::Error> {
        let bytes = if d.is_human_readable() {
            let s = String::deserialize(d)?;
            hex::decode(s.trim()).map_err(D::Error::custom)?
        } else {
            ByteBuf::deserialize(d)?.0
        };
        bytes.try_into().map_err(|v: Vec<u8>| {
            D::Error::custom(format!("sha256 : 32 octets attendus, {} reçus", v.len()))
        })
    }
}

pub mod serde_nonce12 {
    use super::*;

    pub fn serialize<S: Serializer>(val: &[u8; 12], s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&hex::encode(val))
        } else {
            s.serialize_bytes(val)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<[u8; 12], D::Error> {
        let bytes = if d.is_human_readable() {
            let s = String::deserialize(d)?;
            hex::decode(s.trim()).map_err(D::Error::custom)?
        } else {
            ByteBuf::deserialize(d)?.0
        };
        bytes.try_into().map_err(|v: Vec<u8>| {
            D::Error::custom(format!("nonce : 12 octets attendus, {} reçus", v.len()))
        })
    }
}

// ---------------------------------------------------------------------------
// Manifeste de module & Enveloppe Post-Quantique
// ---------------------------------------------------------------------------

/// Manifeste descriptif d'un binaire sidecar officiel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleManifest {
    pub id: ModuleId,
    pub version: String,
    /// Target triple Rust (ex. `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`).
    pub target: String,
    #[serde(with = "serde_sha256")]
    pub sha256: [u8; 32],
    pub size_bytes: u64,
    pub min_core_version: String,
    pub published_at: u64,
    pub download_path: String,
}

impl ModuleManifest {
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }

    /// Construit l'AAD canonique liant `(module_id, version, target, sha256)` pour le chiffrement AEAD.
    pub fn artifact_aad(&self) -> Vec<u8> {
        pq_artifact_aad(&self.id, &self.version, &self.target, &self.sha256)
    }
}

/// Construit l'AAD canonique préfixé par longueur liant les métadonnées d'un artefact sidecar.
pub fn pq_artifact_aad(
    module_id: &ModuleId,
    version: &str,
    target: &str,
    sha256: &[u8; 32],
) -> Vec<u8> {
    let id_b = module_id.as_str().as_bytes();
    let ver_b = version.as_bytes();
    let tgt_b = target.as_bytes();
    let mut aad = Vec::with_capacity(
        PQ_ARTIFACT_AAD_DOMAIN.len() + 4 + id_b.len() + 4 + ver_b.len() + 4 + tgt_b.len() + 32,
    );
    aad.extend_from_slice(PQ_ARTIFACT_AAD_DOMAIN);
    aad.extend_from_slice(&(id_b.len() as u32).to_be_bytes());
    aad.extend_from_slice(id_b);
    aad.extend_from_slice(&(ver_b.len() as u32).to_be_bytes());
    aad.extend_from_slice(ver_b);
    aad.extend_from_slice(&(tgt_b.len() as u32).to_be_bytes());
    aad.extend_from_slice(tgt_b);
    aad.extend_from_slice(sha256);
    aad
}

/// Manifeste signé Ed25519 sous le contexte [`crate::sig_context::MODULE_MANIFEST`].
/// Les octets CBOR exacts sont conservés dans `body` afin d'éviter tout ré-encodage à la vérification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedModuleManifest {
    pub body: ByteBuf,
    pub signature: Sig64,
}

impl SignedModuleManifest {
    /// Décode le corps SANS vérifier la signature.
    /// Utiliser `mesh_crypto::modules::verify_module_manifest` avant toute décision de confiance.
    pub fn decode_unverified(&self) -> Result<ModuleManifest> {
        from_cbor(&self.body.0)
    }
}

/// Enveloppe Post-Quantique (**ML-KEM-768 FIPS 203 + ChaCha20-Poly1305**) protégeant
/// le téléchargement d'un binaire sidecar depuis `mesh-tower`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqArtifactEnvelope {
    pub version: u8,
    pub module_id: ModuleId,
    pub module_version: String,
    pub target: String,
    #[serde(with = "serde_sha256")]
    pub sha256: [u8; 32],
    /// Ciphertext ML-KEM-768 (1088 octets).
    pub mlkem_ct: ByteBuf,
    /// Nonce aléatoire ChaCha20-Poly1305 (96 bits).
    #[serde(with = "serde_nonce12")]
    pub nonce: [u8; 12],
    /// Binaire chiffré + tag Poly1305 (16 octets).
    pub ciphertext: ByteBuf,
}

impl PqArtifactEnvelope {
    pub fn artifact_aad(&self) -> Vec<u8> {
        pq_artifact_aad(&self.module_id, &self.module_version, &self.target, &self.sha256)
    }
}

// ---------------------------------------------------------------------------
// État d'exécution & télémétrie de distribution des modules
// ---------------------------------------------------------------------------

/// Source ayant fourni le binaire vérifié d'un sidecar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModuleDownloadSource {
    LocalCache,
    MeshPeer,
    /// Pair passerelle d'un bâtiment / réseau voisin relié par fédération (propagation organique inter-meshes).
    FederatedPeer,
    TowerPq,
}

impl ModuleDownloadSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LocalCache => "local-cache",
            Self::MeshPeer => "mesh-peer",
            Self::FederatedPeer => "federated-peer",
            Self::TowerPq => "tower-pq",
        }
    }
}

impl fmt::Display for ModuleDownloadSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// État d'exécution d'un sidecar supervisé.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModuleRuntimeState {
    Stopped,
    Running,
    Failed,
}

impl ModuleRuntimeState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for ModuleRuntimeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Statut détaillé d'un sidecar sur le nœud.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleStatusEntry {
    pub id: ModuleId,
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub enabled: bool,
    pub state: ModuleRuntimeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ModuleDownloadSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_peer: Option<String>,
    #[serde(default)]
    pub scopes: Vec<ModuleScope>,
    #[serde(default)]
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub updated_at: u64,
}

/// Instantané global de l'état des modules sidecars (exposé en IPC, CLI et Console).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModulesStatusSnapshot {
    #[serde(default)]
    pub enabled_modules: Vec<String>,
    #[serde(default)]
    pub modules: Vec<ModuleStatusEntry>,
    #[serde(default)]
    pub tower_downloads: u64,
    #[serde(default)]
    pub mesh_peer_downloads: u64,
    #[serde(default)]
    pub local_cache_hits: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_id_validation() {
        assert_eq!(ModuleId::parse("remote").unwrap().as_str(), "remote");
        assert_eq!(ModuleId::parse("fleet").unwrap().as_str(), "fleet");
        assert_eq!(ModuleId::parse("egress-gw").unwrap().as_str(), "egress-gw");
        assert_eq!(ModuleId::parse("mod-123").unwrap().as_str(), "mod-123");

        assert!(ModuleId::parse("").is_err());
        assert!(ModuleId::parse("-remote").is_err());
        assert!(ModuleId::parse("remote-").is_err());
        assert!(ModuleId::parse("Remote").is_err());
        assert!(ModuleId::parse("remote_gw").is_err());
        assert!(ModuleId::parse("../etc").is_err());
        assert!(ModuleId::parse(&"a".repeat(33)).is_err());
    }

    #[test]
    fn scopes_moindre_privilege_interdisent_cles_privees() {
        for forbidden in FORBIDDEN_SIDECAR_SCOPES {
            assert!(is_forbidden_sidecar_scope(forbidden));
            assert!(parse_ipc_scope_str(forbidden).is_err());
        }
        assert!(is_forbidden_sidecar_scope("WG:PRIVATE-KEY"));
        assert!(is_forbidden_sidecar_scope("raft_private_key"));
        assert_eq!(parse_ipc_scope_str("status:read").unwrap(), ModuleScope::StatusRead);

        let remote_scopes = default_scopes_for(&ModuleId::remote());
        assert!(remote_scopes.contains(&ModuleScope::RemoteSession));
        assert!(!remote_scopes.contains(&ModuleScope::EgressControl));
        assert_eq!(
            format_ipc_scopes(&[ModuleScope::StatusRead, ModuleScope::PeersRead]),
            "status:read,peers:read"
        );
    }

    #[test]
    fn manifest_cbor_et_json_roundtrip() {
        let m = ModuleManifest {
            id: ModuleId::egress_gw(),
            version: "0.15.0".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            sha256: [0xab; 32],
            size_bytes: 123_456,
            min_core_version: "0.13.0".into(),
            published_at: 1_700_000_000,
            download_path: "/api/v1/modules/download/egress-gw/0.15.0/x86_64-unknown-linux-gnu".into(),
        };
        let cbor = crate::to_cbor(&m).unwrap();
        let m2: ModuleManifest = crate::from_cbor(&cbor).unwrap();
        assert_eq!(m, m2);

        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains(&hex::encode([0xab; 32])));
        let m3: ModuleManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(m, m3);
    }
}
