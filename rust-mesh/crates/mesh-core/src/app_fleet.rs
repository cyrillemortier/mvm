//! Modèle déclaratif de gestion applicative et de flotte (**App & Fleet Manager**),
//! réplicable via Raft PQ et exécuté localement après vérification Ed25519 + SHA-256.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{MeshId, NodeId, normalize_tag};

/// Préfixe de séparation de domaine pour la signature Ed25519 d'un paquet applicatif.
pub const APP_PKG_SIGNING_DOMAIN: &[u8] = b"RUST-MESH-APP-PKG-V1\0";

/// Préfixe de séparation de domaine pour la signature Ed25519 d'un script d'administration.
pub const ADMIN_SCRIPT_SIGNING_DOMAIN: &[u8] = b"RUST-MESH-ADMIN-SCRIPT-V1\0";

/// Nom du fichier d'état local persisté dans `state_dir`.
pub const FLEET_STATE_FILENAME: &str = "fleet-state.json";

/// Gestionnaire de paquets cible pour le déploiement déclaratif multi-OS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageManagerKind {
    Msi,
    ExeSilent,
    Deb,
    Pkg,
    Winget,
    #[default]
    Apt,
    Brew,
}

impl PackageManagerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Msi => "msi",
            Self::ExeSilent => "exe-silent",
            Self::Deb => "deb",
            Self::Pkg => "pkg",
            Self::Winget => "winget",
            Self::Apt => "apt",
            Self::Brew => "brew",
        }
    }
}

impl fmt::Display for PackageManagerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Portée de ciblage flotte (Groupe, Bâtiment/Mesh, Machine ou Étiquette réseau).
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetTargetScope {
    /// Tous les nœuds administrés (portée « Groupe »).
    #[default]
    Group,
    /// Tous les nœuds appartenant à un bâtiment / réseau donné.
    Building(MeshId),
    /// Une machine précise identifiée par son `NodeId`.
    Machine(NodeId),
    /// Tous les nœuds portant une étiquette / tag de sous-réseau donné.
    Tag(String),
}

impl FleetTargetScope {
    /// Indique si ce ciblage s'applique au nœud `(mesh_id, node_id, subnet_tags)`.
    pub fn matches_node(
        &self,
        mesh_id: &MeshId,
        node_id: &NodeId,
        subnet_tags: &[String],
    ) -> bool {
        match self {
            Self::Group => true,
            Self::Building(target_mesh) => target_mesh == mesh_id,
            Self::Machine(target_node) => target_node == node_id,
            Self::Tag(target_tag) => {
                let norm_target = normalize_tag(target_tag);
                let trimmed = target_tag.trim();
                subnet_tags.iter().any(|candidate| {
                    candidate.eq_ignore_ascii_case(trimmed)
                        || (norm_target.is_some() && normalize_tag(candidate) == norm_target)
                })
            }
        }
    }

    fn encode_canonical(&self, out: &mut Vec<u8>) {
        match self {
            Self::Group => out.push(0),
            Self::Building(mesh_id) => {
                out.push(1);
                out.extend_from_slice(&mesh_id.0);
            }
            Self::Machine(node_id) => {
                out.push(2);
                out.extend_from_slice(&node_id.0);
            }
            Self::Tag(tag) => {
                out.push(3);
                push_lp_str(out, tag);
            }
        }
    }
}

fn push_lp_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_lp_str(out: &mut Vec<u8>, s: &str) {
    push_lp_bytes(out, s.as_bytes());
}

fn push_opt_str(out: &mut Vec<u8>, opt: &Option<String>) {
    match opt {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            push_lp_str(out, s);
        }
    }
}

/// Spécification déclarative d'un paquet applicatif signé Ed25519.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SignedPackageSpec {
    pub package_id: String,
    pub name: String,
    pub version: String,
    pub manager: PackageManagerKind,
    /// Identifiant winget/apt/brew ou URL / chemin / hash P2P de l'artefact.
    pub source_locator: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_hex: Option<String>,
    #[serde(default)]
    pub silent_args: Vec<String>,
    pub target: FleetTargetScope,
    pub ensure_present: bool,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

impl SignedPackageSpec {
    /// Octets canoniques préfixés par domaine (`b"RUST-MESH-APP-PKG-V1\0"`) signés par l'administrateur.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(APP_PKG_SIGNING_DOMAIN);
        push_lp_str(&mut out, &self.package_id);
        push_lp_str(&mut out, &self.name);
        push_lp_str(&mut out, &self.version);
        push_lp_str(&mut out, self.manager.as_str());
        push_lp_str(&mut out, &self.source_locator);
        push_opt_str(&mut out, &self.sha256_hex);
        out.extend_from_slice(&(self.silent_args.len() as u32).to_be_bytes());
        for arg in &self.silent_args {
            push_lp_str(&mut out, arg);
        }
        self.target.encode_canonical(&mut out);
        out.push(u8::from(self.ensure_present));
        push_lp_str(&mut out, &self.signer_pubkey_hex);
        out
    }
}

/// Script d'administration ponctuel ou de remédiation signé Ed25519 (idempotent via `script_id`).
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SignedAdminScript {
    pub script_id: String,
    pub name: String,
    /// Filtre OS optionnel (`"linux"`, `"windows"`, `"macos"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_filter: Option<String>,
    /// Interpréteur attendu (`"sh"` ou `"powershell"`).
    pub interpreter: String,
    pub body: String,
    pub timeout_secs: u32,
    pub target: FleetTargetScope,
    pub created_at_unix: u64,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

impl SignedAdminScript {
    /// Octets canoniques préfixés par domaine (`b"RUST-MESH-ADMIN-SCRIPT-V1\0"`) signés par l'administrateur.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.body.len());
        out.extend_from_slice(ADMIN_SCRIPT_SIGNING_DOMAIN);
        push_lp_str(&mut out, &self.script_id);
        push_lp_str(&mut out, &self.name);
        push_opt_str(&mut out, &self.os_filter);
        push_lp_str(&mut out, &self.interpreter);
        push_lp_str(&mut out, &self.body);
        out.extend_from_slice(&self.timeout_secs.to_be_bytes());
        self.target.encode_canonical(&mut out);
        out.extend_from_slice(&self.created_at_unix.to_be_bytes());
        push_lp_str(&mut out, &self.signer_pubkey_hex);
        out
    }

    /// Retourne `true` si le script s'applique au système d'exploitation `os` (`"linux"|"windows"|"macos"`).
    pub fn matches_os(&self, os: &str) -> bool {
        let Some(filter) = self.os_filter.as_deref() else {
            return true;
        };
        let norm = filter.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return true;
        }
        os.eq_ignore_ascii_case(&norm)
            || os
                .to_ascii_lowercase()
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|part| part == norm)
    }
}

/// Paquet installé consigné dans l'état local et dans les rapports d'inventaire.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InstalledAppEntry {
    pub package_id: String,
    pub name: String,
    pub version: String,
    pub manager: PackageManagerKind,
    pub installed_at_unix: u64,
}

/// Rapport d'inventaire matériel, système et applicatif remonté par un nœud.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInventoryReport {
    pub node_id: NodeId,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub kernel: String,
    pub cpu_cores: u32,
    pub total_ram_mb: u64,
    pub disk_free_gb: u64,
    pub agent_version: String,
    #[serde(default)]
    pub installed_packages: Vec<InstalledAppEntry>,
    #[serde(default)]
    pub applied_script_ids: Vec<String>,
    pub collected_at_unix: u64,
}

impl Default for NodeInventoryReport {
    fn default() -> Self {
        Self {
            node_id: NodeId([0u8; 16]),
            hostname: String::new(),
            os: String::new(),
            arch: String::new(),
            kernel: String::new(),
            cpu_cores: 0,
            total_ram_mb: 0,
            disk_free_gb: 0,
            agent_version: String::new(),
            installed_packages: Vec::new(),
            applied_script_ids: Vec::new(),
            collected_at_unix: 0,
        }
    }
}

/// État local persisté dans `fleet-state.json` pour garantir l'idempotence.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LocalFleetState {
    #[serde(default)]
    pub installed_packages: Vec<InstalledAppEntry>,
    #[serde(default)]
    pub applied_script_ids: Vec<String>,
    #[serde(default)]
    pub last_policy_revision: u64,
    #[serde(default)]
    pub updated_at_unix: u64,
}

/// Politique flotte complète répliquée via Raft PQ entre autorités et distribuée aux nœuds.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AppFleetPolicy {
    pub revision: u64,
    #[serde(default)]
    pub packages: Vec<SignedPackageSpec>,
    #[serde(default)]
    pub scripts: Vec<SignedAdminScript>,
}

impl AppFleetPolicy {
    /// Paquets ciblant le nœud `(mesh_id, node_id, subnet_tags)`.
    pub fn packages_for_node(
        &self,
        mesh_id: &MeshId,
        node_id: &NodeId,
        subnet_tags: &[String],
    ) -> Vec<&SignedPackageSpec> {
        self.packages
            .iter()
            .filter(|p| p.target.matches_node(mesh_id, node_id, subnet_tags))
            .collect()
    }

    /// Scripts ciblant le nœud `(mesh_id, node_id, subnet_tags)` sans filtrage OS.
    pub fn scripts_for_node(
        &self,
        mesh_id: &MeshId,
        node_id: &NodeId,
        subnet_tags: &[String],
    ) -> Vec<&SignedAdminScript> {
        self.scripts
            .iter()
            .filter(|s| s.target.matches_node(mesh_id, node_id, subnet_tags))
            .collect()
    }

    /// Scripts ciblant le nœud `(mesh_id, node_id, subnet_tags)` et compatibles avec `os`.
    pub fn scripts_for_node_os(
        &self,
        mesh_id: &MeshId,
        node_id: &NodeId,
        subnet_tags: &[String],
        os: &str,
    ) -> Vec<&SignedAdminScript> {
        self.scripts
            .iter()
            .filter(|s| s.target.matches_node(mesh_id, node_id, subnet_tags) && s.matches_os(os))
            .collect()
    }

    /// Ajoute ou met à jour une spécification de paquet (identifiée par `package_id`) et incrémente `revision`.
    pub fn upsert_package(&mut self, spec: SignedPackageSpec) {
        if let Some(existing) = self
            .packages
            .iter_mut()
            .find(|p| p.package_id == spec.package_id)
        {
            *existing = spec;
        } else {
            self.packages.push(spec);
        }
        self.revision = self.revision.saturating_add(1);
    }

    /// Supprime un paquet par `package_id` et incrémente `revision` si trouvé.
    pub fn remove_package(&mut self, package_id: &str) -> bool {
        let before = self.packages.len();
        self.packages.retain(|p| p.package_id != package_id);
        let removed = self.packages.len() != before;
        if removed {
            self.revision = self.revision.saturating_add(1);
        }
        removed
    }

    /// Ajoute (ou remplace par `script_id`) un script d'administration et incrémente `revision`.
    pub fn add_script(&mut self, script: SignedAdminScript) {
        if let Some(existing) = self
            .scripts
            .iter_mut()
            .find(|s| s.script_id == script.script_id)
        {
            *existing = script;
        } else {
            self.scripts.push(script);
        }
        self.revision = self.revision.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_et_policy_ciblage_groupe_batiment_machine() {
        let mesh_a = MeshId([1; 16]);
        let mesh_b = MeshId([2; 16]);
        let node_1 = NodeId([10; 16]);
        let node_2 = NodeId([20; 16]);
        let tags = vec!["tag:poste-soins".to_string()];

        let mut policy = AppFleetPolicy::default();
        policy.upsert_package(SignedPackageSpec {
            package_id: "pkg-global".into(),
            target: FleetTargetScope::Group,
            ..Default::default()
        });
        policy.upsert_package(SignedPackageSpec {
            package_id: "pkg-bat-a".into(),
            target: FleetTargetScope::Building(mesh_a),
            ..Default::default()
        });
        policy.upsert_package(SignedPackageSpec {
            package_id: "pkg-node-2".into(),
            target: FleetTargetScope::Machine(node_2),
            ..Default::default()
        });
        policy.upsert_package(SignedPackageSpec {
            package_id: "pkg-tag".into(),
            target: FleetTargetScope::Tag("poste-soins".into()),
            ..Default::default()
        });
        assert_eq!(policy.revision, 4);

        let n1_pkgs: Vec<&str> = policy
            .packages_for_node(&mesh_a, &node_1, &tags)
            .into_iter()
            .map(|p| p.package_id.as_str())
            .collect();
        assert_eq!(n1_pkgs, vec!["pkg-global", "pkg-bat-a", "pkg-tag"]);

        let n2_b_pkgs: Vec<&str> = policy
            .packages_for_node(&mesh_b, &node_2, &[])
            .into_iter()
            .map(|p| p.package_id.as_str())
            .collect();
        assert_eq!(n2_b_pkgs, vec!["pkg-global", "pkg-node-2"]);

        assert!(policy.remove_package("pkg-bat-a"));
        assert!(!policy.remove_package("inconnu"));
        assert_eq!(policy.revision, 5);
    }

    #[test]
    fn cbor_roundtrip_et_domaines_canoniques() {
        let pkg = SignedPackageSpec {
            package_id: "libreoffice".into(),
            name: "LibreOffice".into(),
            version: "24.8.0".into(),
            manager: PackageManagerKind::Winget,
            source_locator: "TheDocumentFoundation.LibreOffice".into(),
            sha256_hex: None,
            silent_args: vec!["--accept-package-agreements".into()],
            target: FleetTargetScope::Group,
            ensure_present: true,
            signer_pubkey_hex: "aa".repeat(32),
            signature_hex: "bb".repeat(64),
        };
        assert!(pkg.canonical_signing_bytes().starts_with(APP_PKG_SIGNING_DOMAIN));

        let script = SignedAdminScript {
            script_id: "fix-dns-01".into(),
            name: "Flush DNS".into(),
            os_filter: Some("linux".into()),
            interpreter: "sh".into(),
            body: "resolvectl flush-caches".into(),
            timeout_secs: 30,
            target: FleetTargetScope::Machine(NodeId([7; 16])),
            created_at_unix: 1_760_000_000,
            signer_pubkey_hex: "aa".repeat(32),
            signature_hex: "cc".repeat(64),
        };
        assert!(
            script
                .canonical_signing_bytes()
                .starts_with(ADMIN_SCRIPT_SIGNING_DOMAIN)
        );
        assert!(script.matches_os("linux"));
        assert!(!script.matches_os("windows"));

        let mut policy = AppFleetPolicy::default();
        policy.upsert_package(pkg);
        policy.add_script(script);

        let cbor = crate::to_cbor(&policy).unwrap();
        let decoded: AppFleetPolicy = crate::from_cbor(&cbor).unwrap();
        assert_eq!(policy, decoded);
    }
}
