//! Verrouillage MDM (`mdm-policy.toml`) pour déploiements Entreprise / Microsoft Intune (`v0.13.0`).
//!
//! Quand ce fichier est présent (écrit par l'installeur NSIS `/S /NETWORK=... /ANCHOR=... /ROLE=endpoint`
//! dans `%ProgramData%\RustMesh\mdm-policy.toml` sous Windows avec ACL `SYSTEM` + `Administrators`,
//! ou `/etc/rust-mesh/mdm-policy.toml` sous Linux), le nœud est verrouillé sur le réseau et le point
//! d'accroche d'entreprise tout en conservant son autonomie locale ON/OFF (`mesh up` / `mesh down`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use mesh_core::NodeRole;
use serde::{Deserialize, Serialize};

/// Politique MDM locale (lecture seule pour l'utilisateur standard).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdmPolicy {
    /// Code ou UUID du réseau imposé par l'entreprise (ex. `RM-ACME-0001` ou UUID du mesh).
    pub locked_network: String,
    /// URL HTTPS du point d'accroche officiel imposé (ex. `https://vpn.acme.corp`).
    pub locked_anchor: String,
    /// Rôle forcé pour ce poste (défaut : `endpoint`).
    #[serde(default = "default_endpoint_role")]
    pub forced_role: NodeRole,
    /// Mode sans écran (défaut : `false`, consentement explicite requis pour toute prise de contrôle).
    #[serde(default)]
    pub unattended: bool,
    /// Verrouille le Kill-Switch localement : empêche l'utilisateur de le couper ou de repasser en sortie directe (`v0.15.0`).
    #[serde(default)]
    pub kill_switch_locked: bool,
    /// Impose le mode de sortie centralisée `ForcedExit` sur ce poste (`v0.15.0`).
    #[serde(default)]
    pub forced_egress: bool,
}

fn default_endpoint_role() -> NodeRole {
    NodeRole::Endpoint
}

/// Chemin système par défaut du fichier `mdm-policy.toml` (surchargeable par `MESH_MDM_POLICY` ou `MESH_MDM_POLICY_FILE`).
pub fn default_mdm_policy_path() -> PathBuf {
    for var in ["MESH_MDM_POLICY", "MESH_MDM_POLICY_FILE"] {
        if let Ok(p) = std::env::var(var) {
            let p = p.trim();
            if !p.is_empty() {
                return PathBuf::from(p);
            }
        }
    }
    if cfg!(windows) {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
            .join("RustMesh")
            .join("mdm-policy.toml")
    } else {
        PathBuf::from("/etc/rust-mesh/mdm-policy.toml")
    }
}

/// Charge la politique MDM depuis le chemin système par défaut (`Ok(None)` si absent).
pub fn load_mdm_policy() -> Result<Option<MdmPolicy>> {
    load_mdm_policy_from(&default_mdm_policy_path())
}

/// Charge et valide une politique MDM depuis `path` (`Ok(None)` si le fichier n'existe pas).
pub fn load_mdm_policy_from(path: &Path) -> Result<Option<MdmPolicy>> {
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("lecture de la politique MDM {}", path.display()))?;
    let pol: MdmPolicy = toml::from_str(&text)
        .with_context(|| format!("format TOML invalide dans {}", path.display()))?;
    if pol.locked_network.trim().is_empty() {
        bail!("mdm-policy.toml : locked_network ne peut pas être vide");
    }
    if !pol.locked_anchor.trim().starts_with("https://") {
        bail!("mdm-policy.toml : locked_anchor doit commencer par https://");
    }
    Ok(Some(pol))
}

fn norm_net_id(s: &str) -> String {
    s.trim().to_ascii_lowercase().replace('-', "")
}

fn norm_url(s: &str) -> String {
    s.trim().trim_end_matches('/').to_ascii_lowercase()
}

impl MdmPolicy {
    /// Vérifie qu'une tentative d'enrôlement / connexion respecte le verrouillage MDM.
    ///
    /// - `target_network` : UUID, nom ou code du réseau cible.
    /// - `target_anchor` : URL du point d'accroche utilisé (si connu).
    pub fn validate_join(&self, target_network: &str, target_anchor: Option<&str>) -> Result<()> {
        if norm_net_id(target_network) != norm_net_id(&self.locked_network) {
            bail!(
                "poste verrouillé par politique MDM sur le réseau « {} » (impossible de rejoindre « {} »)",
                self.locked_network,
                target_network
            );
        }
        if let Some(anchor) = target_anchor {
            let expected = norm_url(&self.locked_anchor);
            let actual = norm_url(anchor);
            if !actual.starts_with(&expected) {
                bail!(
                    "poste verrouillé par politique MDM sur le point d'accroche « {} » (lien « {} » refusé)",
                    self.locked_anchor,
                    anchor
                );
            }
        }
        Ok(())
    }

    /// Vérifie que les paramètres d'un mesh (`UUID` ou `name`) correspondent au réseau verrouillé par MDM.
    pub fn validate_mesh_params(&self, mesh: &mesh_core::MeshParams) -> Result<()> {
        let uuid = mesh.mesh_id.uuid();
        if self.validate_join(&uuid, None).is_ok() {
            return Ok(());
        }
        self.validate_join(&mesh.name, None)
    }

    /// Vérifie en *fail-closed* un jeton ou une URL d'enrôlement (`https://…`, `rminv1.…`, `rmadmit1.…`) contre la politique MDM.
    pub fn validate_join_invite(&self, invite: &str) -> Result<()> {
        let trimmed = invite.trim();
        if super::is_join_url(trimmed) {
            return self.validate_join(&self.locked_network, Some(trimmed));
        }
        if let Ok(inv) =
            mesh_core::decode_token::<mesh_core::Invite>(mesh_core::INVITE_PREFIX, trimmed)
            && let Ok(body) = inv.decode_unverified()
        {
            return self.validate_mesh_params(&body.mesh);
        }
        if let Ok(bundle) =
            mesh_core::decode_token::<mesh_core::AdmissionBundle>("rmadmit1.", trimmed)
        {
            return self.validate_mesh_params(&bundle.mesh);
        }
        // Tout autre format (http:// non chiffré, jeton inconnu ou altéré) est rejeté en fail-closed sous verrouillage MDM.
        self.validate_join(trimmed, Some(trimmed))
    }

    /// Vrai si la politique MDM verrouille le Kill-Switch ou impose une sortie centralisée.
    pub fn is_kill_switch_locked(&self) -> bool {
        self.kill_switch_locked || self.forced_egress
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chargement_et_verrouillage_mdm_policy() {
        let dir = std::env::temp_dir().join(format!(
            "rm-mdm-test-{}",
            mesh_core::NodeId::random().unwrap().short()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mdm-policy.toml");
        assert!(load_mdm_policy_from(&path).unwrap().is_none());

        std::fs::write(
            &path,
            r#"
locked_network = "abababab-abab-abab-abab-abababababab"
locked_anchor = "https://vpn.acme.corp"
forced_role = "endpoint"
unattended = false
"#,
        )
        .unwrap();

        let pol = load_mdm_policy_from(&path)
            .unwrap()
            .expect("politique chargée");
        assert_eq!(pol.forced_role, NodeRole::Endpoint);
        assert!(!pol.unattended);

        // Réseau et ancre conformes (insensible aux tirets et slash final)
        assert!(
            pol.validate_join(
                "abababababababababababababababab",
                Some("https://vpn.acme.corp/j/1234")
            )
            .is_ok()
        );
        // Autre réseau → refusé
        assert!(
            pol.validate_join(
                "cccccccc-cccc-cccc-cccc-cccccccccccc",
                Some("https://vpn.acme.corp/j/1234")
            )
            .is_err()
        );
        // Autre ancre → refusé
        assert!(
            pol.validate_join(
                "abababab-abab-abab-abab-abababababab",
                Some("https://evil.example/j/1234")
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
