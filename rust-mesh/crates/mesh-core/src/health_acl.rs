//! Profils ACL métiers Santé (`v0.14.0`) : segmentation inter-groupes,
//! restrictions d'accès distant et politique par défaut *fail-closed*.
//!
//! Quatre profils prêts à l'emploi sont fournis :
//! - [`HealthProfile::Soignant`] : postes cliniques (accès DPI/SIH et consultation imagerie,
//!   isolés du secrétariat et des autres postes, sortie Internet filtrée uniquement).
//! - [`HealthProfile::Secretariat`] : postes d'accueil/facturation (accès serveurs métier,
//!   strictement isolés de l'imagerie/IoT médical et des postes soignants).
//! - [`HealthProfile::ImagerieIotMedical`] : automates, échographes, capteurs biomédicaux
//!   (cloisonnement strict, aucune sortie Internet directe ou indirecte, envoi vers PACS/Serveurs uniquement).
//! - [`HealthProfile::Serveurs`] : PACS, DPI/SIH, annuaires et sauvegardes (inter-serveurs et
//!   collecte imagerie autorisés, pas d'initiation vers les postes utilisateurs).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::policy::{IngressProto, NodeRole};

/// Profil ACL métier Santé prêt à l'emploi.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HealthProfile {
    Soignant,
    Secretariat,
    ImagerieIotMedical,
    Serveurs,
}

impl HealthProfile {
    /// Tous les profils métiers Santé disponibles.
    pub const ALL: [HealthProfile; 4] = [
        Self::Soignant,
        Self::Secretariat,
        Self::ImagerieIotMedical,
        Self::Serveurs,
    ];

    /// Nom canonique court (CLI / API).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Soignant => "soignant",
            Self::Secretariat => "secretariat",
            Self::ImagerieIotMedical => "imagerie",
            Self::Serveurs => "serveurs",
        }
    }

    /// Étiquette `tag:<nom>` associée aux certificats membres de ce groupe.
    pub fn tag(self) -> &'static str {
        match self {
            Self::Soignant => "tag:soignant",
            Self::Secretariat => "tag:secretariat",
            Self::ImagerieIotMedical => "tag:imagerie",
            Self::Serveurs => "tag:serveurs",
        }
    }

    /// Libellé lisible en français.
    pub fn label(self) -> &'static str {
        match self {
            Self::Soignant => "Soignant (postes cliniques)",
            Self::Secretariat => "Secrétariat (accueil & facturation)",
            Self::ImagerieIotMedical => "Imagerie / IoT médical (équipements biomédicaux)",
            Self::Serveurs => "Serveurs (DPI/SIH, PACS, annuaire)",
        }
    }

    /// Extrait les profils métiers Santé reconnus depuis une liste de rôles/tags (`tag:soignant`, etc.).
    pub fn from_tags(tags: &[String]) -> Vec<Self> {
        let mut profiles = Vec::new();
        for raw in tags {
            let trimmed = raw.trim();
            let candidate = if trimmed.len() >= 4
                && trimmed.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tag:"))
            {
                &trimmed[4..]
            } else {
                trimmed
            };
            if let Ok(prof) = candidate.parse::<Self>()
                && !profiles.contains(&prof)
            {
                profiles.push(prof);
            }
        }
        profiles
    }
}

impl fmt::Display for HealthProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HealthProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "soignant" | "soignants" | "clinique" => Ok(Self::Soignant),
            "secretariat" | "secrétariat" | "accueil" => Ok(Self::Secretariat),
            "imagerie" | "imagerie-iot" | "imagerie-iot-medical" | "imagerie_iot_medical" | "iot" | "iot-medical" => {
                Ok(Self::ImagerieIotMedical)
            }
            "serveurs" | "serveur" | "servers" | "server" => Ok(Self::Serveurs),
            other => Err(format!(
                "profil ACL santé inconnu « {other} » (attendu : soignant, secretariat, imagerie ou serveurs)"
            )),
        }
    }
}

/// Décision d'une règle ACL (`allow` ou `deny`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AclAction {
    Allow,
    #[default]
    Deny,
}

/// Résultat détaillé de l'évaluation d'une règle ACL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclDecision {
    pub allowed: bool,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
}

impl AclDecision {
    fn allow(reason: impl Into<String>, rule: Option<String>) -> Self {
        Self { allowed: true, reason: reason.into(), matched_rule: rule }
    }

    fn deny(reason: impl Into<String>, rule: Option<String>) -> Self {
        Self { allowed: false, reason: reason.into(), matched_rule: rule }
    }
}

/// Règle de flux inter-groupes entre deux profils métiers Santé.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthFlowRule {
    pub from: HealthProfile,
    pub to: HealthProfile,
    /// Ports TCP/UDP autorisés (`vide` = tous les ports autorisés si `action == Allow`).
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    pub action: AclAction,
    #[serde(default)]
    pub description: String,
}

/// Paramètres de sécurité propres à un profil métier Santé.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthProfileRules {
    pub profile: HealthProfile,
    /// Autorise la sortie Internet directe (sans passer par l'`EgressGateway`).
    pub allow_direct_internet: bool,
    /// Autorise la sortie Internet filtrée via l'`EgressGateway`.
    pub allow_egress_internet: bool,
    /// Autorise la prise de contrôle à distance par un `Admin`.
    pub allow_remote_control: bool,
    /// Exige un consentement explicite de l'`Endpoint` avant toute prise de contrôle.
    pub require_remote_consent: bool,
    /// Durée maximale (secondes) d'une session de prise de contrôle.
    pub max_remote_ttl_secs: u64,
    /// Autorise le transfert de fichiers lors d'une session de prise en main consentie.
    pub allow_file_transfer: bool,
    #[serde(default)]
    pub description: String,
}

/// Politique ACL Santé complète, *fail-closed* par défaut (`default_action = Deny`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthAclPolicy {
    /// Profil métier principal activé / ciblé par la commande `mesh policy preset`.
    pub active_preset: HealthProfile,
    /// Action par défaut lorsqu'aucune règle ne correspond (toujours `Deny` en mode *fail-closed*).
    #[serde(default)]
    pub default_action: AclAction,
    /// Paramètres par profil métier.
    #[serde(default)]
    pub profiles: Vec<HealthProfileRules>,
    /// Matrice de règles de flux inter-groupes.
    #[serde(default)]
    pub flow_rules: Vec<HealthFlowRule>,
}

impl HealthAclPolicy {
    /// Construit la politique ACL Santé complète (matrice de segmentation *fail-closed*)
    /// avec `preset` marqué comme profil actif.
    pub fn for_preset(preset: HealthProfile) -> Self {
        let profiles = vec![
            HealthProfileRules {
                profile: HealthProfile::Soignant,
                allow_direct_internet: false,
                allow_egress_internet: true,
                allow_remote_control: true,
                require_remote_consent: true,
                max_remote_ttl_secs: 1800,
                allow_file_transfer: true,
                description: "Postes soignants : accès DPI/SIH et consultation imagerie, sortie Internet filtrée via EgressGateway, consentement obligatoire.".into(),
            },
            HealthProfileRules {
                profile: HealthProfile::Secretariat,
                allow_direct_internet: false,
                allow_egress_internet: true,
                allow_remote_control: true,
                require_remote_consent: true,
                max_remote_ttl_secs: 1800,
                allow_file_transfer: true,
                description: "Postes secrétariat : accès serveurs d'accueil/facturation uniquement, isolation stricte de l'imagerie et des postes soignants.".into(),
            },
            HealthProfileRules {
                profile: HealthProfile::ImagerieIotMedical,
                allow_direct_internet: false,
                allow_egress_internet: false,
                allow_remote_control: true,
                require_remote_consent: true,
                max_remote_ttl_secs: 900,
                allow_file_transfer: false,
                description: "Imagerie et IoT médical : aucune sortie Internet, isolé du secrétariat et des autres équipements, flux restreints vers PACS/Serveurs.".into(),
            },
            HealthProfileRules {
                profile: HealthProfile::Serveurs,
                allow_direct_internet: false,
                allow_egress_internet: true,
                allow_remote_control: true,
                require_remote_consent: false,
                max_remote_ttl_secs: 3600,
                allow_file_transfer: true,
                description: "Serveurs santé (DPI, PACS, annuaire) : administration tracée par Admin, pas d'initiation vers les postes utilisateurs.".into(),
            },
        ];

        let flow_rules = vec![
            // Soignant -> Serveurs (HTTPS DPI/SIH, DICOM, HL7/FHIR, DNS)
            HealthFlowRule {
                from: HealthProfile::Soignant,
                to: HealthProfile::Serveurs,
                allowed_ports: vec![53, 104, 443, 2575, 8443, 11112],
                action: AclAction::Allow,
                description: "Soignants vers serveurs DPI/SIH/PACS (DNS, DICOM, HTTPS, HL7)".into(),
            },
            // Soignant -> Imagerie (consultation DICOM / portail web local uniquement)
            HealthFlowRule {
                from: HealthProfile::Soignant,
                to: HealthProfile::ImagerieIotMedical,
                allowed_ports: vec![104, 443, 11112],
                action: AclAction::Allow,
                description: "Soignants vers imagerie médicale (consultation DICOM/HTTPS)".into(),
            },
            // Secrétariat -> Serveurs (agenda, facturation, DNS)
            HealthFlowRule {
                from: HealthProfile::Secretariat,
                to: HealthProfile::Serveurs,
                allowed_ports: vec![53, 443, 8443],
                action: AclAction::Allow,
                description: "Secrétariat vers serveurs d'accueil/facturation (DNS, HTTPS)".into(),
            },
            // Secrétariat -> Imagerie : refus explicite (double barrière avec fail-closed)
            HealthFlowRule {
                from: HealthProfile::Secretariat,
                to: HealthProfile::ImagerieIotMedical,
                allowed_ports: vec![],
                action: AclAction::Deny,
                description: "Isolation stricte : le secrétariat ne peut jamais joindre l'imagerie/IoT médical".into(),
            },
            // Imagerie -> Serveurs (envoi DICOM/HL7 vers PACS/SIH)
            HealthFlowRule {
                from: HealthProfile::ImagerieIotMedical,
                to: HealthProfile::Serveurs,
                allowed_ports: vec![104, 443, 2575, 11112],
                action: AclAction::Allow,
                description: "Imagerie/IoT vers serveurs PACS/SIH (DICOM, HL7, HTTPS)".into(),
            },
            // Imagerie -> Secrétariat : refus explicite
            HealthFlowRule {
                from: HealthProfile::ImagerieIotMedical,
                to: HealthProfile::Secretariat,
                allowed_ports: vec![],
                action: AclAction::Deny,
                description: "Isolation stricte : l'imagerie/IoT ne peut jamais joindre le secrétariat".into(),
            },
            // Serveurs -> Serveurs (réplication, bases, sauvegardes)
            HealthFlowRule {
                from: HealthProfile::Serveurs,
                to: HealthProfile::Serveurs,
                allowed_ports: vec![],
                action: AclAction::Allow,
                description: "Échanges inter-serveurs autorisés".into(),
            },
            // Serveurs -> Imagerie (supervision / collecte PACS)
            HealthFlowRule {
                from: HealthProfile::Serveurs,
                to: HealthProfile::ImagerieIotMedical,
                allowed_ports: vec![104, 443, 11112],
                action: AclAction::Allow,
                description: "Serveurs PACS/supervision vers équipements d'imagerie".into(),
            },
        ];

        Self {
            active_preset: preset,
            default_action: AclAction::Deny,
            profiles,
            flow_rules,
        }
    }

    /// Retourne les paramètres propres à un profil métier.
    pub fn profile_rules(&self, profile: HealthProfile) -> Option<&HealthProfileRules> {
        self.profiles.iter().find(|p| p.profile == profile)
    }

    /// Évalue si un flux réseau `src -> dst` sur `port` est autorisé.
    ///
    /// Les règles explicites `Deny` prévalent sur `Allow` ; en l'absence de règle
    /// correspondante, `default_action` (*fail-closed* = `Deny`) s'applique.
    pub fn evaluate_flow(&self, src: HealthProfile, dst: HealthProfile, port: u16) -> AclDecision {
        // Priorité aux refus explicites sur le couple (src, dst)
        for rule in &self.flow_rules {
            if rule.from == src
                && rule.to == dst
                && rule.action == AclAction::Deny
                && (rule.allowed_ports.is_empty() || rule.allowed_ports.contains(&port))
            {
                return AclDecision::deny(
                    format!("flux {src} -> {dst}:{port} bloqué ({})", rule.description),
                    Some(format!("deny:{src}->{dst}")),
                );
            }
        }
        // Puis règles d'autorisation explicites
        for rule in &self.flow_rules {
            if rule.from == src
                && rule.to == dst
                && rule.action == AclAction::Allow
                && (rule.allowed_ports.is_empty() || rule.allowed_ports.contains(&port))
            {
                return AclDecision::allow(
                    format!("flux {src} -> {dst}:{port} autorisé ({})", rule.description),
                    Some(format!("allow:{src}->{dst}:{port}")),
                );
            }
        }
        // Fail-closed par défaut
        match self.default_action {
            AclAction::Deny => AclDecision::deny(
                format!("flux {src} -> {dst}:{port} refusé par défaut (fail-closed)"),
                Some("default:deny".into()),
            ),
            AclAction::Allow => AclDecision::allow(
                format!("flux {src} -> {dst}:{port} autorisé par défaut"),
                Some("default:allow".into()),
            ),
        }
    }

    /// Évalue un paquet L4 (`proto`, `dst_port`) entre deux jeux de tags/rôles (`src_tags` → `dst_tags`).
    ///
    /// Renvoie `None` si l'un des deux pairs ne porte aucun profil Santé (`tag:soignant`, `tag:secretariat`,
    /// `tag:imagerie`, `tag:serveurs`), permettant de déléguer à `IngressPolicy`.
    /// Sinon renvoie `Some(true)` si autorisé ou `Some(false)` si bloqué (*fail-closed*).
    pub fn check_packet(
        &self,
        src_tags: &[String],
        dst_tags: &[String],
        proto: IngressProto,
        dst_port: u16,
    ) -> Option<bool> {
        let src_profiles = HealthProfile::from_tags(src_tags);
        let dst_profiles = HealthProfile::from_tags(dst_tags);
        if src_profiles.is_empty() || dst_profiles.is_empty() {
            return None;
        }
        let port = match proto {
            IngressProto::Icmp => 0,
            IngressProto::Any | IngressProto::Tcp | IngressProto::Udp => dst_port,
        };
        let mut allowed_any = false;
        for &src in &src_profiles {
            for &dst in &dst_profiles {
                let decision = self.evaluate_flow(src, dst, port);
                if !decision.allowed {
                    // Si une règle explicite `deny:` bloque ce couple, refus immédiat.
                    if decision
                        .matched_rule
                        .as_deref()
                        .is_some_and(|r| r.starts_with("deny:"))
                    {
                        return Some(false);
                    }
                } else {
                    allowed_any = true;
                }
            }
        }
        Some(allowed_any)
    }

    /// Évalue si un profil est autorisé à sortir vers Internet (en direct ou via l'`EgressGateway`).
    pub fn evaluate_internet(&self, src: HealthProfile, via_egress_gateway: bool) -> AclDecision {
        let Some(p) = self.profile_rules(src) else {
            return AclDecision::deny(
                format!("profil {src} absent de la politique (fail-closed)"),
                Some("default:deny".into()),
            );
        };
        if via_egress_gateway {
            if p.allow_egress_internet {
                AclDecision::allow(
                    format!("sortie Internet filtrée via EgressGateway autorisée pour {src}"),
                    Some(format!("egress:{src}")),
                )
            } else {
                AclDecision::deny(
                    format!("sortie Internet (même via EgressGateway) interdite pour {src}"),
                    Some(format!("no-egress:{src}")),
                )
            }
        } else if p.allow_direct_internet {
            AclDecision::allow(
                format!("sortie Internet directe autorisée pour {src}"),
                Some(format!("direct-internet:{src}")),
            )
        } else {
            AclDecision::deny(
                format!("sortie Internet directe interdite pour {src}"),
                Some(format!("no-direct-internet:{src}")),
            )
        }
    }

    /// Évalue une demande de prise de contrôle à distance (et optionnellement de transfert de fichiers)
    /// vers un nœud appartenant au profil `target`.
    pub fn evaluate_remote_control(
        &self,
        actor_role: NodeRole,
        target: HealthProfile,
        consent_granted: bool,
        file_transfer: bool,
    ) -> AclDecision {
        if !actor_role.is_admin() {
            return AclDecision::deny(
                "seul un nœud Admin peut initier une prise de contrôle à distance",
                Some("role:admin-required".into()),
            );
        }
        let Some(p) = self.profile_rules(target) else {
            return AclDecision::deny(
                format!("profil {target} absent de la politique (fail-closed)"),
                Some("default:deny".into()),
            );
        };
        if !p.allow_remote_control {
            return AclDecision::deny(
                format!("prise de contrôle à distance désactivée pour le profil {target}"),
                Some(format!("remote-disabled:{target}")),
            );
        }
        if p.require_remote_consent && !consent_granted {
            return AclDecision::deny(
                format!("consentement explicite requis pour prendre la main sur {target}"),
                Some(format!("consent-required:{target}")),
            );
        }
        if file_transfer && !p.allow_file_transfer {
            return AclDecision::deny(
                format!("transfert de fichiers interdit sur le profil {target}"),
                Some(format!("file-transfer-denied:{target}")),
            );
        }
        AclDecision::allow(
            format!("prise de contrôle autorisée sur {target}"),
            Some(format!("remote-allow:{target}")),
        )
    }

    /// Valide les invariants de conformité Santé de la politique ACL :
    /// - politique *fail-closed* (`default_action == Deny`),
    /// - présence des 4 profils métiers,
    /// - `ImagerieIotMedical` sans sortie Internet directe et strictement isolé de `Secretariat`.
    pub fn validate(&self) -> Result<(), String> {
        if self.default_action != AclAction::Deny {
            return Err("la politique ACL santé doit être fail-closed (default_action = deny)".into());
        }
        for prof in HealthProfile::ALL {
            if self.profile_rules(prof).is_none() {
                return Err(format!("profil santé manquant dans la politique : {prof}"));
            }
        }
        if self.evaluate_internet(HealthProfile::ImagerieIotMedical, false).allowed {
            return Err("Imagerie/IoT médical ne doit jamais disposer d'une sortie Internet directe".into());
        }
        if self.evaluate_flow(HealthProfile::Secretariat, HealthProfile::ImagerieIotMedical, 443).allowed
            || self.evaluate_flow(HealthProfile::ImagerieIotMedical, HealthProfile::Secretariat, 443).allowed
        {
            return Err("Imagerie/IoT médical doit rester strictement isolé du Secrétariat".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{from_cbor, to_cbor};

    #[test]
    fn parsing_des_quatre_profils_sante() {
        assert_eq!("soignant".parse::<HealthProfile>().unwrap(), HealthProfile::Soignant);
        assert_eq!("secretariat".parse::<HealthProfile>().unwrap(), HealthProfile::Secretariat);
        assert_eq!("secrétariat".parse::<HealthProfile>().unwrap(), HealthProfile::Secretariat);
        assert_eq!("imagerie".parse::<HealthProfile>().unwrap(), HealthProfile::ImagerieIotMedical);
        assert_eq!("imagerie-iot-medical".parse::<HealthProfile>().unwrap(), HealthProfile::ImagerieIotMedical);
        assert_eq!("serveurs".parse::<HealthProfile>().unwrap(), HealthProfile::Serveurs);
        assert!("inconnu".parse::<HealthProfile>().is_err());
    }

    #[test]
    fn matrice_acl_quatre_profils_sante_fail_closed() {
        for preset in HealthProfile::ALL {
            let pol = HealthAclPolicy::for_preset(preset);
            assert_eq!(pol.active_preset, preset);
            assert_eq!(pol.default_action, AclAction::Deny);
            assert!(pol.validate().is_ok(), "preset {preset} doit être valide");
        }

        let pol = HealthAclPolicy::for_preset(HealthProfile::ImagerieIotMedical);

        // Imagerie/IoT isolé du Secrétariat (dans les deux sens) et sans Internet
        assert!(!pol.evaluate_flow(HealthProfile::Secretariat, HealthProfile::ImagerieIotMedical, 443).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::Secretariat, HealthProfile::ImagerieIotMedical, 104).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::ImagerieIotMedical, HealthProfile::Secretariat, 443).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::ImagerieIotMedical, HealthProfile::Soignant, 443).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::ImagerieIotMedical, HealthProfile::ImagerieIotMedical, 443).allowed);
        assert!(!pol.evaluate_internet(HealthProfile::ImagerieIotMedical, false).allowed);
        assert!(!pol.evaluate_internet(HealthProfile::ImagerieIotMedical, true).allowed);

        // Imagerie/IoT -> Serveurs autorisé uniquement sur DICOM/HL7/HTTPS
        assert!(pol.evaluate_flow(HealthProfile::ImagerieIotMedical, HealthProfile::Serveurs, 104).allowed);
        assert!(pol.evaluate_flow(HealthProfile::ImagerieIotMedical, HealthProfile::Serveurs, 11112).allowed);
        assert!(pol.evaluate_flow(HealthProfile::ImagerieIotMedical, HealthProfile::Serveurs, 2575).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::ImagerieIotMedical, HealthProfile::Serveurs, 22).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::ImagerieIotMedical, HealthProfile::Serveurs, 445).allowed);

        // Soignant : Serveurs + consultation Imagerie autorisés, Secrétariat et poste-à-poste refusés
        assert!(pol.evaluate_flow(HealthProfile::Soignant, HealthProfile::Serveurs, 443).allowed);
        assert!(pol.evaluate_flow(HealthProfile::Soignant, HealthProfile::ImagerieIotMedical, 104).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::Soignant, HealthProfile::Secretariat, 443).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::Soignant, HealthProfile::Soignant, 443).allowed);
        assert!(!pol.evaluate_internet(HealthProfile::Soignant, false).allowed);
        assert!(pol.evaluate_internet(HealthProfile::Soignant, true).allowed);

        // Secrétariat : Serveurs HTTPS autorisé, pas de DICOM ni d'accès Soignant
        assert!(pol.evaluate_flow(HealthProfile::Secretariat, HealthProfile::Serveurs, 443).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::Secretariat, HealthProfile::Serveurs, 104).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::Secretariat, HealthProfile::Soignant, 443).allowed);
        assert!(!pol.evaluate_internet(HealthProfile::Secretariat, false).allowed);
        assert!(pol.evaluate_internet(HealthProfile::Secretariat, true).allowed);

        // Serveurs : inter-serveurs et collecte Imagerie autorisés, pas d'initiation vers postes
        assert!(pol.evaluate_flow(HealthProfile::Serveurs, HealthProfile::Serveurs, 5432).allowed);
        assert!(pol.evaluate_flow(HealthProfile::Serveurs, HealthProfile::ImagerieIotMedical, 11112).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::Serveurs, HealthProfile::Soignant, 443).allowed);
        assert!(!pol.evaluate_flow(HealthProfile::Serveurs, HealthProfile::Secretariat, 443).allowed);
    }

    #[test]
    fn controle_acces_distant_et_transfert_par_profil() {
        let pol = HealthAclPolicy::for_preset(HealthProfile::Soignant);

        // Un Endpoint ne peut jamais initier de prise de contrôle
        assert!(!pol.evaluate_remote_control(NodeRole::Endpoint, HealthProfile::Soignant, true, false).allowed);

        // Admin sans consentement sur Soignant/Secrétariat/Imagerie -> refusé
        assert!(!pol.evaluate_remote_control(NodeRole::Admin, HealthProfile::Soignant, false, false).allowed);
        assert!(!pol.evaluate_remote_control(NodeRole::Admin, HealthProfile::Secretariat, false, false).allowed);
        assert!(!pol.evaluate_remote_control(NodeRole::Admin, HealthProfile::ImagerieIotMedical, false, false).allowed);

        // Admin avec consentement sur Soignant -> autorisé (y compris transfert de fichiers)
        assert!(pol.evaluate_remote_control(NodeRole::Admin, HealthProfile::Soignant, true, false).allowed);
        assert!(pol.evaluate_remote_control(NodeRole::Admin, HealthProfile::Soignant, true, true).allowed);

        // Admin avec consentement sur Imagerie -> prise en main autorisée, mais transfert de fichiers interdit
        assert!(pol.evaluate_remote_control(NodeRole::Admin, HealthProfile::ImagerieIotMedical, true, false).allowed);
        assert!(!pol.evaluate_remote_control(NodeRole::Admin, HealthProfile::ImagerieIotMedical, true, true).allowed);

        // Serveurs : administration tracée sans consentement utilisateur interactif
        assert!(pol.evaluate_remote_control(NodeRole::Admin, HealthProfile::Serveurs, false, true).allowed);
    }

    #[test]
    fn validation_rejette_affaiblissement_sante() {
        let mut pol = HealthAclPolicy::for_preset(HealthProfile::Soignant);
        pol.default_action = AclAction::Allow;
        assert!(pol.validate().is_err());

        let mut pol2 = HealthAclPolicy::for_preset(HealthProfile::ImagerieIotMedical);
        pol2.profiles
            .iter_mut()
            .find(|p| p.profile == HealthProfile::ImagerieIotMedical)
            .unwrap()
            .allow_direct_internet = true;
        assert!(pol2.validate().is_err());
    }

    #[test]
    fn health_acl_cbor_et_json_roundtrip() {
        let pol = HealthAclPolicy::for_preset(HealthProfile::Soignant);
        let cbor = to_cbor(&pol).unwrap();
        let back: HealthAclPolicy = from_cbor(&cbor).unwrap();
        assert_eq!(back, pol);

        let json = serde_json::to_string(&pol).unwrap();
        let back_json: HealthAclPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(back_json, pol);
    }

    #[test]
    fn check_packet_evalue_tags_sante_et_ignore_paires_sans_tag() {
        let pol = HealthAclPolicy::for_preset(HealthProfile::Soignant);
        let soignant = vec!["endpoint".into(), "tag:soignant".into()];
        let secretariat = vec!["endpoint".into(), "tag:secretariat".into()];
        let imagerie = vec!["endpoint".into(), "tag:imagerie".into()];
        let serveurs = vec!["admin".into(), "tag:serveurs".into()];
        let generic = vec!["endpoint".into()];

        // Sans tag Santé sur l'un des deux pairs -> None
        assert_eq!(pol.check_packet(&generic, &serveurs, IngressProto::Tcp, 443), None);
        assert_eq!(pol.check_packet(&soignant, &generic, IngressProto::Tcp, 443), None);

        // Soignant -> Serveurs:443 autorisé, :22 refusé
        assert_eq!(pol.check_packet(&soignant, &serveurs, IngressProto::Tcp, 443), Some(true));
        assert_eq!(pol.check_packet(&soignant, &serveurs, IngressProto::Tcp, 22), Some(false));

        // Secrétariat -> Imagerie:443 refusé
        assert_eq!(pol.check_packet(&secretariat, &imagerie, IngressProto::Tcp, 443), Some(false));

        // Imagerie -> Serveurs:104 (DICOM) autorisé, :445 (SMB) refusé
        assert_eq!(pol.check_packet(&imagerie, &serveurs, IngressProto::Tcp, 104), Some(true));
        assert_eq!(pol.check_packet(&imagerie, &serveurs, IngressProto::Tcp, 445), Some(false));
    }
}
