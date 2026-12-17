//! Modèle et générateur déclaratif du Pack « SI Souverain » On-Premise (`v0.16.0`).
//!
//! Permet aux PME, cabinets médicaux et cliniques de déployer un SI souverain complet
//! (Keycloak + `lldap`, Nextcloud Hub + Talk + Collabora ou OpenCloud + Matrix/Element,
//! Stalwart + Roundcube OAUTHBEARER, Unbound DNSSEC) exposé **exclusivement** sur
//! l'overlay chiffré `rust-mesh` (`10.73.0.0/16` ou ULA `fd00::/8`, zéro port WAN).
//!
//! La messagerie administrative interne (Stalwart/Roundcube) est strictement séparée
//! des flux médicaux externes **MSSanté / Mailiz**.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// Variante collaborative principale du Pack SI Souverain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollaborationVariant {
    NextcloudHubTalk,
    OpenCloudMatrix,
}

impl CollaborationVariant {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NextcloudHubTalk => "nextcloud_hub_talk",
            Self::OpenCloudMatrix => "opencloud_matrix",
        }
    }
}

/// Erreurs de validation du générateur SI Souverain.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SiSouverainError {
    #[error(
        "adresse d'écoute hors espace overlay mesh (attendu 10.73.0.0/16 ou ULA fd00::/8, interdit 0.0.0.0/::/IP publique) : {0}"
    )]
    InvalidMeshBindIp(IpAddr),
    #[error("nom de domaine interne invalide : {0}")]
    InvalidDomain(String),
    #[error("adresse e-mail administrateur invalide : {0}")]
    InvalidAdminEmail(String),
    #[error("séparation MSSanté/Mailiz violée : {0}")]
    MssanteDomainConflict(String),
}

/// Configuration déclarative du Pack « SI Souverain » on-premise.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiSouverainConfig {
    pub variant: CollaborationVariant,
    pub enable_matrix_element: bool,
    pub domain: String,
    pub mesh_bind_ip: IpAddr,
    pub admin_email: String,
    pub entra_id_federation: bool,
}

impl SiSouverainConfig {
    /// Valide la configuration :
    /// - `mesh_bind_ip` DOIT être une adresse overlay du mesh (`10.73.0.0/16` ou ULA `fd00::/8`) ;
    ///   refuse `0.0.0.0`, `::`, loopback, multicast et toute IP publique ;
    /// - `domain` doit être un FQDN interne valide et ne jamais usurper `mssante.fr` / `mailiz.mssante.fr` ;
    /// - `admin_email` doit être syntaxiquement valide.
    pub fn validate(&self) -> Result<(), SiSouverainError> {
        if !is_valid_mesh_bind_ip(self.mesh_bind_ip) {
            return Err(SiSouverainError::InvalidMeshBindIp(self.mesh_bind_ip));
        }
        validate_domain(&self.domain)?;
        validate_email(&self.admin_email)?;
        Ok(())
    }

    fn matrix_active(&self) -> bool {
        self.enable_matrix_element || self.variant == CollaborationVariant::OpenCloudMatrix
    }

    fn normalized_domain(&self) -> String {
        self.domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }

    /// Génère le fichier `.env` de déploiement (sans aucun secret en clair : les secrets
    /// doivent être injectés/générés localement par `install-si-souverain.sh`).
    pub fn render_env_file(&self) -> String {
        let dom = self.normalized_domain();
        let profiles = if self.matrix_active() { "matrix" } else { "" };
        format!(
            "# Configuration générée par rust-mesh (Pack SI Souverain v0.16.0)\n\
             # Exposition STRICTEMENT limitée à l'overlay WireGuard PQ (zéro port WAN).\n\
             # Séparation stricte : messagerie admin interne ({dom}) != MSSanté/Mailiz externe.\n\
             SI_SOUVERAIN_DOMAIN={dom}\n\
             MESH_BIND_IP={ip}\n\
             SI_SOUVERAIN_ADMIN_EMAIL={email}\n\
             SI_SOUVERAIN_VARIANT={variant}\n\
             SI_SOUVERAIN_ENABLE_MATRIX={matrix}\n\
             SI_SOUVERAIN_ENTRA_ID_FEDERATION={entra}\n\
             SI_SOUVERAIN_MSSANTE_SEPARATION=strict\n\
             COMPOSE_PROFILES={profiles}\n\
             # Secrets générés localement hors Git (install-si-souverain.sh, umask 077) :\n\
             # POSTGRES_PASSWORD, KEYCLOAK_ADMIN_PASSWORD, LLDAP_JWT_SECRET,\n\
             # LLDAP_LDAP_USER_PASS, OIDC_CLIENT_SECRET_NEXTCLOUD, OIDC_CLIENT_SECRET_STALWART,\n\
             # OIDC_CLIENT_SECRET_ROUNDCUBE, OIDC_CLIENT_SECRET_ELEMENT, NEXTCLOUD_ADMIN_PASSWORD\n",
            ip = self.mesh_bind_ip,
            email = self.admin_email.trim(),
            variant = self.variant.as_str(),
            matrix = self.matrix_active(),
            entra = self.entra_id_federation,
        )
    }

    /// Génère un `compose.override.yml` liant exclusivement les services à `mesh_bind_ip`
    /// et activant les profils Matrix/Element ou la fédération Entra ID selon la configuration.
    pub fn render_compose_override(&self) -> String {
        let dom = self.normalized_domain();
        let ip = match self.mesh_bind_ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        let matrix_block = if self.matrix_active() {
            format!(
                "  synapse:\n\
                 \x20   environment:\n\
                 \x20     SYNAPSE_SERVER_NAME: \"chat.{dom}\"\n\
                 \x20 element-web:\n\
                 \x20   environment:\n\
                 \x20     ELEMENT_DEFAULT_HS_URL: \"https://chat.{dom}\"\n"
            )
        } else {
            String::new()
        };
        let entra_env = if self.entra_id_federation {
            "      KC_FEATURES: \"oidc-federation\"\n      SI_SOUVERAIN_ENTRA_ID_BROKER: \"enabled\"\n"
        } else {
            "      SI_SOUVERAIN_ENTRA_ID_BROKER: \"disabled\"\n"
        };

        format!(
            "# Override Docker Compose généré par rust-mesh (liaison exclusive {ip})\n\
             services:\n\
             \x20 unbound:\n\
             \x20   ports:\n\
             \x20     - \"{ip}:53:53/udp\"\n\
             \x20     - \"{ip}:53:53/tcp\"\n\
             \x20 caddy:\n\
             \x20   ports:\n\
             \x20     - \"{ip}:443:443\"\n\
             \x20   environment:\n\
             \x20     SI_SOUVERAIN_DOMAIN: \"{dom}\"\n\
             \x20 keycloak:\n\
             \x20   ports:\n\
             \x20     - \"{ip}:8443:8443\"\n\
             \x20   environment:\n\
             {entra_env}\
             \x20 stalwart:\n\
             \x20   environment:\n\
             \x20     STALWART_MAIL_DOMAIN: \"{dom}\"\n\
             \x20     MSSANTE_EXTERNAL_ONLY: \"true\"\n\
             {matrix_block}"
        )
    }

    /// Génère la zone locale Unbound DNSSEC résolvant tous les services internes vers `mesh_bind_ip`.
    pub fn render_unbound_local_zone(&self) -> String {
        let dom = self.normalized_domain();
        let rr_type = match self.mesh_bind_ip {
            IpAddr::V4(_) => "A",
            IpAddr::V6(_) => "AAAA",
        };
        let ip = self.mesh_bind_ip;
        let mut hosts = vec![
            format!("auth.{dom}"),
            format!("cloud.{dom}"),
            format!("mail.{dom}"),
            format!("webmail.{dom}"),
            format!("chat.{dom}"),
            format!("office.{dom}"),
        ];
        if self.matrix_active() {
            hosts.push(format!("matrix.{dom}"));
        }

        let mut out = format!(
            "# Zone locale Unbound SI Souverain ({dom} -> {ip})\n\
             server:\n\
             \x20 local-zone: \"{dom}.\" static\n"
        );
        for host in hosts {
            out.push_str(&format!(
                "  local-data: \"{host}. 300 IN {rr_type} {ip}\"\n"
            ));
        }
        out.push_str(&format!(
            "  local-data: \"{dom}. 300 IN MX 10 mail.{dom}.\"\n\
             \x20 local-data: \"{dom}. 300 IN TXT \\\"v=spf1 mx -all\\\"\"\n\
             \x20 local-data: \"_dmarc.{dom}. 300 IN TXT \\\"v=DMARC1; p=reject; rua=mailto:{}\\\"\"\n",
            self.admin_email.trim()
        ));
        out
    }

    /// Retourne la liste `(service, endpoint_url)` des services exposés sur le mesh.
    pub fn service_endpoints(&self) -> Vec<(String, String)> {
        let dom = self.normalized_domain();
        let mut out = vec![
            ("keycloak".into(), format!("https://auth.{dom}")),
            (
                "collaboration".into(),
                match self.variant {
                    CollaborationVariant::NextcloudHubTalk => format!("https://cloud.{dom}"),
                    CollaborationVariant::OpenCloudMatrix => format!("https://cloud.{dom}"),
                },
            ),
            ("collabora".into(), format!("https://office.{dom}")),
            ("stalwart_smtp".into(), format!("smtps://mail.{dom}:465")),
            ("stalwart_imap".into(), format!("imaps://mail.{dom}:993")),
            ("roundcube".into(), format!("https://webmail.{dom}")),
            ("chat".into(), format!("https://chat.{dom}")),
        ];
        if self.matrix_active() {
            out.push(("matrix_synapse".into(), format!("https://matrix.{dom}")));
            out.push(("element_web".into(), format!("https://chat.{dom}")));
        }
        out
    }
}

/// Vrai uniquement si `ip` est une adresse utilisable de l'overlay mesh (`10.0.0.0/8`, RFC 6598 `100.64.0.0/10` ou ULA `fd00::/8`).
pub fn is_valid_mesh_bind_ip(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => is_mesh_v4(v4),
        IpAddr::V6(v6) => is_mesh_v6_ula(v6),
    }
}

fn is_mesh_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let in_overlay_space = o[0] == 10 || (o[0] == 100 && (o[1] & 0b1100_0000) == 64);
    if !in_overlay_space {
        return false;
    }
    // Exclure les adresses réseau (.0) et de diffusion (.255) évidentes
    o[3] != 0 && o[3] != 255
}

fn is_mesh_v6_ula(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xff00) == 0xfd00
}

fn validate_domain(raw: &str) -> Result<(), SiSouverainError> {
    let dom = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty() || dom.len() > 253 || !dom.contains('.') {
        return Err(SiSouverainError::InvalidDomain(raw.to_string()));
    }
    if dom == "mssante.fr" || dom.ends_with(".mssante.fr") {
        return Err(SiSouverainError::MssanteDomainConflict(format!(
            "le domaine interne '{dom}' ne peut pas emprunter l'espace médical externe MSSanté/Mailiz"
        )));
    }
    for label in dom.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(SiSouverainError::InvalidDomain(raw.to_string()));
        }
    }
    Ok(())
}

fn validate_email(raw: &str) -> Result<(), SiSouverainError> {
    let s = raw.trim();
    if s.is_empty() || s.contains(char::is_whitespace) {
        return Err(SiSouverainError::InvalidAdminEmail(raw.to_string()));
    }
    let Some((local, dom)) = s.split_once('@') else {
        return Err(SiSouverainError::InvalidAdminEmail(raw.to_string()));
    };
    if local.is_empty() || !dom.contains('.') || dom.starts_with('.') || dom.ends_with('.') {
        return Err(SiSouverainError::InvalidAdminEmail(raw.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config(ip: IpAddr, enable_matrix_element: bool) -> SiSouverainConfig {
        SiSouverainConfig {
            variant: CollaborationVariant::NextcloudHubTalk,
            enable_matrix_element,
            domain: "cabinet.internal".into(),
            mesh_bind_ip: ip,
            admin_email: "admin@cabinet.internal".into(),
            entra_id_federation: true,
        }
    }

    #[test]
    fn rejette_0_0_0_0_et_ip_publique_et_accepte_overlay() {
        for bad in [
            "0.0.0.0",
            "::",
            "127.0.0.1",
            "8.8.8.8",
            "192.168.1.10",
            "172.16.0.10",
            "10.99.0.0",
            "10.99.255.255",
            "2001:db8::1",
        ] {
            let cfg = sample_config(bad.parse().unwrap(), false);
            assert!(
                matches!(cfg.validate(), Err(SiSouverainError::InvalidMeshBindIp(_))),
                "IP dangereuse acceptée : {bad}"
            );
        }

        for good in [
            "10.73.0.10",
            "10.73.42.5",
            "10.99.0.1",
            "100.64.0.10",
            "fd73::10",
        ] {
            let cfg = sample_config(good.parse().unwrap(), false);
            assert!(cfg.validate().is_ok(), "IP overlay refusée : {good}");
        }
    }

    #[test]
    fn rejette_domaine_mssante_pour_separation_medicale() {
        let mut cfg = sample_config("10.73.0.10".parse().unwrap(), false);
        cfg.domain = "mailiz.mssante.fr".into();
        assert!(matches!(
            cfg.validate(),
            Err(SiSouverainError::MssanteDomainConflict(_))
        ));
    }

    #[test]
    fn genere_unbound_env_compose_et_endpoints_avec_option_matrix() {
        let cfg = sample_config("10.73.0.10".parse().unwrap(), true);
        cfg.validate().unwrap();

        let unbound = cfg.render_unbound_local_zone();
        for sub in ["auth", "cloud", "mail", "webmail", "chat", "matrix"] {
            assert!(
                unbound.contains(&format!("{sub}.cabinet.internal. 300 IN A 10.73.0.10")),
                "enregistrement DNS manquant pour {sub}"
            );
        }

        let env = cfg.render_env_file();
        assert!(env.contains("MESH_BIND_IP=10.73.0.10"));
        assert!(env.contains("SI_SOUVERAIN_ENABLE_MATRIX=true"));
        assert!(env.contains("COMPOSE_PROFILES=matrix"));
        assert!(env.contains("SI_SOUVERAIN_ENTRA_ID_FEDERATION=true"));

        let ovr = cfg.render_compose_override();
        assert!(ovr.contains("10.73.0.10:443:443"));
        assert!(ovr.contains("10.73.0.10:53:53/udp"));
        assert!(ovr.contains("10.73.0.10:8443:8443"));
        assert!(ovr.contains("synapse:"));

        let endpoints = cfg.service_endpoints();
        assert!(
            endpoints
                .iter()
                .any(|(k, v)| k == "keycloak" && v == "https://auth.cabinet.internal")
        );
        assert!(endpoints.iter().any(|(k, _)| k == "matrix_synapse"));
    }
}
