//! Certificats de licence (`LicenseCert`) et baux temps réel (`LicenseLease`) signés Ed25519.
//!
//! - Format token certificat : `rmlic1.<base64url(CBOR(LicenseCert))>`
//! - Format token bail : `rmlease1.<base64url(CBOR(LicenseLease))>`
//! - Séparation de domaine stricte (`CTX_LICENSE_CERT`, `CTX_LICENSE_LEASE`) sur les octets CBOR
//!   canoniques stockés dans `body: ByteBuf` (aucun ré-encodage lors de la vérification).
//! - Continuité de service : période de grâce de 7 jours (`GRACE_SECS`), puis mode dégradé à
//!   512 Kbit/s (`THROTTLED_KBPS`) sans coupure brutale des tunnels existants.

use crate::{CryptoError, DeviceIdentity, Result, verify};
use mesh_core::{ByteBuf, Key32, Sig64, decode_token, encode_token, from_cbor, to_cbor};
use serde::{Deserialize, Serialize};

pub const LICENSE_CERT_PREFIX: &str = "rmlic1.";
pub const LICENSE_LEASE_PREFIX: &str = "rmlease1.";

pub const CTX_LICENSE_CERT: &[u8] = b"rust-mesh/license-cert/v1\0";
pub const CTX_LICENSE_LEASE: &[u8] = b"rust-mesh/license-lease/v1\0";

/// Durée de la période de grâce après expiration (7 jours).
pub const GRACE_SECS: u64 = 7 * 86_400;
/// Durée de validité standard d'un bail signé (`LicenseLease`, 7 jours).
pub const LEASE_VALIDITY_SECS: u64 = 7 * 86_400;
/// Débit en mode dégradé (512 Kbit/s = 64 000 octets/s) : maintient SSH/admin sans coupure.
pub const THROTTLED_KBPS: u32 = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LicensePlan {
    Free,
    Solo,
    Pro,
    Enterprise,
}

impl LicensePlan {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Solo => "solo",
            Self::Pro => "pro",
            Self::Enterprise => "enterprise",
        }
    }

    pub fn default_max_devices(&self) -> u32 {
        match self {
            Self::Free => 10,
            Self::Solo => 25,
            Self::Pro => 100,
            Self::Enterprise => 10_000,
        }
    }

    pub fn default_features(&self) -> Vec<String> {
        match self {
            Self::Free => vec!["p2p".into(), "pq-mlkem768".into(), "relay-community".into()],
            Self::Solo => vec![
                "p2p".into(),
                "pq-mlkem768".into(),
                "relay-highspeed".into(),
                "remote-desktop".into(),
                "exit-unlimited".into(),
                "custom-dns".into(),
            ],
            Self::Pro => vec![
                "p2p".into(),
                "pq-mlkem768".into(),
                "relay-highspeed".into(),
                "remote-desktop".into(),
                "exit-unlimited".into(),
                "custom-dns".into(),
                "oidc-sso".into(),
                "acl-tags".into(),
                "raft-frost".into(),
                "federation".into(),
                "audit-log".into(),
            ],
            Self::Enterprise => vec!["all".into(), "offline-long".into(), "sla".into()],
        }
    }

    /// Prix mensuel estimé en centimes d'euro selon le palier et le quota machines.
    pub fn estimated_monthly_cents(&self, max_devices: u32) -> u32 {
        match self {
            Self::Free => 0,
            Self::Solo => {
                let extra = max_devices.saturating_sub(25);
                490 + extra.saturating_mul(25)
            }
            Self::Pro => max_devices.max(10).saturating_mul(150),
            Self::Enterprise => 0,
        }
    }
}

impl std::str::FromStr for LicensePlan {
    type Err = CryptoError;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "free" => Ok(Self::Free),
            "solo" | "plus" => Ok(Self::Solo),
            "pro" | "team" => Ok(Self::Pro),
            "enterprise" => Ok(Self::Enterprise),
            other => Err(CryptoError::Format(format!("palier de licence inconnu : {other}"))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LicenseStatus {
    Active,
    Grace,
    Throttled,
    Revoked,
}

impl LicenseStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Grace => "grace",
            Self::Throttled => "throttled",
            Self::Revoked => "revoked",
        }
    }
}

/// Corps d'un certificat réseau signé par la Tour de Contrôle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseCertBody {
    pub network_code: String,
    pub plan: LicensePlan,
    pub max_devices: u32,
    #[serde(default)]
    pub features: Vec<String>,
    /// Sidecars activés par contrat (`remote`, `fleet`, `egress-gw`…). Rétro-compatible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_modules: Vec<String>,
    pub issued_at: u64,
    /// `0` = illimité (palier Free).
    pub expires_at: u64,
}

/// Certificat réseau signé Ed25519 (`rmlic1.<base64url>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseCert {
    pub body: ByteBuf,
    pub sig: Sig64,
}

impl LicenseCert {
    pub fn sign(signer: &DeviceIdentity, body: &LicenseCertBody) -> Result<Self> {
        let raw = to_cbor(body)?;
        let sig = signer.sign(CTX_LICENSE_CERT, &raw);
        Ok(Self { body: ByteBuf(raw), sig })
    }

    pub fn verify(&self, tower_pubkey: &Key32) -> Result<LicenseCertBody> {
        if self.body.0.is_empty() {
            return Err(CryptoError::Format("corps LicenseCert vide".into()));
        }
        verify(tower_pubkey, CTX_LICENSE_CERT, &self.body.0, &self.sig)?;
        let parsed: LicenseCertBody = from_cbor(&self.body.0)?;
        if parsed.network_code.trim().is_empty() {
            return Err(CryptoError::Format("network_code vide".into()));
        }
        Ok(parsed)
    }

    pub fn decode_unverified(&self) -> Result<LicenseCertBody> {
        Ok(from_cbor(&self.body.0)?)
    }

    pub fn encode_token(&self) -> Result<String> {
        Ok(encode_token(LICENSE_CERT_PREFIX, self)?)
    }

    pub fn decode_token(token: &str) -> Result<Self> {
        Ok(decode_token(LICENSE_CERT_PREFIX, token)?)
    }
}

/// Corps d'un bail temps réel émis par la Tour de Contrôle (heartbeat ou push SSE).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseLeaseBody {
    pub network_code: String,
    pub plan: LicensePlan,
    pub status: LicenseStatus,
    pub max_devices: u32,
    /// `0` = illimité, `512` = mode dégradé 512 Kbit/s.
    pub bandwidth_kbps: u32,
    pub allow_enroll: bool,
    pub issued_at: u64,
    pub valid_until: u64,
    pub contract_expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// Sidecars activés en temps réel par la Tour de Contrôle (poussés en SSE). Rétro-compatible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_modules: Vec<String>,
}

/// Bail signé Ed25519 (`rmlease1.<base64url>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseLease {
    pub body: ByteBuf,
    pub sig: Sig64,
}

impl LicenseLease {
    pub fn sign(signer: &DeviceIdentity, body: &LicenseLeaseBody) -> Result<Self> {
        let raw = to_cbor(body)?;
        let sig = signer.sign(CTX_LICENSE_LEASE, &raw);
        Ok(Self { body: ByteBuf(raw), sig })
    }

    /// Vérifie la signature Ed25519 ET que le bail n'est pas expiré à l'instant `now`.
    pub fn verify(&self, tower_pubkey: &Key32, now: u64) -> Result<LicenseLeaseBody> {
        let parsed = self.verify_ignore_expiry(tower_pubkey)?;
        if now > parsed.valid_until {
            return Err(CryptoError::Expired);
        }
        Ok(parsed)
    }

    /// Vérifie la signature Ed25519 sans rejeter sur `valid_until` (utile pour évaluer la grâce offline).
    pub fn verify_ignore_expiry(&self, tower_pubkey: &Key32) -> Result<LicenseLeaseBody> {
        if self.body.0.is_empty() {
            return Err(CryptoError::Format("corps LicenseLease vide".into()));
        }
        verify(tower_pubkey, CTX_LICENSE_LEASE, &self.body.0, &self.sig)?;
        let parsed: LicenseLeaseBody = from_cbor(&self.body.0)?;
        if parsed.network_code.trim().is_empty() {
            return Err(CryptoError::Format("network_code vide".into()));
        }
        Ok(parsed)
    }

    pub fn encode_token(&self) -> Result<String> {
        Ok(encode_token(LICENSE_LEASE_PREFIX, self)?)
    }

    pub fn decode_token(token: &str) -> Result<Self> {
        Ok(decode_token(LICENSE_LEASE_PREFIX, token)?)
    }
}

/// Politique effective appliquée localement par l'autorité et le dataplane.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePolicy {
    pub network_code: String,
    pub plan: LicensePlan,
    pub status: LicenseStatus,
    pub max_devices: u32,
    pub bandwidth_kbps: u32,
    pub allow_enroll: bool,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_modules: Vec<String>,
}

/// Calcule la politique effective à partir du certificat réseau et du dernier bail connu à l'instant `now`.
/// Applique systématiquement la grâce de 7 jours puis le repli en mode dégradé 512 Kbit/s sans coupure.
pub fn effective_policy(
    cert: &LicenseCertBody,
    lease: Option<&LicenseLeaseBody>,
    now: u64,
) -> EffectivePolicy {
    if let Some(l) = lease
        && l.network_code == cert.network_code
    {
        if l.status == LicenseStatus::Revoked {
            return EffectivePolicy {
                network_code: l.network_code.clone(),
                plan: l.plan,
                status: LicenseStatus::Revoked,
                max_devices: l.max_devices,
                bandwidth_kbps: l.bandwidth_kbps,
                allow_enroll: false,
                expires_at: l.contract_expires_at,
                notice: l
                    .notice
                    .clone()
                    .or_else(|| Some("Licence révoquée — contactez le support".into())),
                enabled_modules: Vec::new(),
            };
        }
        if now <= l.valid_until {
            return EffectivePolicy {
                network_code: l.network_code.clone(),
                plan: l.plan,
                status: l.status,
                max_devices: l.max_devices,
                bandwidth_kbps: l.bandwidth_kbps,
                allow_enroll: l.allow_enroll,
                expires_at: l.contract_expires_at,
                notice: l.notice.clone(),
                enabled_modules: l.enabled_modules.clone(),
            };
        }
        // Bail expiré (mode hors ligne prolongé) : évaluation selon l'expiration du contrat.
        let exp = l.contract_expires_at;
        if exp != 0 && now > exp.saturating_add(GRACE_SECS) {
            return EffectivePolicy {
                network_code: l.network_code.clone(),
                plan: l.plan,
                status: LicenseStatus::Throttled,
                max_devices: l.max_devices,
                bandwidth_kbps: THROTTLED_KBPS,
                allow_enroll: false,
                expires_at: exp,
                notice: Some(format!(
                    "Licence expirée — mode dégradé {THROTTLED_KBPS} Kbit/s (renouvellement : https://vpn.mortier.live/billing/{})",
                    l.network_code
                )),
                enabled_modules: l.enabled_modules.clone(),
            };
        }
        if exp != 0 && now > exp {
            return EffectivePolicy {
                network_code: l.network_code.clone(),
                plan: l.plan,
                status: LicenseStatus::Grace,
                max_devices: l.max_devices,
                bandwidth_kbps: 0,
                allow_enroll: false,
                expires_at: exp,
                notice: Some(format!(
                    "Période de grâce (7 jours) — renouvelez sur https://vpn.mortier.live/billing/{}",
                    l.network_code
                )),
                enabled_modules: l.enabled_modules.clone(),
            };
        }
    }

    // Repli sur le certificat réseau seul (avant 1er heartbeat ou plan Free sans expiration).
    if cert.expires_at == 0 || now <= cert.expires_at {
        EffectivePolicy {
            network_code: cert.network_code.clone(),
            plan: cert.plan,
            status: LicenseStatus::Active,
            max_devices: cert.max_devices,
            bandwidth_kbps: 0,
            allow_enroll: true,
            expires_at: cert.expires_at,
            notice: None,
            enabled_modules: cert.enabled_modules.clone(),
        }
    } else if now <= cert.expires_at.saturating_add(GRACE_SECS) {
        EffectivePolicy {
            network_code: cert.network_code.clone(),
            plan: cert.plan,
            status: LicenseStatus::Grace,
            max_devices: cert.max_devices,
            bandwidth_kbps: 0,
            allow_enroll: false,
            expires_at: cert.expires_at,
            notice: Some(format!(
                "Période de grâce (7 jours) — renouvelez sur https://vpn.mortier.live/billing/{}",
                cert.network_code
            )),
            enabled_modules: cert.enabled_modules.clone(),
        }
    } else {
        EffectivePolicy {
            network_code: cert.network_code.clone(),
            plan: cert.plan,
            status: LicenseStatus::Throttled,
            max_devices: cert.max_devices,
            bandwidth_kbps: THROTTLED_KBPS,
            allow_enroll: false,
            expires_at: cert.expires_at,
            notice: Some(format!(
                "Licence expirée — mode dégradé {THROTTLED_KBPS} Kbit/s (renouvellement : https://vpn.mortier.live/billing/{})",
                cert.network_code
            )),
            enabled_modules: cert.enabled_modules.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_et_lease_sign_verify_et_rejets() {
        let tower = DeviceIdentity::generate().unwrap();
        let other = DeviceIdentity::generate().unwrap();

        let body = LicenseCertBody {
            network_code: "RM-ABCD-1234".into(),
            plan: LicensePlan::Solo,
            max_devices: 25,
            features: LicensePlan::Solo.default_features(),
            enabled_modules: vec!["remote".into()],
            issued_at: 1000,
            expires_at: 5000,
        };
        let cert = LicenseCert::sign(&tower, &body).unwrap();
        let tok = cert.encode_token().unwrap();
        assert!(tok.starts_with(LICENSE_CERT_PREFIX));

        let decoded = LicenseCert::decode_token(&tok).unwrap();
        assert_eq!(decoded.verify(&tower.public()).unwrap(), body);
        assert!(matches!(decoded.verify(&other.public()), Err(CryptoError::BadSignature)));

        let lease_body = LicenseLeaseBody {
            network_code: "RM-ABCD-1234".into(),
            plan: LicensePlan::Solo,
            status: LicenseStatus::Active,
            max_devices: 25,
            bandwidth_kbps: 0,
            allow_enroll: true,
            issued_at: 1000,
            valid_until: 2000,
            contract_expires_at: 5000,
            notice: None,
            enabled_modules: vec!["remote".into(), "fleet".into()],
        };
        let lease = LicenseLease::sign(&tower, &lease_body).unwrap();
        assert_eq!(lease.verify(&tower.public(), 1500).unwrap(), lease_body);
        assert!(matches!(lease.verify(&tower.public(), 2001), Err(CryptoError::Expired)));
        assert!(matches!(lease.verify(&other.public(), 1500), Err(CryptoError::BadSignature)));
    }

    #[test]
    fn effective_policy_grace_et_bridage_512_kbps() {
        let cert = LicenseCertBody {
            network_code: "RM-TEST-0001".into(),
            plan: LicensePlan::Pro,
            max_devices: 50,
            features: vec![],
            enabled_modules: vec!["egress-gw".into()],
            issued_at: 1_000,
            expires_at: 10_000,
        };
        let p_ok = effective_policy(&cert, None, 5_000);
        assert_eq!(p_ok.status, LicenseStatus::Active);
        assert_eq!(p_ok.bandwidth_kbps, 0);
        assert!(p_ok.allow_enroll);
        assert_eq!(p_ok.enabled_modules, vec!["egress-gw".to_string()]);

        // Grâce : 1 jour après expiration
        let p_grace = effective_policy(&cert, None, 10_000 + 86_400);
        assert_eq!(p_grace.status, LicenseStatus::Grace);
        assert_eq!(p_grace.bandwidth_kbps, 0);
        assert!(!p_grace.allow_enroll);

        // Mode dégradé : 8 jours après expiration (> 7 jours)
        let p_thr = effective_policy(&cert, None, 10_000 + GRACE_SECS + 1);
        assert_eq!(p_thr.status, LicenseStatus::Throttled);
        assert_eq!(p_thr.bandwidth_kbps, THROTTLED_KBPS);
        assert!(!p_thr.allow_enroll);
    }

    #[test]
    fn licence_retrocompatible_sans_enabled_modules() {
        #[derive(Serialize)]
        struct OldLease {
            network_code: String,
            plan: LicensePlan,
            status: LicenseStatus,
            max_devices: u32,
            bandwidth_kbps: u32,
            allow_enroll: bool,
            issued_at: u64,
            valid_until: u64,
            contract_expires_at: u64,
        }
        let raw = to_cbor(&OldLease {
            network_code: "RM-OLD-0001".into(),
            plan: LicensePlan::Free,
            status: LicenseStatus::Active,
            max_devices: 10,
            bandwidth_kbps: 0,
            allow_enroll: true,
            issued_at: 100,
            valid_until: 500,
            contract_expires_at: 0,
        })
        .unwrap();
        let parsed: LicenseLeaseBody = from_cbor(&raw).unwrap();
        assert!(parsed.enabled_modules.is_empty());
    }
}
