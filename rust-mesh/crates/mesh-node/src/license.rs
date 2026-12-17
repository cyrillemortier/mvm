//! Gestion locale de la licence réseau (`authority/license.json` ou `MESH_LICENSE_CERT`)
//! et contrôle du quota `max_devices` lors de tout nouvel enrôlement.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use mesh_core::{Key32, now_secs};
use mesh_crypto::license::{
    EffectivePolicy, LicenseCert, LicenseCertBody, LicenseLease, LicenseLeaseBody,
    effective_policy,
};
use serde::{Deserialize, Serialize};

pub const LICENSE_FILE: &str = "authority/license.json";
pub const DEFAULT_BILLING_BASE: &str = "https://vpn.mortier.live/billing";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StoredLicense {
    pub cert_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
}

/// Charge la clé publique Ed25519 de la Tour de Contrôle depuis `MESH_TOWER_PUBKEY` (hex 64 car.) si définie.
pub fn tower_pubkey_from_env() -> Option<Key32> {
    let raw = std::env::var("MESH_TOWER_PUBKEY").ok()?;
    let bytes = hex::decode(raw.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Key32(arr))
}

/// Charge la licence configurée (`authority/license.json`, sinon repli sur `MESH_LICENSE_CERT`).
pub fn load_license(dir: &Path) -> Option<StoredLicense> {
    let path = dir.join(LICENSE_FILE);
    if let Ok(raw) = std::fs::read(&path)
        && let Ok(st) = serde_json::from_slice::<StoredLicense>(&raw)
        && !st.cert_token.trim().is_empty()
    {
        return Some(st);
    }
    if let Ok(tok) = std::env::var("MESH_LICENSE_CERT") {
        let tok = tok.trim().to_string();
        if !tok.is_empty() {
            return Some(StoredLicense { cert_token: tok, lease_token: None });
        }
    }
    None
}

fn save_stored(dir: &Path, st: &StoredLicense) -> Result<()> {
    let auth = dir.join("authority");
    std::fs::create_dir_all(&auth).with_context(|| format!("création de {}", auth.display()))?;
    let path = dir.join(LICENSE_FILE);
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(st)?;
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Enregistre un certificat réseau `rmlic1.…` (valide le format et, si `MESH_TOWER_PUBKEY` est défini, la signature Ed25519).
pub fn save_license_cert(dir: &Path, cert_token: &str) -> Result<LicenseCertBody> {
    let tok = cert_token.trim();
    let cert = LicenseCert::decode_token(tok).map_err(|e| anyhow!("certificat de licence invalide : {e}"))?;
    let body = if let Some(pk) = tower_pubkey_from_env() {
        cert.verify(&pk).map_err(|e| anyhow!("signature de licence invalide : {e}"))?
    } else {
        cert.decode_unverified().map_err(|e| anyhow!("contenu de licence illisible : {e}"))?
    };
    let mut stored = load_license(dir).unwrap_or_default();
    stored.cert_token = tok.to_string();
    stored.lease_token = None;
    save_stored(dir, &stored)?;
    Ok(body)
}

/// Persiste un nouveau bail `rmlease1.…` déjà vérifié par l'appelant (heartbeat ou push SSE).
pub fn save_license_lease(dir: &Path, lease_token: &str) -> Result<()> {
    let mut stored = load_license(dir)
        .ok_or_else(|| anyhow!("aucun certificat de licence installé (`mesh license set <rmlic1...>`)"))?;
    stored.lease_token = Some(lease_token.trim().to_string());
    save_stored(dir, &stored)
}

/// Calcule la politique effective courante (`None` si aucune licence n'est installée sur cette autorité).
pub fn effective_license(dir: &Path, pubkey_override: Option<&Key32>, now: u64) -> Option<EffectivePolicy> {
    let stored = load_license(dir)?;
    let cert = LicenseCert::decode_token(&stored.cert_token).ok()?;
    let env_pk = tower_pubkey_from_env();
    let pk = pubkey_override.or(env_pk.as_ref());
    let cert_body: LicenseCertBody = match pk {
        Some(k) => cert.verify(k).ok()?,
        None => cert.decode_unverified().ok()?,
    };
    let lease_body: Option<LicenseLeaseBody> = stored.lease_token.as_deref().and_then(|t| {
        let l = LicenseLease::decode_token(t).ok()?;
        match pk {
            Some(k) => l.verify_ignore_expiry(k).ok(),
            None => mesh_core::from_cbor(&l.body.0).ok(),
        }
    });
    Some(effective_policy(&cert_body, lease_body.as_ref(), now))
}

/// Compte les machines actives (attribuées dans l'IPAM) sur cette autorité.
pub fn active_device_count(dir: &Path) -> u32 {
    crate::load_ipam(dir).map(|i| i.assigned.len() as u32).unwrap_or(0)
}

/// Vérifie le quota `max_devices` et `allow_enroll` avant d'admettre une nouvelle machine.
/// Les machines déjà membres ne sont jamais coupées ; seul un nouvel enrôlement dépassant le quota est refusé.
pub fn check_enroll_quota(dir: &Path, current_active: u32, now: u64) -> Result<()> {
    let Some(policy) = effective_license(dir, None, now) else {
        return Ok(());
    };
    if !policy.allow_enroll {
        bail!(
            "enrôlement suspendu (licence {} : {}) — renouvelez sur {}/{}",
            policy.network_code,
            policy.status.as_str(),
            DEFAULT_BILLING_BASE,
            policy.network_code
        );
    }
    if current_active >= policy.max_devices {
        bail!(
            "quota de licence atteint ({}/{} machines sur le palier {}) — augmentez votre palier sur {}/{}",
            current_active,
            policy.max_devices,
            policy.plan.as_str(),
            DEFAULT_BILLING_BASE,
            policy.network_code
        );
    }
    Ok(())
}

/// URL de gestion / upgrade du contrat.
pub fn billing_url(network_code: &str) -> String {
    let base = std::env::var("MESH_TOWER_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty());
    match base {
        Some(b) => format!("{b}/billing/{network_code}"),
        None => format!("{DEFAULT_BILLING_BASE}/{network_code}"),
    }
}

/// Résumé lisible de la licence locale (pour `mesh license status`).
pub fn status_summary(dir: &Path) -> Option<(EffectivePolicy, u32, String)> {
    let pol = effective_license(dir, None, now_secs())?;
    let active = active_device_count(dir);
    let url = billing_url(&pol.network_code);
    Some((pol, active, url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_crypto::DeviceIdentity;
    use mesh_crypto::license::{LicenseCertBody, LicensePlan};

    #[test]
    fn quota_enrolement_refuse_au_dela_de_max_devices() {
        let dir = std::env::temp_dir().join(format!(
            "mesh-lic-test-{}-{}",
            std::process::id(),
            mesh_core::NodeId::random().unwrap().short()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tower = DeviceIdentity::generate().unwrap();
        let body = LicenseCertBody {
            network_code: "RM-QUOT-0002".into(),
            plan: LicensePlan::Free,
            max_devices: 2,
            features: vec![],
            enabled_modules: vec![],
            issued_at: 1000,
            expires_at: 0,
        };
        let cert = LicenseCert::sign(&tower, &body).unwrap();
        let tok = cert.encode_token().unwrap();
        save_license_cert(&dir, &tok).unwrap();

        // 0 et 1 machine active -> OK
        assert!(check_enroll_quota(&dir, 0, 2000).is_ok());
        assert!(check_enroll_quota(&dir, 1, 2000).is_ok());

        // 2 machines actives (= max_devices) -> refus explicite avec URL billing
        let err = check_enroll_quota(&dir, 2, 2000).unwrap_err().to_string();
        assert!(err.contains("2/2"), "message inattendu : {err}");
        assert!(err.contains("https://vpn.mortier.live/billing/RM-QUOT-0002"), "URL billing manquante : {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
