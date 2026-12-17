//! Stockage atomique JSON (100 % Rust pur, zéro dépendance C) et gestion de la clé Ed25519 de la Tour de Contrôle.
//!
//! Respect strict de la vie privée : aucun nom de machine, adresse IP ou identité d'utilisateur final
//! n'est jamais stocké dans un `Contract` — uniquement un `network_code` aléatoire et des compteurs anonymes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use mesh_core::{Key32, now_secs, random_bytes};
use mesh_crypto::DeviceIdentity;
use mesh_crypto::license::{
    GRACE_SECS, LEASE_VALIDITY_SECS, LicenseCert, LicenseCertBody, LicenseLease, LicenseLeaseBody,
    LicensePlan, LicenseStatus, THROTTLED_KBPS,
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Contract {
    pub network_code: String,
    /// Libellé interne administrateur (jamais exposé sur le port public).
    #[serde(default)]
    pub label: String,
    pub plan: LicensePlan,
    pub max_devices: u32,
    /// `0` = illimité, `512` = bridé 512 Kbit/s.
    #[serde(default)]
    pub bandwidth_kbps: u32,
    #[serde(default)]
    pub features: Vec<String>,
    /// Modules sidecars activés par contrat (`remote`, `fleet`, `egress-gw`…).
    #[serde(default)]
    pub enabled_modules: Vec<String>,
    pub status: LicenseStatus,
    /// Epoch secondes (`0` = illimité pour Free).
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub active_devices: u32,
    #[serde(default)]
    pub peak_devices_30d: u32,
    #[serde(default)]
    pub last_heartbeat_at: u64,
    #[serde(default)]
    pub client_version: String,
    #[serde(default)]
    pub monthly_price_cents: u32,
    /// Instant depuis lequel `active_devices > max_devices` de façon continue (`0` = conforme).
    #[serde(default)]
    pub over_quota_since: u64,
    #[serde(default)]
    pub created_at: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedStore {
    contracts: BTreeMap<String, Contract>,
}

pub struct TowerStore {
    data_dir: PathBuf,
    signer: Arc<DeviceIdentity>,
    contracts: RwLock<BTreeMap<String, Contract>>,
}

/// Génère un code réseau anonyme lisible (`RM-XXXX-XXXX`, alphabet sans ambiguïté).
pub fn generate_network_code() -> Result<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let rnd = random_bytes::<8>().map_err(|e| anyhow!("{e}"))?;
    let mut s = String::with_capacity(12);
    s.push_str("RM-");
    for (i, b) in rnd.iter().enumerate() {
        if i == 4 {
            s.push('-');
        }
        s.push(ALPHABET[(*b as usize) % ALPHABET.len()] as char);
    }
    Ok(s)
}

fn load_or_create_signer(data_dir: &Path) -> Result<DeviceIdentity> {
    if let Ok(hex_key) = std::env::var("TOWER_SIGNING_KEY_HEX") {
        let trimmed = Zeroizing::new(hex_key.trim().to_string());
        if !trimmed.is_empty() {
            let bytes = Zeroizing::new(
                hex::decode(trimmed.as_str()).context("TOWER_SIGNING_KEY_HEX : hexadécimal invalide")?,
            );
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("TOWER_SIGNING_KEY_HEX doit contenir exactement 32 octets (64 hex)"))?;
            return Ok(DeviceIdentity::from_seed(arr));
        }
    }
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("création du répertoire {}", data_dir.display()))?;
    let key_path = data_dir.join("tower-signing.key");
    if key_path.exists() {
        let raw = Zeroizing::new(
            std::fs::read_to_string(&key_path)
                .with_context(|| format!("lecture de {}", key_path.display()))?,
        );
        let bytes = Zeroizing::new(hex::decode(raw.trim()).context("clé de signature corrompue")?);
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("taille de clé invalide"))?;
        return Ok(DeviceIdentity::from_seed(arr));
    }
    let id = DeviceIdentity::generate().map_err(|e| anyhow!("{e}"))?;
    let hex_seed = Zeroizing::new(hex::encode(id.seed()));
    let tmp = key_path.with_extension("tmp");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(hex_seed.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &key_path)?;
    Ok(id)
}

impl TowerStore {
    /// Crée un magasin éphémère en mémoire (aucune écriture disque, compatible `readOnlyRootFilesystem: true`).
    pub fn ephemeral() -> Result<Self> {
        let signer = Arc::new(DeviceIdentity::generate().map_err(|e| anyhow!("{e}"))?);
        Ok(Self {
            data_dir: PathBuf::from("/nonexistent-ephemeral"),
            signer,
            contracts: RwLock::new(BTreeMap::new()),
        })
    }

    pub fn open(data_dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&data_dir)?;
        let signer = Arc::new(load_or_create_signer(&data_dir)?);
        let db_path = data_dir.join("contracts.json");
        let contracts = if db_path.exists() {
            let raw = std::fs::read(&db_path)?;
            let p: PersistedStore = serde_json::from_slice(&raw)
                .with_context(|| format!("lecture JSON {}", db_path.display()))?;
            p.contracts
        } else {
            BTreeMap::new()
        };
        Ok(Self { data_dir, signer, contracts: RwLock::new(contracts) })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn pubkey(&self) -> Key32 {
        self.signer.public()
    }

    pub fn pubkey_hex(&self) -> String {
        hex::encode(self.signer.public().0)
    }

    fn persist_map(&self, map: &BTreeMap<String, Contract>) -> Result<()> {
        let db_path = self.data_dir.join("contracts.json");
        let tmp = self.data_dir.join("contracts.json.tmp");
        let json = serde_json::to_vec_pretty(&PersistedStore { contracts: map.clone() })?;
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut f = opts.open(&tmp)?;
            f.write_all(&json)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &db_path)?;
        Ok(())
    }

    pub async fn list(&self) -> Vec<Contract> {
        self.contracts.read().await.values().cloned().collect()
    }

    pub async fn get(&self, code: &str) -> Option<Contract> {
        self.contracts.read().await.get(&code.trim().to_ascii_uppercase()).cloned()
    }

    pub async fn create_contract(
        &self,
        label: String,
        plan: LicensePlan,
        max_devices: Option<u32>,
        duration_days: Option<u64>,
    ) -> Result<Contract> {
        let now = now_secs();
        let max_dev = max_devices.unwrap_or_else(|| plan.default_max_devices());
        let expires_at = match duration_days {
            Some(0) => 0,
            Some(d) => now.saturating_add(d.saturating_mul(86_400)),
            None if plan == LicensePlan::Free => 0,
            None => now.saturating_add(30 * 86_400),
        };
        let mut g = self.contracts.write().await;
        let mut code = generate_network_code()?;
        while g.contains_key(&code) {
            code = generate_network_code()?;
        }
        let c = Contract {
            network_code: code.clone(),
            label,
            plan,
            max_devices: max_dev,
            bandwidth_kbps: 0,
            features: plan.default_features(),
            enabled_modules: Vec::new(),
            status: LicenseStatus::Active,
            expires_at,
            active_devices: 0,
            peak_devices_30d: 0,
            last_heartbeat_at: 0,
            client_version: String::new(),
            monthly_price_cents: plan.estimated_monthly_cents(max_dev),
            over_quota_since: 0,
            created_at: now,
        };
        g.insert(code, c.clone());
        self.persist_map(&g)?;
        Ok(c)
    }

    /// Met à jour un contrat existant via une closure et persiste atomiquement.
    pub async fn update<F>(&self, code: &str, f: F) -> Result<Contract>
    where
        F: FnOnce(&mut Contract),
    {
        let key = code.trim().to_ascii_uppercase();
        let mut g = self.contracts.write().await;
        let c = g.get_mut(&key).ok_or_else(|| anyhow!("contrat inconnu : {key}"))?;
        f(c);
        let out = c.clone();
        self.persist_map(&g)?;
        Ok(out)
    }

    /// Enregistre un heartbeat anonyme et recalcule l'état effectif du contrat.
    pub async fn record_heartbeat(
        &self,
        code: &str,
        active_devices: u32,
        version: &str,
        now: u64,
    ) -> Result<Contract> {
        let key = code.trim().to_ascii_uppercase();
        let mut g = self.contracts.write().await;
        let c = g.get_mut(&key).ok_or_else(|| anyhow!("contrat inconnu : {key}"))?;
        c.active_devices = active_devices;
        if active_devices > c.peak_devices_30d {
            c.peak_devices_30d = active_devices;
        }
        c.last_heartbeat_at = now;
        c.client_version = version.chars().take(32).collect();
        if active_devices > c.max_devices {
            if c.over_quota_since == 0 {
                c.over_quota_since = now;
            }
        } else {
            c.over_quota_since = 0;
        }
        if c.status != LicenseStatus::Revoked && c.status != LicenseStatus::Throttled {
            let (st, bw, _, _) = effective_contract_state(c, now);
            c.status = st;
            c.bandwidth_kbps = bw;
        }
        let out = c.clone();
        self.persist_map(&g)?;
        Ok(out)
    }

    pub fn sign_cert(&self, c: &Contract, now: u64) -> Result<LicenseCert> {
        let body = LicenseCertBody {
            network_code: c.network_code.clone(),
            plan: c.plan,
            max_devices: c.max_devices,
            features: c.features.clone(),
            enabled_modules: c.enabled_modules.clone(),
            issued_at: now,
            expires_at: c.expires_at,
        };
        LicenseCert::sign(&self.signer, &body).map_err(|e| anyhow!("{e}"))
    }

    pub fn sign_lease(&self, c: &Contract, now: u64) -> Result<LicenseLease> {
        let (status, bandwidth_kbps, allow_enroll, notice) = effective_contract_state(c, now);
        let body = LicenseLeaseBody {
            network_code: c.network_code.clone(),
            plan: c.plan,
            status,
            max_devices: c.max_devices,
            bandwidth_kbps,
            allow_enroll,
            issued_at: now,
            valid_until: now.saturating_add(LEASE_VALIDITY_SECS),
            contract_expires_at: c.expires_at,
            notice,
            enabled_modules: c.enabled_modules.clone(),
        };
        LicenseLease::sign(&self.signer, &body).map_err(|e| anyhow!("{e}"))
    }

    pub async fn renew(&self, code: &str, extra_days: u64, new_plan: Option<LicensePlan>, new_max: Option<u32>) -> Result<Contract> {
        let now = now_secs();
        self.update(code, |c| {
            if let Some(p) = new_plan {
                c.plan = p;
                c.features = p.default_features();
                if new_max.is_none() && c.max_devices < p.default_max_devices() {
                    c.max_devices = p.default_max_devices();
                }
            }
            if let Some(m) = new_max {
                c.max_devices = m.max(1);
            }
            let base = c.expires_at.max(now);
            c.expires_at = base.saturating_add(extra_days.saturating_mul(86_400));
            c.status = LicenseStatus::Active;
            c.bandwidth_kbps = 0;
            c.over_quota_since = 0;
            c.monthly_price_cents = c.plan.estimated_monthly_cents(c.max_devices);
        })
        .await
    }

    pub async fn ensure_valid_code(code: &str) -> Result<String> {
        let c = code.trim().to_ascii_uppercase();
        if c.len() < 4 || c.len() > 32 || !c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            bail!("code réseau invalide");
        }
        Ok(c)
    }
}

/// Calcule `(status, bandwidth_kbps, allow_enroll, notice)` à partir de l'état courant du contrat.
pub fn effective_contract_state(c: &Contract, now: u64) -> (LicenseStatus, u32, bool, Option<String>) {
    if c.status == LicenseStatus::Revoked {
        return (
            LicenseStatus::Revoked,
            0,
            false,
            Some("Contrat révoqué — contactez cyrille@mortier.live".into()),
        );
    }
    if c.status == LicenseStatus::Throttled {
        let bw = if c.bandwidth_kbps > 0 { c.bandwidth_kbps } else { THROTTLED_KBPS };
        return (
            LicenseStatus::Throttled,
            bw,
            false,
            Some(format!(
                "Mode dégradé {bw} Kbit/s actif — renouvelez sur https://vpn.mortier.live/billing/{}",
                c.network_code
            )),
        );
    }
    let over_quota_prolonged = c.over_quota_since != 0
        && c.active_devices > c.max_devices
        && now > c.over_quota_since.saturating_add(GRACE_SECS);
    if over_quota_prolonged {
        return (
            LicenseStatus::Throttled,
            THROTTLED_KBPS,
            false,
            Some(format!(
                "Quota dépassé ({}/{}) depuis plus de 7 jours — mode dégradé {THROTTLED_KBPS} Kbit/s (https://vpn.mortier.live/billing/{})",
                c.active_devices, c.max_devices, c.network_code
            )),
        );
    }
    if c.expires_at != 0 {
        if now > c.expires_at.saturating_add(GRACE_SECS) {
            return (
                LicenseStatus::Throttled,
                THROTTLED_KBPS,
                false,
                Some(format!(
                    "Contrat expiré depuis plus de 7 jours — mode dégradé {THROTTLED_KBPS} Kbit/s (https://vpn.mortier.live/billing/{})",
                    c.network_code
                )),
            );
        }
        if now > c.expires_at {
            return (
                LicenseStatus::Grace,
                0,
                false,
                Some(format!(
                    "Contrat expiré (période de grâce 7 jours) — renouvelez sur https://vpn.mortier.live/billing/{}",
                    c.network_code
                )),
            );
        }
    }
    (LicenseStatus::Active, 0, true, None)
}
