//! Journal d'audit horodaté, chaîné cryptographiquement (SHA-256), signé Ed25519
//! et exportable vers SIEM (JSON Lines) et Syslog RFC 5424 (`v0.14.0`).
//!
//! Chaque entrée contient :
//! - un numéro de séquence strictement croissant (`seq`),
//! - un horodatage UNIX UTC (`timestamp_secs`),
//! - un événement métier typé ([`AuditEventKind`]),
//! - le hash SHA-256 de l'entrée précédente (`prev_hash`, [`GENESIS_HASH`] pour `seq == 1`),
//! - le hash SHA-256 de l'entrée courante (`entry_hash = SHA-256(prev_hash || CBOR(payload))`),
//! - la clé publique Ed25519 du nœud émetteur (`signer_pubkey`) et sa signature Ed25519
//!   sous le contexte de domaine [`mesh_core::sig_context::AUDIT_ENTRY`].

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use mesh_core::{Key32, RemoteControlKind, Sig64, sig_context, to_cbor};
use mesh_crypto::DeviceIdentity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hash d'origine (32 octets nuls en hexadécimal) pour la première entrée (`seq == 1`).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Rétention par défaut conforme aux exigences de traçabilité Santé : **365 jours (12 mois)**.
pub const DEFAULT_RETENTION_DAYS: u32 = 365;

/// Identifiant privé IANA d'entreprise utilisé dans le SD-ELEMENT RFC 5424 (`rustmesh@65001`).
pub const SYSLOG_SD_ID: &str = "rustmesh@65001";

/// Erreurs d'intégrité, de sérialisation ou de persistance du journal d'audit.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("erreur d'encodage : {0}")]
    Encode(String),
    #[error("erreur d'entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("ligne JSONL invalide à la ligne {line} : {reason}")]
    ParseLine { line: usize, reason: String },
    #[error("numéro de séquence rompu à l'entrée #{index} (attendu {expected}, reçu {found})")]
    BrokenSequence { index: usize, expected: u64, found: u64 },
    #[error("hash d'origine invalide sur la première entrée (seq=1)")]
    InvalidGenesisHash,
    #[error("chaînage SHA-256 rompu à l'entrée seq={seq} (prev_hash ne correspond pas à l'entrée précédente)")]
    BrokenChain { seq: u64 },
    #[error("hash d'entrée altéré à seq={seq} (attendu {expected}, trouvé {found})")]
    HashMismatch { seq: u64, expected: String, found: String },
    #[error("clé publique inattendue à seq={seq}")]
    UnexpectedSigner { seq: u64 },
    #[error("signature Ed25519 invalide à seq={seq}")]
    BadSignature { seq: u64 },
}

pub type Result<T> = std::result::Result<T, AuditError>;

/// Politique de rétention configurable du journal d'audit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Durée de conservation en jours (défaut : 365 jours / 12 mois).
    pub retention_days: u32,
    /// Nombre maximal d'entrées conservées (`None` = illimité dans la fenêtre de rétention).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<usize>,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            retention_days: DEFAULT_RETENTION_DAYS,
            max_entries: None,
        }
    }
}

impl RetentionPolicy {
    /// Durée de rétention exprimée en secondes.
    pub fn retention_secs(self) -> u64 {
        u64::from(self.retention_days).saturating_mul(86_400)
    }
}

/// Sens d'un transfert de fichier consenti en session de prise en main.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileTransferDirection {
    /// Envoi de l'`Admin` vers l'`Endpoint`.
    Upload,
    /// Récupération depuis l'`Endpoint` vers l'`Admin`.
    Download,
}

impl FileTransferDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }
}

impl fmt::Display for FileTransferDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Événement métier typé inscrit dans le journal d'audit signé.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuditEventKind {
    /// Demande de prise de contrôle à distance (`Admin -> Endpoint`).
    RemoteControlRequested {
        session_id: String,
        kind: RemoteControlKind,
        requested_ttl_secs: u64,
    },
    /// Acceptation explicite par l'`Endpoint`.
    RemoteControlAccepted {
        session_id: String,
        kind: RemoteControlKind,
        granted_ttl_secs: u64,
        #[serde(default)]
        file_transfer_consented: bool,
    },
    /// Refus explicite par l'`Endpoint`.
    RemoteControlDenied {
        session_id: String,
        kind: RemoteControlKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Révocation d'une session active par l'`Endpoint` ou un `Admin`.
    RemoteControlRevoked {
        session_id: String,
        kind: RemoteControlKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Transfert de fichier consenti (chemin relatif, empreinte SHA-256, sens, taille).
    FileTransfer {
        session_id: String,
        path: String,
        sha256: String,
        direction: FileTransferDirection,
        size_bytes: u64,
    },
    /// Promotion ou rétrogradation de rôle (`Endpoint` ↔ `Admin` ou rôle réseau).
    RoleChanged {
        previous_role: String,
        new_role: String,
        promoted: bool,
        auth_method: String,
    },
    /// Modification de la politique réseau distribuée (`NetworkPolicy`).
    NetworkPolicyUpdated {
        policy_version: u64,
        summary: String,
    },
    /// Modification de la politique de Ceinture Egress / Multi-Sites.
    EgressPolicyUpdated {
        mode: String,
        kill_switch_locked: bool,
        filter_enabled: bool,
        sites_count: usize,
    },
    /// Application d'un profil ACL métier Santé (`soignant`, `secretariat`, `imagerie`, `serveurs`).
    HealthPresetApplied {
        preset: String,
        policy_version: u64,
    },
}

impl AuditEventKind {
    /// Identifiant court de type d'événement (utilisé comme `MSGID` RFC 5424).
    pub fn msgid(&self) -> &'static str {
        match self {
            Self::RemoteControlRequested { .. } => "RC_REQUESTED",
            Self::RemoteControlAccepted { .. } => "RC_ACCEPTED",
            Self::RemoteControlDenied { .. } => "RC_DENIED",
            Self::RemoteControlRevoked { .. } => "RC_REVOKED",
            Self::FileTransfer { .. } => "FILE_TRANSFER",
            Self::RoleChanged { .. } => "ROLE_CHANGED",
            Self::NetworkPolicyUpdated { .. } => "NET_POLICY_UPD",
            Self::EgressPolicyUpdated { .. } => "EGRESS_POLICY_UPD",
            Self::HealthPresetApplied { .. } => "HEALTH_PRESET",
        }
    }

    /// Niveau de sévérité Syslog RFC 5424 (0=Emerg .. 7=Debug) ; facility = local0 (16).
    pub fn syslog_severity(&self) -> u8 {
        match self {
            Self::RemoteControlDenied { .. } | Self::RemoteControlRevoked { .. } => 4, // Warning
            Self::RoleChanged { .. }
            | Self::NetworkPolicyUpdated { .. }
            | Self::EgressPolicyUpdated { .. }
            | Self::HealthPresetApplied { .. } => 5, // Notice
            Self::RemoteControlRequested { .. }
            | Self::RemoteControlAccepted { .. }
            | Self::FileTransfer { .. } => 6, // Informational
        }
    }

    /// Niveau de sévérité CEF (0..=10).
    pub fn cef_severity(&self) -> u8 {
        match self {
            Self::RemoteControlDenied { .. } | Self::RemoteControlRevoked { .. } => 6,
            Self::RoleChanged { .. }
            | Self::NetworkPolicyUpdated { .. }
            | Self::EgressPolicyUpdated { .. }
            | Self::HealthPresetApplied { .. } => 4,
            Self::RemoteControlRequested { .. }
            | Self::RemoteControlAccepted { .. }
            | Self::FileTransfer { .. } => 3,
        }
    }

    /// Résumé lisible en une ligne pour le champ `MSG` de Syslog RFC 5424.
    pub fn summary(&self) -> String {
        match self {
            Self::RemoteControlRequested { session_id, kind, requested_ttl_secs } => {
                format!("remote_control_requested session={session_id} kind={kind} ttl={requested_ttl_secs}s")
            }
            Self::RemoteControlAccepted { session_id, kind, granted_ttl_secs, file_transfer_consented } => {
                format!(
                    "remote_control_accepted session={session_id} kind={kind} ttl={granted_ttl_secs}s file_transfer={file_transfer_consented}"
                )
            }
            Self::RemoteControlDenied { session_id, kind, reason } => {
                format!(
                    "remote_control_denied session={session_id} kind={kind} reason={}",
                    reason.as_deref().unwrap_or("none")
                )
            }
            Self::RemoteControlRevoked { session_id, kind, reason } => {
                format!(
                    "remote_control_revoked session={session_id} kind={kind} reason={}",
                    reason.as_deref().unwrap_or("none")
                )
            }
            Self::FileTransfer { session_id, path, sha256, direction, size_bytes } => {
                format!(
                    "file_transfer session={session_id} dir={direction} path={path} bytes={size_bytes} sha256={sha256}"
                )
            }
            Self::RoleChanged { previous_role, new_role, promoted, auth_method } => {
                let kind = if *promoted { "promotion" } else { "demotion" };
                format!("role_{kind} from={previous_role} to={new_role} auth={auth_method}")
            }
            Self::NetworkPolicyUpdated { policy_version, summary } => {
                format!("network_policy_updated version={policy_version} {summary}")
            }
            Self::EgressPolicyUpdated { mode, kill_switch_locked, filter_enabled, sites_count } => {
                format!(
                    "egress_policy_updated mode={mode} kill_switch_locked={kill_switch_locked} filter={filter_enabled} sites={sites_count}"
                )
            }
            Self::HealthPresetApplied { preset, policy_version } => {
                format!("health_preset_applied preset={preset} version={policy_version}")
            }
        }
    }
}

/// Charge utile canonique d'une entrée d'audit (hachée et signée).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPayload {
    pub seq: u64,
    pub timestamp_secs: u64,
    pub mesh_id: String,
    pub node_id: String,
    pub actor: String,
    pub target: String,
    pub event: AuditEventKind,
    pub prev_hash: String,
}

/// Entrée complète du journal d'audit : charge utile + chaînage SHA-256 + signature Ed25519.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAuditEntry {
    pub payload: AuditPayload,
    pub entry_hash: String,
    pub signer_pubkey: Key32,
    pub signature: Sig64,
}

/// Alias canonique pour une entrée du journal d'audit signée.
pub type AuditEntry = SignedAuditEntry;

/// Destination d'expédition temps-réel vers un SIEM ou collecteur Syslog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SiemSink {
    SyslogUdp(SocketAddr),
    SyslogTcp(SocketAddr),
    JsonlFile(PathBuf),
}

/// Rapport de vérification cryptographique d'une chaîne d'audit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub valid: bool,
    pub entries_checked: usize,
    pub first_seq: Option<u64>,
    pub last_seq: Option<u64>,
    pub last_hash: Option<String>,
}

/// Calcule le hash SHA-256 déterministe d'une charge utile d'audit :
/// `SHA-256(prev_hash || CBOR(payload))`.
pub fn compute_entry_hash(payload: &AuditPayload) -> Result<String> {
    let cbor = to_cbor(payload).map_err(|e| AuditError::Encode(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(payload.prev_hash.as_bytes());
    hasher.update(&cbor);
    Ok(hex::encode(hasher.finalize()))
}

/// Vérifie l'intégrité complète d'une séquence d'entrées d'audit :
/// 1. Séquence strictement croissante (`seq == prev.seq + 1`),
/// 2. Si la première entrée a `seq == 1`, son `prev_hash` doit valoir [`GENESIS_HASH`],
/// 3. Chaînage SHA-256 intact (`entry.payload.prev_hash == prev.entry_hash`),
/// 4. Recalcul de `entry_hash` exact (détecte toute altération de champ),
/// 5. Signature Ed25519 valide sous `sig_context::AUDIT_ENTRY` (et clé conforme à `expected_pubkey` si fournie).
pub fn verify_chain(
    entries: &[SignedAuditEntry],
    expected_pubkey: Option<&Key32>,
) -> Result<VerificationReport> {
    if entries.is_empty() {
        return Ok(VerificationReport {
            valid: true,
            entries_checked: 0,
            first_seq: None,
            last_seq: None,
            last_hash: None,
        });
    }

    let mut prev_seq: Option<u64> = None;
    let mut prev_hash: Option<&str> = None;

    for (idx, entry) in entries.iter().enumerate() {
        let seq = entry.payload.seq;
        if let Some(ps) = prev_seq {
            let expected_seq = ps + 1;
            if seq != expected_seq {
                return Err(AuditError::BrokenSequence {
                    index: idx,
                    expected: expected_seq,
                    found: seq,
                });
            }
        } else if seq == 0 {
            return Err(AuditError::BrokenSequence {
                index: idx,
                expected: 1,
                found: 0,
            });
        } else if seq == 1 && entry.payload.prev_hash != GENESIS_HASH {
            return Err(AuditError::InvalidGenesisHash);
        }

        if let Some(ph) = prev_hash
            && entry.payload.prev_hash != ph
        {
            return Err(AuditError::BrokenChain { seq });
        }

        let recomputed = compute_entry_hash(&entry.payload)?;
        if recomputed != entry.entry_hash {
            return Err(AuditError::HashMismatch {
                seq,
                expected: recomputed,
                found: entry.entry_hash.clone(),
            });
        }

        if let Some(expected) = expected_pubkey
            && &entry.signer_pubkey != expected
        {
            return Err(AuditError::UnexpectedSigner { seq });
        }

        mesh_crypto::verify(
            &entry.signer_pubkey,
            sig_context::AUDIT_ENTRY,
            entry.entry_hash.as_bytes(),
            &entry.signature,
        )
        .map_err(|_| AuditError::BadSignature { seq })?;

        prev_seq = Some(seq);
        prev_hash = Some(&entry.entry_hash);
    }

    Ok(VerificationReport {
        valid: true,
        entries_checked: entries.len(),
        first_seq: entries.first().map(|e| e.payload.seq),
        last_seq: entries.last().map(|e| e.payload.seq),
        last_hash: entries.last().map(|e| e.entry_hash.clone()),
    })
}

/// Chaîne d'audit en mémoire, signée Ed25519 et soumise à une politique de rétention.
#[derive(Clone, Debug, Default)]
pub struct AuditChain {
    entries: Vec<SignedAuditEntry>,
    retention: RetentionPolicy,
}

impl AuditChain {
    /// Crée une nouvelle chaîne vide avec la politique de rétention donnée.
    pub fn new(retention: RetentionPolicy) -> Self {
        Self { entries: Vec::new(), retention }
    }

    /// Reconstruit une chaîne depuis des entrées existantes (sans re-vérification automatique).
    pub fn from_entries(entries: Vec<SignedAuditEntry>, retention: RetentionPolicy) -> Self {
        Self { entries, retention }
    }

    /// Politique de rétention courante.
    pub fn retention(&self) -> RetentionPolicy {
        self.retention
    }

    /// Entrées courantes de la chaîne.
    pub fn entries(&self) -> &[SignedAuditEntry] {
        &self.entries
    }

    /// Ajoute un événement, le chaîne au précédent en SHA-256 et le signe en Ed25519.
    #[allow(clippy::too_many_arguments)]
    pub fn append_signed(
        &mut self,
        identity: &DeviceIdentity,
        mesh_id: impl Into<String>,
        node_id: impl Into<String>,
        actor: impl Into<String>,
        target: impl Into<String>,
        event: AuditEventKind,
        timestamp_secs: u64,
    ) -> Result<SignedAuditEntry> {
        let (seq, prev_hash) = match self.entries.last() {
            Some(last) => (last.payload.seq + 1, last.entry_hash.clone()),
            None => (1, GENESIS_HASH.to_string()),
        };

        let payload = AuditPayload {
            seq,
            timestamp_secs,
            mesh_id: mesh_id.into(),
            node_id: node_id.into(),
            actor: actor.into(),
            target: target.into(),
            event,
            prev_hash,
        };
        let entry_hash = compute_entry_hash(&payload)?;
        let signature = identity.sign(sig_context::AUDIT_ENTRY, entry_hash.as_bytes());
        let entry = SignedAuditEntry {
            payload,
            entry_hash,
            signer_pubkey: identity.public(),
            signature,
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Vérifie l'intégrité complète de la chaîne.
    pub fn verify_chain(&self, expected_pubkey: Option<&Key32>) -> Result<VerificationReport> {
        verify_chain(&self.entries, expected_pubkey)
    }

    /// Applique la politique de rétention (`retention_days` et `max_entries`) et retourne
    /// le nombre d'entrées expirées purgées en tête de chaîne.
    pub fn apply_retention(&mut self, now_secs: u64) -> usize {
        let before = self.entries.len();
        let cutoff = now_secs.saturating_sub(self.retention.retention_secs());
        let first_keep = self
            .entries
            .iter()
            .position(|e| e.payload.timestamp_secs >= cutoff)
            .unwrap_or(self.entries.len());
        if first_keep > 0 {
            self.entries.drain(0..first_keep);
        }
        if let Some(max) = self.retention.max_entries
            && self.entries.len() > max
        {
            let drop_n = self.entries.len() - max;
            self.entries.drain(0..drop_n);
        }
        before - self.entries.len()
    }

    /// Exporte la chaîne au format JSON Lines (SIEM).
    pub fn export_jsonl(&self) -> Result<String> {
        export_jsonl(&self.entries)
    }

    /// Exporte la chaîne au format Syslog RFC 5424.
    pub fn export_syslog_rfc5424(&self, hostname: &str, app_name: &str) -> String {
        export_syslog_rfc5424(&self.entries, hostname, app_name)
    }

    /// Exporte la chaîne au format SIEM **CEF** (`Common Event Format`).
    pub fn export_cef(&self, device_version: &str) -> String {
        export_cef(&self.entries, device_version)
    }
}

/// Stockage persistant JSONL (`0600`) du journal d'audit chaîné et signé.
#[derive(Clone, Debug)]
pub struct AuditStore {
    path: PathBuf,
    retention: RetentionPolicy,
}

impl AuditStore {
    pub fn open(path: impl Into<PathBuf>, retention: RetentionPolicy) -> Self {
        Self { path: path.into(), retention }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn retention(&self) -> RetentionPolicy {
        self.retention
    }

    /// Charge toutes les entrées depuis le fichier JSONL (vide si absent).
    pub fn load_entries(&self) -> Result<Vec<SignedAuditEntry>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(&self.path)?;
        let mut entries = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: SignedAuditEntry = serde_json::from_str(trimmed).map_err(|e| {
                AuditError::ParseLine { line: idx + 1, reason: e.to_string() }
            })?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Ajoute une entrée chaînée et signée à la fin du fichier JSONL (permissions `0600`).
    #[allow(clippy::too_many_arguments)]
    pub fn append_signed(
        &self,
        identity: &DeviceIdentity,
        mesh_id: impl Into<String>,
        node_id: impl Into<String>,
        actor: impl Into<String>,
        target: impl Into<String>,
        event: AuditEventKind,
        timestamp_secs: u64,
    ) -> Result<SignedAuditEntry> {
        let existing = self.load_entries()?;
        let mut chain = AuditChain::from_entries(existing, self.retention);
        let entry = chain.append_signed(identity, mesh_id, node_id, actor, target, event, timestamp_secs)?;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new().create(true).append(true).open(&self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
        }
        let line = serde_json::to_string(&entry).map_err(|e| AuditError::Encode(e.to_string()))?;
        writeln!(file, "{line}")?;
        Ok(entry)
    }

    /// Vérifie l'intégrité cryptographique complète du fichier sur disque.
    pub fn verify(&self, expected_pubkey: Option<&Key32>) -> Result<VerificationReport> {
        let entries = self.load_entries()?;
        verify_chain(&entries, expected_pubkey)
    }

    /// Purge les entrées hors fenêtre de rétention et réécrit le fichier atomiquement.
    pub fn apply_retention(&self, now_secs: u64) -> Result<usize> {
        let entries = self.load_entries()?;
        let mut chain = AuditChain::from_entries(entries, self.retention);
        let removed = chain.apply_retention(now_secs);
        if removed > 0 {
            let content = chain.export_jsonl()?;
            if let Some(parent) = self.path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&self.path, content)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
            }
        }
        Ok(removed)
    }

    /// Exporte le journal en JSON Lines (SIEM).
    pub fn export_jsonl(&self) -> Result<String> {
        let entries = self.load_entries()?;
        export_jsonl(&entries)
    }

    /// Exporte le journal en Syslog RFC 5424.
    pub fn export_syslog_rfc5424(&self, hostname: &str, app_name: &str) -> Result<String> {
        let entries = self.load_entries()?;
        Ok(export_syslog_rfc5424(&entries, hostname, app_name))
    }

    /// Exporte le journal au format SIEM **CEF** (`Common Event Format`).
    pub fn export_cef(&self, device_version: &str) -> Result<String> {
        let entries = self.load_entries()?;
        Ok(export_cef(&entries, device_version))
    }

    /// Expédie une entrée d'audit vers un collecteur SIEM/Syslog (`SyslogUdp`, `SyslogTcp`, ou `JsonlFile`).
    pub fn forward_entry(
        &self,
        entry: &AuditEntry,
        sink: &SiemSink,
        hostname: &str,
    ) -> Result<()> {
        forward_entry(entry, sink, hostname)
    }
}

// ---------------------------------------------------------------------------
// Exporteurs SIEM (JSON Lines) & Syslog RFC 5424
// ---------------------------------------------------------------------------

/// Exporte une tranche d'entrées au format JSON Lines (une entrée JSON par ligne).
pub fn export_jsonl(entries: &[SignedAuditEntry]) -> Result<String> {
    let mut out = String::new();
    for entry in entries {
        let line = serde_json::to_string(entry).map_err(|e| AuditError::Encode(e.to_string()))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Exporte une tranche d'entrées au format **Syslog RFC 5424** avec `SD-ELEMENT` structuré
/// (`[rustmesh@65001 ...]`).
pub fn export_syslog_rfc5424(
    entries: &[SignedAuditEntry],
    hostname: &str,
    app_name: &str,
) -> String {
    let host = sanitize_syslog_token(hostname, "-");
    let app = sanitize_syslog_token(app_name, "rust-mesh");
    let mut out = String::new();

    for entry in entries {
        // Facility local0 = 16 -> PRI = 16 * 8 + severity
        let pri = 16u16 * 8 + u16::from(entry.payload.event.syslog_severity());
        let ts = format_rfc3339_utc(entry.payload.timestamp_secs);
        let msgid = entry.payload.event.msgid();

        let mut sd_params = vec![
            format!("seq=\"{}\"", entry.payload.seq),
            format!("mesh=\"{}\"", escape_sd_value(&entry.payload.mesh_id)),
            format!("node=\"{}\"", escape_sd_value(&entry.payload.node_id)),
            format!("actor=\"{}\"", escape_sd_value(&entry.payload.actor)),
            format!("target=\"{}\"", escape_sd_value(&entry.payload.target)),
            format!("hash=\"{}\"", escape_sd_value(&entry.entry_hash)),
            format!("prev_hash=\"{}\"", escape_sd_value(&entry.payload.prev_hash)),
            format!("sig=\"{}\"", escape_sd_value(&entry.signature.to_base64())),
        ];

        if let AuditEventKind::FileTransfer { path, sha256, direction, size_bytes, .. } =
            &entry.payload.event
        {
            sd_params.push(format!("file_path=\"{}\"", escape_sd_value(path)));
            sd_params.push(format!("file_sha256=\"{}\"", escape_sd_value(sha256)));
            sd_params.push(format!("file_dir=\"{direction}\""));
            sd_params.push(format!("file_bytes=\"{size_bytes}\""));
        }

        let sd_element = format!("[{SYSLOG_SD_ID} {}]", sd_params.join(" "));
        let msg = entry.payload.event.summary().replace(['\r', '\n'], " ");

        // RFC 5424 : <PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD SP MSG
        out.push_str(&format!("<{pri}>1 {ts} {host} {app} - {msgid} {sd_element} {msg}\n"));
    }

    out
}

/// Exporte une tranche d'entrées au format SIEM **CEF** (`CEF:0|Mortier|MVM|<version>|<kind>|<summary>|<severity>|...`).
pub fn export_cef(entries: &[SignedAuditEntry], device_version: &str) -> String {
    let ver = escape_cef_header(device_version);
    let mut out = String::new();

    for entry in entries {
        let kind = escape_cef_header(entry.payload.event.msgid());
        let summary = escape_cef_header(&entry.payload.event.summary());
        let severity = entry.payload.event.cef_severity();
        let rt_ms = entry.payload.timestamp_secs.saturating_mul(1000);

        let mut ext = format!(
            "rt={rt_ms} seq={} mesh={} node={} suser={} duser={} cs1={} cs1Label=entryHash cs2={} cs2Label=prevHash cs3={} cs3Label=sig",
            entry.payload.seq,
            escape_cef_ext(&entry.payload.mesh_id),
            escape_cef_ext(&entry.payload.node_id),
            escape_cef_ext(&entry.payload.actor),
            escape_cef_ext(&entry.payload.target),
            escape_cef_ext(&entry.entry_hash),
            escape_cef_ext(&entry.payload.prev_hash),
            escape_cef_ext(&entry.signature.to_base64()),
        );

        if let AuditEventKind::FileTransfer { path, sha256, direction, size_bytes, .. } =
            &entry.payload.event
        {
            ext.push_str(&format!(
                " fname={} fileHash={} fsize={} cs4={} cs4Label=fileDirection",
                escape_cef_ext(path),
                escape_cef_ext(sha256),
                size_bytes,
                escape_cef_ext(direction.as_str()),
            ));
        }

        out.push_str(&format!("CEF:0|Mortier|MVM|{ver}|{kind}|{summary}|{severity}|{ext}\n"));
    }

    out
}

/// Expédie une entrée d'audit vers un [`SiemSink`] (Syslog RFC 5424 UDP/TCP ou append JSONL).
pub fn forward_entry(entry: &AuditEntry, sink: &SiemSink, hostname: &str) -> Result<()> {
    match sink {
        SiemSink::SyslogUdp(addr) => {
            let line = export_syslog_rfc5424(std::slice::from_ref(entry), hostname, "rust-mesh");
            let payload = line.trim_end_matches('\n');
            let bind_addr = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            let sock = UdpSocket::bind(bind_addr)?;
            sock.send_to(payload.as_bytes(), addr)?;
            Ok(())
        }
        SiemSink::SyslogTcp(addr) => {
            let line = export_syslog_rfc5424(std::slice::from_ref(entry), hostname, "rust-mesh");
            let mut stream = TcpStream::connect_timeout(addr, Duration::from_secs(5))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            stream.write_all(line.as_bytes())?;
            stream.flush()?;
            Ok(())
        }
        SiemSink::JsonlFile(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
            let line = serde_json::to_string(entry).map_err(|e| AuditError::Encode(e.to_string()))?;
            writeln!(file, "{line}")?;
            Ok(())
        }
    }
}

/// Échappe un champ d'en-tête CEF (`\` -> `\\`, `|` -> `\|`, retours à la ligne -> espace).
fn escape_cef_header(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Échappe une valeur d'extension CEF (`\` -> `\\`, `=` -> `\=`, `\n` -> `\n`, `\r` -> `\r`).
fn escape_cef_ext(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

/// Échappe une valeur `PARAM-VALUE` selon RFC 5424 §6.3.3 (`\`, `"`, `]`).
fn escape_sd_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            ']' => out.push_str("\\]"),
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_syslog_token(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic() && !c.is_ascii_whitespace())
        .take(64)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// Convertit un horodatage UNIX (secondes UTC) en chaîne RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`)
/// sans dépendance externe (algorithme civil de Howard Hinnant).
pub fn format_rfc3339_utc(timestamp_secs: u64) -> String {
    let secs_of_day = timestamp_secs % 86_400;
    let days = (timestamp_secs / 86_400) as i64;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chaine_signee_ed25519_et_detection_falsification() {
        let id = DeviceIdentity::generate().unwrap();
        let other = DeviceIdentity::generate().unwrap();
        let mut chain = AuditChain::new(RetentionPolicy::default());
        assert_eq!(chain.retention().retention_days, 365);

        chain
            .append_signed(
                &id,
                "mesh-sante-1",
                "node-admin",
                "dr.dupont",
                "poste-bloc-2",
                AuditEventKind::RemoteControlRequested {
                    session_id: "sess-01".into(),
                    kind: RemoteControlKind::Screen,
                    requested_ttl_secs: 1800,
                },
                1_765_000_000,
            )
            .unwrap();

        chain
            .append_signed(
                &id,
                "mesh-sante-1",
                "node-admin",
                "poste-bloc-2",
                "dr.dupont",
                AuditEventKind::RemoteControlAccepted {
                    session_id: "sess-01".into(),
                    kind: RemoteControlKind::Screen,
                    granted_ttl_secs: 900,
                    file_transfer_consented: true,
                },
                1_765_000_010,
            )
            .unwrap();

        chain
            .append_signed(
                &id,
                "mesh-sante-1",
                "node-admin",
                "dr.dupont",
                "poste-bloc-2",
                AuditEventKind::FileTransfer {
                    session_id: "sess-01".into(),
                    path: "rapports/irm-2026.pdf".into(),
                    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                    direction: FileTransferDirection::Upload,
                    size_bytes: 42_000,
                },
                1_765_000_020,
            )
            .unwrap();

        let report = chain.verify_chain(Some(&id.public())).unwrap();
        assert!(report.valid);
        assert_eq!(report.entries_checked, 3);
        assert_eq!(report.first_seq, Some(1));
        assert_eq!(report.last_seq, Some(3));
        assert!(report.last_hash.is_some());

        // Mauvaise clé publique attendue -> refusé
        assert!(matches!(
            chain.verify_chain(Some(&other.public())),
            Err(AuditError::UnexpectedSigner { seq: 1 })
        ));

        // 1. Altération d'un champ de payload -> HashMismatch
        let mut tampered_payload = chain.entries().to_vec();
        tampered_payload[1].payload.actor = "intrus".into();
        assert!(matches!(
            verify_chain(&tampered_payload, None),
            Err(AuditError::HashMismatch { seq: 2, .. })
        ));

        // 2. Recalcul du hash sans la bonne clé privée (signature falsifiée) -> BadSignature
        let mut forged = chain.entries().to_vec();
        forged[1].payload.actor = "intrus".into();
        forged[1].entry_hash = compute_entry_hash(&forged[1].payload).unwrap();
        assert!(matches!(
            verify_chain(&forged, None),
            Err(AuditError::BadSignature { seq: 2 })
        ));

        // 3. Suppression d'une entrée intermédiaire -> BrokenSequence
        let mut deleted = chain.entries().to_vec();
        deleted.remove(1);
        assert!(matches!(
            verify_chain(&deleted, None),
            Err(AuditError::BrokenSequence { index: 1, expected: 2, found: 3 })
        ));

        // 4. Altération du prev_hash -> BrokenChain
        let mut broken_prev = chain.entries().to_vec();
        broken_prev[2].payload.prev_hash = GENESIS_HASH.into();
        assert!(matches!(
            verify_chain(&broken_prev, None),
            Err(AuditError::BrokenChain { seq: 3 })
        ));
    }

    #[test]
    fn retention_365_jours_et_verification_apres_purge() {
        let id = DeviceIdentity::generate().unwrap();
        let mut chain = AuditChain::new(RetentionPolicy { retention_days: 365, max_entries: None });

        let day = 86_400u64;
        let t0 = 1_700_000_000u64;
        // Entrée ancienne (400 jours avant now)
        chain
            .append_signed(
                &id,
                "m",
                "n",
                "admin",
                "ep",
                AuditEventKind::RoleChanged {
                    previous_role: "endpoint".into(),
                    new_role: "admin".into(),
                    promoted: true,
                    auth_method: "oidc".into(),
                },
                t0,
            )
            .unwrap();
        // Entrée récente (10 jours avant now)
        chain
            .append_signed(
                &id,
                "m",
                "n",
                "admin",
                "m",
                AuditEventKind::HealthPresetApplied { preset: "soignant".into(), policy_version: 2 },
                t0 + 390 * day,
            )
            .unwrap();

        let removed = chain.apply_retention(t0 + 400 * day);
        assert_eq!(removed, 1);
        assert_eq!(chain.entries().len(), 1);
        assert_eq!(chain.entries()[0].payload.seq, 2);

        // La chaîne résiduelle reste cryptographiquement vérifiable
        let report = chain.verify_chain(Some(&id.public())).unwrap();
        assert!(report.valid);
        assert_eq!(report.entries_checked, 1);
        assert_eq!(report.first_seq, Some(2));
    }

    #[test]
    fn export_jsonl_et_syslog_rfc5424() {
        let id = DeviceIdentity::generate().unwrap();
        let mut chain = AuditChain::new(RetentionPolicy::default());
        chain
            .append_signed(
                &id,
                "mesh-chu",
                "adm-1",
                "admin\"1]",
                "poste-radio",
                AuditEventKind::FileTransfer {
                    session_id: "s-42".into(),
                    path: "dicom/scan.dcm".into(),
                    sha256: "deadbeef".into(),
                    direction: FileTransferDirection::Download,
                    size_bytes: 1024,
                },
                1_700_000_000, // 2023-11-14T22:13:20Z
            )
            .unwrap();

        // JSON Lines
        let jsonl = chain.export_jsonl().unwrap();
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: SignedAuditEntry = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed, chain.entries()[0]);

        // Syslog RFC 5424
        let syslog = chain.export_syslog_rfc5424("chu-gw-01", "rust-mesh");
        let sline = syslog.lines().next().unwrap();
        assert!(sline.starts_with("<134>1 2023-11-14T22:13:20Z chu-gw-01 rust-mesh - FILE_TRANSFER [rustmesh@65001 "));
        assert!(sline.contains("actor=\"admin\\\"1\\]\""));
        assert!(sline.contains("file_path=\"dicom/scan.dcm\""));
        assert!(sline.contains("file_sha256=\"deadbeef\""));
        assert!(sline.contains("file_dir=\"download\""));
        assert!(sline.contains("file_bytes=\"1024\""));
    }

    #[test]
    fn store_persistant_disque_et_detection_altération() {
        let dir = std::env::temp_dir().join(format!(
            "rm-audit-store-{}",
            mesh_core::NodeId::random().unwrap().short()
        ));
        let path = dir.join("signed-audit.jsonl");
        let id = DeviceIdentity::generate().unwrap();
        let store = AuditStore::open(&path, RetentionPolicy::default());

        store
            .append_signed(
                &id,
                "m1",
                "n1",
                "alice",
                "bob",
                AuditEventKind::RemoteControlRevoked {
                    session_id: "s1".into(),
                    kind: RemoteControlKind::Ssh,
                    reason: Some("fin d'intervention".into()),
                },
                1_765_000_100,
            )
            .unwrap();

        let rep = store.verify(Some(&id.public())).unwrap();
        assert!(rep.valid);
        assert_eq!(rep.entries_checked, 1);

        // Altération directe sur disque détectée
        let raw = fs::read_to_string(&path).unwrap().replace("alice", "mallory");
        fs::write(&path, raw).unwrap();
        assert!(store.verify(Some(&id.public())).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_rfc3339_dates_connues() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn export_cef_et_echappement_siem() {
        let id = DeviceIdentity::generate().unwrap();
        let mut chain = AuditChain::new(RetentionPolicy::default());
        chain
            .append_signed(
                &id,
                "mesh=chu\\nord",
                "adm-1",
                "dr=dupont\nligne2",
                "poste|bloc\\2",
                AuditEventKind::RemoteControlDenied {
                    session_id: "sess=9".into(),
                    kind: RemoteControlKind::Screen,
                    reason: Some("refus|utilisateur\navec=egal\\slash".into()),
                },
                1_765_000_000,
            )
            .unwrap();

        let cef = chain.export_cef("0.14.1");
        let line = cef.lines().next().unwrap();
        assert!(line.starts_with("CEF:0|Mortier|MVM|0.14.1|RC_DENIED|"));
        // Échappement d'en-tête (| et \ et \n)
        assert!(line.contains("refus\\|utilisateur avec=egal\\\\slash|6|"));
        // Échappement des extensions (=, \, \n)
        assert!(line.contains("mesh=mesh\\=chu\\\\nord "));
        assert!(line.contains("suser=dr\\=dupont\\nligne2 "));
        assert!(line.contains("duser=poste|bloc\\\\2 "));
        assert!(line.contains("seq=1 "));
        assert!(line.contains("cs1Label=entryHash "));

        // Export CEF depuis AuditStore
        let dir = std::env::temp_dir().join(format!(
            "rm-audit-cef-{}",
            mesh_core::NodeId::random().unwrap().short()
        ));
        let store = AuditStore::open(dir.join("audit.jsonl"), RetentionPolicy::default());
        store
            .append_signed(
                &id,
                "m1",
                "n1",
                "alice",
                "bob",
                AuditEventKind::HealthPresetApplied {
                    preset: "soignant".into(),
                    policy_version: 4,
                },
                1_765_000_010,
            )
            .unwrap();
        let store_cef = store.export_cef("0.14.1").unwrap();
        assert!(store_cef.starts_with("CEF:0|Mortier|MVM|0.14.1|HEALTH_PRESET|"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn forward_entry_vers_udp_tcp_et_jsonl() {
        use std::io::Read;
        use std::net::TcpListener;

        let dir = std::env::temp_dir().join(format!(
            "rm-audit-fwd-{}",
            mesh_core::NodeId::random().unwrap().short()
        ));
        let store = AuditStore::open(dir.join("audit.jsonl"), RetentionPolicy::default());
        let id = DeviceIdentity::generate().unwrap();
        let entry = store
            .append_signed(
                &id,
                "mesh-chu",
                "gw-1",
                "admin-1",
                "poste-bloc",
                AuditEventKind::RemoteControlAccepted {
                    session_id: "s-99".into(),
                    kind: RemoteControlKind::Ssh,
                    granted_ttl_secs: 900,
                    file_transfer_consented: false,
                },
                1_700_000_000,
            )
            .unwrap();

        // 1. Syslog UDP local
        let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_srv.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        store
            .forward_entry(&entry, &SiemSink::SyslogUdp(udp_addr), "chu-gw-01")
            .unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = udp_srv.recv_from(&mut buf).unwrap();
        let udp_msg = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(udp_msg.starts_with("<134>1 2023-11-14T22:13:20Z chu-gw-01 rust-mesh - RC_ACCEPTED [rustmesh@65001 "));
        assert!(udp_msg.contains("seq=\"1\""));

        // 2. Syslog TCP local
        let tcp_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = tcp_srv.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut conn, _) = tcp_srv.accept().unwrap();
            let mut s = String::new();
            conn.read_to_string(&mut s).unwrap();
            s
        });
        store
            .forward_entry(&entry, &SiemSink::SyslogTcp(tcp_addr), "chu-gw-01")
            .unwrap();
        let tcp_msg = handle.join().unwrap();
        assert!(tcp_msg.starts_with("<134>1 2023-11-14T22:13:20Z chu-gw-01 rust-mesh - RC_ACCEPTED [rustmesh@65001 "));
        assert!(tcp_msg.ends_with('\n'));

        // 3. Append JSONL
        let sink_path = dir.join("siem-forward.jsonl");
        store
            .forward_entry(&entry, &SiemSink::JsonlFile(sink_path.clone()), "chu-gw-01")
            .unwrap();
        let dumped = fs::read_to_string(&sink_path).unwrap();
        let parsed: AuditEntry = serde_json::from_str(dumped.trim()).unwrap();
        assert_eq!(parsed, entry);

        let _ = fs::remove_dir_all(&dir);
    }
}
