//! Protocole P2P de Prise en Main Enrichie (`v0.14.0`) — circule directement dans le tunnel
//! WireGuard post-quantique (zéro serveur tiers).
//!
//! Tous les messages sont typés, bornés et sérialisables en **CBOR** (`encode_cbor` / `decode_cbor`)
//! comme en **JSON** (`serde_json`) :
//! - **Curseur distant visible & annotations** : [`RemoteCursorMove`], [`RemoteAnnotation`]
//!   (pointeur, flèche, surlignage affiché sur l'écran de l'`Endpoint`).
//! - **Signalisation WebRTC P2P Audio/Vidéo** : [`MediaOffer`], [`MediaAnswer`],
//!   [`MediaIceCandidate`], [`MediaMuteToggle`].
//! - **Mini-chat support P2P** : [`SupportChatMessage`] lié à la session active.
//! - **Explorateur & Transfert de fichiers consenti** : [`FsListReq`], [`FsListResp`],
//!   [`FsChunkUpload`], [`FsChunkDownload`], [`FsTransferAck`], soumis au consentement explicite
//!   (`file_transfer_consented: bool`), protégés contre le *path traversal* et tracés
//!   automatiquement dans le journal d'audit signé Ed25519 ([`mesh_audit::AuditChain`]).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use mesh_audit::{AuditChain, AuditEventKind, FileTransferDirection, SignedAuditEntry};
use mesh_core::{ByteBuf, MeshId, NodeId, from_cbor, to_cbor};
use mesh_crypto::DeviceIdentity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Longueur maximale d'un message de chat support (caractères).
pub const MAX_CHAT_LEN: usize = 2000;
/// Taille maximale d'un SDP WebRTC (64 Kio).
pub const MAX_SDP_BYTES: usize = 64 * 1024;
/// Taille maximale d'un candidat ICE.
pub const MAX_ICE_BYTES: usize = 2048;
/// Taille maximale d'un fragment de fichier transféré (256 Kio).
pub const MAX_FS_CHUNK_BYTES: usize = 256 * 1024;
/// Taille maximale par défaut d'un fichier transféré en session (100 Mio).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// Longueur maximale d'un chemin relatif d'explorateur/transfert.
pub const MAX_REL_PATH_LEN: usize = 512;

/// Erreurs de validation, de consentement ou de sécurité du protocole de prise en main enrichie.
#[derive(Debug, thiserror::Error)]
pub enum RemoteSupportError {
    #[error("encodage CBOR : {0}")]
    Encode(String),
    #[error("décodage CBOR : {0}")]
    Decode(String),
    #[error("identifiant de session incohérent (attendu {expected}, reçu {found})")]
    SessionMismatch { expected: String, found: String },
    #[error("paramètre invalide : {0}")]
    InvalidPayload(String),
    #[error("transfert de fichiers refusé : consentement explicite de l'Endpoint requis")]
    FileTransferNotConsented,
    #[error("chemin interdit (path traversal ou chemin absolu) : {0}")]
    PathTraversal(String),
    #[error("taille de fichier ou fragment hors limites ({size} > {max} octets)")]
    SizeLimitExceeded { size: u64, max: u64 },
    #[error("empreinte SHA-256 incohérente pour le transfert {transfer_id}")]
    ChecksumMismatch { transfer_id: String },
    #[error("erreur journal d'audit : {0}")]
    Audit(#[from] mesh_audit::AuditError),
}

pub type Result<T> = std::result::Result<T, RemoteSupportError>;

// ---------------------------------------------------------------------------
// Messages typés (CBOR & JSON)
// ---------------------------------------------------------------------------

/// Type d'annotation visuelle affichée en surimpression sur l'écran de l'`Endpoint`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnotationKind {
    Pointer,
    Arrow,
    Highlight,
    Clear,
}

/// Déplacement du curseur distant visible sur l'écran de l'`Endpoint` (coordonnées normalisées `0.0..=1.0`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RemoteCursorMove {
    pub session_id: String,
    pub x: f32,
    pub y: f32,
    pub visible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub timestamp_ms: u64,
}

/// Annotation graphique temporaire (pointeur, flèche, zone surlignée ou effacement).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RemoteAnnotation {
    pub session_id: String,
    pub annotation_id: String,
    pub kind: AnnotationKind,
    pub x: f32,
    pub y: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_x: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_y: Option<f32>,
    pub color: String,
    pub ttl_ms: u32,
    pub timestamp_ms: u64,
}

/// Offre SDP WebRTC P2P Audio/Vidéo (transit uniquement dans le tunnel WireGuard PQ).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaOffer {
    pub session_id: String,
    pub sdp: String,
    pub audio: bool,
    pub video: bool,
    pub timestamp_ms: u64,
}

/// Réponse SDP WebRTC P2P Audio/Vidéo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaAnswer {
    pub session_id: String,
    pub sdp: String,
    pub audio: bool,
    pub video: bool,
    pub timestamp_ms: u64,
}

/// Candidat ICE P2P (adresses internes du mesh uniquement).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaIceCandidate {
    pub session_id: String,
    pub candidate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdp_mid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdp_mline_index: Option<u16>,
    pub timestamp_ms: u64,
}

/// Bascule sourdine micro / caméra pendant la session WebRTC P2P.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMuteToggle {
    pub session_id: String,
    pub audio_muted: bool,
    pub video_muted: bool,
    pub timestamp_ms: u64,
}

/// Message de mini-chat support P2P lié à la session de prise en main active.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportChatMessage {
    pub session_id: String,
    pub message_id: String,
    pub sender_node_id: NodeId,
    pub sender_name: String,
    pub text: String,
    pub timestamp_ms: u64,
}

/// Entrée de répertoire renvoyée par l'explorateur de fichiers consenti.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsEntry {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_secs: Option<u64>,
}

/// Demande de listage d'un répertoire relatif sous la racine autorisée.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsListReq {
    pub session_id: String,
    pub path: String,
}

/// Réponse de listage de répertoire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsListResp {
    pub session_id: String,
    pub path: String,
    #[serde(default)]
    pub entries: Vec<FsEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Fragment de fichier envoyé (`Admin -> Endpoint`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsChunkUpload {
    pub session_id: String,
    pub transfer_id: String,
    pub path: String,
    pub offset: u64,
    pub total_size: u64,
    pub data: ByteBuf,
    pub eof: bool,
    /// Empreinte SHA-256 hexadécimale du fichier complet (recommandée sur le dernier fragment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Fragment de fichier téléchargé (`Endpoint -> Admin`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsChunkDownload {
    pub session_id: String,
    pub transfer_id: String,
    pub path: String,
    pub offset: u64,
    pub total_size: u64,
    pub data: ByteBuf,
    pub eof: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Acquittement d'un transfert de fichier (succès avec empreinte SHA-256 vérifiée ou refus/erreur).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsTransferAck {
    pub session_id: String,
    pub transfer_id: String,
    pub path: String,
    pub direction: FileTransferDirection,
    pub accepted: bool,
    pub bytes_received: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Enveloppe unique de tous les messages de Prise en Main Enrichie P2P.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteSupportMessage {
    RemoteCursorMove(RemoteCursorMove),
    RemoteAnnotation(RemoteAnnotation),
    MediaOffer(MediaOffer),
    MediaAnswer(MediaAnswer),
    MediaIceCandidate(MediaIceCandidate),
    MediaMuteToggle(MediaMuteToggle),
    SupportChatMessage(SupportChatMessage),
    FsListReq(FsListReq),
    FsListResp(FsListResp),
    FsChunkUpload(FsChunkUpload),
    FsChunkDownload(FsChunkDownload),
    FsTransferAck(FsTransferAck),
}

impl RemoteSupportMessage {
    /// Identifiant de session porté par le message.
    pub fn session_id(&self) -> &str {
        match self {
            Self::RemoteCursorMove(m) => &m.session_id,
            Self::RemoteAnnotation(m) => &m.session_id,
            Self::MediaOffer(m) => &m.session_id,
            Self::MediaAnswer(m) => &m.session_id,
            Self::MediaIceCandidate(m) => &m.session_id,
            Self::MediaMuteToggle(m) => &m.session_id,
            Self::SupportChatMessage(m) => &m.session_id,
            Self::FsListReq(m) => &m.session_id,
            Self::FsListResp(m) => &m.session_id,
            Self::FsChunkUpload(m) => &m.session_id,
            Self::FsChunkDownload(m) => &m.session_id,
            Self::FsTransferAck(m) => &m.session_id,
        }
    }

    /// Sérialise le message en CBOR.
    pub fn encode_cbor(&self) -> Result<Vec<u8>> {
        to_cbor(self).map_err(|e| RemoteSupportError::Encode(e.to_string()))
    }

    /// Désérialise un message depuis CBOR.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self> {
        from_cbor(bytes).map_err(|e| RemoteSupportError::Decode(e.to_string()))
    }

    /// Valide les bornes et invariants syntaxiques du message (coordonnées, longueurs, anti-DoS).
    pub fn validate(&self) -> Result<()> {
        if self.session_id().trim().is_empty() || self.session_id().len() > 64 {
            return Err(RemoteSupportError::InvalidPayload("session_id vide ou trop long".into()));
        }
        match self {
            Self::RemoteCursorMove(m) => {
                check_unit_coord(m.x, "x")?;
                check_unit_coord(m.y, "y")?;
                if let Some(lbl) = &m.label
                    && lbl.chars().count() > 64
                {
                    return Err(RemoteSupportError::InvalidPayload("label curseur > 64 caractères".into()));
                }
            }
            Self::RemoteAnnotation(m) => {
                check_unit_coord(m.x, "x")?;
                check_unit_coord(m.y, "y")?;
                if let Some(ex) = m.end_x {
                    check_unit_coord(ex, "end_x")?;
                }
                if let Some(ey) = m.end_y {
                    check_unit_coord(ey, "end_y")?;
                }
                if !is_valid_hex_color(&m.color) {
                    return Err(RemoteSupportError::InvalidPayload(format!(
                        "couleur d'annotation invalide « {} » (attendu #RRGGBB)",
                        m.color
                    )));
                }
            }
            Self::MediaOffer(m) => {
                if m.sdp.is_empty() || m.sdp.len() > MAX_SDP_BYTES {
                    return Err(RemoteSupportError::InvalidPayload("SDP MediaOffer vide ou hors limites".into()));
                }
            }
            Self::MediaAnswer(m) => {
                if m.sdp.is_empty() || m.sdp.len() > MAX_SDP_BYTES {
                    return Err(RemoteSupportError::InvalidPayload("SDP MediaAnswer vide ou hors limites".into()));
                }
            }
            Self::MediaIceCandidate(m) => {
                if m.candidate.is_empty() || m.candidate.len() > MAX_ICE_BYTES {
                    return Err(RemoteSupportError::InvalidPayload("candidat ICE vide ou hors limites".into()));
                }
            }
            Self::MediaMuteToggle(_) => {}
            Self::SupportChatMessage(m) => {
                if m.text.is_empty() || m.text.chars().count() > MAX_CHAT_LEN {
                    return Err(RemoteSupportError::InvalidPayload(format!(
                        "message chat vide ou > {MAX_CHAT_LEN} caractères"
                    )));
                }
            }
            Self::FsListReq(m) => {
                let _ = sanitize_rel_path(&m.path)?;
            }
            Self::FsListResp(m) => {
                let _ = sanitize_rel_path(&m.path)?;
            }
            Self::FsChunkUpload(m) => {
                let _ = sanitize_rel_path(&m.path)?;
                if m.data.0.len() > MAX_FS_CHUNK_BYTES {
                    return Err(RemoteSupportError::SizeLimitExceeded {
                        size: m.data.0.len() as u64,
                        max: MAX_FS_CHUNK_BYTES as u64,
                    });
                }
            }
            Self::FsChunkDownload(m) => {
                let _ = sanitize_rel_path(&m.path)?;
                if m.data.0.len() > MAX_FS_CHUNK_BYTES {
                    return Err(RemoteSupportError::SizeLimitExceeded {
                        size: m.data.0.len() as u64,
                        max: MAX_FS_CHUNK_BYTES as u64,
                    });
                }
            }
            Self::FsTransferAck(m) => {
                let _ = sanitize_rel_path(&m.path)?;
            }
        }
        Ok(())
    }
}

fn check_unit_coord(v: f32, name: &str) -> Result<()> {
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        return Err(RemoteSupportError::InvalidPayload(format!(
            "coordonnée {name} hors [0.0, 1.0] : {v}"
        )));
    }
    Ok(())
}

fn is_valid_hex_color(c: &str) -> bool {
    let b = c.as_bytes();
    (b.len() == 7 || b.len() == 9) && b[0] == b'#' && b[1..].iter().all(|x| x.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// Anti-path-traversal & contrôleur de session P2P avec audit signé
// ---------------------------------------------------------------------------

/// Assainit un chemin relatif d'explorateur ou de transfert de fichiers.
///
/// Refuse systématiquement :
/// - les octets nuls (`\0`),
/// - les chemins dépassant [`MAX_REL_PATH_LEN`],
/// - les séparateurs Windows (`\`) et préfixes de lecteur (`C:...`),
/// - les chemins absolus (`/etc/passwd`),
/// - tout composant parent (`..`).
///
/// Retourne un [`PathBuf`] strictement relatif (vide pour `"."` ou `""`).
pub fn sanitize_rel_path(raw: &str) -> Result<PathBuf> {
    if raw.len() > MAX_REL_PATH_LEN {
        return Err(RemoteSupportError::PathTraversal("chemin trop long".into()));
    }
    if raw.contains('\0') || raw.contains('\\') {
        return Err(RemoteSupportError::PathTraversal(raw.to_string()));
    }
    if raw.starts_with('/') {
        return Err(RemoteSupportError::PathTraversal(raw.to_string()));
    }
    // Rejet explicite des préfixes de lecteur Windows (ex. "C:foo" ou "C:/Windows")
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(RemoteSupportError::PathTraversal(raw.to_string()));
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    return Err(RemoteSupportError::PathTraversal(raw.to_string()));
                }
                clean.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RemoteSupportError::PathTraversal(raw.to_string()));
            }
        }
    }
    Ok(clean)
}

#[derive(Default)]
struct InFlightTransfer {
    rel_path: String,
    direction: Option<FileTransferDirection>,
    total_size: u64,
    bytes_received: u64,
    hasher: Sha256,
}

/// État d'une session P2P de prise en main enrichie côté `Endpoint` (ou coordinateur).
///
/// Applique :
/// - l'appartenance à la session (`session_id`),
/// - le contrôle de consentement explicite (`file_transfer_consented`),
/// - le cloisonnement anti-path-traversal sous `root_dir`,
/// - l'émission automatique d'entrées [`AuditEventKind::FileTransfer`] signées Ed25519
///   dans l'[`AuditChain`] à la fin de chaque transfert.
pub struct RemoteSupportSession {
    pub session_id: String,
    pub mesh_id: MeshId,
    pub admin_node_id: NodeId,
    pub endpoint_node_id: NodeId,
    pub file_transfer_consented: bool,
    pub root_dir: PathBuf,
    pub max_file_bytes: u64,
    transfers: BTreeMap<String, InFlightTransfer>,
}

impl RemoteSupportSession {
    pub fn new(
        session_id: impl Into<String>,
        mesh_id: MeshId,
        admin_node_id: NodeId,
        endpoint_node_id: NodeId,
        file_transfer_consented: bool,
        root_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            mesh_id,
            admin_node_id,
            endpoint_node_id,
            file_transfer_consented,
            root_dir: root_dir.into(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            transfers: BTreeMap::new(),
        }
    }

    /// Vérifie qu'un message entrant appartient à cette session et est syntaxiquement valide.
    pub fn verify_message(&self, msg: &RemoteSupportMessage) -> Result<()> {
        if msg.session_id() != self.session_id {
            return Err(RemoteSupportError::SessionMismatch {
                expected: self.session_id.clone(),
                found: msg.session_id().to_string(),
            });
        }
        msg.validate()
    }

    /// Résout un chemin relatif sous `root_dir` après vérification du consentement et anti-path-traversal.
    pub fn resolve_consented_path(&self, raw_rel: &str) -> Result<(String, PathBuf)> {
        if !self.file_transfer_consented {
            return Err(RemoteSupportError::FileTransferNotConsented);
        }
        let clean = sanitize_rel_path(raw_rel)?;
        let normalized = clean.to_string_lossy().into_owned();
        let full = self.root_dir.join(&clean);
        Ok((normalized, full))
    }

    /// Traite un fragment de transfert (`Upload` ou `Download`), vérifie le consentement,
    /// le chemin anti-path-traversal, les limites de taille et l'empreinte SHA-256.
    ///
    /// Lorsque `eof == true`, retourne `(FsTransferAck, Some(SignedAuditEntry))` après avoir
    /// inscrit automatiquement l'événement [`AuditEventKind::FileTransfer`] dans `audit`.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_file_chunk(
        &mut self,
        identity: &DeviceIdentity,
        audit: &mut AuditChain,
        actor: &str,
        target: &str,
        direction: FileTransferDirection,
        transfer_id: &str,
        raw_path: &str,
        offset: u64,
        total_size: u64,
        data: &[u8],
        eof: bool,
        declared_sha256: Option<&str>,
        now_secs: u64,
    ) -> Result<(FsTransferAck, Option<SignedAuditEntry>)> {
        let (rel_path, _full) = self.resolve_consented_path(raw_path)?;
        if rel_path.is_empty() {
            return Err(RemoteSupportError::PathTraversal("chemin de fichier vide".into()));
        }
        if data.len() > MAX_FS_CHUNK_BYTES {
            return Err(RemoteSupportError::SizeLimitExceeded {
                size: data.len() as u64,
                max: MAX_FS_CHUNK_BYTES as u64,
            });
        }
        if total_size > self.max_file_bytes {
            return Err(RemoteSupportError::SizeLimitExceeded {
                size: total_size,
                max: self.max_file_bytes,
            });
        }

        let state = self.transfers.entry(transfer_id.to_string()).or_insert_with(|| {
            InFlightTransfer {
                rel_path: rel_path.clone(),
                direction: Some(direction),
                total_size,
                bytes_received: 0,
                hasher: Sha256::new(),
            }
        });

        if offset != state.bytes_received {
            return Err(RemoteSupportError::InvalidPayload(format!(
                "offset fragment inattendu (attendu {}, reçu {offset})",
                state.bytes_received
            )));
        }
        let next_bytes = state.bytes_received.saturating_add(data.len() as u64);
        if next_bytes > self.max_file_bytes {
            return Err(RemoteSupportError::SizeLimitExceeded {
                size: next_bytes,
                max: self.max_file_bytes,
            });
        }
        if state.total_size > 0 && next_bytes > state.total_size {
            return Err(RemoteSupportError::SizeLimitExceeded {
                size: next_bytes,
                max: state.total_size,
            });
        }

        state.hasher.update(data);
        state.bytes_received = next_bytes;

        if !eof {
            return Ok((
                FsTransferAck {
                    session_id: self.session_id.clone(),
                    transfer_id: transfer_id.to_string(),
                    path: rel_path,
                    direction,
                    accepted: true,
                    bytes_received: next_bytes,
                    sha256: None,
                    error: None,
                },
                None,
            ));
        }

        let finished = self.transfers.remove(transfer_id).expect("transfert présent");
        let computed_sha = hex::encode(finished.hasher.finalize());
        if let Some(expected) = declared_sha256
            && !expected.eq_ignore_ascii_case(&computed_sha)
        {
            return Err(RemoteSupportError::ChecksumMismatch {
                transfer_id: transfer_id.to_string(),
            });
        }

        let audit_entry = audit.append_signed(
            identity,
            self.mesh_id.uuid(),
            self.endpoint_node_id.short(),
            actor,
            target,
            AuditEventKind::FileTransfer {
                session_id: self.session_id.clone(),
                path: finished.rel_path.clone(),
                sha256: computed_sha.clone(),
                direction: finished.direction.unwrap_or(direction),
                size_bytes: finished.bytes_received,
            },
            now_secs,
        )?;

        Ok((
            FsTransferAck {
                session_id: self.session_id.clone(),
                transfer_id: transfer_id.to_string(),
                path: finished.rel_path,
                direction,
                accepted: true,
                bytes_received: finished.bytes_received,
                sha256: Some(computed_sha),
                error: None,
            },
            Some(audit_entry),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_audit::RetentionPolicy;

    #[test]
    fn serialisation_cbor_et_json_de_tous_les_messages_prise_en_main_enrichie() {
        let messages = vec![
            RemoteSupportMessage::RemoteCursorMove(RemoteCursorMove {
                session_id: "sess-1".into(),
                x: 0.42,
                y: 0.75,
                visible: true,
                label: Some("Dr Support".into()),
                timestamp_ms: 1_765_000_000_000,
            }),
            RemoteSupportMessage::RemoteAnnotation(RemoteAnnotation {
                session_id: "sess-1".into(),
                annotation_id: "ann-1".into(),
                kind: AnnotationKind::Arrow,
                x: 0.1,
                y: 0.2,
                end_x: Some(0.8),
                end_y: Some(0.9),
                color: "#ff3b30".into(),
                ttl_ms: 5000,
                timestamp_ms: 1_765_000_000_100,
            }),
            RemoteSupportMessage::MediaOffer(MediaOffer {
                session_id: "sess-1".into(),
                sdp: "v=0\r\no=- 1 1 IN IP4 10.73.0.1\r\n".into(),
                audio: true,
                video: true,
                timestamp_ms: 1_765_000_000_200,
            }),
            RemoteSupportMessage::MediaAnswer(MediaAnswer {
                session_id: "sess-1".into(),
                sdp: "v=0\r\no=- 2 1 IN IP4 10.73.0.2\r\n".into(),
                audio: true,
                video: false,
                timestamp_ms: 1_765_000_000_300,
            }),
            RemoteSupportMessage::MediaIceCandidate(MediaIceCandidate {
                session_id: "sess-1".into(),
                candidate: "candidate:1 1 UDP 2122252543 10.73.0.2 54321 typ host".into(),
                sdp_mid: Some("0".into()),
                sdp_mline_index: Some(0),
                timestamp_ms: 1_765_000_000_400,
            }),
            RemoteSupportMessage::MediaMuteToggle(MediaMuteToggle {
                session_id: "sess-1".into(),
                audio_muted: true,
                video_muted: false,
                timestamp_ms: 1_765_000_000_500,
            }),
            RemoteSupportMessage::SupportChatMessage(SupportChatMessage {
                session_id: "sess-1".into(),
                message_id: "msg-1".into(),
                sender_node_id: NodeId([1; 16]),
                sender_name: "admin-support".into(),
                text: "Je vérifie la configuration DICOM.".into(),
                timestamp_ms: 1_765_000_000_600,
            }),
            RemoteSupportMessage::FsListReq(FsListReq {
                session_id: "sess-1".into(),
                path: "rapports/2026".into(),
            }),
            RemoteSupportMessage::FsListResp(FsListResp {
                session_id: "sess-1".into(),
                path: "rapports/2026".into(),
                entries: vec![FsEntry {
                    name: "cr.pdf".into(),
                    is_dir: false,
                    size_bytes: 1234,
                    modified_secs: Some(1_765_000_000),
                }],
                error: None,
            }),
            RemoteSupportMessage::FsChunkUpload(FsChunkUpload {
                session_id: "sess-1".into(),
                transfer_id: "tx-1".into(),
                path: "rapports/cr.pdf".into(),
                offset: 0,
                total_size: 5,
                data: ByteBuf(b"hello".to_vec()),
                eof: true,
                sha256: None,
            }),
            RemoteSupportMessage::FsChunkDownload(FsChunkDownload {
                session_id: "sess-1".into(),
                transfer_id: "tx-2".into(),
                path: "logs/app.log".into(),
                offset: 0,
                total_size: 4,
                data: ByteBuf(b"data".to_vec()),
                eof: true,
                sha256: None,
            }),
            RemoteSupportMessage::FsTransferAck(FsTransferAck {
                session_id: "sess-1".into(),
                transfer_id: "tx-1".into(),
                path: "rapports/cr.pdf".into(),
                direction: FileTransferDirection::Upload,
                accepted: true,
                bytes_received: 5,
                sha256: Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into()),
                error: None,
            }),
        ];

        for msg in messages {
            msg.validate().expect("message valide");
            let cbor = msg.encode_cbor().unwrap();
            let from_c = RemoteSupportMessage::decode_cbor(&cbor).unwrap();
            assert_eq!(from_c, msg);

            let json = serde_json::to_string(&msg).unwrap();
            let from_j: RemoteSupportMessage = serde_json::from_str(&json).unwrap();
            assert_eq!(from_j, msg);
        }
    }

    #[test]
    fn validation_rejette_coordonnees_et_path_traversal() {
        let bad_cursor = RemoteSupportMessage::RemoteCursorMove(RemoteCursorMove {
            session_id: "s".into(),
            x: 1.5,
            y: 0.5,
            visible: true,
            label: None,
            timestamp_ms: 1,
        });
        assert!(bad_cursor.validate().is_err());

        for bad_path in [
            "../etc/passwd",
            "a/../../etc/shadow",
            "/etc/passwd",
            r"C:\Windows\System32\cmd.exe",
            "dossier\\fichier.txt",
            "safe/null\0byte.txt",
        ] {
            assert!(
                matches!(sanitize_rel_path(bad_path), Err(RemoteSupportError::PathTraversal(_))),
                "chemin dangereux non bloqué : {bad_path}"
            );
        }

        assert_eq!(sanitize_rel_path("rapports/2026/cr.pdf").unwrap(), PathBuf::from("rapports/2026/cr.pdf"));
    }

    #[test]
    fn transfert_fichiers_refuse_sans_consentement_et_audite_avec_consentement() {
        let ep_id = DeviceIdentity::generate().unwrap();
        let mut audit = AuditChain::new(RetentionPolicy::default());

        // Session SANS consentement de transfert de fichiers -> refus systématique
        let mut unconsented = RemoteSupportSession::new(
            "sess-no-fs",
            MeshId([1; 16]),
            NodeId([2; 16]),
            NodeId([3; 16]),
            false,
            "/tmp/share",
        );
        assert!(matches!(
            unconsented.resolve_consented_path("rapports/a.pdf"),
            Err(RemoteSupportError::FileTransferNotConsented)
        ));
        assert!(matches!(
            unconsented.handle_file_chunk(
                &ep_id,
                &mut audit,
                "admin-1",
                "poste-1",
                FileTransferDirection::Upload,
                "tx-0",
                "rapports/a.pdf",
                0,
                4,
                b"test",
                true,
                None,
                1_765_000_000,
            ),
            Err(RemoteSupportError::FileTransferNotConsented)
        ));
        assert!(audit.entries().is_empty());

        // Session AVEC consentement -> path traversal toujours bloqué, transfert légitime audité & signé
        let mut consented = RemoteSupportSession::new(
            "sess-ok",
            MeshId([1; 16]),
            NodeId([2; 16]),
            NodeId([3; 16]),
            true,
            "/tmp/share",
        );
        assert!(matches!(
            consented.resolve_consented_path("../secret.key"),
            Err(RemoteSupportError::PathTraversal(_))
        ));

        let (ack1, entry1) = consented
            .handle_file_chunk(
                &ep_id,
                &mut audit,
                "admin-1",
                "poste-1",
                FileTransferDirection::Upload,
                "tx-1",
                "rapports/bilan.txt",
                0,
                11,
                b"hello ",
                false,
                None,
                1_765_000_001,
            )
            .unwrap();
        assert!(ack1.accepted);
        assert!(entry1.is_none());

        let expected_sha = hex::encode(Sha256::digest(b"hello world"));
        let (ack2, entry2) = consented
            .handle_file_chunk(
                &ep_id,
                &mut audit,
                "admin-1",
                "poste-1",
                FileTransferDirection::Upload,
                "tx-1",
                "rapports/bilan.txt",
                6,
                11,
                b"world",
                true,
                Some(&expected_sha),
                1_765_000_002,
            )
            .unwrap();
        assert!(ack2.accepted);
        assert_eq!(ack2.bytes_received, 11);
        assert_eq!(ack2.sha256.as_deref(), Some(expected_sha.as_str()));

        let signed = entry2.expect("entrée d'audit émise automatiquement");
        assert!(matches!(
            signed.payload.event,
            AuditEventKind::FileTransfer {
                direction: FileTransferDirection::Upload,
                size_bytes: 11,
                ..
            }
        ));
        let report = audit.verify_chain(Some(&ep_id.public())).unwrap();
        assert!(report.valid);
        assert_eq!(report.entries_checked, 1);
    }
}
