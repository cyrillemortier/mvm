//! Protocole P2P de Messagerie Interne Souveraine et signalisation Audio/Vidéo (`v0.16.0`).
//!
//! Fonctionne sans serveur central directement sur l'overlay WireGuard PQ de `rust-mesh` :
//! - Identité fédérée OIDC signée Ed25519 par la clé du nœud (`OidcPeerIdentity`), anti-usurpation
//!   et anti-rejeu temporel ;
//! - Canaux directs normalisés (`Direct`), salons (`Room`) et sessions de prise en main
//!   (`RemoteSupport`) ;
//! - Enveloppes de chat signées Ed25519 (`P2pChatEnvelope`), bornées à [`MAX_CHAT_BODY_BYTES`] ;
//! - Signalisation WebRTC Audio/Vidéo/Partage d'écran (`P2pCallSignal`) sans STUN/TURN tiers,
//!   avec filtrage strict overlay-only (`10.73.0.0/16`, RFC 6598 `100.64.0.0/10`, ULA `fd00::/8`) ;
//! - Hub mémoire borné (`P2pMessagingHub`) avec déduplication par `msg_id`, accusés de réception
//!   `ChatAck` et pont bidirectionnel vers [`crate::remote_support`].

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mesh_core::{Key32, NodeId, Sig64, to_cbor};
use mesh_crypto::DeviceIdentity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::remote_support::{
    MAX_ICE_BYTES, MAX_SDP_BYTES, MediaAnswer, MediaIceCandidate, MediaOffer, RemoteSupportMessage,
    SupportChatMessage,
};

/// Taille maximale en octets du corps d'un message de chat P2P.
pub const MAX_CHAT_BODY_BYTES: usize = 8192;
/// Préfixe de séparation de domaine pour la signature Ed25519 d'une identité OIDC de chat.
pub const OIDC_CHAT_ID_DOMAIN: &[u8] = b"RUST-MESH-OIDC-CHAT-ID-V1\0";
/// Préfixe de séparation de domaine pour la signature Ed25519 d'une enveloppe de chat P2P.
pub const CHAT_ENVELOPE_DOMAIN: &[u8] = b"RUST-MESH-CHAT-ENVELOPE-V1\0";

/// Erreurs du protocole de messagerie et signalisation A/V P2P.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ChatError {
    #[error("encodage : {0}")]
    Encode(String),
    #[error("identifiant de nœud ou clé publique invalide : {0}")]
    InvalidKey(String),
    #[error("signature Ed25519 invalide")]
    BadSignature,
    #[error("identité OIDC expirée ou fenêtre temporelle invalide")]
    ExpiredIdentity,
    #[error("usurpation d'identité détectée : {0}")]
    IdentitySpoofing(String),
    #[error("pair inconnu : {0}")]
    UnknownPeer(NodeId),
    #[error("message invalide : {0}")]
    InvalidMessage(String),
    #[error("candidat ICE ou SDP hors espace overlay mesh : {0}")]
    NonOverlayIce(String),
    #[error("appel inconnu ou état invalide : {0}")]
    InvalidCallState(String),
}

pub type Result<T> = std::result::Result<T, ChatError>;

// ---------------------------------------------------------------------------
// Identité OIDC liée cryptographiquement au nœud Ed25519
// ---------------------------------------------------------------------------

/// Identité OIDC d'un pair authentifié par SSO, signée par la clé Ed25519 de son nœud.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcPeerIdentity {
    pub node_id: NodeId,
    pub oidc_issuer: String,
    pub oidc_sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub node_ed25519_pubkey_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct OidcIdentitySigningPayload<'a> {
    node_id: NodeId,
    oidc_issuer: &'a str,
    oidc_sub: &'a str,
    email: &'a Option<String>,
    display_name: &'a str,
    groups: &'a [String],
    issued_at_unix: u64,
    expires_at_unix: u64,
    node_ed25519_pubkey_hex: &'a str,
}

impl OidcPeerIdentity {
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        let payload = OidcIdentitySigningPayload {
            node_id: self.node_id,
            oidc_issuer: &self.oidc_issuer,
            oidc_sub: &self.oidc_sub,
            email: &self.email,
            display_name: &self.display_name,
            groups: &self.groups,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            node_ed25519_pubkey_hex: &self.node_ed25519_pubkey_hex,
        };
        to_cbor(&payload).map_err(|e| ChatError::Encode(e.to_string()))
    }

    /// Signe cette identité OIDC avec la clé Ed25519 du nœud (`RUST-MESH-OIDC-CHAT-ID-V1\0`).
    pub fn sign_identity(&mut self, identity: &DeviceIdentity) -> Result<()> {
        if self.oidc_issuer.trim().is_empty()
            || self.oidc_sub.trim().is_empty()
            || self.display_name.trim().is_empty()
        {
            return Err(ChatError::InvalidMessage(
                "issuer, sub et display_name OIDC obligatoires".into(),
            ));
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(ChatError::ExpiredIdentity);
        }
        self.node_ed25519_pubkey_hex = hex::encode(identity.public().as_bytes());
        let bytes = self.signing_bytes()?;
        let sig = identity.sign(OIDC_CHAT_ID_DOMAIN, &bytes);
        self.signature_hex = hex::encode(sig.as_bytes());
        Ok(())
    }

    /// Vérifie la signature Ed25519, la correspondance avec `expected_node_key` et la validité temporelle.
    pub fn verify_identity(&self, expected_node_key: &Key32, now_unix: u64) -> Result<()> {
        if self.oidc_issuer.trim().is_empty()
            || self.oidc_sub.trim().is_empty()
            || self.display_name.trim().is_empty()
        {
            return Err(ChatError::InvalidMessage("champs OIDC incomplets".into()));
        }
        if self.expires_at_unix <= self.issued_at_unix || now_unix >= self.expires_at_unix {
            return Err(ChatError::ExpiredIdentity);
        }
        if now_unix < self.issued_at_unix {
            return Err(ChatError::ExpiredIdentity);
        }

        let declared_key = decode_key32_hex(&self.node_ed25519_pubkey_hex)?;
        if &declared_key != expected_node_key {
            return Err(ChatError::IdentitySpoofing(
                "clé publique Ed25519 déclarée différente du pair attendu".into(),
            ));
        }

        let sig = decode_sig64_hex(&self.signature_hex)?;
        let bytes = self.signing_bytes()?;
        mesh_crypto::verify(expected_node_key, OIDC_CHAT_ID_DOMAIN, &bytes, &sig)
            .map_err(|_| ChatError::BadSignature)
    }
}

/// Fonction utilitaire de signature d'une [`OidcPeerIdentity`].
pub fn sign_identity(identity: &DeviceIdentity, oidc: &mut OidcPeerIdentity) -> Result<()> {
    oidc.sign_identity(identity)
}

/// Fonction utilitaire de vérification d'une [`OidcPeerIdentity`].
pub fn verify_identity(
    oidc: &OidcPeerIdentity,
    expected_node_key: &Key32,
    now_unix: u64,
) -> Result<()> {
    oidc.verify_identity(expected_node_key, now_unix)
}

// ---------------------------------------------------------------------------
// Canaux et enveloppes de chat P2P
// ---------------------------------------------------------------------------

/// Identifiant de canal de messagerie P2P.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatChannelId {
    /// Canal 1-à-1 normalisé canoniquement (`peer_a <= peer_b`).
    Direct { peer_a: NodeId, peer_b: NodeId },
    /// Salon nommé (ex. `"general"`, `"astreinte"`).
    Room(String),
    /// Canal lié à une session de prise en main à distance.
    RemoteSupport { session_id: String },
}

impl ChatChannelId {
    /// Construit un canal direct normalisé canoniquement (`min(a, b)..max(a, b)`).
    pub fn direct(a: NodeId, b: NodeId) -> Self {
        if a <= b {
            Self::Direct {
                peer_a: a,
                peer_b: b,
            }
        } else {
            Self::Direct {
                peer_a: b,
                peer_b: a,
            }
        }
    }

    /// Normalise le canal (utile après désérialisation d'un canal `Direct`).
    pub fn canonical(self) -> Self {
        match self {
            Self::Direct { peer_a, peer_b } => Self::direct(peer_a, peer_b),
            other => other,
        }
    }

    /// Vérifie la forme canonique et les bornes syntaxiques du canal.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Direct { peer_a, peer_b } => {
                if peer_a > peer_b {
                    return Err(ChatError::InvalidMessage(
                        "canal Direct non normalisé (peer_a > peer_b)".into(),
                    ));
                }
            }
            Self::Room(name) => {
                if name.trim().is_empty()
                    || name.len() > 64
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    return Err(ChatError::InvalidMessage(format!(
                        "nom de salon invalide : {name}"
                    )));
                }
            }
            Self::RemoteSupport { session_id } => {
                if session_id.trim().is_empty() || session_id.len() > 64 {
                    return Err(ChatError::InvalidMessage(
                        "session_id RemoteSupport invalide".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Enveloppe de message de chat P2P signée Ed25519 par le nœud émetteur.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pChatEnvelope {
    pub msg_id: String,
    pub channel: ChatChannelId,
    pub sender_node: NodeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_identity: Option<OidcPeerIdentity>,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    pub sent_at_unix_ms: u64,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct ChatEnvelopeSigningPayload<'a> {
    msg_id: &'a str,
    channel: &'a ChatChannelId,
    sender_node: NodeId,
    sender_identity: &'a Option<OidcPeerIdentity>,
    body: &'a str,
    reply_to: &'a Option<String>,
    sent_at_unix_ms: u64,
}

impl P2pChatEnvelope {
    /// Calcule un identifiant SHA-256 déterministe pour un message de chat P2P.
    pub fn compute_msg_id(
        channel: &ChatChannelId,
        sender_node: NodeId,
        sent_at_unix_ms: u64,
        body: &str,
    ) -> Result<String> {
        let mut h = Sha256::new();
        let chan_bytes = to_cbor(channel).map_err(|e| ChatError::Encode(e.to_string()))?;
        h.update(&chan_bytes);
        h.update(sender_node.0);
        h.update(sent_at_unix_ms.to_be_bytes());
        h.update(body.as_bytes());
        Ok(hex::encode(h.finalize()))
    }

    fn signing_bytes(&self) -> Result<Vec<u8>> {
        let payload = ChatEnvelopeSigningPayload {
            msg_id: &self.msg_id,
            channel: &self.channel,
            sender_node: self.sender_node,
            sender_identity: &self.sender_identity,
            body: &self.body,
            reply_to: &self.reply_to,
            sent_at_unix_ms: self.sent_at_unix_ms,
        };
        to_cbor(&payload).map_err(|e| ChatError::Encode(e.to_string()))
    }

    /// Valide les bornes syntaxiques de l'enveloppe (`MAX_CHAT_BODY_BYTES`, canal, identifiants).
    pub fn validate_bounds(&self) -> Result<()> {
        if self.msg_id.trim().is_empty() || self.msg_id.len() > 128 {
            return Err(ChatError::InvalidMessage("msg_id vide ou trop long".into()));
        }
        self.channel.validate()?;
        if let ChatChannelId::Direct { peer_a, peer_b } = self.channel
            && self.sender_node != peer_a
            && self.sender_node != peer_b
        {
            return Err(ChatError::IdentitySpoofing(
                "sender_node absent du canal Direct".into(),
            ));
        }
        if self.body.is_empty() || self.body.len() > MAX_CHAT_BODY_BYTES {
            return Err(ChatError::InvalidMessage(format!(
                "corps du message vide ou > {MAX_CHAT_BODY_BYTES} octets"
            )));
        }
        if let Some(reply) = &self.reply_to
            && (reply.trim().is_empty() || reply.len() > 128)
        {
            return Err(ChatError::InvalidMessage("reply_to invalide".into()));
        }
        Ok(())
    }

    /// Signe l'enveloppe avec la clé Ed25519 du nœud émetteur.
    pub fn sign(&mut self, identity: &DeviceIdentity) -> Result<()> {
        self.validate_bounds()?;
        let bytes = self.signing_bytes()?;
        let sig = identity.sign(CHAT_ENVELOPE_DOMAIN, &bytes);
        self.signature_hex = hex::encode(sig.as_bytes());
        Ok(())
    }

    /// Vérifie la signature Ed25519 de l'enveloppe ainsi que l'éventuelle identité OIDC liée.
    pub fn verify(&self, sender_key: &Key32, now_unix: u64) -> Result<()> {
        self.validate_bounds()?;
        let sig = decode_sig64_hex(&self.signature_hex)?;
        let bytes = self.signing_bytes()?;
        mesh_crypto::verify(sender_key, CHAT_ENVELOPE_DOMAIN, &bytes, &sig)
            .map_err(|_| ChatError::BadSignature)?;

        if let Some(oidc) = &self.sender_identity {
            if oidc.node_id != self.sender_node {
                return Err(ChatError::IdentitySpoofing(
                    "OidcPeerIdentity.node_id différent de sender_node".into(),
                ));
            }
            oidc.verify_identity(sender_key, now_unix)?;
        }
        Ok(())
    }

    /// Convertit un message P2P du canal `RemoteSupport` vers [`SupportChatMessage`].
    pub fn to_support_chat_message(&self, session_id: &str) -> Option<SupportChatMessage> {
        if let ChatChannelId::RemoteSupport {
            session_id: ch_sess,
        } = &self.channel
            && ch_sess != session_id
        {
            return None;
        }
        let sender_name = self
            .sender_identity
            .as_ref()
            .map(|id| id.display_name.clone())
            .unwrap_or_else(|| self.sender_node.short());
        Some(SupportChatMessage {
            session_id: session_id.to_string(),
            message_id: self.msg_id.clone(),
            sender_node_id: self.sender_node,
            sender_name,
            text: self.body.clone(),
            timestamp_ms: self.sent_at_unix_ms,
        })
    }

    /// Construit et signe une enveloppe P2P à partir d'un [`SupportChatMessage`].
    pub fn from_support_chat_message(
        msg: &SupportChatMessage,
        identity: &DeviceIdentity,
        sender_identity: Option<OidcPeerIdentity>,
    ) -> Result<Self> {
        let mut env = Self {
            msg_id: msg.message_id.clone(),
            channel: ChatChannelId::RemoteSupport {
                session_id: msg.session_id.clone(),
            },
            sender_node: msg.sender_node_id,
            sender_identity,
            body: msg.text.clone(),
            reply_to: None,
            sent_at_unix_ms: msg.timestamp_ms,
            signature_hex: String::new(),
        };
        env.sign(identity)?;
        Ok(env)
    }
}

/// Accusé de réception P2P d'un message de chat.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatAck {
    pub msg_id: String,
    pub channel: ChatChannelId,
    pub ack_by: NodeId,
    pub received_at_unix_ms: u64,
}

// ---------------------------------------------------------------------------
// Signalisation WebRTC Audio/Vidéo/Partage d'écran overlay-only
// ---------------------------------------------------------------------------

/// Signalisation WebRTC P2P directe sur l'overlay WireGuard PQ (zéro STUN/TURN tiers).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum P2pCallSignal {
    CallRing {
        call_id: String,
        caller: NodeId,
        callee: NodeId,
        audio: bool,
        video: bool,
        screen_share: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oidc_caller: Option<OidcPeerIdentity>,
    },
    CallOffer {
        call_id: String,
        sdp: String,
    },
    CallAnswer {
        call_id: String,
        sdp: String,
    },
    CallIceOverlay {
        call_id: String,
        candidate: String,
    },
    CallHangup {
        call_id: String,
        reason: String,
    },
}

impl P2pCallSignal {
    pub fn call_id(&self) -> &str {
        match self {
            Self::CallRing { call_id, .. }
            | Self::CallOffer { call_id, .. }
            | Self::CallAnswer { call_id, .. }
            | Self::CallIceOverlay { call_id, .. }
            | Self::CallHangup { call_id, .. } => call_id,
        }
    }

    /// Valide les bornes du signal et, si `strict_overlay_only == true`, rejette toute fuite d'IP
    /// publique ou candidat STUN/TURN hors espace overlay (`10.0.0.0/8`, RFC6598, `fd00::/8`).
    pub fn validate(&self, strict_overlay_only: bool) -> Result<()> {
        self.validate_with_cidr(strict_overlay_only, None)
    }

    /// Valide le signal avec un CIDR IPv4 overlay explicite (`Some((network_ip, prefix_len))`) lorsqu'il est connu.
    pub fn validate_with_cidr(
        &self,
        strict_overlay_only: bool,
        overlay_v4: Option<(Ipv4Addr, u8)>,
    ) -> Result<()> {
        let cid = self.call_id();
        if cid.trim().is_empty() || cid.len() > 64 {
            return Err(ChatError::InvalidMessage(
                "call_id vide ou trop long".into(),
            ));
        }
        match self {
            Self::CallRing {
                caller,
                callee,
                audio,
                video,
                screen_share,
                ..
            } => {
                if caller == callee {
                    return Err(ChatError::InvalidCallState(
                        "caller et callee identiques".into(),
                    ));
                }
                if !*audio && !*video && !*screen_share {
                    return Err(ChatError::InvalidCallState(
                        "au moins un flux (audio/video/screen_share) requis".into(),
                    ));
                }
            }
            Self::CallOffer { sdp, .. } | Self::CallAnswer { sdp, .. } => {
                validate_sdp_with_cidr(sdp, strict_overlay_only, overlay_v4)?;
            }
            Self::CallIceOverlay { candidate, .. } => {
                validate_ice_candidate_with_cidr(candidate, strict_overlay_only, overlay_v4)?;
            }
            Self::CallHangup { reason, .. } => {
                if reason.len() > 256 {
                    return Err(ChatError::InvalidMessage(
                        "motif de raccrochage > 256".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Pont vers [`RemoteSupportMessage`] pour les signaux média d'une session support.
    pub fn to_remote_support_media(
        &self,
        session_id: &str,
        audio: bool,
        video: bool,
        timestamp_ms: u64,
    ) -> Option<RemoteSupportMessage> {
        match self {
            Self::CallOffer { sdp, .. } => Some(RemoteSupportMessage::MediaOffer(MediaOffer {
                session_id: session_id.to_string(),
                sdp: sdp.clone(),
                audio,
                video,
                timestamp_ms,
            })),
            Self::CallAnswer { sdp, .. } => Some(RemoteSupportMessage::MediaAnswer(MediaAnswer {
                session_id: session_id.to_string(),
                sdp: sdp.clone(),
                audio,
                video,
                timestamp_ms,
            })),
            Self::CallIceOverlay { candidate, .. } => {
                Some(RemoteSupportMessage::MediaIceCandidate(MediaIceCandidate {
                    session_id: session_id.to_string(),
                    candidate: candidate.clone(),
                    sdp_mid: None,
                    sdp_mline_index: None,
                    timestamp_ms,
                }))
            }
            Self::CallRing { .. } | Self::CallHangup { .. } => None,
        }
    }

    /// Pont depuis [`RemoteSupportMessage`] vers [`P2pCallSignal`].
    pub fn from_remote_support_media(msg: &RemoteSupportMessage, call_id: &str) -> Option<Self> {
        match msg {
            RemoteSupportMessage::MediaOffer(m) => Some(Self::CallOffer {
                call_id: call_id.to_string(),
                sdp: m.sdp.clone(),
            }),
            RemoteSupportMessage::MediaAnswer(m) => Some(Self::CallAnswer {
                call_id: call_id.to_string(),
                sdp: m.sdp.clone(),
            }),
            RemoteSupportMessage::MediaIceCandidate(m) => Some(Self::CallIceOverlay {
                call_id: call_id.to_string(),
                candidate: m.candidate.clone(),
            }),
            _ => None,
        }
    }
}

/// Enveloppe réseau sérialisée en CBOR entre démons pour le transport P2P Chat & Visio (`v0.16.6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum P2pChatWire {
    Envelope(P2pChatEnvelope),
    Ack(ChatAck),
    CallSignal(P2pCallSignal),
}

/// Vrai si `ip` appartient à l'espace overlay du mesh (`10.0.0.0/8`, RFC 6598 `100.64.0.0/10` ou ULA `fd00::/8`).
pub fn is_overlay_ip(ip: IpAddr) -> bool {
    is_overlay_ip_with_cidr(ip, None)
}

/// Vrai si `ip` appartient au CIDR IPv4 overlay explicite (ou à défaut `10.0.0.0/8` + `100.64.0.0/10`) ou ULA `fd00::/8`.
pub fn is_overlay_ip_with_cidr(ip: IpAddr, overlay_v4: Option<(Ipv4Addr, u8)>) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast() {
                return false;
            }
            match overlay_v4 {
                Some((net, prefix)) => ipv4_in_cidr(v4, net, prefix),
                None => is_overlay_ipv4(v4),
            }
        }
        IpAddr::V6(v6) => is_overlay_ipv6(v6),
    }
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let p = prefix.min(32);
    if p == 0 {
        return false;
    }
    let mask = u32::MAX << (32 - p);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn is_overlay_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // Espace overlay privé 10.0.0.0/8 (utilisé par `mesh init --cidr`) ou RFC 6598 100.64.0.0/10 ;
    // exclut 192.168.0.0/16, 172.16.0.0/12, 127.0.0.0/8, 0.0.0.0 et toute IP publique.
    (o[0] == 10 && !(o[1] == 0 && o[2] == 0 && o[3] == 0))
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
}

fn is_overlay_ipv6(v6: Ipv6Addr) -> bool {
    // ULA fd00::/8 (hors :: et multicast)
    !v6.is_unspecified() && !v6.is_multicast() && (v6.segments()[0] & 0xff00) == 0xfd00
}

/// Valide un candidat ICE WebRTC et applique le filtrage overlay-only lorsqu'activé.
pub fn validate_ice_candidate(candidate: &str, strict_overlay_only: bool) -> Result<()> {
    validate_ice_candidate_with_cidr(candidate, strict_overlay_only, None)
}

/// Valide un candidat ICE WebRTC avec le CIDR IPv4 overlay réel du mesh lorsqu'il est fourni.
pub fn validate_ice_candidate_with_cidr(
    candidate: &str,
    strict_overlay_only: bool,
    overlay_v4: Option<(Ipv4Addr, u8)>,
) -> Result<()> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ICE_BYTES {
        return Err(ChatError::InvalidMessage(
            "candidat ICE vide ou hors limites".into(),
        ));
    }
    if !strict_overlay_only {
        return Ok(());
    }

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if let Some(pos) = tokens.iter().position(|&t| t.eq_ignore_ascii_case("typ"))
        && let Some(&kind) = tokens.get(pos + 1)
        && !kind.eq_ignore_ascii_case("host")
    {
        return Err(ChatError::NonOverlayIce(format!(
            "type ICE interdit en mode overlay-only : {kind} (seul 'host' autorisé)"
        )));
    }

    let mut found_overlay_ip = false;
    for tok in &tokens {
        let clean = tok.trim_matches(|c: char| c == '[' || c == ']');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if !is_overlay_ip_with_cidr(ip, overlay_v4) {
                return Err(ChatError::NonOverlayIce(format!(
                    "adresse IP hors overlay mesh détectée : {ip}"
                )));
            }
            found_overlay_ip = true;
        } else if clean.ends_with(".local") {
            return Err(ChatError::NonOverlayIce(
                "candidat mDNS .local refusé en mode overlay-only".into(),
            ));
        }
    }

    if !found_overlay_ip {
        return Err(ChatError::NonOverlayIce(
            "aucune adresse IP overlay valide dans le candidat ICE".into(),
        ));
    }
    Ok(())
}

fn validate_sdp_with_cidr(
    sdp: &str,
    strict_overlay_only: bool,
    overlay_v4: Option<(Ipv4Addr, u8)>,
) -> Result<()> {
    if sdp.is_empty() || sdp.len() > MAX_SDP_BYTES {
        return Err(ChatError::InvalidMessage("SDP vide ou hors limites".into()));
    }
    if !strict_overlay_only {
        return Ok(());
    }
    for line in sdp.lines() {
        let l = line.trim();
        if let Some(cand) = l.strip_prefix("a=candidate:") {
            validate_ice_candidate_with_cidr(&format!("candidate:{cand}"), true, overlay_v4)?;
        } else if let Some(rest) = l
            .strip_prefix("c=IN IP4 ")
            .or_else(|| l.strip_prefix("c=IN IP6 "))
        {
            let ip_part = rest.split('/').next().unwrap_or(rest).trim();
            let ip: IpAddr = ip_part.parse().map_err(|_| {
                ChatError::NonOverlayIce(format!("adresse c=IN invalide : {ip_part}"))
            })?;
            if !is_overlay_ip_with_cidr(ip, overlay_v4) {
                return Err(ChatError::NonOverlayIce(format!(
                    "adresse SDP c=IN hors overlay : {ip}"
                )));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Hub mémoire P2P borné (messagerie + appels A/V)
// ---------------------------------------------------------------------------

/// Phase d'un appel WebRTC P2P overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallPhase {
    Ringing,
    Offered,
    Active,
    Ended(String),
}

/// État suivi d'un appel Audio/Vidéo P2P dans le hub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveCall {
    pub call_id: String,
    pub caller: NodeId,
    pub callee: NodeId,
    pub audio: bool,
    pub video: bool,
    pub screen_share: bool,
    pub phase: CallPhase,
    pub ice_candidates: Vec<String>,
}

/// Hub mémoire borné pour la messagerie P2P et la signalisation A/V sans serveur central.
pub struct P2pMessagingHub {
    max_messages_per_channel: usize,
    max_seen_ids: usize,
    pub strict_overlay_only: bool,
    overlay_v4_cidr: Option<(Ipv4Addr, u8)>,
    known_peers: BTreeMap<NodeId, Key32>,
    bound_oidc_subjects: BTreeMap<NodeId, (String, String)>,
    channels: BTreeMap<ChatChannelId, VecDeque<P2pChatEnvelope>>,
    seen_order: VecDeque<String>,
    seen_set: HashSet<String>,
    acks: BTreeMap<String, Vec<ChatAck>>,
    calls: BTreeMap<String, ActiveCall>,
}

impl P2pMessagingHub {
    /// Crée un hub mémoire borné (`max_messages_per_channel >= 1`).
    pub fn new(max_messages_per_channel: usize, strict_overlay_only: bool) -> Self {
        let cap = max_messages_per_channel.max(1);
        Self {
            max_messages_per_channel: cap,
            max_seen_ids: cap.saturating_mul(16).max(256),
            strict_overlay_only,
            overlay_v4_cidr: None,
            known_peers: BTreeMap::new(),
            bound_oidc_subjects: BTreeMap::new(),
            channels: BTreeMap::new(),
            seen_order: VecDeque::new(),
            seen_set: HashSet::new(),
            acks: BTreeMap::new(),
            calls: BTreeMap::new(),
        }
    }

    /// Configure le CIDR IPv4 overlay réel du mesh (ex. `10.99.0.0/16`) pour la validation ICE/SDP.
    pub fn set_overlay_v4_cidr(&mut self, cidr: Option<(Ipv4Addr, u8)>) {
        self.overlay_v4_cidr = cidr;
    }

    /// Enregistre la clé Ed25519 d'un pair du mesh.
    pub fn register_peer(&mut self, node_id: NodeId, identity_key: Key32) {
        self.known_peers.insert(node_id, identity_key);
    }

    /// Épingle optionnellement un couple `(oidc_issuer, oidc_sub)` pour un `NodeId` donné.
    pub fn bind_peer_oidc(
        &mut self,
        node_id: NodeId,
        issuer: impl Into<String>,
        sub: impl Into<String>,
    ) {
        self.bound_oidc_subjects
            .insert(node_id, (issuer.into(), sub.into()));
    }

    /// Reçoit, vérifie et déduplique un message P2P.
    ///
    /// Retourne `Ok(None)` si `msg_id` a déjà été reçu (idempotence P2P), ou `Ok(Some(ChatAck))`
    /// si le message est nouveau et valide.
    pub fn receive_message(
        &mut self,
        local_node: NodeId,
        env: P2pChatEnvelope,
        now_unix: u64,
        now_unix_ms: u64,
    ) -> Result<Option<ChatAck>> {
        let sender_key = self
            .known_peers
            .get(&env.sender_node)
            .copied()
            .ok_or(ChatError::UnknownPeer(env.sender_node))?;
        env.verify(&sender_key, now_unix)?;

        if let (Some(oidc), Some((exp_iss, exp_sub))) = (
            &env.sender_identity,
            self.bound_oidc_subjects.get(&env.sender_node),
        ) && (&oidc.oidc_issuer != exp_iss || &oidc.oidc_sub != exp_sub)
        {
            return Err(ChatError::IdentitySpoofing(format!(
                "sujet OIDC attendu {exp_iss}/{exp_sub}, reçu {}/{}",
                oidc.oidc_issuer, oidc.oidc_sub
            )));
        }

        if self.seen_set.contains(&env.msg_id) {
            return Ok(None);
        }
        if self.seen_order.len() >= self.max_seen_ids
            && let Some(oldest) = self.seen_order.pop_front()
        {
            self.seen_set.remove(&oldest);
        }
        self.seen_set.insert(env.msg_id.clone());
        self.seen_order.push_back(env.msg_id.clone());

        let ack = ChatAck {
            msg_id: env.msg_id.clone(),
            channel: env.channel.clone(),
            ack_by: local_node,
            received_at_unix_ms: now_unix_ms,
        };

        let queue = self.channels.entry(env.channel.clone()).or_default();
        if queue.len() >= self.max_messages_per_channel {
            queue.pop_front();
        }
        queue.push_back(env);

        Ok(Some(ack))
    }

    /// Enregistre un accusé de réception reçu d'un pair.
    pub fn record_ack(&mut self, ack: ChatAck) {
        let list = self.acks.entry(ack.msg_id.clone()).or_default();
        if !list.iter().any(|a| a.ack_by == ack.ack_by) {
            list.push(ack);
        }
    }

    /// Accusés de réception enregistrés pour `msg_id`.
    pub fn acks_for(&self, msg_id: &str) -> &[ChatAck] {
        self.acks.get(msg_id).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Messages stockés pour `channel` (ordre chronologique d'insertion).
    pub fn messages(&self, channel: &ChatChannelId) -> Vec<&P2pChatEnvelope> {
        let key = channel.clone().canonical();
        self.channels
            .get(&key)
            .map(|q| q.iter().collect())
            .unwrap_or_default()
    }

    /// Traite un signal d'appel WebRTC P2P et met à jour la machine à états de l'appel.
    pub fn handle_call_signal(&mut self, signal: &P2pCallSignal, now_unix: u64) -> Result<()> {
        signal.validate_with_cidr(self.strict_overlay_only, self.overlay_v4_cidr)?;
        match signal {
            P2pCallSignal::CallRing {
                call_id,
                caller,
                callee,
                audio,
                video,
                screen_share,
                oidc_caller,
            } => {
                if let Some(oidc) = oidc_caller {
                    let key = self
                        .known_peers
                        .get(caller)
                        .ok_or(ChatError::UnknownPeer(*caller))?;
                    if oidc.node_id != *caller {
                        return Err(ChatError::IdentitySpoofing(
                            "oidc_caller.node_id différent de caller".into(),
                        ));
                    }
                    oidc.verify_identity(key, now_unix)?;
                }
                if self.calls.contains_key(call_id) {
                    return Err(ChatError::InvalidCallState(format!(
                        "appel {call_id} déjà existant"
                    )));
                }
                self.calls.insert(
                    call_id.clone(),
                    ActiveCall {
                        call_id: call_id.clone(),
                        caller: *caller,
                        callee: *callee,
                        audio: *audio,
                        video: *video,
                        screen_share: *screen_share,
                        phase: CallPhase::Ringing,
                        ice_candidates: Vec::new(),
                    },
                );
            }
            P2pCallSignal::CallOffer { call_id, .. } => {
                let call = self
                    .calls
                    .get_mut(call_id)
                    .ok_or_else(|| ChatError::InvalidCallState(call_id.clone()))?;
                if matches!(call.phase, CallPhase::Ended(_)) {
                    return Err(ChatError::InvalidCallState("appel terminé".into()));
                }
                call.phase = CallPhase::Offered;
            }
            P2pCallSignal::CallAnswer { call_id, .. } => {
                let call = self
                    .calls
                    .get_mut(call_id)
                    .ok_or_else(|| ChatError::InvalidCallState(call_id.clone()))?;
                if matches!(call.phase, CallPhase::Ended(_)) {
                    return Err(ChatError::InvalidCallState("appel terminé".into()));
                }
                call.phase = CallPhase::Active;
            }
            P2pCallSignal::CallIceOverlay { call_id, candidate } => {
                let call = self
                    .calls
                    .get_mut(call_id)
                    .ok_or_else(|| ChatError::InvalidCallState(call_id.clone()))?;
                if matches!(call.phase, CallPhase::Ended(_)) {
                    return Err(ChatError::InvalidCallState("appel terminé".into()));
                }
                call.ice_candidates.push(candidate.clone());
            }
            P2pCallSignal::CallHangup { call_id, reason } => {
                let call = self
                    .calls
                    .get_mut(call_id)
                    .ok_or_else(|| ChatError::InvalidCallState(call_id.clone()))?;
                call.phase = CallPhase::Ended(reason.clone());
            }
        }
        Ok(())
    }

    /// État courant d'un appel A/V.
    pub fn call_state(&self, call_id: &str) -> Option<&ActiveCall> {
        self.calls.get(call_id)
    }
}

fn decode_key32_hex(s: &str) -> Result<Key32> {
    let bytes = hex::decode(s.trim()).map_err(|e| ChatError::InvalidKey(e.to_string()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ChatError::InvalidKey("32 octets attendus".into()))?;
    Ok(Key32(arr))
}

fn decode_sig64_hex(s: &str) -> Result<Sig64> {
    let bytes = hex::decode(s.trim()).map_err(|_| ChatError::BadSignature)?;
    let arr: [u8; 64] = bytes.try_into().map_err(|_| ChatError::BadSignature)?;
    Ok(Sig64(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_oidc(
        node_id: NodeId,
        id: &DeviceIdentity,
        sub: &str,
        issued: u64,
        expires: u64,
    ) -> OidcPeerIdentity {
        let mut oidc = OidcPeerIdentity {
            node_id,
            oidc_issuer: "https://auth.cabinet.internal/realms/si-souverain".into(),
            oidc_sub: sub.into(),
            email: Some(format!("{sub}@cabinet.internal")),
            display_name: format!("Dr {sub}"),
            groups: vec!["medecins".into()],
            issued_at_unix: issued,
            expires_at_unix: expires,
            node_ed25519_pubkey_hex: String::new(),
            signature_hex: String::new(),
        };
        oidc.sign_identity(id).unwrap();
        oidc
    }

    #[test]
    fn signature_oidc_et_rejet_usurpation_et_expiration() {
        let alice_id = DeviceIdentity::generate().unwrap();
        let mallory_id = DeviceIdentity::generate().unwrap();
        let alice_node = NodeId([1; 16]);

        let oidc = make_oidc(alice_node, &alice_id, "alice", 1000, 2000);
        assert!(oidc.verify_identity(&alice_id.public(), 1500).is_ok());

        // Jeton expiré rejeté
        assert_eq!(
            oidc.verify_identity(&alice_id.public(), 2000),
            Err(ChatError::ExpiredIdentity)
        );
        // Avant émission rejeté
        assert_eq!(
            oidc.verify_identity(&alice_id.public(), 999),
            Err(ChatError::ExpiredIdentity)
        );

        // Usurpation de clé publique attendue rejetée
        assert!(matches!(
            oidc.verify_identity(&mallory_id.public(), 1500),
            Err(ChatError::IdentitySpoofing(_))
        ));

        // Altération d'un champ OIDC (ex. usurpation de `oidc_sub`) rejetée
        let mut forged = oidc.clone();
        forged.oidc_sub = "admin".into();
        assert_eq!(
            forged.verify_identity(&alice_id.public(), 1500),
            Err(ChatError::BadSignature)
        );
    }

    #[test]
    fn enveloppe_chat_deduplication_et_acks_hub() {
        let alice_id = DeviceIdentity::generate().unwrap();
        let bob_id = DeviceIdentity::generate().unwrap();
        let alice_node = NodeId([10; 16]);
        let bob_node = NodeId([20; 16]);

        let mut hub = P2pMessagingHub::new(2, true);
        hub.register_peer(alice_node, alice_id.public());
        hub.bind_peer_oidc(
            alice_node,
            "https://auth.cabinet.internal/realms/si-souverain",
            "alice",
        );

        let chan = ChatChannelId::direct(bob_node, alice_node);
        assert_eq!(
            chan,
            ChatChannelId::Direct {
                peer_a: alice_node,
                peer_b: bob_node
            }
        );

        let oidc = make_oidc(alice_node, &alice_id, "alice", 1000, 2000);
        let msg_id =
            P2pChatEnvelope::compute_msg_id(&chan, alice_node, 1_500_000, "Bonjour").unwrap();
        let mut env = P2pChatEnvelope {
            msg_id: msg_id.clone(),
            channel: chan.clone(),
            sender_node: alice_node,
            sender_identity: Some(oidc),
            body: "Bonjour".into(),
            reply_to: None,
            sent_at_unix_ms: 1_500_000,
            signature_hex: String::new(),
        };
        env.sign(&alice_id).unwrap();

        // Première réception -> ACK
        let ack = hub
            .receive_message(bob_node, env.clone(), 1500, 1_500_050)
            .unwrap()
            .expect("nouveau message");
        assert_eq!(ack.msg_id, msg_id);
        hub.record_ack(ack);
        assert_eq!(hub.acks_for(&msg_id).len(), 1);

        // Rejeu / doublon P2P -> Ok(None)
        assert_eq!(
            hub.receive_message(bob_node, env, 1500, 1_500_060).unwrap(),
            None
        );

        // Usurpation OIDC par un autre sub épinglé -> rejet
        let spoof_oidc = make_oidc(alice_node, &alice_id, "directeur", 1000, 2000);
        let mut spoof_env = P2pChatEnvelope {
            msg_id: "msg-spoof".into(),
            channel: chan.clone(),
            sender_node: alice_node,
            sender_identity: Some(spoof_oidc),
            body: "Ordre usurpé".into(),
            reply_to: None,
            sent_at_unix_ms: 1_500_100,
            signature_hex: String::new(),
        };
        spoof_env.sign(&alice_id).unwrap();
        assert!(matches!(
            hub.receive_message(bob_node, spoof_env, 1500, 1_500_110),
            Err(ChatError::IdentitySpoofing(_))
        ));

        // Message signé par une mauvaise clé -> rejet
        let mut bad_sig = P2pChatEnvelope {
            msg_id: "msg-bad".into(),
            channel: chan.clone(),
            sender_node: alice_node,
            sender_identity: None,
            body: "Faux".into(),
            reply_to: None,
            sent_at_unix_ms: 1_500_200,
            signature_hex: String::new(),
        };
        bad_sig.sign(&bob_id).unwrap();
        assert_eq!(
            hub.receive_message(bob_node, bad_sig, 1500, 1_500_210),
            Err(ChatError::BadSignature)
        );
    }

    #[test]
    fn filtrage_ice_overlay_only_et_cycle_appel_av() {
        let alice_id = DeviceIdentity::generate().unwrap();
        let alice = NodeId([1; 16]);
        let bob = NodeId([2; 16]);

        // Rejet IP publique, STUN srflx, TURN relay et mDNS .local en mode strict_overlay_only
        for bad in [
            "candidate:1 1 UDP 2122252543 203.0.113.10 54321 typ host",
            "candidate:2 1 UDP 1686052607 10.73.0.2 54321 typ srflx raddr 10.73.0.2 rport 54321",
            "candidate:3 1 UDP 41885439 100.64.0.5 3478 typ relay",
            "candidate:4 1 UDP 2122252543 abcdef.local 54321 typ host",
            "candidate:5 1 UDP 2122252543 192.168.1.25 54321 typ host",
        ] {
            assert!(
                matches!(
                    validate_ice_candidate(bad, true),
                    Err(ChatError::NonOverlayIce(_))
                ),
                "candidat non-overlay non rejeté : {bad}"
            );
        }

        // Acceptation 10.73.x.y, RFC6598 100.64.x.y et ULA fd00::/8
        for good in [
            "candidate:1 1 UDP 2122252543 10.73.0.10 54321 typ host",
            "candidate:2 1 UDP 2122252543 100.64.1.2 54322 typ host",
            "candidate:3 1 UDP 2122252543 fd73:1::10 54323 typ host",
        ] {
            assert!(
                validate_ice_candidate(good, true).is_ok(),
                "rejet inattendu : {good}"
            );
        }

        let mut hub = P2pMessagingHub::new(32, true);
        hub.register_peer(alice, alice_id.public());
        let oidc = make_oidc(alice, &alice_id, "alice", 1000, 2000);

        // Cycle complet d'appel A/V + partage d'écran
        hub.handle_call_signal(
            &P2pCallSignal::CallRing {
                call_id: "call-42".into(),
                caller: alice,
                callee: bob,
                audio: true,
                video: true,
                screen_share: true,
                oidc_caller: Some(oidc),
            },
            1500,
        )
        .unwrap();
        assert_eq!(hub.call_state("call-42").unwrap().phase, CallPhase::Ringing);

        let offer = P2pCallSignal::CallOffer {
            call_id: "call-42".into(),
            sdp: "v=0\r\nc=IN IP4 10.73.0.10\r\n".into(),
        };
        hub.handle_call_signal(&offer, 1500).unwrap();
        assert_eq!(hub.call_state("call-42").unwrap().phase, CallPhase::Offered);

        let answer = P2pCallSignal::CallAnswer {
            call_id: "call-42".into(),
            sdp: "v=0\r\nc=IN IP4 10.73.0.20\r\n".into(),
        };
        hub.handle_call_signal(&answer, 1500).unwrap();
        assert_eq!(hub.call_state("call-42").unwrap().phase, CallPhase::Active);

        let ice = P2pCallSignal::CallIceOverlay {
            call_id: "call-42".into(),
            candidate: "candidate:1 1 UDP 2122252543 10.73.0.10 51821 typ host".into(),
        };
        hub.handle_call_signal(&ice, 1500).unwrap();
        assert_eq!(hub.call_state("call-42").unwrap().ice_candidates.len(), 1);

        // Pont vers remote_support.rs
        let bridged = offer
            .to_remote_support_media("sess-9", true, true, 1_500_000)
            .unwrap();
        assert!(matches!(bridged, RemoteSupportMessage::MediaOffer(_)));
        assert_eq!(
            P2pCallSignal::from_remote_support_media(&bridged, "call-42").unwrap(),
            offer
        );

        hub.handle_call_signal(
            &P2pCallSignal::CallHangup {
                call_id: "call-42".into(),
                reason: "normal".into(),
            },
            1500,
        )
        .unwrap();
        assert_eq!(
            hub.call_state("call-42").unwrap().phase,
            CallPhase::Ended("normal".into())
        );
    }

    #[test]
    fn filtrage_ice_cidr_overlay_personnalise_10_99_0_0_16() {
        let cidr_99 = Some((Ipv4Addr::new(10, 99, 0, 0), 16));
        let cand_99 = "candidate:1 1 UDP 2122252543 10.99.0.2 54321 typ host";
        let cand_73 = "candidate:2 1 UDP 2122252543 10.73.0.2 54321 typ host";
        let cand_lan = "candidate:3 1 UDP 2122252543 172.16.10.5 54321 typ host";

        // Sans CIDR explicite : 10.99.0.2 et 10.73.0.2 acceptés (10.0.0.0/8), 172.16.10.5 refusé
        assert!(validate_ice_candidate(cand_99, true).is_ok());
        assert!(validate_ice_candidate(cand_73, true).is_ok());
        assert!(validate_ice_candidate(cand_lan, true).is_err());

        // Avec CIDR explicite 10.99.0.0/16 : 10.99.0.2 accepté, 10.73.0.2 hors mesh rejeté !
        assert!(validate_ice_candidate_with_cidr(cand_99, true, cidr_99).is_ok());
        assert!(matches!(
            validate_ice_candidate_with_cidr(cand_73, true, cidr_99),
            Err(ChatError::NonOverlayIce(_))
        ));

        let offer_99 = P2pCallSignal::CallOffer {
            call_id: "call-99".into(),
            sdp: "v=0\r\nc=IN IP4 10.99.0.2\r\na=candidate:1 1 UDP 2122252543 10.99.0.2 54321 typ host\r\n".into(),
        };
        assert!(offer_99.validate_with_cidr(true, cidr_99).is_ok());
    }
}
