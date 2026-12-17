//! Protocole de contrôle de rust-mesh.
//!
//! Les messages de contrôle circulent sur le MÊME socket UDP que WireGuard :
//! ainsi un trou NAT ouvert par l'un sert à l'autre (hole punching commun).
//! Les paquets WireGuard commencent par un type 1..=4 suivi de trois octets
//! nuls ; un paquet de contrôle commence par `MAGIC` (premier octet 0xFF),
//! ce qui rend le démultiplexage trivial et sans ambiguïté.
//!
//! Chaque message est signé par la clé d'identité Ed25519 de l'émetteur, et
//! transporte son certificat de membre signé par l'autorité du mesh.

pub mod chat;
pub mod relay;
pub mod remote_support;
pub mod screen;
pub mod ssh;
use std::net::SocketAddr;

use mesh_core::{
    AdmissionBundle, ByteBuf, Invite, JoinRequest, JoinRequestBody, Key32, MemberCert, MeshParams,
    NodeId, RevocationList, Sig64, SignedCert, SignedRemoteControlDecision,
    SignedRemoteControlRequest, SignedRevocationList, from_cbor, sig_context, to_cbor,
};
use mesh_crypto::DeviceIdentity;
use serde::{Deserialize, Serialize};

/// En-tête des paquets de contrôle : 0xFF 'R' 'M' version.
pub const MAGIC: [u8; 4] = [0xFF, b'R', b'M', 0x01];

/// Nombre maximal d'indices de pairs par Hello (garde le paquet < ~1200 o).
pub const MAX_HINTS: usize = 12;
/// Nombre maximal d'endpoints par indice / endpoints locaux annoncés.
pub const MAX_ENDPOINTS: usize = 6;
/// Nombre maximal de liens annoncés par Hello (borne côté émission ET réception).
pub const MAX_LINKS: usize = 64;
/// Taille encodée maximale d'un Hello : au-delà, les liens annoncés sont tronqués.
pub const MAX_HELLO_BYTES: usize = 1200;
/// Chemin d'un lien annoncé : inconnu / réseau local / Internet.
pub const LINK_UNKNOWN: u8 = 0;
pub const LINK_LAN: u8 = 1;
pub const LINK_INTERNET: u8 = 2;
/// Lien porté par un relais (WSS ou RelayFrame), Contrats v8.
pub const LINK_RELAY: u8 = 3;
/// Tolérance d'horloge pour les messages de contrôle.
pub const MAX_CLOCK_SKEW_MS: u64 = 120_000;

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("pas un paquet de contrôle")]
    NotControl,
    #[error("décodage : {0}")]
    Decode(String),
    #[error("encodage : {0}")]
    Encode(String),
    #[error("certificat rejeté : {0}")]
    Cert(mesh_crypto::CryptoError),
    #[error("signature du message invalide")]
    BadSignature,
    #[error("l'émetteur ne correspond pas au certificat")]
    SenderMismatch,
    #[error("horodatage hors tolérance")]
    Stale,
}

pub type Result<T> = std::result::Result<T, ProtoError>;

pub fn is_control(packet: &[u8]) -> bool {
    packet.len() > MAGIC.len() && packet[..MAGIC.len()] == MAGIC
}

/// Enveloppe signée.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub sender: NodeId,
    pub timestamp_ms: u64,
    /// CBOR d'un `Message`.
    pub payload: ByteBuf,
    pub signature: Sig64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Message {
    Hello(Hello),
    JoinRequest(OnlineJoin),
    JoinResponse(JoinResult),
    /// Liste de révocation signée par l'autorité (Contrats v3).
    Revocations(SignedRevocationList),
    RenewRequest(RenewRequest),
    RenewResponse(RenewResult),
    /// Trame opaque relayée entre deux nœuds par un troisième (Contrats v8).
    RelayFrame(RelayFrame),
    /// Fragment du contexte du mesh signé (Contrats v13).
    ContextChunk(ContextChunk),
    /// Fragment d'échange de clé post-quantique hybride ML-KEM-768 (PSK WireGuard).
    PqKex(PqKexChunk),
    /// Demande de prise de contrôle à distance signée par un `Admin` (`v0.13.0`).
    RemoteControlRequest(SignedRemoteControlRequest),
    /// Décision de consentement signée par un `Endpoint` (`v0.13.0`).
    RemoteControlDecision(SignedRemoteControlDecision),
    /// Fragment de trame P2P Chat & Visio inter-nœuds signée Ed25519 (`v0.16.6`).
    ChatChunk(ChatChunk),
}

/// Demande de renouvellement : le certificat COURANT du nœud ; l'enveloppe est signée
/// par sa clé d'identité (contexte RENEW).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenewRequest {
    pub cert: SignedCert,
}

/// Réponse de l'autorité : nouveau certificat ou erreur ; enveloppe signée par la clé d'autorité.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenewResult {
    pub cert: Option<SignedCert>,
    pub error: Option<String>,
}

/// Demande d'adhésion en ligne : demande signée (preuve de possession) + invitation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnlineJoin {
    pub request: JoinRequest,
    pub invite: Invite,
    /// Contrats v4 : ID token OIDC du humain (requis si l'invitation `requires_oidc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

/// Réponse de l'autorité : bundle d'admission ou message d'erreur.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinResult {
    pub bundle: Option<AdmissionBundle>,
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Hello,
    JoinRequest,
    JoinResponse,
    Revocations,
    RenewRequest,
    RenewResponse,
    RelayFrame,
    ContextChunk,
    PqKex,
    RemoteControlRequest,
    RemoteControlDecision,
    ChatChunk,
}

/// Type du message d'un paquet de contrôle, SANS aucune vérification
/// (sert uniquement à aiguiller vers la bonne fonction `open_*`).
pub fn peek_kind(packet: &[u8]) -> Option<Kind> {
    if !is_control(packet) {
        return None;
    }
    let env: Envelope = from_cbor(&packet[MAGIC.len()..]).ok()?;
    match from_cbor::<Message>(&env.payload.0).ok()? {
        Message::Hello(_) => Some(Kind::Hello),
        Message::JoinRequest(_) => Some(Kind::JoinRequest),
        Message::JoinResponse(_) => Some(Kind::JoinResponse),
        Message::Revocations(_) => Some(Kind::Revocations),
        Message::RenewRequest(_) => Some(Kind::RenewRequest),
        Message::RenewResponse(_) => Some(Kind::RenewResponse),
        Message::RelayFrame(_) => Some(Kind::RelayFrame),
        Message::ContextChunk(_) => Some(Kind::ContextChunk),
        Message::PqKex(_) => Some(Kind::PqKex),
        Message::RemoteControlRequest(_) => Some(Kind::RemoteControlRequest),
        Message::RemoteControlDecision(_) => Some(Kind::RemoteControlDecision),
        Message::ChatChunk(_) => Some(Kind::ChatChunk),
    }
}

/// Message unique de la phase 1 : présentation + rendez-vous.
///
/// - `cert` : preuve d'appartenance au mesh ;
/// - `observed_addr` : l'adresse sous laquelle l'émetteur voit le
///   destinataire (équivalent STUN : le destinataire apprend son endpoint
///   public) ;
/// - `local_endpoints` : adresses LAN de l'émetteur (chemin direct local) ;
/// - `hints` : endpoints connus d'autres pairs, pour que le destinataire
///   tente un hole punching direct vers eux.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hello {
    pub cert: SignedCert,
    /// `true` si ce Hello répond à un Hello reçu (évite les boucles).
    pub reply: bool,
    pub observed_addr: Option<SocketAddr>,
    pub local_endpoints: Vec<SocketAddr>,
    pub hints: Vec<PeerHint>,
    /// Version de la liste de révocation connue de l'émetteur (0 si inconnue / ancien pair).
    #[serde(default)]
    pub crl_version: u64,
    /// Liens de l'émetteur (pairs avec handshake récent), pour la carte de topologie.
    /// Absent chez les nœuds 0.1.0 (qui ignorent aussi ce champ).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkInfo>,
    /// Nœuds accrochés au relais WSS de l'émetteur (Contrats v8) : permet aux autres pods de leur router des trames.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_clients: Vec<NodeId>,
    /// URL du relais WSS public (`wss://hôte/relay`) annoncée par l'émetteur (Contrats v9). Seule celle de
    /// l'AUTORITÉ est retenue par les autres nœuds (ceux sans `relay_url`) ; absente chez les nœuds 0.3.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// Offre de nœud de sortie (Contrats v12). Ignorée par les pairs si le certificat de l'émetteur n'a pas
    /// le rôle `exit` ; absente chez les nœuds <= 0.3.2 (qui ignorent aussi ce champ).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<ExitOffer>,
    /// Version du contexte du mesh connu de l'émetteur (Contrats v13). `None` chez les nœuds 0.4.x, qui ne
    /// reçoivent alors jamais de fragment de contexte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctx_version: Option<u64>,
    /// Type de NAT IPv4 de l'émetteur (Contrats v22) : `NAT_*`. Absent chez les nœuds <= 0.7.0 (type inconnu).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<u8>,
    /// DNS partagés annoncés (Contrats v25) : domaines et serveurs joignables par le mesh. Ignorés par les pairs si le
    /// certificat de l'émetteur n'a pas le rôle `dns` ou si un serveur n'est pas joignable par lui ; absents chez les nœuds <= 0.7.0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_share: Vec<mesh_core::dns::DnsRoute>,
    /// Capacités offertes par l'émetteur (Contrats v28) : `files`, … Informatif (l'accès est décidé par le service lui-même) ;
    /// assaini à la réception (`sanitize_capabilities`). Absent chez les nœuds <= 0.8.0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// Port SSH local de l'émetteur, annoncé avec la capacité `ssh` (Contrats v29). Absent chez les nœuds <= 0.8.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_port: Option<u16>,
    /// Clé d'hôte SSH PUBLIQUE de l'émetteur (`ssh-ed25519 AAAA…`, Contrats v29) : sert à générer des `known_hosts`. Assainie à la réception.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_key: Option<String>,
    /// Protocole (`vnc` ou `rdp`) et port TCP du serveur de bureau à distance de l'émetteur, annoncés avec la capacité `screen` (Contrats v30).
    /// Absents chez les nœuds <= 0.8.x ; assainis à la réception.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_proto: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_port: Option<u16>,
    /// Support de l'échange de clé post-quantique hybride ML-KEM-768 (PSK WireGuard). Absent (`false`) chez les nœuds <= 0.10.6.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pq_mlkem768: bool,
    /// Identifiant aléatoire non nul de l'instance moteur (`State`) de l'émetteur (`v0.16.3`).
    /// Permet aux pairs de détecter un redémarrage à chaud du moteur (PSK ML-KEM-768 en RAM effacée) et de resynchroniser immédiatement le tunnel WireGuard + ML-KEM-768. Absent (`0`) chez <= 0.16.2.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub boot_id: u64,
    /// Version de l'agent émetteur (`v0.16.4`), ex. `"0.16.4"`. Assainie à la réception (ASCII imprimable `<= 32` octets). Absent (`None`) chez `<= 0.16.3`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Taille maximale d'un fragment d'échange PQ ML-KEM-768 (2 fragments suffisent pour EK 1184 o ou CT 1088 o, sous le MTU 1200 o).
pub const PQ_KEX_CHUNK_BYTES: usize = 640;
/// Nombre maximal de fragments acceptés pour un message PQ ML-KEM-768.
pub const MAX_PQ_KEX_CHUNKS: u8 = 4;

/// Fragment d'un message d'échange de clé post-quantique hybride ML-KEM-768 (signé par l'enveloppe sous `sig_context::PQ_KEX`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqKexChunk {
    pub recipient: NodeId,
    pub epoch: u64,
    /// `true` : Init (EncapsKey 1184 o) ; `false` : Resp (CipherText 1088 o).
    pub is_init: bool,
    pub index: u8,
    pub total: u8,
    pub data: ByteBuf,
}

/// Réassemble les fragments d'un message PQ ML-KEM-768 d'un pair authentifié.
#[derive(Clone, Debug, Default)]
pub struct PqKexAssembler {
    epoch: u64,
    is_init: bool,
    total: u8,
    parts: std::collections::BTreeMap<u8, Vec<u8>>,
}

impl PqKexAssembler {
    /// Ajoute un fragment authentifié ; renvoie `Some((epoch, is_init, payload))` une fois complet.
    pub fn push(&mut self, c: PqKexChunk) -> Option<(u64, bool, Vec<u8>)> {
        if c.total == 0
            || c.total > MAX_PQ_KEX_CHUNKS
            || c.index >= c.total
            || c.data.0.len() > PQ_KEX_CHUNK_BYTES
        {
            return None;
        }
        if c.epoch != self.epoch || c.is_init != self.is_init || c.total != self.total {
            if c.epoch < self.epoch {
                return None;
            }
            *self = Self {
                epoch: c.epoch,
                is_init: c.is_init,
                total: c.total,
                parts: Default::default(),
            };
        }
        self.parts.insert(c.index, c.data.0);
        if self.parts.len() < usize::from(self.total) {
            return None;
        }
        let bytes: Vec<u8> = std::mem::take(&mut self.parts)
            .into_values()
            .flatten()
            .collect();
        self.total = 0;
        Some((c.epoch, c.is_init, bytes))
    }
}

/// Découpe et signe un payload PQ ML-KEM-768 (EncapsKey 1184 o ou CipherText 1088 o) en paquets UDP <= MTU.
pub fn encode_pq_kex_chunks(
    identity: &DeviceIdentity,
    sender: NodeId,
    recipient: NodeId,
    ts_ms: u64,
    epoch: u64,
    is_init: bool,
    payload: &[u8],
) -> Result<Vec<Vec<u8>>> {
    if payload.is_empty() || payload.len() > PQ_KEX_CHUNK_BYTES * usize::from(MAX_PQ_KEX_CHUNKS) {
        return Err(ProtoError::Encode(
            "payload PQ ML-KEM-768 hors limites".into(),
        ));
    }
    let total = payload.len().div_ceil(PQ_KEX_CHUNK_BYTES) as u8;
    payload
        .chunks(PQ_KEX_CHUNK_BYTES)
        .enumerate()
        .map(|(i, part)| {
            let chunk = PqKexChunk {
                recipient,
                epoch,
                is_init,
                index: i as u8,
                total,
                data: ByteBuf(part.to_vec()),
            };
            encode_with(
                identity,
                sig_context::PQ_KEX,
                sender,
                ts_ms,
                &Message::PqKex(chunk),
            )
        })
        .collect()
}

/// Ouvre et vérifie un fragment PQ ML-KEM-768 contre la clé d'identité du pair connu (`sig_context::PQ_KEX`).
pub fn open_pq_kex_chunk(
    packet: &[u8],
    now_ms: u64,
    key_of: impl Fn(&NodeId) -> Option<mesh_core::Key32>,
) -> Result<(NodeId, PqKexChunk)> {
    let (env, msg) = open_envelope(packet, now_ms)?;
    let Message::PqKex(c) = msg else {
        return Err(ProtoError::Decode("PqKex attendu".into()));
    };
    let key = key_of(&env.sender).ok_or(ProtoError::BadSignature)?;
    mesh_crypto::verify(
        &key,
        sig_context::PQ_KEX,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    Ok((env.sender, c))
}

/// Emballe une demande de prise de contrôle signée dans une enveloppe de contrôle.
pub fn encode_remote_control_request(
    identity: &DeviceIdentity,
    sender: NodeId,
    ts_ms: u64,
    req: SignedRemoteControlRequest,
) -> Result<Vec<u8>> {
    encode_with(
        identity,
        sig_context::REMOTE_CONTROL_REQ,
        sender,
        ts_ms,
        &Message::RemoteControlRequest(req),
    )
}

/// Ouvre et vérifie l'enveloppe d'une demande de prise de contrôle contre la clé d'identité de l'`Admin`.
pub fn open_remote_control_request(
    packet: &[u8],
    now_ms: u64,
    key_of: impl Fn(&NodeId) -> Option<mesh_core::Key32>,
) -> Result<(NodeId, SignedRemoteControlRequest)> {
    let (env, msg) = open_envelope(packet, now_ms)?;
    let Message::RemoteControlRequest(req) = msg else {
        return Err(ProtoError::Decode("RemoteControlRequest attendu".into()));
    };
    let key = key_of(&env.sender).ok_or(ProtoError::BadSignature)?;
    mesh_crypto::verify(
        &key,
        sig_context::REMOTE_CONTROL_REQ,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    Ok((env.sender, req))
}

/// Emballe une décision de consentement signée dans une enveloppe de contrôle.
pub fn encode_remote_control_decision(
    identity: &DeviceIdentity,
    sender: NodeId,
    ts_ms: u64,
    dec: SignedRemoteControlDecision,
) -> Result<Vec<u8>> {
    encode_with(
        identity,
        sig_context::REMOTE_CONTROL_DEC,
        sender,
        ts_ms,
        &Message::RemoteControlDecision(dec),
    )
}

/// Ouvre et vérifie l'enveloppe d'une décision de consentement contre la clé d'identité de l'`Endpoint`.
pub fn open_remote_control_decision(
    packet: &[u8],
    now_ms: u64,
    key_of: impl Fn(&NodeId) -> Option<mesh_core::Key32>,
) -> Result<(NodeId, SignedRemoteControlDecision)> {
    let (env, msg) = open_envelope(packet, now_ms)?;
    let Message::RemoteControlDecision(dec) = msg else {
        return Err(ProtoError::Decode("RemoteControlDecision attendu".into()));
    };
    let key = key_of(&env.sender).ok_or(ProtoError::BadSignature)?;
    mesh_crypto::verify(
        &key,
        sig_context::REMOTE_CONTROL_DEC,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    Ok((env.sender, dec))
}

/// Taille maximale d'un fragment de trame P2P Chat/Visio (tient sous MTU 1280 et `MAX_RELAY_PAYLOAD`).
pub const CHAT_CHUNK_BYTES: usize = 900;
/// Nombre maximal de fragments acceptés pour une trame P2P Chat/Visio (~21,6 Kio).
pub const MAX_CHAT_CHUNKS: u8 = 24;

/// Fragment authentifié d'une trame [`chat::P2pChatWire`] entre deux nœuds du mesh (`v0.16.6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatChunk {
    pub msg_nonce: u64,
    pub index: u8,
    pub total: u8,
    pub data: ByteBuf,
}

/// Réassembleur borné de fragments [`ChatChunk`] par pair émetteur (conserve jusqu'à 8 messages en vol).
#[derive(Clone, Debug, Default)]
pub struct ChatAssembler {
    inflight: std::collections::VecDeque<(u64, u8, std::collections::BTreeMap<u8, Vec<u8>>)>,
}

impl ChatAssembler {
    /// Ajoute un fragment vérifié ; retourne `Some(payload)` une fois tous les fragments réunis.
    pub fn push(&mut self, c: ChatChunk) -> Option<Vec<u8>> {
        if c.total == 0
            || c.total > MAX_CHAT_CHUNKS
            || c.index >= c.total
            || c.data.0.len() > CHAT_CHUNK_BYTES
        {
            return None;
        }
        if c.total == 1 {
            return Some(c.data.0);
        }
        let pos = if let Some(idx) = self
            .inflight
            .iter()
            .position(|(n, t, _)| *n == c.msg_nonce && *t == c.total)
        {
            idx
        } else {
            if self.inflight.len() >= 8 {
                self.inflight.pop_front();
            }
            self.inflight
                .push_back((c.msg_nonce, c.total, Default::default()));
            self.inflight.len() - 1
        };
        let (_, total, parts) = &mut self.inflight[pos];
        parts.insert(c.index, c.data.0);
        if parts.len() < usize::from(*total) {
            return None;
        }
        let (_, _, done_parts) = self.inflight.remove(pos)?;
        Some(done_parts.into_values().flatten().collect())
    }
}

/// Découpe et signe une charge `P2pChatWire` CBOR en paquets de contrôle [`Message::ChatChunk`].
pub fn encode_chat_chunks(
    identity: &DeviceIdentity,
    sender: NodeId,
    base_ts_ms: u64,
    msg_nonce: u64,
    payload: &[u8],
) -> Result<Vec<Vec<u8>>> {
    if payload.is_empty() || payload.len() > CHAT_CHUNK_BYTES * usize::from(MAX_CHAT_CHUNKS) {
        return Err(ProtoError::Encode(
            "charge ChatWire vide ou hors limites".into(),
        ));
    }
    let parts: Vec<&[u8]> = payload.chunks(CHAT_CHUNK_BYTES).collect();
    let total = parts.len() as u8;
    let mut pkts = Vec::with_capacity(parts.len());
    for (i, d) in parts.into_iter().enumerate() {
        let chunk = ChatChunk {
            msg_nonce,
            index: i as u8,
            total,
            data: ByteBuf(d.to_vec()),
        };
        let pkt = encode_with(
            identity,
            sig_context::CHAT_PAYLOAD,
            sender,
            base_ts_ms.saturating_add(i as u64),
            &Message::ChatChunk(chunk),
        )?;
        pkts.push(pkt);
    }
    Ok(pkts)
}

/// Ouvre et vérifie cryptographiquement un [`ChatChunk`] contre la clé Ed25519 du pair émetteur.
pub fn open_chat_chunk(
    packet: &[u8],
    now_ms: u64,
    key_of: impl Fn(&NodeId) -> Option<mesh_core::Key32>,
) -> Result<(NodeId, ChatChunk)> {
    let (env, msg) = open_envelope(packet, now_ms)?;
    let Message::ChatChunk(c) = msg else {
        return Err(ProtoError::Decode("ChatChunk attendu".into()));
    };
    let key = key_of(&env.sender).ok_or(ProtoError::BadSignature)?;
    mesh_crypto::verify(
        &key,
        sig_context::CHAT_PAYLOAD,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    Ok((env.sender, c))
}

/// Capacité « partage de fichiers » (Contrats v28).
pub const CAP_FILES: &str = "files";
/// Capacité « accès SSH » (Contrats v29).
pub const CAP_SSH: &str = "ssh";
/// Capacité « écran à distance » (Contrats v30).
pub const CAP_SCREEN: &str = "screen";

/// Nombre maximal de capacités retenues et longueur maximale d'un nom (un Hello est signé, mais pas de confiance aveugle).
const MAX_CAPABILITIES: usize = 16;
const MAX_CAPABILITY_LEN: usize = 32;
/// Longueur maximale d'une chaîne `agent_version` acceptée dans un `Hello` (`v0.16.4`).
pub const MAX_AGENT_VERSION_LEN: usize = 32;

/// Assainit la version d'agent annoncée dans un `Hello` : ASCII imprimable `<= 32` octets, sinon `None`.
pub fn sanitize_agent_version(v: Option<&str>) -> Option<String> {
    let s = v?.trim();
    (!s.is_empty()
        && s.len() <= MAX_AGENT_VERSION_LEN
        && s.bytes().all(|b| (0x20..=0x7E).contains(&b)))
    .then(|| s.to_string())
}

/// Assainit une liste de capacités reçue : noms en minuscules `[a-z0-9_-]`, bornés, sans doublon, triés.
pub fn sanitize_capabilities(caps: &[String]) -> Vec<String> {
    let mut v: Vec<String> = caps
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| {
            !c.is_empty()
                && c.len() <= MAX_CAPABILITY_LEN
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
        .collect();
    v.sort();
    v.dedup();
    v.truncate(MAX_CAPABILITIES);
    v
}

/// Type de NAT (Contrats v22) : adresse publique locale, mapping indépendant de la destination (« cône »),
/// mapping dépendant de la destination (« symétrique »), ou inconnu (pas assez d'observations).
pub const NAT_UNKNOWN: u8 = 0;
pub const NAT_NONE: u8 = 1;
pub const NAT_INDEPENDENT: u8 = 2;
pub const NAT_DEPENDENT: u8 = 3;

/// Taille des fragments d'un contexte signé (garde chaque datagramme sous ~1200 octets).
pub const CONTEXT_CHUNK_BYTES: usize = 900;

/// Fragment d'un [`mesh_core::SignedContext`] encodé en CBOR (Contrats v13). L'authenticité vient de la signature
/// d'autorité du contexte reconstitué, pas de l'enveloppe : n'importe quel pair peut relayer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContextChunk {
    pub version: u64,
    pub index: u16,
    pub total: u16,
    pub data: ByteBuf,
}

/// Découpe un contexte signé en fragments (vide si trop grand).
pub fn split_context(signed: &mesh_core::SignedContext, version: u64) -> Vec<ContextChunk> {
    let Ok(bytes) = to_cbor(signed) else {
        return Vec::new();
    };
    if bytes.len() > mesh_core::MAX_CONTEXT_BYTES + 256 {
        return Vec::new();
    }
    let parts: Vec<&[u8]> = bytes.chunks(CONTEXT_CHUNK_BYTES).collect();
    let total = parts.len() as u16;
    parts
        .into_iter()
        .enumerate()
        .map(|(i, d)| ContextChunk {
            version,
            index: i as u16,
            total,
            data: ByteBuf(d.to_vec()),
        })
        .collect()
}

/// Réassemblage des fragments d'un contexte, borné (une seule version en cours, taille maximale contrôlée).
#[derive(Default)]
pub struct ContextAssembler {
    version: u64,
    total: u16,
    parts: std::collections::BTreeMap<u16, Vec<u8>>,
}

impl ContextAssembler {
    /// Ajoute un fragment ; rend le contexte (non vérifié) quand tous les fragments sont arrivés.
    pub fn push(&mut self, c: ContextChunk) -> Option<mesh_core::SignedContext> {
        let max_chunks = (mesh_core::MAX_CONTEXT_BYTES + 256).div_ceil(CONTEXT_CHUNK_BYTES) as u16;
        if c.total == 0
            || c.total > max_chunks
            || c.index >= c.total
            || c.data.0.len() > CONTEXT_CHUNK_BYTES
        {
            return None;
        }
        if c.version != self.version || c.total != self.total {
            if c.version < self.version {
                return None;
            }
            *self = Self {
                version: c.version,
                total: c.total,
                parts: Default::default(),
            };
        }
        self.parts.insert(c.index, c.data.0);
        if self.parts.len() < usize::from(self.total) {
            return None;
        }
        let bytes: Vec<u8> = std::mem::take(&mut self.parts)
            .into_values()
            .flatten()
            .collect();
        self.total = 0;
        from_cbor(&bytes).ok()
    }
}

/// Encode un fragment de contexte (diffusion pair à pair).
pub fn encode_context_chunk(
    identity: &DeviceIdentity,
    sender: NodeId,
    ts_ms: u64,
    c: &ContextChunk,
) -> Result<Vec<u8>> {
    encode_with(
        identity,
        sig_context::CONTROL,
        sender,
        ts_ms,
        &Message::ContextChunk(c.clone()),
    )
}

pub fn open_context_chunk(packet: &[u8], now_ms: u64) -> Result<ContextChunk> {
    let (_env, msg) = open_envelope(packet, now_ms)?;
    let Message::ContextChunk(c) = msg else {
        return Err(ProtoError::Decode("ContextChunk attendu".into()));
    };
    Ok(c)
}

/// Ouvre un fragment de contexte en vérifiant la signature Ed25519 de l'enveloppe contre un pair connu.
/// Empêche l'empoisonnement de `ContextAssembler` (DoS par `version: u64::MAX`) depuis une source non authentifiée.
pub fn open_context_chunk_from(
    packet: &[u8],
    now_ms: u64,
    key_of: impl Fn(&NodeId) -> Option<mesh_core::Key32>,
) -> Result<ContextChunk> {
    let (env, msg) = open_envelope(packet, now_ms)?;
    let Message::ContextChunk(c) = msg else {
        return Err(ProtoError::Decode("ContextChunk attendu".into()));
    };
    let key = key_of(&env.sender).ok_or(ProtoError::BadSignature)?;
    mesh_crypto::verify(
        &key,
        sig_context::CONTROL,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    Ok(c)
}

/// Offre de sortie Internet annoncée dans le Hello (Contrats v12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitOffer {
    /// Relaie le trafic IPv4 vers Internet.
    pub v4: bool,
    /// Relaie le trafic IPv6 (réservé : le plan de données ne porte pas encore IPv6, toujours `false`).
    #[serde(default)]
    pub v6: bool,
    /// Résolveur DNS que les clients doivent utiliser à travers le tunnel (absent : ils gardent le leur).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<std::net::IpAddr>,
}

/// Trame opaque (paquet WireGuard ou Hello) de `src` à `dest`, portée par l'émetteur de l'enveloppe.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayFrame {
    pub src: NodeId,
    pub dest: NodeId,
    pub payload: ByteBuf,
}

pub const MAX_RELAY_PAYLOAD: usize = 2048;

pub fn encode_relay_frame(
    identity: &DeviceIdentity,
    sender: NodeId,
    ts_ms: u64,
    f: &RelayFrame,
) -> Result<Vec<u8>> {
    encode(identity, sender, ts_ms, &Message::RelayFrame(f.clone()))
}

/// Vérifie une trame relayée, de la moins coûteuse à la plus coûteuse : taille, magique/décodage, horodatage,
/// émetteur connu (`key_of` donne la clé d'identité d'un pair DÉJÀ vérifié, `None` = inconnu -> rejet), taille de la charge, puis signature.
pub fn open_relay_frame(
    packet: &[u8],
    now_ms: u64,
    key_of: impl Fn(&NodeId) -> Option<Key32>,
) -> Result<(NodeId, RelayFrame)> {
    if packet.len() > MAX_RELAY_PAYLOAD + 256 {
        return Err(ProtoError::Decode("trame trop grande".into()));
    }
    let (env, msg) = open_envelope(packet, now_ms)?;
    let Message::RelayFrame(f) = msg else {
        return Err(ProtoError::Decode("RelayFrame attendu".into()));
    };
    let key = key_of(&env.sender).ok_or(ProtoError::SenderMismatch)?;
    if f.payload.0.len() > MAX_RELAY_PAYLOAD {
        return Err(ProtoError::Decode("charge trop grande".into()));
    }
    mesh_crypto::verify(
        &key,
        sig_context::CONTROL,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    Ok((env.sender, f))
}

/// Lien annoncé : `(node_id du pair, chemin LINK_*, RTT en ms)`. Encodé en tableau CBOR (~23 o).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkInfo(pub NodeId, pub u8, pub Option<u32>);

/// Encode un Hello en tronquant `links` pour tenir dans `MAX_HELLO_BYTES` (si possible).
pub fn encode_hello(
    identity: &DeviceIdentity,
    sender: NodeId,
    timestamp_ms: u64,
    mut hello: Hello,
) -> Result<Vec<u8>> {
    hello.links.truncate(MAX_LINKS);
    loop {
        let pkt = encode(
            identity,
            sender,
            timestamp_ms,
            &Message::Hello(hello.clone()),
        )?;
        if pkt.len() <= MAX_HELLO_BYTES || hello.links.is_empty() {
            return Ok(pkt);
        }
        let excess = pkt.len() - MAX_HELLO_BYTES;
        let drop = excess.div_ceil(20).max(1).min(hello.links.len());
        hello.links.truncate(hello.links.len() - drop);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerHint {
    pub node_id: NodeId,
    pub endpoints: Vec<SocketAddr>,
}

fn signed_bytes(sender: &NodeId, timestamp_ms: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + 8 + payload.len());
    v.extend_from_slice(&sender.0);
    v.extend_from_slice(&timestamp_ms.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// Encode et signe un message de contrôle prêt à être envoyé en UDP.
pub fn encode(
    identity: &DeviceIdentity,
    sender: NodeId,
    timestamp_ms: u64,
    message: &Message,
) -> Result<Vec<u8>> {
    let payload = to_cbor(message).map_err(|e| ProtoError::Encode(e.to_string()))?;
    let signature = identity.sign(
        sig_context::CONTROL,
        &signed_bytes(&sender, timestamp_ms, &payload),
    );
    let env = Envelope {
        sender,
        timestamp_ms,
        payload: ByteBuf(payload),
        signature,
    };
    let mut out = MAGIC.to_vec();
    out.extend(to_cbor(&env).map_err(|e| ProtoError::Encode(e.to_string()))?);
    Ok(out)
}

/// Hello dont l'origine et l'appartenance au mesh ont été vérifiées.
#[derive(Clone, Debug)]
pub struct VerifiedHello {
    pub sender: NodeId,
    pub timestamp_ms: u64,
    pub cert: MemberCert,
    pub hello: Hello,
}

/// Décode et vérifie un paquet de contrôle :
/// 1. certificat signé par l'autorité du mesh, bon MeshId, non expiré ;
/// 2. émetteur de l'enveloppe = NodeId du certificat ;
/// 3. signature de l'enveloppe par la clé d'identité du certificat ;
/// 4. horodatage dans la tolérance `MAX_CLOCK_SKEW_MS`.
///
/// L'anti-rejeu fin (horodatage strictement croissant par émetteur) est à la
/// charge de l'appelant, qui connaît l'historique.
pub fn open(packet: &[u8], mesh: &MeshParams, now_ms: u64) -> Result<VerifiedHello> {
    open_with(packet, mesh, now_ms, |_| None)
}

/// Comme [`open`], mais accepte aussi le certificat d'un AUTRE mesh (fédération, Contrats v33) : `foreign` donne la clé
/// d'autorité à utiliser pour ce `mesh_id` (celle de l'accord, jamais celle du paquet), ou `None` pour le refuser. Le
/// certificat d'un autre mesh n'est donc jamais vérifié avec la clé du mesh local ni avec une clé fournie par l'émetteur.
pub fn open_with(
    packet: &[u8],
    mesh: &MeshParams,
    now_ms: u64,
    foreign: impl Fn(&mesh_core::MeshId) -> Option<mesh_core::Key32>,
) -> Result<VerifiedHello> {
    if !is_control(packet) {
        return Err(ProtoError::NotControl);
    }
    let env: Envelope =
        from_cbor(&packet[MAGIC.len()..]).map_err(|e| ProtoError::Decode(e.to_string()))?;
    if env.timestamp_ms.abs_diff(now_ms) > MAX_CLOCK_SKEW_MS {
        return Err(ProtoError::Stale);
    }
    let Message::Hello(mut hello) =
        from_cbor(&env.payload.0).map_err(|e| ProtoError::Decode(e.to_string()))?
    else {
        return Err(ProtoError::Decode(
            "message inattendu (Hello attendu)".into(),
        ));
    };
    let claimed = hello
        .cert
        .decode_unverified()
        .map_err(|e| ProtoError::Decode(e.to_string()))?;
    let (authority_key, mesh_id) = if claimed.mesh_id == mesh.mesh_id {
        (mesh.authority_key, mesh.mesh_id)
    } else {
        match foreign(&claimed.mesh_id) {
            Some(k) => (k, claimed.mesh_id),
            None => return Err(ProtoError::Cert(mesh_crypto::CryptoError::WrongMesh)),
        }
    };
    let cert = mesh_crypto::verify_cert(&authority_key, &mesh_id, &hello.cert, now_ms / 1000)
        .map_err(ProtoError::Cert)?;
    if cert.node_id != env.sender {
        return Err(ProtoError::SenderMismatch);
    }
    mesh_crypto::verify(
        &cert.identity_key,
        sig_context::CONTROL,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    hello.links.truncate(MAX_LINKS);
    hello.local_endpoints.truncate(MAX_ENDPOINTS);
    hello.hints.truncate(MAX_HINTS);
    for h in &mut hello.hints {
        h.endpoints.truncate(MAX_ENDPOINTS);
    }
    hello.relay_clients.truncate(MAX_LINKS);
    hello.capabilities = sanitize_capabilities(&hello.capabilities);
    if hello.dns_share.len() > mesh_core::dns::MAX_SHARE_DOMAINS {
        hello.dns_share.truncate(mesh_core::dns::MAX_SHARE_DOMAINS);
    }
    for d in &mut hello.dns_share {
        d.servers.truncate(mesh_core::dns::MAX_SHARE_SERVERS);
    }
    if hello
        .relay_url
        .as_deref()
        .is_some_and(|u| !mesh_core::federation::valid_relay_url(u))
    {
        hello.relay_url = None;
    }
    hello.agent_version = sanitize_agent_version(hello.agent_version.as_deref());
    Ok(VerifiedHello {
        sender: env.sender,
        timestamp_ms: env.timestamp_ms,
        cert,
        hello,
    })
}

fn encode_with(
    identity: &DeviceIdentity,
    ctx: &[u8],
    sender: NodeId,
    timestamp_ms: u64,
    message: &Message,
) -> Result<Vec<u8>> {
    let payload = to_cbor(message).map_err(|e| ProtoError::Encode(e.to_string()))?;
    let signature = identity.sign(ctx, &signed_bytes(&sender, timestamp_ms, &payload));
    let env = Envelope {
        sender,
        timestamp_ms,
        payload: ByteBuf(payload),
        signature,
    };
    let mut out = MAGIC.to_vec();
    out.extend(to_cbor(&env).map_err(|e| ProtoError::Encode(e.to_string()))?);
    Ok(out)
}

fn open_envelope(packet: &[u8], now_ms: u64) -> Result<(Envelope, Message)> {
    if !is_control(packet) {
        return Err(ProtoError::NotControl);
    }
    let env: Envelope =
        from_cbor(&packet[MAGIC.len()..]).map_err(|e| ProtoError::Decode(e.to_string()))?;
    if env.timestamp_ms.abs_diff(now_ms) > MAX_CLOCK_SKEW_MS {
        return Err(ProtoError::Stale);
    }
    let msg: Message = from_cbor(&env.payload.0).map_err(|e| ProtoError::Decode(e.to_string()))?;
    Ok((env, msg))
}

/// Encode une demande d'adhésion en ligne, signée par la clé d'identité du demandeur.
pub fn encode_join_request(
    identity: &DeviceIdentity,
    node_id: NodeId,
    ts_ms: u64,
    j: &OnlineJoin,
) -> Result<Vec<u8>> {
    encode_with(
        identity,
        sig_context::JOIN_ONLINE,
        node_id,
        ts_ms,
        &Message::JoinRequest(j.clone()),
    )
}

/// Vérifie : enveloppe signée par la clé d'identité de la demande, demande
/// signée (preuve de possession), émetteur = node_id de la demande, horodatage.
/// L'invitation n'est PAS vérifiée ici (c'est le rôle de l'autorité).
pub fn open_join_request(packet: &[u8], now_ms: u64) -> Result<(JoinRequestBody, OnlineJoin)> {
    let (env, msg) = open_envelope(packet, now_ms)?;
    let Message::JoinRequest(join) = msg else {
        return Err(ProtoError::Decode("JoinRequest attendu".into()));
    };
    let body =
        mesh_crypto::verify_join_request(&join.request).map_err(|_| ProtoError::BadSignature)?;
    if body.node_id != env.sender {
        return Err(ProtoError::SenderMismatch);
    }
    mesh_crypto::verify(
        &body.identity_key,
        sig_context::JOIN_ONLINE,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    Ok((body, join))
}

/// Encode la réponse de l'autorité, signée par sa clé d'identité.
pub fn encode_join_response(
    authority: &DeviceIdentity,
    authority_node: NodeId,
    ts_ms: u64,
    r: &JoinResult,
) -> Result<Vec<u8>> {
    encode_with(
        authority,
        sig_context::JOIN_ONLINE,
        authority_node,
        ts_ms,
        &Message::JoinResponse(r.clone()),
    )
}

/// Vérifie la signature de l'enveloppe avec `authority_key`.
pub fn open_join_response(packet: &[u8], authority_key: &Key32, now_ms: u64) -> Result<JoinResult> {
    let (env, msg) = open_envelope(packet, now_ms)?;
    let Message::JoinResponse(r) = msg else {
        return Err(ProtoError::Decode("JoinResponse attendu".into()));
    };
    mesh_crypto::verify(
        authority_key,
        sig_context::JOIN_ONLINE,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    Ok(r)
}

/// Encode une liste de révocation (diffusion). L'enveloppe est signée par la clé d'identité de
/// l'émetteur, mais l'authenticité repose UNIQUEMENT sur la signature de l'autorité dans la
/// liste : n'importe quel pair peut relayer.
pub fn encode_revocations(
    identity: &DeviceIdentity,
    sender: NodeId,
    ts_ms: u64,
    crl: &SignedRevocationList,
) -> Result<Vec<u8>> {
    encode_with(
        identity,
        sig_context::CONTROL,
        sender,
        ts_ms,
        &Message::Revocations(crl.clone()),
    )
}

/// Vérifie la liste (signature de l'autorité, mesh_id, taille). Ne vérifie PAS la monotonie.
pub fn open_revocations(
    packet: &[u8],
    mesh: &MeshParams,
    now_ms: u64,
) -> Result<(RevocationList, SignedRevocationList)> {
    let (_env, msg) = open_envelope(packet, now_ms)?;
    let Message::Revocations(signed) = msg else {
        return Err(ProtoError::Decode("Revocations attendu".into()));
    };
    let list = mesh_crypto::verify_revocations(&mesh.authority_key, &mesh.mesh_id, &signed)
        .map_err(|_| ProtoError::BadSignature)?;
    Ok((list, signed))
}

/// Liste de révocation d'un mesh QUELCONQUE reçue dans un message `Revocations`, SANS vérifier la signature de la liste
/// (fédération, Contrats v33) : l'appelant la vérifie avec la clé d'autorité du mesh visé (celle de l'accord). L'enveloppe
/// n'est pas authentifiée non plus (comme `open_revocations` : n'importe quel pair peut relayer une liste signée).
pub fn open_revocations_any(packet: &[u8], now_ms: u64) -> Result<SignedRevocationList> {
    let (_env, msg) = open_envelope(packet, now_ms)?;
    let Message::Revocations(signed) = msg else {
        return Err(ProtoError::Decode("Revocations attendu".into()));
    };
    Ok(signed)
}

/// Demande de renouvellement, signée par la clé d'identité du nœud (contexte RENEW).
pub fn encode_renew_request(
    identity: &DeviceIdentity,
    node_id: NodeId,
    ts_ms: u64,
    cert: &SignedCert,
) -> Result<Vec<u8>> {
    encode_with(
        identity,
        sig_context::RENEW,
        node_id,
        ts_ms,
        &Message::RenewRequest(RenewRequest { cert: cert.clone() }),
    )
}

/// Vérifie : certificat courant valide (autorité, mesh, non expiré), émetteur = node_id du
/// certificat, enveloppe signée par la clé d'identité du certificat.
pub fn open_renew_request(packet: &[u8], mesh: &MeshParams, now_ms: u64) -> Result<MemberCert> {
    let (env, msg) = open_envelope(packet, now_ms)?;
    let Message::RenewRequest(req) = msg else {
        return Err(ProtoError::Decode("RenewRequest attendu".into()));
    };
    let cert =
        mesh_crypto::verify_cert(&mesh.authority_key, &mesh.mesh_id, &req.cert, now_ms / 1000)
            .map_err(ProtoError::Cert)?;
    if cert.node_id != env.sender {
        return Err(ProtoError::SenderMismatch);
    }
    mesh_crypto::verify(
        &cert.identity_key,
        sig_context::RENEW,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    Ok(cert)
}

/// Réponse de l'autorité au renouvellement, signée par sa clé d'identité (contexte RENEW).
pub fn encode_renew_response(
    authority: &DeviceIdentity,
    authority_node: NodeId,
    ts_ms: u64,
    r: &RenewResult,
) -> Result<Vec<u8>> {
    encode_with(
        authority,
        sig_context::RENEW,
        authority_node,
        ts_ms,
        &Message::RenewResponse(r.clone()),
    )
}

/// Vérifie la signature de l'enveloppe avec `authority_key`.
pub fn open_renew_response(
    packet: &[u8],
    authority_key: &Key32,
    now_ms: u64,
) -> Result<RenewResult> {
    let (env, msg) = open_envelope(packet, now_ms)?;
    let Message::RenewResponse(r) = msg else {
        return Err(ProtoError::Decode("RenewResponse attendu".into()));
    };
    mesh_crypto::verify(
        authority_key,
        sig_context::RENEW,
        &signed_bytes(&env.sender, env.timestamp_ms, &env.payload.0),
        &env.signature,
    )
    .map_err(|_| ProtoError::BadSignature)?;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::{Key32, MeshId};
    use std::net::Ipv4Addr;

    fn setup() -> (
        DeviceIdentity,
        MeshParams,
        DeviceIdentity,
        SignedCert,
        NodeId,
    ) {
        let authority = DeviceIdentity::generate().unwrap();
        let mesh = MeshParams {
            version: 1,
            mesh_id: MeshId([1; 16]),
            name: "t".into(),
            epoch: 1,
            address_space: "10.73.0.0/16".parse().unwrap(),
            authority_key: authority.public(),
            created_at: 0,
        };
        let node = DeviceIdentity::generate().unwrap();
        let node_id = NodeId([5; 16]);
        let cert = MemberCert {
            version: 1,
            mesh_id: mesh.mesh_id,
            node_id,
            name: "a".into(),
            identity_key: node.public(),
            wg_key: Key32([0; 32]),
            mesh_ip: Ipv4Addr::new(10, 73, 0, 2),
            routes: vec![],
            roles: vec![],
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: None,
            owner_sub: None,
        };
        let signed = mesh_crypto::sign_cert(&authority, &cert).unwrap();
        (authority, mesh, node, signed, node_id)
    }

    fn hello(cert: SignedCert) -> Message {
        Message::Hello(Hello {
            cert,
            reply: false,
            observed_addr: Some("1.2.3.4:5".parse().unwrap()),
            local_endpoints: vec!["192.168.1.2:51820".parse().unwrap()],
            hints: vec![PeerHint {
                node_id: NodeId([7; 16]),
                endpoints: vec![],
            }],
            crl_version: 0,
            links: vec![],
            relay_clients: vec![],
            relay_url: None,
            exit: None,
            ctx_version: None,
            nat: None,
            dns_share: Vec::new(),
            capabilities: Vec::new(),
            ssh_port: None,
            ssh_host_key: None,
            screen_proto: None,
            screen_port: None,
            pq_mlkem768: true,
            boot_id: 0,
            agent_version: None,
        })
    }

    /// Contrats v22 : des endpoints IPv6 et le type de NAT voyagent dans le Hello ; un Hello d'avant (sans `nat`)
    /// se décode ; un nœud ancien (forme sans `nat`) lit un Hello portant des candidats IPv6 sans casser.
    #[test]
    fn hello_endpoints_v6_et_nat_compatibles() {
        #[derive(Serialize, Deserialize)]
        struct HelloAvant {
            cert: SignedCert,
            reply: bool,
            observed_addr: Option<SocketAddr>,
            local_endpoints: Vec<SocketAddr>,
            hints: Vec<PeerHint>,
        }
        let (_a, mesh, node, cert, id) = setup();
        let v6: SocketAddr = "[2001:db8::7]:51820".parse().unwrap();
        let v4: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let Message::Hello(mut h) = hello(cert.clone()) else {
            unreachable!()
        };
        h.observed_addr = Some(v6);
        h.local_endpoints = vec![v4, v6];
        h.hints = vec![PeerHint {
            node_id: NodeId([7; 16]),
            endpoints: vec![v6, v4],
        }];
        h.nat = Some(NAT_DEPENDENT);
        let pkt = encode(&node, id, 1_000_000, &Message::Hello(h.clone())).unwrap();
        assert_eq!(
            open(&pkt, &mesh, 1_000_500).unwrap().hello.nat,
            Some(NAT_DEPENDENT)
        );
        let env = to_cbor(&h).unwrap();
        let old: HelloAvant = from_cbor(&env).unwrap();
        assert_eq!(old.local_endpoints, vec![v4, v6]);
        assert_eq!(old.hints[0].endpoints, vec![v6, v4]);
        assert_eq!(old.observed_addr, Some(v6));
        // Sans `nat` : champ omis, relu comme inconnu.
        h.nat = None;
        let bytes = to_cbor(&h).unwrap();
        let back: Hello = from_cbor(&bytes).unwrap();
        assert_eq!(back.nat, None);
        assert_eq!(back.local_endpoints, vec![v4, v6]);
        // Un Hello d'avant (forme réduite) se lit dans la forme actuelle.
        let ancien = HelloAvant {
            cert,
            reply: false,
            observed_addr: None,
            local_endpoints: vec![v6],
            hints: vec![],
        };
        let back: Hello = from_cbor(&to_cbor(&ancien).unwrap()).unwrap();
        assert_eq!(back.nat, None);
        assert_eq!(back.local_endpoints, vec![v6]);
    }

    /// Compatibilité 0.3.0 : un Hello portant `relay_url` se décode dans l'ancienne forme (champ inconnu ignoré),
    /// et un ancien Hello (sans le champ) se décode dans la nouvelle.
    #[test]
    fn hello_relay_url_compatible_0_3_0() {
        #[derive(Serialize, Deserialize)]
        struct HelloV030 {
            cert: SignedCert,
            reply: bool,
            observed_addr: Option<SocketAddr>,
            local_endpoints: Vec<SocketAddr>,
            hints: Vec<PeerHint>,
            #[serde(default)]
            crl_version: u64,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            links: Vec<LinkInfo>,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            relay_clients: Vec<NodeId>,
        }
        let (_a, _mesh, _node, cert, _id) = setup();
        let Message::Hello(mut h) = hello(cert) else {
            unreachable!()
        };
        h.relay_url = Some("wss://mesh.example.org/relay".into());
        let bytes = to_cbor(&h).unwrap();
        let old: HelloV030 = from_cbor(&bytes).expect("0.3.0 ignore relay_url");
        assert_eq!(old.local_endpoints, h.local_endpoints);
        let back: Hello = from_cbor(&to_cbor(&old).unwrap()).unwrap();
        assert_eq!(back.relay_url, None);
    }

    /// Contrats v12 : un Hello portant `exit` se décode chez un pair 0.3.2 (champ inconnu ignoré),
    /// et un Hello 0.3.2 (sans le champ) se décode sans offre.
    #[test]
    fn hello_exit_compatible_0_3_2() {
        #[derive(Serialize, Deserialize)]
        struct HelloV032 {
            cert: SignedCert,
            reply: bool,
            observed_addr: Option<SocketAddr>,
            local_endpoints: Vec<SocketAddr>,
            hints: Vec<PeerHint>,
            #[serde(default)]
            crl_version: u64,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            links: Vec<LinkInfo>,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            relay_clients: Vec<NodeId>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            relay_url: Option<String>,
        }
        let (_a, mesh, node, cert, id) = setup();
        let Message::Hello(mut h) = hello(cert) else {
            unreachable!()
        };
        h.exit = Some(ExitOffer {
            v4: true,
            v6: false,
            dns: Some("1.1.1.1".parse().unwrap()),
        });
        let bytes = to_cbor(&h).unwrap();
        let old: HelloV032 = from_cbor(&bytes).expect("0.3.2 ignore exit");
        assert_eq!(old.local_endpoints, h.local_endpoints);
        let back: Hello = from_cbor(&to_cbor(&old).unwrap()).unwrap();
        assert_eq!(back.exit, None);
        // l'offre survit à l'enveloppe signée
        let pkt = encode_hello(&node, id, 1_000_000, h.clone()).unwrap();
        assert_eq!(open(&pkt, &mesh, 1_000_500).unwrap().hello.exit, h.exit);
    }

    /// Contrats v25 : un Hello portant `dns_share` se décode chez un nœud 0.7.0 (champ ignoré) et un Hello ancien se décode
    /// sans DNS partagé ; l'annonce survit à l'enveloppe signée.
    #[test]
    fn hello_dns_share_compatible() {
        #[derive(Serialize, Deserialize)]
        struct HelloV070 {
            cert: SignedCert,
            reply: bool,
            observed_addr: Option<SocketAddr>,
            local_endpoints: Vec<SocketAddr>,
            hints: Vec<PeerHint>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            nat: Option<u8>,
        }
        let (_a, mesh, node, cert, id) = setup();
        let Message::Hello(mut h) = hello(cert) else {
            unreachable!()
        };
        h.dns_share =
            vec![mesh_core::dns::parse_dns_route("priv.example.internal=192.168.100.200").unwrap()];
        let bytes = to_cbor(&h).unwrap();
        let old: HelloV070 = from_cbor(&bytes).expect("0.7.0 ignore dns_share");
        assert_eq!(old.local_endpoints, h.local_endpoints);
        let back: Hello = from_cbor(&to_cbor(&old).unwrap()).unwrap();
        assert!(
            back.dns_share.is_empty(),
            "Hello ancien : aucun DNS partagé"
        );
        let pkt = encode_hello(&node, id, 1_000_000, h.clone()).unwrap();
        assert_eq!(
            open(&pkt, &mesh, 1_000_500).unwrap().hello.dns_share,
            h.dns_share
        );
        // sans DNS partagé le champ n'est même pas émis
        h.dns_share.clear();
        let with = to_cbor(&h).unwrap();
        assert!(!String::from_utf8_lossy(&with).contains("dns_share"));
    }

    /// Contrats v28 : un Hello portant `capabilities` se décode chez un nœud 0.8.0 (champ ignoré), un Hello ancien se décode
    /// sans capacité, l'annonce survit à l'enveloppe signée et un champ vide n'est pas émis.
    #[test]
    fn hello_capacites_compatible() {
        #[derive(Serialize, Deserialize)]
        struct HelloV080 {
            cert: SignedCert,
            reply: bool,
            observed_addr: Option<SocketAddr>,
            local_endpoints: Vec<SocketAddr>,
            hints: Vec<PeerHint>,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            dns_share: Vec<mesh_core::dns::DnsRoute>,
        }
        let (_a, mesh, node, cert, id) = setup();
        let Message::Hello(mut h) = hello(cert) else {
            unreachable!()
        };
        h.capabilities = vec![CAP_FILES.to_string()];
        let bytes = to_cbor(&h).unwrap();
        let old: HelloV080 = from_cbor(&bytes).expect("0.8.0 ignore capabilities");
        assert_eq!(old.local_endpoints, h.local_endpoints);
        let back: Hello = from_cbor(&to_cbor(&old).unwrap()).unwrap();
        assert!(
            back.capabilities.is_empty(),
            "Hello ancien : aucune capacité"
        );
        let pkt = encode_hello(&node, id, 1_000_000, h.clone()).unwrap();
        assert_eq!(
            open(&pkt, &mesh, 1_000_500).unwrap().hello.capabilities,
            vec!["files".to_string()]
        );
        h.capabilities.clear();
        assert!(!String::from_utf8_lossy(&to_cbor(&h).unwrap()).contains("capabilities"));
    }

    /// Contrats v29 : `ssh_port` et `ssh_host_key` voyagent dans le Hello ; un nœud 0.8.0 (et un Hello 0.8.0) s'en passent.
    #[test]
    fn hello_ssh_compatible() {
        #[derive(Serialize, Deserialize)]
        struct HelloV080 {
            cert: SignedCert,
            reply: bool,
            observed_addr: Option<SocketAddr>,
            local_endpoints: Vec<SocketAddr>,
            hints: Vec<PeerHint>,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            capabilities: Vec<String>,
        }
        let (_a, mesh, node, cert, id) = setup();
        let Message::Hello(mut h) = hello(cert) else {
            unreachable!()
        };
        assert!(
            !String::from_utf8_lossy(&to_cbor(&h).unwrap()).contains("ssh_"),
            "champs vides non émis"
        );
        h.capabilities = vec![CAP_SSH.to_string()];
        h.ssh_port = Some(2222);
        h.ssh_host_key = Some(
            ssh::SshHostKey::parse(&format!("{}\n", {
                let mut b = Vec::new();
                b.extend_from_slice(&11u32.to_be_bytes());
                b.extend_from_slice(b"ssh-ed25519");
                b.extend_from_slice(&32u32.to_be_bytes());
                b.extend([9u8; 32]);
                use base64::Engine as _;
                format!(
                    "ssh-ed25519 {}",
                    base64::engine::general_purpose::STANDARD.encode(b)
                )
            }))
            .unwrap()
            .line(),
        );
        let old: HelloV080 = from_cbor(&to_cbor(&h).unwrap()).expect("0.8.0 ignore ssh_*");
        assert_eq!(old.capabilities, vec!["ssh".to_string()]);
        let back: Hello = from_cbor(&to_cbor(&old).unwrap()).unwrap();
        assert_eq!(
            (back.ssh_port, back.ssh_host_key),
            (None, None),
            "Hello ancien : pas de SSH"
        );
        let pkt = encode_hello(&node, id, 1_000_000, h.clone()).unwrap();
        let got = open(&pkt, &mesh, 1_000_500).unwrap().hello;
        assert_eq!(
            (got.ssh_port, got.ssh_host_key.clone()),
            (Some(2222), h.ssh_host_key.clone())
        );
    }

    /// Contrats v30 : `screen_proto` et `screen_port` voyagent dans le Hello ; un nœud 0.8.x (Hello v29) s'en passe, et inversement.
    #[test]
    fn hello_ecran_compatible() {
        #[derive(Serialize, Deserialize)]
        struct HelloV29 {
            cert: SignedCert,
            reply: bool,
            observed_addr: Option<SocketAddr>,
            local_endpoints: Vec<SocketAddr>,
            hints: Vec<PeerHint>,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            capabilities: Vec<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            ssh_port: Option<u16>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            ssh_host_key: Option<String>,
        }
        let (_a, mesh, node, cert, id) = setup();
        let Message::Hello(mut h) = hello(cert) else {
            unreachable!()
        };
        assert!(
            !String::from_utf8_lossy(&to_cbor(&h).unwrap()).contains("screen_"),
            "champs vides non émis"
        );
        h.capabilities = vec![CAP_SSH.to_string(), CAP_SCREEN.to_string()];
        h.ssh_port = Some(22);
        h.screen_proto = Some("rdp".into());
        h.screen_port = Some(3390);
        let old: HelloV29 = from_cbor(&to_cbor(&h).unwrap()).expect("v29 ignore screen_*");
        assert_eq!(
            (old.ssh_port, old.capabilities.len()),
            (Some(22), 2),
            "ssh intact"
        );
        let back: Hello = from_cbor(&to_cbor(&old).unwrap()).unwrap();
        assert_eq!(
            (back.screen_proto, back.screen_port, back.ssh_port),
            (None, None, Some(22)),
            "Hello v29 : pas d'écran, ssh conservé"
        );
        let pkt = encode_hello(&node, id, 1_000_000, h.clone()).unwrap();
        let got = open(&pkt, &mesh, 1_000_500).unwrap().hello;
        assert_eq!(
            (got.screen_proto.as_deref(), got.screen_port, got.ssh_port),
            (Some("rdp"), Some(3390), Some(22))
        );
    }

    #[test]
    fn capacites_assainies() {
        let v = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            sanitize_capabilities(&v(&["Files", "files", " x-y_1 ", "a b", "", "é"])),
            v(&["files", "x-y_1"])
        );
        let longue = "a".repeat(33);
        assert!(sanitize_capabilities(&[longue]).is_empty());
        let beaucoup: Vec<String> = (0..40).map(|i| format!("c{i:02}")).collect();
        assert_eq!(sanitize_capabilities(&beaucoup).len(), 16);
    }

    #[test]
    fn roundtrip_and_not_wireguard() {
        let (_a, mesh, node, cert, id) = setup();
        let pkt = encode(&node, id, 1_000_000, &hello(cert)).unwrap();
        assert!(is_control(&pkt));
        assert!(pkt.len() < 1200, "Hello trop gros : {}", pkt.len());
        let v = open(&pkt, &mesh, 1_000_500).unwrap();
        assert_eq!(v.sender, id);
        assert!(!is_control(&[4, 0, 0, 0, 1, 2, 3]));
    }

    /// Hello 0.1.0 : sans le champ `links`.
    #[derive(Serialize, Deserialize)]
    struct LegacyHello {
        cert: SignedCert,
        reply: bool,
        observed_addr: Option<SocketAddr>,
        local_endpoints: Vec<SocketAddr>,
        hints: Vec<PeerHint>,
        #[serde(default)]
        crl_version: u64,
    }

    fn many_links(n: u8) -> Vec<LinkInfo> {
        (0..n)
            .map(|i| LinkInfo(NodeId([i + 1; 16]), LINK_INTERNET, Some(120 + i as u32)))
            .collect()
    }

    #[test]
    fn legacy_hello_still_decodes() {
        let (_a, _mesh, _node, cert, _id) = setup();
        let old = LegacyHello {
            cert,
            reply: true,
            observed_addr: None,
            local_endpoints: vec![],
            hints: vec![],
            crl_version: 3,
        };
        let bytes = to_cbor(&old).unwrap();
        let new: Hello = from_cbor(&bytes).unwrap();
        assert!(new.links.is_empty());
        assert_eq!(new.crl_version, 3);
        // et l'inverse : un Hello avec liens est lisible par un 0.1.0
        let Message::Hello(mut h) = hello(new.cert.clone()) else {
            unreachable!()
        };
        h.links = many_links(5);
        let back: LegacyHello = from_cbor(&to_cbor(&h).unwrap()).unwrap();
        assert_eq!(back.hints.len(), 1);
    }

    #[test]
    fn hello_with_links_roundtrip_and_truncated_to_budget() {
        let (_a, mesh, node, cert, id) = setup();
        let Message::Hello(mut h) = hello(cert) else {
            unreachable!()
        };
        h.links = many_links(64);
        let full = encode(&node, id, 1_000_000, &Message::Hello(h.clone())).unwrap();
        println!(
            "Hello avec 64 liens : {} o (budget {})",
            full.len(),
            MAX_HELLO_BYTES
        );
        let pkt = encode_hello(&node, id, 1_000_000, h.clone()).unwrap();
        assert!(
            pkt.len() <= MAX_HELLO_BYTES,
            "Hello trop gros : {}",
            pkt.len()
        );
        let v = open(&pkt, &mesh, 1_000_500).unwrap();
        assert!(!v.hello.links.is_empty());
        assert_eq!(v.hello.links[0], h.links[0]);
        // peu de liens : aucun n'est tronqué
        h.links.truncate(8);
        let pkt = encode_hello(&node, id, 1_000_000, h).unwrap();
        assert_eq!(open(&pkt, &mesh, 1_000_500).unwrap().hello.links.len(), 8);
    }

    #[test]
    fn rejects_forgery_and_stale() {
        let (_a, mesh, node, cert, id) = setup();
        // Un tiers qui rejoue le certificat mais signe avec sa propre clé.
        let thief = DeviceIdentity::generate().unwrap();
        let pkt = encode(&thief, id, 1_000_000, &hello(cert.clone())).unwrap();
        assert!(matches!(
            open(&pkt, &mesh, 1_000_000),
            Err(ProtoError::BadSignature)
        ));
        // Mauvais émetteur déclaré.
        let pkt = encode(&node, NodeId([9; 16]), 1_000_000, &hello(cert.clone())).unwrap();
        assert!(matches!(
            open(&pkt, &mesh, 1_000_000),
            Err(ProtoError::SenderMismatch)
        ));
        // Trop vieux.
        let pkt = encode(&node, id, 1_000_000, &hello(cert)).unwrap();
        assert!(matches!(
            open(&pkt, &mesh, 1_000_000 + MAX_CLOCK_SKEW_MS + 1),
            Err(ProtoError::Stale)
        ));
    }

    fn online_join(
        node: &DeviceIdentity,
        id: NodeId,
        auth: &DeviceIdentity,
        mesh: &MeshParams,
    ) -> OnlineJoin {
        let body = JoinRequestBody {
            version: 1,
            node_id: id,
            name: "x".into(),
            identity_key: node.public(),
            wg_key: Key32([1; 32]),
            created_at: 0,
            replaces: vec![],
        };
        let request = mesh_crypto::sign_join_request(node, &body).unwrap();
        let ib = mesh_core::InviteBody {
            version: 1,
            mesh: mesh.clone(),
            invite_id: mesh_core::InviteId([3; 16]),
            issuer: NodeId([1; 16]),
            seeds: vec![],
            roles: vec![],
            routes: vec![],
            max_uses: 1,
            created_at: 0,
            expires_at: u64::MAX,
            cert_ttl_secs: None,
            requires_oidc: false,
            oidc_issuer: None,
            oidc_client_id: None,
        };
        OnlineJoin {
            request,
            invite: mesh_crypto::sign_invite(auth, &ib).unwrap(),
            id_token: None,
        }
    }

    #[test]
    fn join_request_roundtrip_and_forgery() {
        let (auth, mesh, node, _cert, _id) = setup();
        let nid = NodeId([6; 16]);
        let j = online_join(&node, nid, &auth, &mesh);
        let pkt = encode_join_request(&node, nid, 1_000, &j).unwrap();
        assert_eq!(peek_kind(&pkt), Some(Kind::JoinRequest));
        assert!(
            open(&pkt, &mesh, 1_000).is_err(),
            "open n'accepte que Hello"
        );
        let (body, _) = open_join_request(&pkt, 1_000).unwrap();
        assert_eq!(body.node_id, nid);
        // enveloppe signée par un tiers
        let thief = DeviceIdentity::generate().unwrap();
        let pkt = encode_join_request(&thief, nid, 1_000, &j).unwrap();
        assert!(matches!(
            open_join_request(&pkt, 1_000),
            Err(ProtoError::BadSignature)
        ));
        // sender != node_id de la demande
        let pkt = encode_join_request(&node, NodeId([7; 16]), 1_000, &j).unwrap();
        assert!(matches!(
            open_join_request(&pkt, 1_000),
            Err(ProtoError::SenderMismatch)
        ));
        // demande dont la preuve de possession est volée (signée par un autre)
        let mut j2 = j.clone();
        j2.request = mesh_crypto::sign_join_request(
            &thief,
            &mesh_core::from_cbor::<JoinRequestBody>(&j.request.body.0).unwrap(),
        )
        .unwrap();
        let pkt = encode_join_request(&node, nid, 1_000, &j2).unwrap();
        assert!(open_join_request(&pkt, 1_000).is_err());
        // périmé
        let pkt = encode_join_request(&node, nid, 1_000, &j).unwrap();
        assert!(matches!(
            open_join_request(&pkt, 1_000 + MAX_CLOCK_SKEW_MS + 1),
            Err(ProtoError::Stale)
        ));
    }

    #[test]
    fn join_response_roundtrip_and_forgery() {
        let (auth, _mesh, _node, _c, _id) = setup();
        let r = JoinResult {
            bundle: None,
            error: Some("non".into()),
        };
        let nid = NodeId([1; 16]);
        let pkt = encode_join_response(&auth, nid, 5_000, &r).unwrap();
        assert_eq!(peek_kind(&pkt), Some(Kind::JoinResponse));
        let got = open_join_response(&pkt, &auth.public(), 5_000).unwrap();
        assert_eq!(got.error.as_deref(), Some("non"));
        let fake = DeviceIdentity::generate().unwrap();
        let pkt = encode_join_response(&fake, nid, 5_000, &r).unwrap();
        assert!(matches!(
            open_join_response(&pkt, &auth.public(), 5_000),
            Err(ProtoError::BadSignature)
        ));
        // un Hello n'est pas une réponse
        assert!(open_join_response(&[0xFF, b'R', b'M', 1, 0], &auth.public(), 0).is_err());
    }

    #[test]
    fn revocations_roundtrip_and_forgery() {
        let (auth, mesh, node, _c, id) = setup();
        let list = RevocationList {
            mesh_id: mesh.mesh_id,
            version: 2,
            entries: vec![mesh_core::RevokedEntry {
                node_id: NodeId([4; 16]),
                reason: "x".into(),
                revoked_at: 1,
            }],
            issued_at: 1,
        };
        let signed = mesh_crypto::sign_revocations(&auth, &list).unwrap();
        let pkt = encode_revocations(&node, id, 1_000, &signed).unwrap();
        assert_eq!(peek_kind(&pkt), Some(Kind::Revocations));
        assert!(open(&pkt, &mesh, 1_000).is_err());
        let (got, _) = open_revocations(&pkt, &mesh, 1_000).unwrap();
        assert_eq!(got, list);
        // liste signée par un tiers
        let thief = DeviceIdentity::generate().unwrap();
        let forged = mesh_crypto::sign_revocations(&thief, &list).unwrap();
        let pkt = encode_revocations(&node, id, 1_000, &forged).unwrap();
        assert!(matches!(
            open_revocations(&pkt, &mesh, 1_000),
            Err(ProtoError::BadSignature)
        ));
        // périmé
        let pkt = encode_revocations(&node, id, 1_000, &signed).unwrap();
        assert!(matches!(
            open_revocations(&pkt, &mesh, 1_000 + MAX_CLOCK_SKEW_MS + 1),
            Err(ProtoError::Stale)
        ));
        // une réponse Hello n'est pas une liste
        assert!(open_revocations(&[0xFF, b'R', b'M', 1, 0], &mesh, 0).is_err());
    }

    #[test]
    fn renew_roundtrip_and_forgery() {
        let (auth, mesh, node, cert, id) = setup();
        let pkt = encode_renew_request(&node, id, 10_000, &cert).unwrap();
        assert_eq!(peek_kind(&pkt), Some(Kind::RenewRequest));
        assert!(open(&pkt, &mesh, 10_000).is_err());
        assert_eq!(open_renew_request(&pkt, &mesh, 10_000).unwrap().node_id, id);
        // signé par un tiers qui rejoue le certificat
        let thief = DeviceIdentity::generate().unwrap();
        let pkt = encode_renew_request(&thief, id, 10_000, &cert).unwrap();
        assert!(matches!(
            open_renew_request(&pkt, &mesh, 10_000),
            Err(ProtoError::BadSignature)
        ));
        // émetteur différent du certificat
        let pkt = encode_renew_request(&node, NodeId([9; 16]), 10_000, &cert).unwrap();
        assert!(matches!(
            open_renew_request(&pkt, &mesh, 10_000),
            Err(ProtoError::SenderMismatch)
        ));
        // une signature de Hello (ctx CONTROL) ne vaut pas demande de renouvellement
        let pkt = encode(&node, id, 10_000, &hello(cert.clone())).unwrap();
        assert!(open_renew_request(&pkt, &mesh, 10_000).is_err());
        // certificat expiré
        let expired = MemberCert {
            expires_at: Some(5),
            ..cert.decode_unverified().unwrap()
        };
        let expired = mesh_crypto::sign_cert(&auth, &expired).unwrap();
        let pkt = encode_renew_request(&node, id, 10_000, &expired).unwrap();
        assert!(matches!(
            open_renew_request(&pkt, &mesh, 10_000),
            Err(ProtoError::Cert(_))
        ));

        // réponse de l'autorité
        let r = RenewResult {
            cert: Some(cert),
            error: None,
        };
        let anode = NodeId([1; 16]);
        let pkt = encode_renew_response(&auth, anode, 10_000, &r).unwrap();
        assert_eq!(peek_kind(&pkt), Some(Kind::RenewResponse));
        assert!(
            open_renew_response(&pkt, &auth.public(), 10_000)
                .unwrap()
                .cert
                .is_some()
        );
        let fake = encode_renew_response(&thief, anode, 10_000, &r).unwrap();
        assert!(matches!(
            open_renew_response(&fake, &auth.public(), 10_000),
            Err(ProtoError::BadSignature)
        ));
        // contexte de JoinResponse non rejouable
        let jr = encode_join_response(
            &auth,
            anode,
            10_000,
            &JoinResult {
                bundle: None,
                error: None,
            },
        )
        .unwrap();
        assert!(open_renew_response(&jr, &auth.public(), 10_000).is_err());
        assert!(matches!(
            open_renew_response(&pkt, &auth.public(), 10_000 + MAX_CLOCK_SKEW_MS + 1),
            Err(ProtoError::Stale)
        ));
    }

    #[test]
    fn contexte_fragmente_puis_reassemble_et_hello_ancien_sans_champ() {
        let (authority, mesh, _node, _cert, _id) = setup();
        let members: Vec<mesh_core::ContextMember> = (0..60u8)
            .map(|i| mesh_core::ContextMember {
                node_id: NodeId([i; 16]),
                name: format!("membre-{i}"),
                mesh_ip: std::net::Ipv4Addr::new(10, 73, 0, i + 2),
                identity_key: Key32([i; 32]),
                roles: vec!["member".into()],
                serial: 1,
            })
            .collect();
        let ctx = mesh_core::MeshContext {
            mesh: mesh.clone(),
            version: 3,
            issued_at: 9,
            members,
            crl_version: 0,
            crl: None,
            voters: vec![],
            entry_points: Default::default(),
            dns: Default::default(),
            federation: Default::default(),
            policy: None,
        };
        let signed = mesh_crypto::sign_context(&authority, &ctx).unwrap();
        let chunks = split_context(&signed, 3);
        assert!(
            chunks.len() > 3,
            "le contexte doit tenir sur plusieurs fragments"
        );
        let mut asm = ContextAssembler::default();
        let mut got = None;
        for c in chunks.iter().rev() {
            // l'ordre d'arrivée n'importe pas
            got = asm.push(c.clone()).or(got);
        }
        let back = got.expect("contexte reconstitué");
        assert_eq!(
            mesh_crypto::verify_context(&mesh, &back)
                .unwrap()
                .members
                .len(),
            60
        );
        // fragment hors bornes
        assert!(
            asm.push(ContextChunk {
                version: 9,
                index: 5,
                total: 2,
                data: ByteBuf(vec![])
            })
            .is_none()
        );
        // un Hello 0.4.x (sans ctx_version) se décode avec `None`
        let (_a, _m, _n, cert, _) = setup();
        let h = hello(cert);
        let Message::Hello(h) = h else { unreachable!() };
        assert!(h.ctx_version.is_none());
    }

    #[test]
    fn hello_agent_version_assainissement_et_retrocompatibilite() {
        let (_a, mesh, node, cert, id) = setup();
        let Message::Hello(mut h) = hello(cert.clone()) else {
            unreachable!()
        };
        h.agent_version = Some(" 0.16.4 ".into());
        let pkt = encode_hello(&node, id, 10_000, h).unwrap();
        let v = open(&pkt, &mesh, 10_000).unwrap();
        assert_eq!(v.hello.agent_version.as_deref(), Some("0.16.4"));

        // Trop long (> 32 octets) ou caractère de contrôle / non-ASCII -> None à la réception.
        for bad in [
            "0.16.4-".to_string() + &"x".repeat(30),
            "0.16.4\nmalicieux".to_string(),
            "0.16.4-é".to_string(),
            "   ".to_string(),
        ] {
            let Message::Hello(mut h) = hello(cert.clone()) else {
                unreachable!()
            };
            h.agent_version = Some(bad);
            let pkt = encode_hello(&node, id, 10_000, h).unwrap();
            let v = open(&pkt, &mesh, 10_000).unwrap();
            assert_eq!(v.hello.agent_version, None);
        }
    }
}
