//! État local d'un nœud et enrôlement (init / request / admit / join).

pub mod license;
pub mod mdm;
pub mod policy;

use std::collections::BTreeMap;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use ipnet::Ipv4Net;
use mesh_core::{
    AdmissionBundle, Invite, InviteBody, InviteId, JoinRequest, JoinRequestBody, Key32, MemberCert, MeshId, MeshParams, NodeId,
    MAX_CRL_ENTRIES, MAX_REVOCATION_REASON, RevocationList, RevokedEntry, SignedCert, SignedRevocationList, ADMISSION_PREFIX, INVITE_PREFIX, JOIN_REQUEST_PREFIX,
};
use mesh_crypto::{DeviceIdentity, WgKeys};
use serde::{Deserialize, Serialize};

const IDENTITY_FILE: &str = "identity.key";
const WG_FILE: &str = "wireguard.key";
const NODE_FILE: &str = "node.toml";
const MESH_FILE: &str = "mesh.toml";
const CERT_FILE: &str = "cert.toml";
/// Certificat de l'autorité (Contrats v9) : bundle d'admission, sinon appris d'un Hello.
const AUTHORITY_CERT_FILE: &str = "authority_cert.toml";
const IPAM_FILE: &str = "authority/ipam.toml";
const REVOCATIONS_FILE: &str = "revocations.toml";
const OIDC_FILE: &str = "authority/oidc.toml";
/// Clé d'autorité d'une réplique (distincte de l'identité du nœud) : en clair (0600) sans clé d'état, sinon chiffrée.
const AUTHORITY_KEY_FILE: &str = "authority/authority.key";
const AUTHORITY_KEY_SEALED: &str = "authority/authority.key.sealed";

pub mod authority;
pub mod frost;
pub mod prune;
pub mod k8s;
pub mod context;
pub mod discover_client;
pub mod federation;
pub mod migration;
pub mod create;
pub mod meshes;
pub use context::{load_context_info, context_version, load_context, save_context, verify_member_in_context, ContextInfo};
pub use authority::{AuthCmd, AuthReply, AuthorityBackend, ExtApplier};

pub use mesh_oidc::{DevicePrompt, OidcConfig};

fn default_port() -> u16 {
    51820
}
fn default_mtu() -> u16 {
    1280
}
fn default_keepalive() -> u16 {
    25
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    pub node_id: NodeId,
    pub name: String,
    #[serde(default = "default_port")]
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub seeds: Vec<String>,
    /// Points d'entrée UDP (`hôte:port`) que l'autorité de ce mesh annonce aux meshes fédérés dans un accord (Contrats v33) ;
    /// `MESH_FEDERATION_SEEDS` (liste séparée par des virgules) l'emporte.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub federation_seeds: Vec<String>,
    /// URL du relais WSS que cette autorité annonce aux meshes fédérés dans un accord (Contrats v35 E) ;
    /// `MESH_FEDERATION_RELAY_URL` l'emporte. Vide : pas de relais entre meshes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub federation_relay_url: String,
    /// Ce nœud accepte un ordre de migration de l'autorité de son mesh (Contrats v35). Absent : oui, sauf si le nœud offre
    /// une sortie Internet ; `MESH_ALLOW_MIGRATION=on|off` l'emporte. Une réplique d'autorité ne migre jamais.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_migration: Option<bool>,
    #[serde(default = "default_keepalive")]
    pub persistent_keepalive: u16,
    /// Autorité : durée de vie par défaut (secondes) des certificats émis. Absent : pas d'expiration
    /// (rétro-compatible ; 30 jours = 2 592 000 est recommandé, le renouvellement est automatique).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_ttl_secs: Option<u64>,
    /// URL du relais WSS (Contrats v8), déduite du lien d'enrôlement ; `MESH_RELAY_URL` l'emporte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// Réseaux internes (Contrats v9) : CIDR dans lesquels ce nœud est « à l'intérieur » ; `MESH_INTERNAL_CIDRS` l'emporte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_cidrs: Option<Vec<String>>,
    /// Sortie Internet choisie sur ce client (node_id en hexadécimal, Contrats v12). Absent : trafic direct.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node: Option<String>,
    /// Sorties choisies par NOM (Contrats v26) : l'identité d'un pod change à chaque redémarrage, pas son nom. Prioritaire sur `exit_node`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_names: Vec<String>,
    /// Toutes les sorties connues (Contrats v26).
    #[serde(default)]
    pub exit_all: bool,
    /// Mode de choix entre plusieurs sorties : `fixe` (défaut), `auto`, `repartition` (Contrats v26).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_mode: Option<String>,
    /// Sortie injoignable : bloquer l'Internet au lieu de repasser en direct (défaut : non).
    #[serde(default)]
    pub exit_kill_switch: bool,
    /// Les réseaux locaux restent hors du tunnel quand une sortie est active (défaut : oui).
    #[serde(default = "default_true")]
    pub exit_allow_lan: bool,
    /// Ce nœud offre une sortie Internet (opt-in local ; `MESH_EXIT_NODE=on|off` l'emporte). Exige le rôle `exit`.
    #[serde(default)]
    pub exit_offer: bool,
    /// L'offre de sortie de ce nœud inclut l'IPv6 (NAT66, Contrats v36 ; `MESH_EXIT_IPV6=on|off` l'emporte, défaut oui si `ipv6` est actif).
    #[serde(default = "default_true")]
    pub exit_v6: bool,
    /// Résolveur DNS annoncé aux clients de la sortie (`MESH_EXIT_DNS` l'emporte).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_dns: Option<String>,
    /// DNS du mesh sur cet appareil (Contrats v20) : `mesh dns on|off`, défaut oui. Le mesh peut aussi le couper pour tous (`MESH_DNS=off`).
    #[serde(default = "default_true")]
    pub dns: bool,
    /// Suffixe des noms du mesh imposé sur cet appareil (sinon celui du mesh, sinon `<nom-du-mesh>.mesh`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_suffix: Option<String>,
    /// IPv6 dans le mesh (Contrats v21) : adresse ULA déduite du `mesh_id` et de l'IPv4, défaut oui. `false` : IPv4 seul.
    #[serde(default = "default_true")]
    pub ipv6: bool,
    /// Utiliser les DNS partagés annoncés par les autres nœuds (défaut oui) : `mesh dns shared on|off`.
    #[serde(default = "default_true")]
    pub dns_use_shared: bool,
    // Dernier champ : un tableau de tables TOML doit suivre toutes les valeurs simples.
    /// DNS partagés annoncés aux autres nœuds (Contrats v25) : `dns_share = [{ domain = "priv.example.internal", servers = ["192.168.100.200"] }]`.
    /// `MESH_DNS_SHARE` l'emporte. Exige le rôle `dns` ; chaque serveur doit être joignable par le mesh à travers ce nœud.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_share: Vec<DnsShareEntry>,
    /// Rôles donnés par défaut à un appareil enrôlé par code sur cette autorité (`member`, `invite` ; Contrats v27) :
    /// équivalent de `MESH_DEFAULT_ROLES` pour un mesh sans manifeste (créé depuis Android). La variable d'environnement l'emporte.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_roles: Vec<String>,
    /// Capacités offertes par ce nœud (Contrats v28) : `[capabilities] files = true`. Table TOML : dernier champ.
    #[serde(default, skip_serializing_if = "CapabilitiesConfig::is_default")]
    pub capabilities: CapabilitiesConfig,
}

/// Capacités par nœud dans `node.toml` (Contrats v28) : transfert de fichiers entre appareils, DANS le mesh seulement.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CapabilitiesConfig {
    /// Offre le partage de fichiers (défaut : non). Annoncé dans le Hello (`files`).
    #[serde(default)]
    pub files: bool,
    /// Autorise aussi la suppression (`DELETE`) dans le dossier partagé (défaut : non). Le dépôt (`PUT`) est permis avec `files`.
    #[serde(default)]
    pub files_write: bool,
    /// Accès élargi : noms de nœuds du mesh (insensible à la casse), `*` = tout membre. Par défaut, seuls les nœuds du MÊME propriétaire.
    #[serde(default)]
    pub files_allow: Vec<String>,
    /// Dossier partagé (défaut : `<dossier d'état>/partage`, ou `~/rust-mesh-partage` choisi par `mesh share on`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_dir: Option<String>,
    /// Taille maximale d'un dépôt, en octets (défaut : 2 Gio).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_max_bytes: Option<u64>,
    /// Offre l'accès SSH par le mesh (Contrats v29, défaut : non) : s'appuie sur le serveur SSH du SYSTÈME ; le moteur filtre
    /// l'accès à son port depuis l'interface mesh. Annoncé dans le Hello (`ssh`).
    #[serde(default)]
    pub ssh: bool,
    /// Port du serveur SSH du système (défaut 22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_port: Option<u16>,
    /// Accès SSH élargi : noms de nœuds (insensible à la casse), `*` = tout membre. Par défaut, seuls les nœuds du MÊME propriétaire.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_allow: Vec<String>,
    /// Fichier de clé d'hôte PUBLIQUE (`.pub`) à annoncer (défaut : `/etc/ssh/ssh_host_ed25519_key.pub`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_key: Option<String>,
    /// Offre l'écran à distance par le mesh (Contrats v30, défaut : non) : s'appuie sur le serveur VNC ou RDP du SYSTÈME ; le moteur filtre
    /// l'accès à son port depuis l'interface mesh. Annoncé dans le Hello (`screen`).
    #[serde(default)]
    pub screen: bool,
    /// Protocole du serveur de bureau à distance : `vnc` (défaut) ou `rdp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_proto: Option<String>,
    /// Port du serveur (défaut 5900 pour vnc, 3389 pour rdp).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_port: Option<u16>,
    /// Accès élargi à l'écran : noms de nœuds (insensible à la casse), `*` = tout membre. Par défaut, seuls les nœuds du MÊME propriétaire.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub screen_allow: Vec<String>,
}

/// Fichier de clé d'hôte publique par défaut du serveur SSH du système.
pub fn default_ssh_host_key_path() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("ssh").join("ssh_host_ed25519_key.pub")
    } else {
        PathBuf::from("/etc/ssh/ssh_host_ed25519_key.pub")
    }
}

/// Lit la clé d'hôte PUBLIQUE ed25519 d'un fichier `.pub` (jamais une clé privée : nom en `.pub` exigé, taille bornée, contenu analysé
/// strictement par `mesh_proto::ssh`). Renvoie la forme canonique `ssh-ed25519 AAAA…`.
pub fn read_ssh_host_key(path: &Path) -> Result<String> {
    use std::io::Read;
    if path.extension().and_then(|e| e.to_str()) != Some("pub") {
        bail!("{} : seule une clé PUBLIQUE (fichier .pub) peut être lue", path.display());
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(mesh_proto::ssh::MAX_KEY_FILE as u64 + 1).read_to_string(&mut text))
        .with_context(|| format!("lecture de {}", path.display()))?;
    Ok(mesh_proto::ssh::SshHostKey::parse(&text).with_context(|| path.display().to_string())?.line())
}

impl CapabilitiesConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Un DNS partagé dans `node.toml` (Contrats v25).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsShareEntry {
    pub domain: String,
    pub servers: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Ipam {
    #[serde(default)]
    next_serial: u64,
    #[serde(default)]
    assigned: BTreeMap<String, Ipv4Addr>,
    /// Dernier certificat émis par nœud (clé : node_id hex) : sert au renouvellement et à `mesh nodes`.
    #[serde(default)]
    nodes: BTreeMap<String, IssuedNode>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct IssuedNode {
    name: String,
    mesh_ip: Ipv4Addr,
    identity_key: Key32,
    wg_key: Key32,
    #[serde(default)]
    routes: Vec<Ipv4Net>,
    #[serde(default)]
    roles: Vec<String>,
    serial: u64,
    issued_at: u64,
    #[serde(default)]
    expires_at: Option<u64>,
    /// Politique de durée de vie appliquée à l'émission, reprise à chaque renouvellement.
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    owner_sub: Option<String>,
}

impl IssuedNode {
    fn from_cert(c: &MemberCert, ttl_secs: Option<u64>) -> Self {
        Self {
            name: c.name.clone(),
            mesh_ip: c.mesh_ip,
            identity_key: c.identity_key,
            wg_key: c.wg_key,
            routes: c.routes.clone(),
            roles: c.roles.clone(),
            serial: c.serial,
            issued_at: c.issued_at,
            expires_at: c.expires_at,
            ttl_secs,
            owner: c.owner.clone(),
            owner_sub: c.owner_sub.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// E/S fichiers
// ---------------------------------------------------------------------------

fn ensure_dir(dir: &Path) -> Result<()> {
    if dir.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(dir).with_context(|| format!("création de {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_secret(path: &Path, bytes: &[u8; 32]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).with_context(|| format!("écriture de {}", path.display()))?;
    f.write_all(mesh_core::b64_encode(bytes).as_bytes())?;
    f.write_all(b"\n")?;
    Ok(())
}

fn read_secret(path: &Path) -> Result<[u8; 32]> {
    let s = std::fs::read_to_string(path).with_context(|| format!("lecture de {}", path.display()))?;
    let v = mesh_core::b64_decode(&s).map_err(|e| anyhow!("{} : base64 invalide ({e})", path.display()))?;
    v.try_into().map_err(|_| anyhow!("{} : 32 octets attendus", path.display()))
}

/// Écriture atomique (tmp + rename).
fn write_atomic(path: &Path, data: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, data).with_context(|| format!("écriture de {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("renommage vers {}", path.display()))?;
    Ok(())
}

fn write_toml<T: Serialize>(path: &Path, v: &T) -> Result<()> {
    write_atomic(path, &toml::to_string_pretty(v).context("sérialisation TOML")?)
}

fn read_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let s = std::fs::read_to_string(path).with_context(|| format!("lecture de {}", path.display()))?;
    toml::from_str(&s).with_context(|| format!("analyse de {}", path.display()))
}

fn load_identity(dir: &Path) -> Result<DeviceIdentity> {
    Ok(DeviceIdentity::from_seed(read_secret(&dir.join(IDENTITY_FILE))?))
}

fn load_wg(dir: &Path) -> Result<WgKeys> {
    Ok(WgKeys::from_bytes(read_secret(&dir.join(WG_FILE))?))
}

/// Crée identité + clés WireGuard si absentes.
fn ensure_keys(dir: &Path) -> Result<(DeviceIdentity, WgKeys)> {
    ensure_dir(dir)?;
    let id_path = dir.join(IDENTITY_FILE);
    let id = if id_path.exists() {
        load_identity(dir)?
    } else {
        let id = DeviceIdentity::generate()?;
        write_secret(&id_path, &id.seed())?;
        id
    };
    let wg_path = dir.join(WG_FILE);
    let wg = if wg_path.exists() {
        load_wg(dir)?
    } else {
        let wg = WgKeys::generate()?;
        write_secret(&wg_path, &wg.secret_bytes())?;
        wg
    };
    Ok((id, wg))
}

/// Crée node.toml si absent ; sinon met à jour nom et port.
fn ensure_node_config(dir: &Path, name: &str, port: u16) -> Result<NodeConfig> {
    let path = dir.join(NODE_FILE);
    let cfg = if path.exists() {
        let mut c: NodeConfig = read_toml(&path)?;
        c.name = name.to_string();
        c.listen_port = port;
        c
    } else {
        NodeConfig {
            node_id: NodeId::random()?,
            name: name.to_string(),
            listen_port: port,
            interface: None,
            mtu: default_mtu(),
            seeds: vec![],
            federation_seeds: vec![],
            federation_relay_url: String::new(),
            allow_migration: None,
            persistent_keepalive: default_keepalive(),
            cert_ttl_secs: None,
            relay_url: None,
            internal_cidrs: None,
            exit_node: None,
            exit_names: Vec::new(),
            exit_all: false,
            exit_mode: None,
            exit_kill_switch: false,
            exit_allow_lan: true,
            exit_offer: false,
            exit_v6: true,
            exit_dns: None,
            dns: true,
            dns_suffix: None,
            dns_share: Vec::new(),
            dns_use_shared: true,
            default_roles: Vec::new(),
            capabilities: CapabilitiesConfig::default(),
            ipv6: true,
        }
    };
    write_toml(&path, &cfg)?;
    Ok(cfg)
}

fn load_ipam(dir: &Path) -> Result<Ipam> {
    let p = dir.join(IPAM_FILE);
    if p.exists() {
        let mut i: Ipam = read_toml(&p)?;
        if i.next_serial == 0 {
            i.next_serial = 1;
        }
        Ok(i)
    } else {
        Ok(Ipam { next_serial: 1, ..Default::default() })
    }
}

fn first_host(cidr: Ipv4Net) -> Result<Ipv4Addr> {
    cidr.hosts().next().ok_or_else(|| anyhow!("CIDR {cidr} sans adresse hôte"))
}

fn sign_member(
    authority: &DeviceIdentity,
    cert: &MemberCert,
) -> Result<SignedCert> {
    Ok(mesh_crypto::sign_cert(authority, cert)?)
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

pub struct InitOptions {
    pub mesh_name: String,
    pub cidr: Ipv4Net,
    pub node_name: String,
    pub listen_port: u16,
    pub routes: Vec<Ipv4Net>,
}

/// Crée un nouveau mesh : le nœud local en devient le fondateur et l'autorité.
pub fn init_mesh(dir: &Path, o: &InitOptions) -> Result<MemberCert> {
    init_mesh_with_roles(dir, o, &["authority", "admin"])
}

/// Comme `init_mesh`, avec les rôles du certificat du fondateur (Contrats v27 : `member, authority, invite` depuis Android).
pub fn init_mesh_with_roles(dir: &Path, o: &InitOptions, roles: &[&str]) -> Result<MemberCert> {
    ensure_dir(dir)?;
    if dir.join(MESH_FILE).exists() {
        bail!("un mesh existe déjà dans {} (mesh.toml présent)", dir.display());
    }
    let (identity, wg) = ensure_keys(dir)?;
    let cfg = ensure_node_config(dir, &o.node_name, o.listen_port)?;
    let ip = first_host(o.cidr)?;
    let now = mesh_core::now_secs();
    let mesh = MeshParams {
        version: 1,
        mesh_id: MeshId::random()?,
        name: o.mesh_name.clone(),
        epoch: 1,
        address_space: o.cidr,
        authority_key: identity.public(),
        created_at: now,
    };
    let mut ipam = load_ipam(dir)?;
    let serial = ipam.next_serial;
    ipam.next_serial += 1;
    ipam.assigned.insert(cfg.node_id.to_string(), ip);
    let cert = MemberCert {
        version: 1,
        mesh_id: mesh.mesh_id,
        node_id: cfg.node_id,
        name: cfg.name.clone(),
        identity_key: identity.public(),
        wg_key: wg.public(),
        mesh_ip: ip,
        routes: o.routes.clone(),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        serial,
        issued_at: now,
        expires_at: None,
        owner: None,
        owner_sub: None,
    };
    let signed = sign_member(&identity, &cert)?;
    ipam.nodes.insert(cfg.node_id.to_string(), IssuedNode::from_cert(&cert, None));
    write_toml(&dir.join(IPAM_FILE), &ipam)?;
    write_toml(&dir.join(CERT_FILE), &signed)?;
    write_toml(&dir.join(MESH_FILE), &mesh)?;
    Ok(cert)
}

// ---------------------------------------------------------------------------
// request
// ---------------------------------------------------------------------------

/// Anciennes identités de cet appareil retrouvées localement (Contrats v10) : le répertoire d'état lui-même
/// (`node.toml` d'un autre `node_id` que le courant) et les sauvegardes `backup-*/` laissées par l'app Android
/// quand on change de mesh (`node.toml` + `cert.toml`). Retourne `(ancien node_id, clé d'identité qui le prouve)`.
/// Une clé n'est utilisée que si elle correspond à la clé d'identité de l'ancien certificat sauvegardé ;
/// sans certificat sauvegardé, la clé courante est essayée (l'autorité tranchera).
fn previous_identities(dir: &Path, current: &DeviceIdentity, current_node: &NodeId) -> Vec<(NodeId, DeviceIdentity)> {
    let mut keys: Vec<DeviceIdentity> = vec![DeviceIdentity::from_seed(current.seed())];
    let mut sources: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            let is_backup = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("backup-"));
            if is_backup && p.is_dir() {
                if let Ok(seed) = read_secret(&p.join(IDENTITY_FILE)) {
                    keys.push(DeviceIdentity::from_seed(seed));
                }
                sources.push(p);
            }
        }
    }
    sources.sort();
    let mut out: Vec<(NodeId, DeviceIdentity)> = Vec::new();
    for src in sources {
        let Ok(cfg) = read_toml::<NodeConfig>(&src.join(NODE_FILE)) else { continue };
        if cfg.node_id == *current_node || out.iter().any(|(n, _)| *n == cfg.node_id) {
            continue;
        }
        let wanted = read_toml::<SignedCert>(&src.join(CERT_FILE)).ok().and_then(|c| c.decode_unverified().ok()).map(|c| c.identity_key);
        let key = match wanted {
            Some(k) => keys.iter().find(|i| i.public() == k),
            None => keys.first(),
        };
        if let Some(k) = key {
            out.push((cfg.node_id, DeviceIdentity::from_seed(k.seed())));
        }
    }
    out
}

/// Corps de la demande d'adhésion, avec les preuves de remplacement des anciennes identités locales (Contrats v10).
fn new_join_body(dir: &Path, identity: &DeviceIdentity, wg: &WgKeys, cfg: &NodeConfig) -> Result<JoinRequestBody> {
    let mut body = JoinRequestBody {
        version: 1,
        node_id: cfg.node_id,
        name: cfg.name.clone(),
        identity_key: identity.public(),
        wg_key: wg.public(),
        created_at: mesh_core::now_secs(),
        replaces: Vec::new(),
    };
    for (old, key) in previous_identities(dir, identity, &cfg.node_id) {
        body.replaces.push(mesh_crypto::sign_replace_proof(&key, &old, &body)?);
    }
    Ok(body)
}

/// Prépare (ou réutilise) l'identité locale et renvoie un token `rmjoin1.`.
pub fn create_join_request(dir: &Path, node_name: &str, listen_port: u16) -> Result<String> {
    let (identity, wg) = ensure_keys(dir)?;
    let cfg = ensure_node_config(dir, node_name, listen_port)?;
    let body = new_join_body(dir, &identity, &wg, &cfg)?;
    let req = mesh_crypto::sign_join_request(&identity, &body)?;
    Ok(mesh_core::encode_token(JOIN_REQUEST_PREFIX, &req)?)
}

// ---------------------------------------------------------------------------
// admit
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
pub struct AdmitOptions {
    pub ip: Option<Ipv4Addr>,
    pub routes: Vec<Ipv4Net>,
    pub roles: Vec<String>,
    pub seeds: Vec<String>,
    pub ttl_days: Option<u64>,
    /// Durée de vie en secondes (prioritaire sur `ttl_days`) ; sinon `node.toml: cert_ttl_secs`.
    pub ttl_secs: Option<u64>,
    /// Propriétaire humain (OIDC) inscrit dans le certificat : (owner, sub).
    pub owner: Option<(String, String)>,
    /// Contrats v14 : nom de pod VÉRIFIÉ (TokenReview) dont les identités précédentes sont remplacées (révoquées, IP reprise).
    pub replace_name: Option<String>,
}

/// Admet un nœud : doit tourner sur l'autorité du mesh.
pub fn admit(authority_dir: &Path, request_token: &str, o: &AdmitOptions) -> Result<(MemberCert, String)> {
    let req: JoinRequest = mesh_core::decode_token(JOIN_REQUEST_PREFIX, request_token)
        .map_err(|e| anyhow!("token de demande invalide : {e}"))?;
    let body = mesh_crypto::verify_join_request(&req).map_err(|e| anyhow!("demande invalide : {e}"))?;
    let (bundle, _) = admit_body(authority_dir, &body, o)?;
    let cert = mesh_crypto::verify_cert(
        &bundle.mesh.authority_key,
        &bundle.mesh.mesh_id,
        &bundle.cert,
        mesh_core::now_secs(),
    )?;
    let token = mesh_core::encode_token(ADMISSION_PREFIX, &bundle)?;
    Ok((cert, token))
}

/// Cœur de l'admission (IPAM, certificat, seeds) pour une demande DÉJÀ vérifiée, par le chemin « autorité » du nœud
/// (réplicable : voir `authority::submit`). La durée de vie est résolue ici (option puis `node.toml`) pour que la
/// commande répliquée porte la valeur exacte.
pub(crate) fn admit_body(authority_dir: &Path, body: &JoinRequestBody, o: &AdmitOptions) -> Result<(AdmissionBundle, Option<SignedRevocationList>)> {
    let node_cfg: NodeConfig = read_toml(&authority_dir.join(NODE_FILE))?;
    let mut o = o.clone();
    o.ttl_secs = o.ttl_secs.or(o.ttl_days.map(|d| d * 86_400)).or(node_cfg.cert_ttl_secs).filter(|t| *t > 0);
    o.ttl_days = None;
    let reply = authority::submit(authority_dir, authority::AuthCmd::Admit { body: body.clone(), spec: authority::AdmitSpec::from(&o), invite: None, now: mesh_core::now_secs() })
        .map_err(|e| anyhow!("{e}"))?;
    reply.into_admission()
}

/// Admission locale déterministe (appliquée par chaque réplique) ; `now` et la durée de vie viennent de la commande.
pub(crate) fn admit_core(authority_dir: &Path, body: &JoinRequestBody, o: &AdmitOptions, now: u64) -> Result<(AdmissionBundle, Option<SignedRevocationList>)> {
    // Sérialise les admissions (moteur UDP et portail HTTP) : lecture-modification-écriture de l'IPAM.
    static ADMIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = ADMIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mesh_path = authority_dir.join(MESH_FILE);
    if !mesh_path.exists() {
        bail!("aucun mesh dans {} : lancez d'abord `mesh init`", authority_dir.display());
    }
    let mesh: MeshParams = read_toml(&mesh_path)?;
    if !frost::has_authority_capability(authority_dir, &mesh) {
        bail!("ce nœud n'est pas l'autorité du mesh « {} » : `admit` doit être lancé sur l'autorité", mesh.name);
    }
    let node_cfg: NodeConfig = read_toml(&authority_dir.join(NODE_FILE))?;
    let body = body.clone();
    let (crl, _) = load_revocations(authority_dir, &mesh);
    if let Some(e) = crl.get(&body.node_id) {
        bail!("nœud révoqué (motif : {})", e.reason);
    }

    let mut ipam = load_ipam(authority_dir)?;
    let key = body.node_id.to_string();
    // Contrats v10 : remplacement prouvé d'anciennes identités (révocation dans la même transaction).
    let (new_crl, freed_ip) = apply_replacements(authority_dir, &mesh, &body, &mut ipam, now)?;
    let (new_crl, freed_ip, inherited_roles, inherited_routes) = match &o.replace_name {
        Some(name) => k8s::replace_by_name(authority_dir, &mesh, &body, &mut ipam, name, now, new_crl, freed_ip)?,
        None => (new_crl, freed_ip, Vec::new(), Vec::new()),
    };
    // Contrôle du quota de licence pour tout nouvel appareil (les membres existants ne sont jamais coupés).
    if !ipam.assigned.contains_key(&key) {
        license::check_enroll_quota(authority_dir, ipam.assigned.len() as u32, now)?;
    }
    // Contrats v20 : la dernière adresse hôte est celle du résolveur DNS du mesh, jamais attribuée à un nœud.
    let dns_ip = mesh_core::dns::dns_ip(&mesh.address_space);
    let used: Vec<Ipv4Addr> = ipam
        .assigned
        .iter()
        .filter(|(k, _)| **k != key)
        .map(|(_, v)| *v)
        .collect();
    let ip = match (o.ip, ipam.assigned.get(&key)) {
        (Some(ip), _) => {
            if !mesh.address_space.contains(&ip) {
                bail!("{ip} n'est pas dans {}", mesh.address_space);
            }
            if Some(ip) == mesh_core::dns::dns_ip(&mesh.address_space) {
                bail!("{ip} est réservée au résolveur DNS du mesh");
            }
            if ip == mesh.address_space.network() || ip == mesh.address_space.broadcast() {
                bail!("{ip} est l'adresse réseau/broadcast de {}", mesh.address_space);
            }
            if used.contains(&ip) {
                bail!("{ip} est déjà attribuée");
            }
            ip
        }
        (None, Some(ip)) => *ip,
        (None, None) => match freed_ip.filter(|ip| !used.contains(ip)) {
            Some(ip) => ip,
            None => mesh
                .address_space
                .hosts()
                .find(|h| !used.contains(h) && Some(*h) != dns_ip)
                .ok_or_else(|| anyhow!("plus d'adresse libre dans {}", mesh.address_space))?,
        },
    };

    let serial = ipam.next_serial;
    ipam.next_serial += 1;
    ipam.assigned.insert(key, ip);
    let mut roles = if o.roles.is_empty() { vec!["member".to_string()] } else { o.roles.clone() };
    for r in inherited_roles {
        if !roles.contains(&r) {
            roles.push(r);
        }
    }
    let mut routes = o.routes.clone();
    for r in inherited_routes {
        if !routes.contains(&r) {
            routes.push(r);
        }
    }
    let ttl = o.ttl_secs.filter(|t| *t > 0);
    let cert = MemberCert {
        version: 1,
        mesh_id: mesh.mesh_id,
        node_id: body.node_id,
        name: body.name,
        identity_key: body.identity_key,
        wg_key: body.wg_key,
        mesh_ip: ip,
        routes,
        roles,
        serial,
        issued_at: now,
        expires_at: ttl.map(|t| now.saturating_add(t)),
        owner: o.owner.as_ref().map(|(n, _)| n.clone()),
        owner_sub: o.owner.as_ref().map(|(_, s)| s.clone()),
    };
    let signed = frost::sign_cert_with(authority_dir, &mesh, &cert)?;
    ipam.nodes.insert(cert.node_id.to_string(), IssuedNode::from_cert(&cert, ttl));

    let seeds = if o.seeds.is_empty() {
        let mut s: Vec<String> = mesh_dataplane::local_endpoints_for(node_cfg.listen_port, true)
            .into_iter()
            .map(|a| a.to_string())
            .collect();
        for x in &node_cfg.seeds {
            if !s.contains(x) {
                s.push(x.clone());
            }
        }
        s
    } else {
        o.seeds.clone()
    };

    write_toml(&authority_dir.join(IPAM_FILE), &ipam)?;
    // Contrats v9 : le certificat de l'autorité (clé WG, IP mesh) accompagne le bundle.
    let authority_cert = read_toml::<SignedCert>(&authority_dir.join(CERT_FILE)).ok();
    Ok((AdmissionBundle { version: 1, mesh, cert: signed, seeds, authority_cert }, new_crl))
}

/// Contrats v10 : pour chaque preuve de `body.replaces`, vérifie la signature de l'ancienne identité avec la clé
/// du certificat de l'ancien nœud (registre de l'autorité) ; si elle est valide, révoque l'ancien nœud (liste
/// signée, version + 1, écrite avant le registre) et libère son IP. Une preuve invalide, un nœud inconnu,
/// l'autorité elle-même ou la demande qui se remplacerait elle-même sont ignorés : jamais de révocation sans preuve.
/// Retourne la nouvelle liste (si elle a changé) et l'IP de l'ancien nœud à réutiliser.
fn apply_replacements(
    dir: &Path,
    mesh: &MeshParams,
    body: &JoinRequestBody,
    ipam: &mut Ipam,
    now: u64,
) -> Result<(Option<SignedRevocationList>, Option<Ipv4Addr>)> {
    if body.replaces.is_empty() {
        return Ok((None, None));
    }
    let (cur, _) = load_revocations(dir, mesh);
    let mut entries = cur.entries.clone();
    let mut changed = false;
    let mut freed: Option<Ipv4Addr> = None;
    for proof in body.replaces.iter().take(8) {
        let old = proof.node_id;
        if old == body.node_id {
            continue;
        }
        let Some(rec) = ipam.nodes.get(&old.to_string()) else { continue };
        // Une autorité (rôle `authority`) ne se remplace jamais par ce biais.
        if rec.roles.iter().any(|r| r == "authority") {
            continue;
        }
        if mesh_crypto::verify_replace_proof(&rec.identity_key, proof, body).is_err() {
            tracing::warn!(old = %old.short(), new = %body.node_id.short(), "remplacement refusé : preuve invalide");
            continue;
        }
        let ip = rec.mesh_ip;
        if !entries.iter().any(|e| e.node_id == old) {
            if entries.len() >= MAX_CRL_ENTRIES {
                bail!("liste de révocation pleine ({MAX_CRL_ENTRIES} entrées) : impossible de remplacer l'ancienne identité");
            }
            entries.push(RevokedEntry { node_id: old, reason: format!("remplacé par {}", body.node_id.short()), revoked_at: now });
            changed = true;
        }
        ipam.assigned.remove(&old.to_string());
        freed.get_or_insert(ip);
        tracing::info!(old = %old.short(), new = %body.node_id.short(), "ancienne identité remplacée (révoquée)");
    }
    if !changed {
        return Ok((None, freed));
    }
    let list = RevocationList { mesh_id: mesh.mesh_id, version: cur.version + 1, entries, issued_at: now };
    let signed = frost::sign_revocations_with(dir, mesh, &list)?;
    write_toml(&dir.join(REVOCATIONS_FILE), &signed)?;
    Ok((Some(signed), freed))
}

// ---------------------------------------------------------------------------
// join
// ---------------------------------------------------------------------------

/// Applique un token `rmadmit1.` : vérifie le certificat puis écrit l'état.
pub fn join(dir: &Path, bundle_token: &str) -> Result<MemberCert> {
    let bundle: AdmissionBundle = mesh_core::decode_token(ADMISSION_PREFIX, bundle_token)
        .map_err(|e| anyhow!("token d'admission invalide : {e}"))?;
    apply_bundle(dir, &bundle)
}

fn apply_bundle(dir: &Path, bundle: &AdmissionBundle) -> Result<MemberCert> {
    let id_path = dir.join(IDENTITY_FILE);
    if !id_path.exists() || !dir.join(WG_FILE).exists() || !dir.join(NODE_FILE).exists() {
        bail!("aucune demande locale dans {} : lancez d'abord `mesh request`", dir.display());
    }
    let identity = load_identity(dir)?;
    let wg = load_wg(dir)?;
    let mut cfg: NodeConfig = read_toml(&dir.join(NODE_FILE))?;

    let mesh_path = dir.join(MESH_FILE);
    if mesh_path.exists() {
        let cur: MeshParams = read_toml(&mesh_path)?;
        if cur.mesh_id != bundle.mesh.mesh_id {
            bail!("ce nœud appartient déjà à un autre mesh (« {} »)", cur.name);
        }
    }
    let cert = mesh_crypto::verify_cert(
        &bundle.mesh.authority_key,
        &bundle.mesh.mesh_id,
        &bundle.cert,
        mesh_core::now_secs(),
    )
    .map_err(|e| anyhow!("certificat invalide : {e}"))?;
    if cert.identity_key != identity.public() {
        bail!("le certificat ne correspond pas à la clé d'identité locale");
    }
    if cert.wg_key != wg.public() {
        bail!("le certificat ne correspond pas à la clé WireGuard locale");
    }
    if cert.node_id != cfg.node_id {
        bail!("le certificat est destiné à un autre node_id");
    }
    if !bundle.mesh.address_space.contains(&cert.mesh_ip) {
        bail!("adresse {} hors de {}", cert.mesh_ip, bundle.mesh.address_space);
    }

    for s in &bundle.seeds {
        if !cfg.seeds.contains(s) {
            cfg.seeds.push(s.clone());
        }
    }
    write_toml(&dir.join(NODE_FILE), &cfg)?;
    write_toml(&mesh_path, &bundle.mesh)?;
    write_toml(&dir.join(CERT_FILE), &bundle.cert)?;
    if let Some(ac) = &bundle.authority_cert
        && mesh_crypto::verify_cert(&bundle.mesh.authority_key, &bundle.mesh.mesh_id, ac, mesh_core::now_secs()).is_ok()
    {
        let _ = write_toml(&dir.join(AUTHORITY_CERT_FILE), ac);
    }
    Ok(cert)
}

// ---------------------------------------------------------------------------
// Invitations en ligne
// ---------------------------------------------------------------------------

const INVITES_FILE: &str = "authority/invites.toml";

#[derive(Clone, Debug)]
pub struct InviteOptions {
    pub ttl_secs: u64,
    pub max_uses: u32,
    pub roles: Vec<String>,
    pub routes: Vec<Ipv4Net>,
    pub seeds: Vec<String>,
    /// Durée de vie des certificats émis via cette invitation (secondes).
    pub cert_ttl_secs: Option<u64>,
    /// Exiger l'authentification OIDC : `None` = oui si le mesh a une configuration OIDC.
    pub require_oidc: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct InviteUse {
    #[serde(default)]
    nodes: Vec<String>,
    #[serde(default)]
    expires_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct InviteStore {
    #[serde(default)]
    used: BTreeMap<String, InviteUse>,
}

fn authority_seeds(dir: &Path, node_cfg: &NodeConfig) -> Vec<String> {
    let mut s: Vec<String> = mesh_dataplane::local_endpoints_for(node_cfg.listen_port, true)
        .into_iter()
        .map(|a| a.to_string())
        .collect();
    for x in &node_cfg.seeds {
        if !s.contains(x) {
            s.push(x.clone());
        }
    }
    let _ = dir;
    s
}

/// Crée une invitation signée par l'autorité locale ; retourne le token `rminv1.`.
pub fn create_invite(authority_dir: &Path, o: &InviteOptions) -> Result<String> {
    let mesh: MeshParams = read_toml(&authority_dir.join(MESH_FILE))
        .map_err(|_| anyhow!("aucun mesh dans {}", authority_dir.display()))?;
    if !frost::has_authority_capability(authority_dir, &mesh) {
        bail!("ce nœud n'est pas l'autorité du mesh « {} » : impossible de créer une invitation", mesh.name);
    }
    if o.max_uses == 0 || o.ttl_secs == 0 {
        bail!("max_uses et ttl doivent être > 0");
    }
    let cfg: NodeConfig = read_toml(&authority_dir.join(NODE_FILE))?;
    let now = mesh_core::now_secs();
    let oidc = load_oidc(authority_dir)?;
    let requires_oidc = match (o.require_oidc, &oidc) {
        (Some(true), None) => bail!("OIDC non configuré sur ce mesh : `mesh oidc set --issuer … --client-id …` d'abord"),
        (Some(r), _) => r,
        (None, o) => o.is_some(),
    };
    let body = InviteBody {
        version: 1,
        mesh: mesh.clone(),
        invite_id: InviteId::random()?,
        issuer: cfg.node_id,
        seeds: if o.seeds.is_empty() { authority_seeds(authority_dir, &cfg) } else { o.seeds.clone() },
        roles: o.roles.clone(),
        routes: o.routes.clone(),
        max_uses: o.max_uses,
        created_at: now,
        expires_at: now.saturating_add(o.ttl_secs),
        cert_ttl_secs: o.cert_ttl_secs.filter(|t| *t > 0),
        requires_oidc,
        oidc_issuer: oidc.as_ref().filter(|_| requires_oidc).map(|c| c.issuer.clone()),
        oidc_client_id: oidc.as_ref().filter(|_| requires_oidc).map(|c| c.client_id.clone()),
    };
    let invite = frost::sign_invite_with(authority_dir, &mesh, &body)?;
    Ok(mesh_core::encode_token(INVITE_PREFIX, &invite)?)
}

// ---------------------------------------------------------------------------
// Configuration OIDC du mesh (Contrats v4)
// ---------------------------------------------------------------------------

/// Configuration OIDC de l'autorité (`authority/oidc.toml`), si elle existe.
pub fn load_oidc(authority_dir: &Path) -> Result<Option<OidcConfig>> {
    let p = authority_dir.join(OIDC_FILE);
    if !p.exists() {
        return Ok(None);
    }
    Ok(Some(read_toml(&p)?))
}

/// Définit la configuration OIDC (autorité uniquement) ; lance le préchargement du JWKS.
pub fn set_oidc(authority_dir: &Path, cfg: &OidcConfig) -> Result<()> {
    require_authority(authority_dir)?;
    if cfg.issuer.trim().is_empty() || cfg.client_id.trim().is_empty() {
        bail!("issuer et client_id sont obligatoires");
    }
    mesh_oidc::check_url(&cfg.issuer)?;
    let mut c = cfg.clone();
    c.issuer = c.issuer.trim_end_matches('/').to_string();
    write_toml(&authority_dir.join(OIDC_FILE), &c)?;
    mesh_oidc::JwksCache::global().refresh_in_background(&c.issuer);
    Ok(())
}

/// Supprime la configuration OIDC (les nouvelles invitations n'exigeront plus OIDC).
pub fn clear_oidc(authority_dir: &Path) -> Result<()> {
    require_authority(authority_dir)?;
    match std::fs::remove_file(authority_dir.join(OIDC_FILE)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Admission côté autorité des demandes en ligne.
pub struct NodeAdmission {
    dir: PathBuf,
}

impl NodeAdmission {
    pub fn new(dir: PathBuf) -> Self {
        // Précharge le JWKS (en arrière-plan : n'ajoute aucune latence au démarrage du moteur).
        if let Ok(Some(c)) = load_oidc(&dir) {
            mesh_oidc::JwksCache::global().refresh_in_background(&c.issuer);
        }
        Self { dir }
    }

    fn admit(&self, body: &JoinRequestBody, join: &mesh_proto::OnlineJoin) -> Result<AdmissionBundle> {
        // L'autorité ne fait confiance qu'à SES propres paramètres : l'invitation
        // doit être signée par sa clé et porter son mesh_id/authority_key.
        let mesh: MeshParams = read_toml(&self.dir.join(MESH_FILE))?;
        if !frost::has_authority_capability(&self.dir, &mesh) {
            bail!("nœud non autorité");
        }
        let now = mesh_core::now_secs();
        let inv = mesh_crypto::verify_invite_for(&join.invite, &mesh, now)
            .map_err(|e| anyhow!("invitation invalide : {e}"))?;
        // La demande doit être celle qui a été vérifiée (cohérence défensive).
        if body.name.is_empty() || body.name.len() > 64 {
            bail!("nom de nœud invalide");
        }
        // Contrats v4 : authentification humaine OIDC exigée par l'invitation.
        let owner = if inv.requires_oidc {
            let cfg = load_oidc(&self.dir)?.ok_or_else(|| anyhow!("OIDC exigé par l'invitation mais non configuré sur l'autorité"))?;
            if inv.oidc_issuer.as_deref() != Some(cfg.issuer.as_str()) {
                bail!("l'émetteur OIDC de l'invitation ne correspond plus à la configuration de l'autorité");
            }
            let Some(tok) = join.id_token.as_deref() else {
                bail!("authentification OIDC requise : ID token absent");
            };
            let id = mesh_oidc::verify_id_token(tok, &cfg, mesh_oidc::JwksCache::global(), now)
                .map_err(|e| anyhow!("{e}"))?;
            Some((id.owner, id.sub))
        } else {
            None
        };
        let opts = AdmitOptions {
            owner,
            ip: None,
            routes: inv.routes.clone(),
            roles: inv.roles.clone(),
            seeds: inv.seeds.clone(),
            ttl_days: None,
            ttl_secs: inv.cert_ttl_secs,
            replace_name: None,
        };
        // L'usage de l'invitation et l'admission forment UNE commande (répliquée par Raft en mode autorité à plusieurs répliques).
        let mut o = opts;
        let node_cfg: NodeConfig = read_toml(&self.dir.join(NODE_FILE))?;
        o.ttl_secs = o.ttl_secs.or(node_cfg.cert_ttl_secs).filter(|t| *t > 0);
        let invite = authority::InviteUseSpec { invite_id: inv.invite_id.to_string(), expires_at: inv.expires_at, max_uses: inv.max_uses };
        let reply = authority::submit(
            &self.dir,
            authority::AuthCmd::Admit { body: body.clone(), spec: authority::AdmitSpec::from(&o), invite: Some(invite), now },
        )
        .map_err(|e| anyhow!("{e}"))?;
        let (bundle, _) = reply.into_admission()?;
        Ok(bundle)
    }
}

impl mesh_dataplane::Admission for NodeAdmission {
    fn admit_online(
        &self,
        body: &JoinRequestBody,
        join: &mesh_proto::OnlineJoin,
    ) -> std::result::Result<AdmissionBundle, String> {
        self.admit(body, join).map_err(|e| e.to_string())
    }

    fn renew(&self, cert: &MemberCert) -> std::result::Result<SignedCert, String> {
        renew_cert(&self.dir, cert).map_err(|e| format!("{e:#}"))
    }

    fn current_revocations(&self) -> Option<SignedRevocationList> {
        read_toml::<SignedRevocationList>(&self.dir.join(REVOCATIONS_FILE)).ok()
    }
}

/// Admission par le portail HTTP (Contrats v5) : la demande signée (`rmjoin1.`) est vérifiée ici
/// (preuve de possession), l'appelant a déjà validé le code d'enrôlement. `owner` = (nom, identifiant).
/// `invite` : accorde en plus le droit d'inviter (rôle `invite`) au nouveau nœud.
/// Retourne aussi la nouvelle liste de révocation si l'admission a remplacé d'anciennes identités (Contrats v10) :
/// l'appelant doit la diffuser (moteur) ; elle est déjà persistée.
pub fn admit_portal(
    authority_dir: &Path,
    request_token: &str,
    owner: (String, String),
    invite: bool,
) -> Result<(MemberCert, AdmissionBundle, Option<SignedRevocationList>)> {
    let req: JoinRequest = mesh_core::decode_token(JOIN_REQUEST_PREFIX, request_token)
        .map_err(|e| anyhow!("demande invalide : {e}"))?;
    let body = mesh_crypto::verify_join_request(&req).map_err(|e| anyhow!("demande invalide : {e}"))?;
    if body.name.is_empty() || body.name.len() > 64 {
        bail!("nom de nœud invalide");
    }
    let roles = enroll_roles(invite, &default_enroll_roles(authority_dir));
    let (bundle, crl) = admit_body(authority_dir, &body, &AdmitOptions { owner: Some(owner), roles, ..Default::default() })?;
    let cert = mesh_crypto::verify_cert(&bundle.mesh.authority_key, &bundle.mesh.mesh_id, &bundle.cert, mesh_core::now_secs())?;
    Ok((cert, bundle, crl))
}

/// Identifiant du nœud d'une demande d'adhésion signée (`rmjoin1.`), après vérification de la
/// preuve de possession : sert au portail pour reconnaître le réessai d'un appareil (Contrats v18).
pub fn join_request_node_id(request_token: &str) -> Result<String> {
    let req: JoinRequest = mesh_core::decode_token(JOIN_REQUEST_PREFIX, request_token)
        .map_err(|e| anyhow!("demande invalide : {e}"))?;
    let body = mesh_crypto::verify_join_request(&req).map_err(|e| anyhow!("demande invalide : {e}"))?;
    Ok(body.node_id.to_string())
}

/// Variable d'environnement des répliques d'autorité : rôles donnés par défaut à un appareil
/// enrôlé par code (politique propre au réseau, tenue dans le manifeste GitOps ; Contrats v16).
pub const DEFAULT_ROLES_ENV: &str = "MESH_DEFAULT_ROLES";

/// Rôles autorisés dans la politique par défaut : jamais `exit` ni `authority` (accordés un par un).
const DEFAULT_ROLES_ALLOWED: [&str; 2] = ["member", mesh_core::ROLE_INVITE];

/// Analyse `MESH_DEFAULT_ROLES` (`member,invite`…) : rôles inconnus ou non autorisés ignorés.
pub fn parse_default_roles(v: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in v.split(',').map(str::trim).filter(|r| !r.is_empty()) {
        if !DEFAULT_ROLES_ALLOWED.contains(&r) {
            tracing::warn!(role = r, "{DEFAULT_ROLES_ENV} : rôle ignoré (seuls member et invite sont permis par défaut)");
        } else if !out.iter().any(|x| x == r) {
            out.push(r.to_string());
        }
    }
    out
}

/// Rôles par défaut d'un appareil enrôlé : `MESH_DEFAULT_ROLES` s'il est défini, sinon `default_roles` de `node.toml` (Contrats v27).
pub(crate) fn default_enroll_roles(dir: &Path) -> Vec<String> {
    match std::env::var(DEFAULT_ROLES_ENV) {
        Ok(v) => parse_default_roles(&v),
        Err(_) => read_toml::<NodeConfig>(&dir.join(NODE_FILE)).map(|c| parse_default_roles(&c.default_roles.join(","))).unwrap_or_default(),
    }
}

/// Rôles d'un appareil enrôlé par code : `member` toujours, `invite` si le code le donne
/// (`--can-invite`) ou si la politique du réseau le donne par défaut.
fn enroll_roles(code_grants_invite: bool, defaults: &[String]) -> Vec<String> {
    let mut roles = vec!["member".to_string()];
    if code_grants_invite || defaults.iter().any(|r| r == mesh_core::ROLE_INVITE) {
        roles.push(mesh_core::ROLE_INVITE.to_string());
    }
    roles
}

// ---------------------------------------------------------------------------
// Adhésion par lien HTTPS (Contrats v5)
// ---------------------------------------------------------------------------

/// Lien d'enrôlement analysé : `https://hôte/j/<code>#ak=<empreinte>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinUrl {
    /// `scheme://hôte[:port]`, sans barre finale.
    pub base: String,
    pub code: String,
    /// Empreinte de la clé d'autorité attendue.
    pub ak: String,
    /// Entrée LAN « multi-entrées » (Contrats v7) : `lan=<ip:port>` dans le fragment, serveur HTTP d'un relais local.
    pub lan: Option<std::net::SocketAddr>,
    /// Port UDP WireGuard du relais LAN (`sp=`, défaut 51820), ajouté aux seeds si l'enrôlement passe par `lan`.
    pub lan_udp_port: u16,
    /// Entrée « publique » d'un appareil hors réseau interne (Contrats v9) : `pub=<ip:port>` dans le fragment, serveur HTTP
    /// du relais de cet appareil joint par son IP publique (reflexive). Essayée après `lan`, vérifiée par `ak`.
    pub public: Option<std::net::SocketAddr>,
}

pub const DEFAULT_UDP_PORT: u16 = 51820;

/// Vrai si la chaîne est un lien d'enrôlement HTTP(S) (et non une invitation `rminv1.`).
pub fn is_join_url(s: &str) -> bool {
    let s = s.trim();
    s.starts_with("https://") || s.starts_with("http://")
}

/// Entrées à ajouter au fragment d'un lien d'invitation (Contrats v9), selon la position de l'appareil qui invite :
/// à l'INTÉRIEUR du réseau interne : `lan=<relais local>` (jamais l'IP publique du homelab) ; à l'EXTÉRIEUR : `pub=<IP publique vue
/// par les pairs>:<port du relais>`. `relay` est l'adresse locale du serveur HTTP de l'appareil, `observed` ses endpoints publics (UDP).
pub fn link_entries(relay: std::net::SocketAddrV4, internal: bool, observed: &[std::net::SocketAddr]) -> String {
    if internal {
        return format!("&lan={relay}");
    }
    observed
        .iter()
        .find_map(|a| match a.ip() {
            std::net::IpAddr::V4(v4) if mesh_dataplane::nat::is_global_ip(std::net::IpAddr::V4(v4)) => Some(v4),
            _ => None,
        })
        .map(|ip| format!("&pub={ip}:{}", relay.port()))
        .unwrap_or_default()
}

pub fn parse_join_url(url: &str) -> Result<JoinUrl> {
    let url = url.trim();
    let (main, frag) = url.split_once('#').unwrap_or((url, ""));
    let (scheme, rest) = main.split_once("://").ok_or_else(|| anyhow!("lien invalide"))?;
    if scheme != "https" && scheme != "http" {
        bail!("schéma non supporté : {scheme}");
    }
    let (host, path) = rest.split_once('/').ok_or_else(|| anyhow!("lien invalide : chemin /j/<code> attendu"))?;
    let path = path.split('?').next().unwrap_or("").trim_end_matches('/');
    let (prefix, code) = if let Some(c) = path.strip_prefix("j/") {
        (None, c)
    } else if let Some(after_d) = path.strip_prefix("d/") {
        let Some((mesh_id, c)) = after_d.split_once("/j/") else {
            bail!("lien invalide : https://hôte/d/<mesh_id>/j/<code>#ak=<empreinte> attendu");
        };
        if mesh_id.is_empty() || !mesh_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!("identifiant de mesh Discover invalide dans le lien : {mesh_id}");
        }
        (Some(mesh_id), c)
    } else {
        (None, "")
    };
    if host.is_empty() || code.is_empty() || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("lien invalide : https://hôte/j/<code>#ak=<empreinte> attendu");
    }
    if host.starts_with('[') {
        let valid_v6 = host.parse::<std::net::SocketAddrV6>().is_ok_and(|a| a.port() != 0)
            || host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok());
        if !valid_v6 {
            bail!("hôte IPv6 invalide : {host}");
        }
    } else if host.matches(':').count() > 1 {
        bail!("adresse IPv6 sans crochets : {host}");
    }
    let ak = frag
        .split('&')
        .find_map(|kv| kv.strip_prefix("ak="))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("lien sans empreinte d'autorité (#ak=…) : refusé (épinglage obligatoire)"))?;
    let param = |k: &str| frag.split('&').find_map(|kv| kv.strip_prefix(k).and_then(|v| v.strip_prefix('='))).map(|v| v.trim());
    // Entrée LAN invalide : ignorée (le lien public reste valable seul).
    let lan = param("lan").and_then(|v| v.parse::<std::net::SocketAddr>().ok()).filter(|a| a.port() != 0);
    let lan_udp_port = param("sp").and_then(|v| v.parse::<u16>().ok()).filter(|p| *p != 0).unwrap_or(DEFAULT_UDP_PORT);
    // Entrée publique : adresse globale uniquement (une adresse privée/locale n'a rien à faire dans `pub=`), sinon ignorée.
    let public = param("pub")
        .and_then(|v| v.parse::<std::net::SocketAddr>().ok())
        .filter(|a| a.port() != 0 && mesh_dataplane::nat::is_global_ip(a.ip()));
    let base = match prefix {
        Some(mesh_id) => format!("{scheme}://{host}/d/{mesh_id}"),
        None => format!("{scheme}://{host}"),
    };
    Ok(JoinUrl { base, code: code.to_string(), ak, lan, lan_udp_port, public })
}

/// Vérifie que le bundle reçu provient bien de l'autorité épinglée (`ak`).
pub fn check_bundle_authority(bundle: &AdmissionBundle, ak: &str) -> Result<()> {
    if !mesh_core::authority_fingerprint(&bundle.mesh.authority_key).eq_ignore_ascii_case(ak.trim()) {
        bail!("l'autorité du mesh ne correspond pas à l'empreinte du lien (#ak) : adhésion refusée");
    }
    Ok(())
}

pub(crate) fn web_agent(timeout: std::time::Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build()
        .into()
}

/// GET `/api/info` ; renvoie le JSON annoncé par le serveur.
fn fetch_info(base: &str, timeout: std::time::Duration) -> Result<serde_json::Value> {
    let mut resp = web_agent(timeout).get(&format!("{base}/api/info")).call().map_err(|e| anyhow!("{e}"))?;
    if resp.status().as_u16() != 200 {
        bail!("HTTP {}", resp.status());
    }
    let text = resp.body_mut().read_to_string().map_err(|e| anyhow!("{e}"))?;
    Ok(serde_json::from_str(&text)?)
}

fn info_matches(v: &serde_json::Value, ak: &str) -> bool {
    v["authority_fingerprint"].as_str().is_some_and(|f| f.eq_ignore_ascii_case(ak))
}

/// Délai accordé à l'entrée LAN (un relais voisin répond en quelques ms).
const LAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const PUB_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const PRIVATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const PUBLIC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// Ordre d'essai des entrées d'un lien (Contrats v7) : 1. `lan` (si présent, 2 s) ; 2. URL privée annoncée
/// par `/api/info` du lien ; 3. URL publique du lien. Chaque entrée est vérifiée (`/api/info` doit annoncer
/// l'empreinte `ak`) avant tout envoi ; une entrée LAN qui échoue ou annonce une autre autorité est ignorée,
/// une URL publique qui annonce une autre autorité interrompt l'adhésion.
struct BasePlan<'a> {
    link: &'a JoinUrl,
    fetch: &'a mut dyn FnMut(&str, std::time::Duration) -> Result<serde_json::Value>,
    stage: u8,
}

impl<'a> BasePlan<'a> {
    fn new(link: &'a JoinUrl, fetch: &'a mut dyn FnMut(&str, std::time::Duration) -> Result<serde_json::Value>) -> Self {
        Self { link, fetch, stage: 0 }
    }

    /// Prochaine base à essayer, avec un indicateur « entrée LAN ». `Ok(None)` : plus d'entrée.
    fn next(&mut self) -> Result<Option<(String, bool)>> {
        loop {
            let stage = self.stage;
            self.stage += 1;
            match stage {
                0 => {
                    let Some(lan) = self.link.lan else { continue };
                    let base = format!("http://{lan}");
                    match (self.fetch)(&base, LAN_TIMEOUT) {
                        Ok(v) if info_matches(&v, &self.link.ak) => return Ok(Some((base, true))),
                        Ok(_) => tracing::warn!("entrée LAN {lan} : autorité différente de l'empreinte du lien, ignorée"),
                        Err(e) => tracing::info!("entrée LAN {lan} injoignable : {e}"),
                    }
                }
                1 => {
                    let Some(pubaddr) = self.link.public else { continue };
                    let base = format!("http://{pubaddr}");
                    match (self.fetch)(&base, PUB_TIMEOUT) {
                        Ok(v) if info_matches(&v, &self.link.ak) => return Ok(Some((base, true))),
                        Ok(_) => tracing::warn!("entrée publique {pubaddr} : autorité différente de l'empreinte du lien, ignorée"),
                        Err(e) => tracing::info!("entrée publique {pubaddr} injoignable : {e}"),
                    }
                }
                2 => match (self.fetch)(&self.link.base, PUBLIC_TIMEOUT) {
                    Ok(v) => {
                        if !info_matches(&v, &self.link.ak) {
                            bail!("l'autorité annoncée par le serveur ne correspond pas à l'empreinte du lien (#ak) : adhésion refusée");
                        }
                        let private = v["private_url"].as_str().map(|s| s.trim_end_matches('/').to_string()).filter(|s| !s.is_empty() && *s != self.link.base);
                        if let Some(p) = private
                            && (self.fetch)(&p, PRIVATE_TIMEOUT).is_ok_and(|i| info_matches(&i, &self.link.ak))
                        {
                            return Ok(Some((p, false)));
                        }
                    }
                    Err(e) => tracing::info!("{} : /api/info injoignable : {e}", self.link.base),
                },
                3 => return Ok(Some((self.link.base.clone(), false))),
                _ => return Ok(None),
            }
        }
    }
}

/// Adhésion par lien d'enrôlement (QR / `mesh join https://…/j/<code>#ak=…`), sans UDP :
/// POST `/api/enroll`, puis vérification du bundle (épinglage `ak`) et application.
pub async fn join_with_url(dir: &Path, url: &str, node_name: &str, listen_port: u16, extra_seeds: &[String]) -> Result<MemberCert> {
    join_with_url_hooks(dir, url, node_name, listen_port, extra_seeds, JoinHooks::default()).await
}

/// Comme `join_with_url`. Si le code exige une connexion (HTTP 401 `login_required`, Contrats v34), device flow OIDC (le prompt
/// est remis à `hooks.on_prompt`), puis l'ID token accompagne la demande ; le `sub` est inscrit dans le certificat.
pub async fn join_with_url_hooks(dir: &Path, url: &str, node_name: &str, listen_port: u16, extra_seeds: &[String], hooks: JoinHooks) -> Result<MemberCert> {
    let link = parse_join_url(url)?;
    if let Ok(cur) = read_toml::<MeshParams>(&dir.join(MESH_FILE)) {
        bail!("ce nœud appartient déjà au mesh « {} » (utilisez `mesh leave` d'abord)", cur.name);
    }
    let (identity, wg) = ensure_keys(dir)?;
    let cfg = ensure_node_config(dir, node_name, listen_port)?;
    let body = new_join_body(dir, &identity, &wg, &cfg)?;
    let request = mesh_crypto::sign_join_request(&identity, &body)?;
    let token = mesh_core::encode_token(JOIN_REQUEST_PREFIX, &request)?;
    let payload = serde_json::json!({ "code": link.code, "join_request": token }).to_string();
    let (code2, token2) = (link.code.clone(), token.clone());
    let l2 = link.clone();
    let (bundle_token, via_entry) = tokio::task::spawn_blocking(move || -> Result<(String, Option<String>)> {
        let mut fetch = |base: &str, t: std::time::Duration| fetch_info(base, t);
        let mut plan = BasePlan::new(&l2, &mut fetch);
        let mut last_err = anyhow!("aucune entrée disponible");
        while let Some((base, lan)) = plan.next()? {
            // Erreur de transport : entrée suivante. Toute réponse HTTP (même un refus) met fin aux essais.
            let mut resp = match web_agent(std::time::Duration::from_secs(20))
                .post(&format!("{base}/api/enroll"))
                .content_type("application/json")
                .send(payload.clone())
            {
                Ok(r) => r,
                Err(e) => {
                    last_err = anyhow!("autorité injoignable ({base}) : {e}");
                    continue;
                }
            };
            let mut status = resp.status().as_u16();
            let mut text = resp.body_mut().read_to_string().map_err(|e| anyhow!("{e}"))?;
            if status == 401
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
                && v["login_required"].as_bool() == Some(true)
            {
                let (Some(issuer), Some(client_id)) = (v["oidc_issuer"].as_str(), v["oidc_client_id"].as_str()) else {
                    bail!("connexion requise mais l'autorité n'indique pas son émetteur OIDC");
                };
                let id_token = mesh_oidc::device_login(
                    issuer,
                    client_id,
                    &mut |p| (hooks.on_prompt)(p),
                    &|| hooks.cancel.load(std::sync::atomic::Ordering::Relaxed),
                )?;
                let body = serde_json::json!({ "code": code2, "join_request": token2, "id_token": id_token }).to_string();
                let mut r2 = web_agent(std::time::Duration::from_secs(20))
                    .post(&format!("{base}/api/enroll"))
                    .content_type("application/json")
                    .send(body)
                    .map_err(|e| anyhow!("autorité injoignable ({base}) : {e}"))?;
                status = r2.status().as_u16();
                text = r2.body_mut().read_to_string().map_err(|e| anyhow!("{e}"))?;
            }
            if status != 200 {
                let msg = serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| v["error"].as_str().map(String::from));
                bail!("enrôlement refusé (HTTP {status}){}", msg.map(|m| format!(" : {m}")).unwrap_or_default());
            }
            let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| anyhow!("réponse illisible : {e}"))?;
            let b = v["bundle"].as_str().map(String::from).ok_or_else(|| anyhow!("réponse sans bundle"))?;
            return Ok((b, lan.then_some(base)));
        }
        Err(last_err)
    })
    .await
    .map_err(|e| anyhow!("{e}"))??;
    let bundle: AdmissionBundle = mesh_core::decode_token(ADMISSION_PREFIX, &bundle_token)
        .map_err(|e| anyhow!("bundle illisible : {e}"))?;
    check_bundle_authority(&bundle, &link.ak)?;
    let cert = apply_bundle(dir, &bundle)?;
    add_seeds(dir, extra_seeds)?;
    // Une base `http://<IPv4>:<port>` est le serveur d'enrôlement d'un téléphone du réseau local (mesh autonome, Contrats v27) :
    // ce n'est pas un relais WSS, et c'est un membre du mesh (premier pair à contacter).
    let lan_base = is_lan_base(&link.base);
    if !lan_base && let Some(u) = relay_url_from_base(&link.base) {
        let path = dir.join(NODE_FILE);
        if let Ok(mut c) = read_toml::<NodeConfig>(&path) {
            c.relay_url = Some(u);
            let _ = write_toml(&path, &c);
        }
    }
    let via_entry = via_entry.or_else(|| lan_base.then(|| link.base.clone()));
    if let Some(base) = via_entry
        && let Some(hostport) = base.strip_prefix("http://")
        && let Ok(a) = hostport.parse::<std::net::SocketAddr>()
    {
        // L'entrée utilisée (relais LAN, ou appareil joint par son IP publique `pub=`) est un membre du mesh : premier pair à
        // contacter (les seeds de l'autorité peuvent être injoignables d'ici ; ses hints nous feront découvrir le reste).
        add_seeds(dir, &[std::net::SocketAddr::new(a.ip(), link.lan_udp_port).to_string()])?;
    }
    Ok(cert)
}

/// Vrai si la base du lien est `http://<IP>:<port>` (IPv4 ou `[IPv6]`) : un serveur d'enrôlement local (sans nom public, Contrats v27).
fn is_lan_base(base: &str) -> bool {
    base.strip_prefix("http://").is_some_and(|h| h.parse::<std::net::SocketAddr>().is_ok())
}

/// Lien d'invitation d'un mesh autonome, sans URL publique (Contrats v27) : le serveur d'enrôlement de l'autorité sur son adresse locale
/// (`http://<ip>:<port>/j/<code>#ak=<empreinte>&lan=<ip>:<port>[&sp=<port UDP>]`). Analysable par `parse_join_url`, essayé par `lan=` d'abord.
pub fn local_join_link(addr: std::net::SocketAddr, code: &str, ak: &str, udp_port: u16) -> String {
    let sp = if udp_port == DEFAULT_UDP_PORT { String::new() } else { format!("&sp={udp_port}") };
    format!("http://{addr}/j/{code}#ak={ak}&lan={addr}{sp}")
}

/// Écrit `relay_url` dans `node.toml` s'il n'y en a pas (Contrats v9) ; vrai si elle a été écrite.
pub fn set_relay_url_if_absent(dir: &Path, url: &str) -> Result<bool> {
    let path = dir.join(NODE_FILE);
    let mut c: NodeConfig = read_toml(&path)?;
    if c.relay_url.is_some() {
        return Ok(false);
    }
    c.relay_url = Some(url.to_string());
    write_toml(&path, &c)?;
    Ok(true)
}

/// `https://hôte[:port][/préfixe]` -> `wss://hôte[:port][/préfixe]/relay` (idem `http` -> `ws`).
pub fn relay_url_from_base(base: &str) -> Option<String> {
    let b = base.trim().trim_end_matches('/');
    let u = if let Some(r) = b.strip_prefix("https://") {
        format!("wss://{r}")
    } else {
        format!("ws://{}", b.strip_prefix("http://")?)
    };
    if u.ends_with("/relay") {
        Some(u)
    } else {
        Some(format!("{u}/relay"))
    }
}

/// Normalise une URL de relais (`wss://.../relay`, `ws://...`, ou base HTTP(S) telle que `https://vpn.mortier.live/d/<mesh_id>`).
pub fn resolve_relay_url(raw: &str) -> Option<String> {
    let s = raw.trim().trim_end_matches('/');
    if s.is_empty() {
        return None;
    }
    if s.starts_with("wss://") || s.starts_with("ws://") {
        let (_, rest) = s.split_once("://")?;
        if rest.is_empty() {
            return None;
        }
        return Some(if rest.contains('/') { s.to_string() } else { format!("{s}/relay") });
    }
    relay_url_from_base(s)
}

/// Rejoint un mesh à partir d'une invitation : contacte les seeds en UDP.
pub async fn join_with_invite(
    dir: &Path,
    invite_token: &str,
    node_name: &str,
    listen_port: u16,
) -> Result<MemberCert> {
    join_with_invite_ex(dir, invite_token, node_name, listen_port, &[]).await
}

/// Ajoute des seeds à `node.toml` (s'il existe), sans doublon.
pub fn add_seeds(dir: &Path, seeds: &[String]) -> Result<()> {
    let path = dir.join(NODE_FILE);
    if seeds.is_empty() || !path.exists() {
        return Ok(());
    }
    let mut cfg: NodeConfig = read_toml(&path)?;
    let before = cfg.seeds.len();
    for s in seeds {
        if !cfg.seeds.contains(s) {
            cfg.seeds.push(s.clone());
        }
    }
    if cfg.seeds.len() != before {
        write_toml(&path, &cfg)?;
    }
    Ok(())
}

/// Modifie `node.toml` (écriture atomique de l'ensemble).
pub(crate) fn update_node_config(dir: &Path, f: impl FnOnce(&mut NodeConfig)) -> Result<NodeConfig> {
    let path = dir.join(NODE_FILE);
    if !path.exists() {
        bail!("nœud non configuré dans {}", dir.display());
    }
    let mut cfg: NodeConfig = read_toml(&path)?;
    f(&mut cfg);
    write_toml(&path, &cfg)?;
    Ok(cfg)
}

/// Choix de sortie tel que le moteur le lit, d'après `node.toml`.
fn selection_of(cfg: &NodeConfig) -> mesh_dataplane::ExitSelection {
    mesh_dataplane::ExitSelection {
        node: cfg.exit_node.as_deref().and_then(|s| s.parse().ok()),
        kill_switch: cfg.exit_kill_switch,
        allow_lan: cfg.exit_allow_lan,
        names: cfg.exit_names.clone(),
        all: cfg.exit_all,
        mode: cfg.exit_mode.as_deref().and_then(mesh_dataplane::ExitMode::parse).unwrap_or_default(),
    }
}

/// Choisit (ou retire, `None`) la sortie Internet de ce client PAR IDENTIFIANT (ancien format, sortie fixe), avec ses
/// options (`None` : inchangé). Efface un choix par nom. Persisté dans `node.toml` ; le moteur en marche est prévenu par le démon.
pub fn set_exit_selection(dir: &Path, node: Option<NodeId>, kill_switch: Option<bool>, allow_lan: Option<bool>) -> Result<mesh_dataplane::ExitSelection> {
    let cfg = update_node_config(dir, |c| {
        c.exit_node = node.map(|n| n.to_string());
        c.exit_names.clear();
        c.exit_all = false;
        if let Some(k) = kill_switch {
            c.exit_kill_switch = k;
        }
        if let Some(a) = allow_lan {
            c.exit_allow_lan = a;
        }
    })?;
    Ok(selection_of(&cfg))
}

/// Choisit les sorties par NOM (Contrats v26) : `names` (l'ordre compte en mode `fixe` : la première), ou `all`. Retire
/// l'ancien choix par identifiant. `mode` : `None` garde le mode courant, sauf qu'un ensemble de plusieurs sorties (ou
/// « toutes ») passe de `fixe` à `auto`. Un ensemble vide sans `all` retire la sortie.
pub fn set_exit_choice(dir: &Path, names: Vec<String>, all: bool, mode: Option<mesh_dataplane::ExitMode>) -> Result<mesh_dataplane::ExitSelection> {
    use mesh_dataplane::ExitMode;
    let cfg = update_node_config(dir, |c| {
        let cur = c.exit_mode.as_deref().and_then(ExitMode::parse).unwrap_or_default();
        let new = mode.unwrap_or(if (all || names.len() > 1) && cur == ExitMode::Fixed { ExitMode::Auto } else { cur });
        c.exit_node = None;
        c.exit_names = names.clone();
        c.exit_all = all;
        c.exit_mode = (new != ExitMode::Fixed).then(|| new.as_str().to_string());
    })?;
    Ok(selection_of(&cfg))
}

/// Change seulement le mode (`fixe`, `auto`, `repartition`), sans toucher à l'ensemble choisi.
pub fn set_exit_mode(dir: &Path, mode: mesh_dataplane::ExitMode) -> Result<mesh_dataplane::ExitSelection> {
    let cfg = update_node_config(dir, |c| {
        c.exit_mode = (mode != mesh_dataplane::ExitMode::Fixed).then(|| mode.as_str().to_string());
    })?;
    Ok(selection_of(&cfg))
}

/// Options seules (kill switch, réseau local), sans toucher à la sortie choisie.
pub fn set_exit_options(dir: &Path, kill_switch: Option<bool>, allow_lan: Option<bool>) -> Result<mesh_dataplane::ExitSelection> {
    let cfg = update_node_config(dir, |c| {
        if let Some(k) = kill_switch {
            c.exit_kill_switch = k;
        }
        if let Some(a) = allow_lan {
            c.exit_allow_lan = a;
        }
    })?;
    Ok(selection_of(&cfg))
}

/// Active ou coupe l'offre de sortie de ce nœud ; `dns` : `Some(None)` efface le résolveur annoncé.
pub fn set_exit_offer(dir: &Path, on: bool, dns: Option<Option<std::net::IpAddr>>) -> Result<()> {
    update_node_config(dir, |c| {
        c.exit_offer = on;
        if let Some(d) = dns {
            c.exit_dns = d.map(|ip| ip.to_string());
        }
    })?;
    Ok(())
}

/// Active ou coupe l'IPv6 (NAT66) dans l'offre de sortie de ce nœud (`node.toml` `exit_v6`, Contrats v36).
pub fn set_exit_offer_v6(dir: &Path, v6: bool) -> Result<()> {
    update_node_config(dir, |c| c.exit_v6 = v6)?;
    Ok(())
}

/// Active ou coupe l'IPv6 dans le mesh sur cet appareil (`node.toml` `ipv6`, Contrats v21/v36).
pub fn set_ipv6(dir: &Path, on: bool) -> Result<()> {
    update_node_config(dir, |c| c.ipv6 = on)?;
    Ok(())
}

/// Active ou coupe le partage de fichiers (`node.toml` `[capabilities]`, Contrats v28). `share_dir` : dossier choisi (chemin absolu),
/// `allow` : remplace la liste d'accès élargi, `write` : suppression distante. Pris en compte au prochain démarrage du moteur.
pub fn set_files_share(dir: &Path, on: bool, share_dir: Option<String>, allow: Option<Vec<String>>, write: Option<bool>) -> Result<CapabilitiesConfig> {
    if let Some(d) = &share_dir {
        let p = Path::new(d);
        if !p.is_absolute() {
            bail!("le dossier partagé doit être un chemin absolu : {d}");
        }
        let canon_dir = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let canon_state = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let auth_dir = canon_state.join("authority");
        let raft_dir = canon_state.join("raft");
        if canon_dir == canon_state
            || canon_state.starts_with(&canon_dir)
            || canon_dir.starts_with(&auth_dir)
            || canon_dir.starts_with(&raft_dir)
        {
            bail!("refus de partager le répertoire d'état du mesh (contient les clés privées)");
        }
        const FORBIDDEN: &[&str] = &["/", "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/run"];
        if FORBIDDEN.iter().any(|f| {
            let fp = Path::new(f);
            canon_dir == fp || (*f != "/" && canon_dir.starts_with(fp))
        }) {
            bail!("refus de partager un répertoire système sensible : {d}");
        }
    }
    let cfg = update_node_config(dir, |c| {
        c.capabilities.files = on;
        if share_dir.is_some() {
            c.capabilities.share_dir = share_dir;
        }
        if let Some(a) = allow {
            c.capabilities.files_allow = a;
        }
        if let Some(w) = write {
            c.capabilities.files_write = w;
        }
    })?;
    Ok(cfg.capabilities)
}

/// Active ou coupe l'accès SSH par le mesh (`node.toml` `[capabilities]`, Contrats v29). `port` : port du serveur SSH du système,
/// `allow` : remplace la liste d'accès élargi. Pris en compte au prochain démarrage du moteur.
pub fn set_ssh_share(dir: &Path, on: bool, port: Option<u16>, allow: Option<Vec<String>>) -> Result<CapabilitiesConfig> {
    if port == Some(0) {
        bail!("port SSH invalide : 0");
    }
    let cfg = update_node_config(dir, |c| {
        c.capabilities.ssh = on;
        if let Some(p) = port {
            c.capabilities.ssh_port = (p != mesh_proto::ssh::DEFAULT_SSH_PORT).then_some(p);
        }
        if let Some(a) = allow {
            c.capabilities.ssh_allow = a;
        }
    })?;
    Ok(cfg.capabilities)
}

/// Active ou coupe l'écran à distance par le mesh (`node.toml` `[capabilities]`, Contrats v30). `proto` : `vnc` ou `rdp` (changer de
/// protocole sans préciser `port` remet le port par défaut du nouveau protocole), `port` : port du serveur de bureau du système,
/// `allow` : remplace la liste d'accès élargi. Pris en compte au prochain démarrage du moteur.
pub fn set_screen_share(dir: &Path, on: bool, proto: Option<&str>, port: Option<u16>, allow: Option<Vec<String>>) -> Result<CapabilitiesConfig> {
    if port == Some(0) {
        bail!("port d'écran invalide : 0");
    }
    let proto = match proto {
        Some(p) => Some(mesh_proto::screen::sanitize_screen_proto(p).with_context(|| format!("protocole d'écran inconnu : « {p} » (`vnc` ou `rdp`)"))?),
        None => None,
    };
    let cfg = update_node_config(dir, |c| {
        c.capabilities.screen = on;
        if let Some(p) = proto {
            c.capabilities.screen_proto = (p != mesh_proto::screen::PROTO_VNC).then(|| p.to_string());
            if port.is_none() {
                c.capabilities.screen_port = None;
            }
        }
        if let Some(p) = port {
            let eff = c.capabilities.screen_proto.as_deref().unwrap_or(mesh_proto::screen::PROTO_VNC);
            c.capabilities.screen_port = (p != mesh_proto::screen::default_screen_port(eff)).then_some(p);
        }
        if let Some(a) = allow {
            c.capabilities.screen_allow = a;
        }
    })?;
    Ok(cfg.capabilities)
}

/// Active ou coupe le DNS du mesh sur cet appareil (`node.toml` `dns`) ; `suffix` : `Some(None)` efface le suffixe imposé.
/// Pris en compte au prochain démarrage du démon.
pub fn set_dns(dir: &Path, on: bool, suffix: Option<Option<String>>) -> Result<()> {
    let suffix = match suffix {
        Some(Some(s)) => Some(Some(mesh_core::dns::normalize_suffix(&s).ok_or_else(|| anyhow!("suffixe DNS invalide : « {s} »"))?)),
        other => other,
    };
    update_node_config(dir, |c| {
        c.dns = on;
        if let Some(s) = suffix {
            c.dns_suffix = s;
        }
    })?;
    Ok(())
}

/// DNS partagés effectifs : la valeur de `MESH_DNS_SHARE` si elle est non vide, sinon les entrées de `node.toml`.
fn share_from(env: Option<&str>, cfg: &[DnsShareEntry]) -> Vec<mesh_core::dns::DnsRoute> {
    if let Some(v) = env.filter(|s| !s.trim().is_empty()) {
        return match mesh_core::dns::parse_dns_share(v) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("MESH_DNS_SHARE invalide, ignoré : {e}");
                Vec::new()
            }
        };
    }
    let mut out: Vec<mesh_core::dns::DnsRoute> = Vec::new();
    for e in cfg {
        match mesh_core::dns::parse_dns_route(&format!("{}={}", e.domain, e.servers.join(","))) {
            Ok(r) if !out.iter().any(|o| o.domain == r.domain) => out.push(r),
            Ok(_) => {}
            Err(err) => tracing::warn!("node.toml dns_share « {} » ignoré : {err}", e.domain),
        }
    }
    out
}

/// Ajoute (ou remplace) le DNS partagé d'un domaine dans `node.toml` (Contrats v25). Pris en compte au prochain démarrage du moteur.
/// Domaine et serveurs sont validés (le rôle `dns` et la joignabilité des serveurs le sont par le moteur, avec un avertissement).
pub fn add_dns_share(dir: &Path, domain: &str, servers: &[String]) -> Result<()> {
    let r = mesh_core::dns::parse_dns_route(&format!("{domain}={}", servers.join(",")))
        .map_err(|e| anyhow!("{e}"))?;
    update_node_config(dir, |c| {
        c.dns_share.retain(|e| mesh_core::dns::normalize_domain(&e.domain).as_deref() != Some(r.domain.as_str()));
        c.dns_share.push(DnsShareEntry { domain: r.domain.clone(), servers: r.servers.iter().map(ToString::to_string).collect() });
    })?;
    Ok(())
}

/// Retire le DNS partagé d'un domaine de `node.toml` ; faux s'il n'y était pas.
pub fn remove_dns_share(dir: &Path, domain: &str) -> Result<bool> {
    let d = mesh_core::dns::normalize_domain(domain).ok_or_else(|| anyhow!("domaine invalide : « {domain} »"))?;
    let mut found = false;
    update_node_config(dir, |c| {
        let n = c.dns_share.len();
        c.dns_share.retain(|e| mesh_core::dns::normalize_domain(&e.domain).as_deref() != Some(d.as_str()));
        found = c.dns_share.len() != n;
    })?;
    Ok(found)
}

/// Utiliser (ou non) les DNS partagés des autres nœuds sur cet appareil (`node.toml` `dns_use_shared`).
pub fn set_dns_use_shared(dir: &Path, on: bool) -> Result<()> {
    update_node_config(dir, |c| c.dns_use_shared = on)?;
    Ok(())
}

fn validate_role_or_tag(role: &str) -> Result<String> {
    if mesh_core::is_tag(role) {
        mesh_core::normalize_tag(role)
            .ok_or_else(|| anyhow!("étiquette invalide : « {role} » (1..=32 caractères parmi [a-z0-9_-])"))
    } else if matches!(
        role,
        "exit" | "dns" | "invite" | "authority" | "admin" | "endpoint" | "egress-gateway" | "site-gateway"
    ) {
        Ok(role.to_string())
    } else {
        bail!("rôle « {role} » non géré par `grant` (rôles : admin, endpoint, exit, egress-gateway, site-gateway, dns, invite, authority, ou tag:<nom>)")
    }
}

/// Pose ou retire une étiquette (`tag:<nom>`) sur un nœud (autorité uniquement, Contrats v37).
pub fn set_tag(dir: &Path, target: &str, tag: &str, remove: bool) -> Result<NodeRecord> {
    let norm = mesh_core::normalize_tag(tag)
        .ok_or_else(|| anyhow!("étiquette invalide : « {tag} » (1..=32 caractères parmi [a-z0-9_-])"))?;
    set_role(dir, target, &norm, !remove)
}

/// Accorde (`grant`) ou retire un rôle (ou une étiquette `tag:<nom>`) à un nœud (autorité uniquement).
/// Rôles gérés : `exit`, `dns`, `invite`, `authority` et toute étiquette valide `tag:<nom>`.
///
/// L'enregistrement de l'IPAM est la source des certificats renouvelés : le nœud reçoit le nouveau rôle à son prochain
/// renouvellement (immédiat avec `mesh renew` sur ce nœud, sinon aux deux tiers de la vie du certificat). L'écriture passe par
/// `authority::submit` (`AuthCmd::SetRole`) : répliquée par Raft, appliquée localement sur une autorité unique. Pour le nœud
/// local (autorité qui s'accorde un rôle), le certificat local est ré-émis tout de suite (redémarrage du démon pour l'appliquer).
pub fn set_role(dir: &Path, target: &str, role: &str, grant: bool) -> Result<NodeRecord> {
    let role = validate_role_or_tag(role)?;
    let mesh = require_authority(dir)?;
    let cfg: NodeConfig = read_toml(&dir.join(NODE_FILE))?;
    let t = target.trim();
    let is_local = t == cfg.name || (t.len() >= 4 && cfg.node_id.to_string().starts_with(&t.to_ascii_lowercase()));
    if is_local
        && !authority::has_backend(dir)
        && load_identity(dir).is_ok_and(|id| id.public() == mesh.authority_key)
        && read_toml::<SignedCert>(&dir.join(CERT_FILE)).is_ok()
    {
        let mut cert: MemberCert = read_toml::<SignedCert>(&dir.join(CERT_FILE))?
            .decode_unverified()
            .map_err(|e| anyhow!("certificat local illisible : {e}"))?;
        edit_roles(&mut cert.roles, &role, grant);
        cert.serial += 1;
        cert.issued_at = mesh_core::now_secs();
        let signed = frost::sign_cert_with(dir, &mesh, &cert)?;
        write_toml(&dir.join(CERT_FILE), &signed)?;
        return Ok(NodeRecord {
            name: cert.name.clone(),
            node_id: cert.node_id,
            mesh_ip: cert.mesh_ip,
            serial: cert.serial,
            expires_at: cert.expires_at,
            revoked: false,
            owner: cert.owner.clone(),
            roles: cert.roles.clone(),
            routes: cert.routes.clone(),
        });
    }
    let reply = authority::submit(dir, authority::AuthCmd::SetRole { target: target.to_string(), role, grant, now: mesh_core::now_secs() })
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(e) = &reply.error {
        bail!("{e}");
    }
    let r: RoleInfo = serde_json::from_slice(&reply.ext).map_err(|e| anyhow!("réponse illisible : {e}"))?;
    let routes = load_ipam(dir).ok().and_then(|i| i.nodes.get(&r.node_id.to_string()).map(|n| n.routes.clone())).unwrap_or_default();
    Ok(NodeRecord { name: r.name, node_id: r.node_id, mesh_ip: r.mesh_ip, serial: r.serial, expires_at: r.expires_at, revoked: false, owner: r.owner, roles: r.roles, routes })
}

fn edit_roles(roles: &mut Vec<String>, role: &str, grant: bool) {
    if grant && role == mesh_core::ROLE_ADMIN {
        mesh_core::apply_node_role(roles, mesh_core::NodeRole::Admin);
        return;
    }
    if grant && role == mesh_core::ROLE_ENDPOINT {
        mesh_core::apply_node_role(roles, mesh_core::NodeRole::Endpoint);
        return;
    }
    roles.retain(|r| r != role);
    if grant {
        roles.push(role.to_string());
    }
    if roles.is_empty() {
        roles.push("member".to_string());
    }
}

/// Résultat sérialisé d'un `AuthCmd::SetRole` (dans `AuthReply.ext`).
#[derive(Serialize, Deserialize)]
struct RoleInfo {
    name: String,
    node_id: NodeId,
    mesh_ip: Ipv4Addr,
    serial: u64,
    expires_at: Option<u64>,
    owner: Option<String>,
    roles: Vec<String>,
}

/// Cœur déterministe de `AuthCmd::SetRole` : met à jour les rôles de l'enregistrement IPAM (source des renouvellements).
fn set_role_core(dir: &Path, target: &str, role: &str, grant: bool) -> Result<Vec<u8>> {
    let role = validate_role_or_tag(role)?;
    let mesh = require_authority(dir)?;
    let mut ipam = load_ipam(dir)?;
    let id = resolve_target(&ipam, target)?;
    let (crl, _) = load_revocations(dir, &mesh);
    if crl.is_revoked(&id) {
        bail!("nœud révoqué");
    }
    let rec = ipam
        .nodes
        .get_mut(&id.to_string())
        .ok_or_else(|| anyhow!("aucun enregistrement pour ce nœud (certificat antérieur à la v3) : il doit d'abord se renouveler"))?;
    edit_roles(&mut rec.roles, &role, grant);
    let info = RoleInfo {
        name: rec.name.clone(),
        node_id: id,
        mesh_ip: rec.mesh_ip,
        serial: rec.serial,
        expires_at: rec.expires_at,
        owner: rec.owner.clone(),
        roles: rec.roles.clone(),
    };
    write_toml(&dir.join(IPAM_FILE), &ipam)?;
    Ok(serde_json::to_vec(&info)?)
}

/// Point d'entrée de `authority::apply_cmd` pour `AuthCmd::SetRole`.
pub(crate) fn apply_set_role(dir: &Path, target: &str, role: &str, grant: bool) -> authority::AuthReply {
    match set_role_core(dir, target, role, grant) {
        Ok(ext) => authority::AuthReply { ext, ..Default::default() },
        Err(e) => authority::AuthReply::err(e),
    }
}

/// Rappels de l'adhésion en ligne (device flow OIDC).
#[derive(Clone)]
pub struct JoinHooks {
    /// Appelé une fois, quand l'humain doit s'authentifier (URL + code).
    pub on_prompt: Arc<dyn Fn(&DevicePrompt) + Send + Sync>,
    /// Passe à `true` pour abandonner l'attente de l'authentification.
    pub cancel: Arc<std::sync::atomic::AtomicBool>,
}

impl Default for JoinHooks {
    fn default() -> Self {
        Self {
            on_prompt: Arc::new(|p| {
                eprintln!("Authentification requise : ouvrez {} (code : {})", p.best_url(), p.user_code);
            }),
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }
}

/// Comme `join_with_invite`, avec des seeds supplémentaires à contacter (et à conserver).
pub async fn join_with_invite_ex(
    dir: &Path,
    invite_token: &str,
    node_name: &str,
    listen_port: u16,
    extra_seeds: &[String],
) -> Result<MemberCert> {
    join_with_invite_hooks(dir, invite_token, node_name, listen_port, extra_seeds, JoinHooks::default()).await
}

/// Adhésion en ligne complète. Si l'invitation exige OIDC : device flow (le prompt est remis à
/// `hooks.on_prompt`), puis l'ID token accompagne la demande d'adhésion.
pub async fn join_with_invite_hooks(
    dir: &Path,
    invite_token: &str,
    node_name: &str,
    listen_port: u16,
    extra_seeds: &[String],
    hooks: JoinHooks,
) -> Result<MemberCert> {
    let invite: Invite = mesh_core::decode_token(INVITE_PREFIX, invite_token)
        .map_err(|e| anyhow!("invitation illisible : {e}"))?;
    let inv = mesh_crypto::verify_invite(&invite, mesh_core::now_secs())
        .map_err(|e| anyhow!("invitation invalide : {e}"))?;
    let authority_key = inv.mesh.authority_key;
    if let Ok(cur) = read_toml::<MeshParams>(&dir.join(MESH_FILE)) {
        bail!("ce nœud appartient déjà au mesh « {} » (utilisez `mesh leave` d'abord)", cur.name);
    }
    // Authentification humaine d'abord (bloquante côté utilisateur), avant de toucher à l'état local.
    let id_token = if inv.requires_oidc {
        let (Some(issuer), Some(client_id)) = (inv.oidc_issuer.clone(), inv.oidc_client_id.clone()) else {
            bail!("invitation OIDC incomplète (issuer / client_id absents)");
        };
        let h = hooks.clone();
        let tok = tokio::task::spawn_blocking(move || {
            mesh_oidc::device_login(
                &issuer,
                &client_id,
                &mut |p| (h.on_prompt)(p),
                &|| h.cancel.load(std::sync::atomic::Ordering::Relaxed),
            )
        })
        .await
        .map_err(|e| anyhow!("authentification : {e}"))??;
        Some(tok)
    } else {
        None
    };
    let (identity, wg) = ensure_keys(dir)?;
    let cfg = ensure_node_config(dir, node_name, listen_port)?;
    let body = new_join_body(dir, &identity, &wg, &cfg)?;
    let request = mesh_crypto::sign_join_request(&identity, &body)?;
    let online = mesh_proto::OnlineJoin { request, invite, id_token };

    let mut addrs = Vec::new();
    for s in inv.seeds.iter().chain(extra_seeds) {
        if let Ok(it) = tokio::net::lookup_host(s.as_str()).await {
            for a in it {
                if !addrs.contains(&a) {
                    addrs.push(a);
                }
            }
        }
    }
    if addrs.is_empty() {
        bail!("aucun seed joignable dans l'invitation");
    }
    async fn bind_marked(addr: &str) -> std::io::Result<tokio::net::UdpSocket> {
        let s = tokio::net::UdpSocket::bind(addr).await?;
        // Même marque que le socket du démon (mesh_platform::linux::FWMARK) : pas de capture par une
        // route de sous-réseau du mesh lors d'un ré-enrôlement.
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let mark: libc::c_int = 0x1274;
            // SAFETY: socket valide le temps de l'appel ; échec ignoré (sans CAP_NET_ADMIN).
            unsafe {
                libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, (&mark as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
            }
        }
        Ok(s)
    }
    let sock4 = if addrs.iter().any(std::net::SocketAddr::is_ipv4) { bind_marked("0.0.0.0:0").await.ok() } else { None };
    let sock6 = if addrs.iter().any(std::net::SocketAddr::is_ipv6) { bind_marked("[::]:0").await.ok() } else { None };
    if sock4.is_none() && sock6.is_none() {
        bail!("impossible d'ouvrir un socket UDP pour les seeds");
    }
    let mut buf4 = vec![0u8; 65536];
    let mut buf6 = vec![0u8; 65536];
    let mut last_err = String::from("pas de réponse de l'autorité");
    for _attempt in 0..4 {
        let pkt = mesh_proto::encode_join_request(&identity, cfg.node_id, mesh_core::now_millis(), &online)
            .map_err(|e| anyhow!("{e}"))?;
        for a in &addrs {
            match (a, &sock4, &sock6) {
                (std::net::SocketAddr::V4(_), Some(s), _) => {
                    let _ = s.send_to(&pkt, a).await;
                }
                (std::net::SocketAddr::V6(_), _, Some(s)) => {
                    let _ = s.send_to(&pkt, a).await;
                }
                _ => {}
            }
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let recv_one = async {
                match (&sock4, &sock6) {
                    (Some(s4), Some(s6)) => tokio::select! {
                        r = s4.recv_from(&mut buf4) => r.map(|(n, _)| (n, false)),
                        r = s6.recv_from(&mut buf6) => r.map(|(n, _)| (n, true)),
                    },
                    (Some(s4), None) => s4.recv_from(&mut buf4).await.map(|(n, _)| (n, false)),
                    (None, Some(s6)) => s6.recv_from(&mut buf6).await.map(|(n, _)| (n, true)),
                    (None, None) => Err(std::io::Error::other("aucun socket")),
                }
            };
            let r = tokio::time::timeout_at(deadline, recv_one).await;
            let Ok(Ok((n, from_v6))) = r else { break };
            let pkt_in = if from_v6 { &buf6[..n] } else { &buf4[..n] };
            if mesh_proto::peek_kind(pkt_in) != Some(mesh_proto::Kind::JoinResponse) {
                continue;
            }
            let Ok(res) = mesh_proto::open_join_response(pkt_in, &authority_key, mesh_core::now_millis())
            else {
                continue; // signature invalide : on ignore (usurpation)
            };
            if let Some(e) = res.error {
                if e.starts_with(mesh_oidc::TRANSIENT_PREFIX) {
                    // L'autorité charge les clés de l'émetteur OIDC : on réessaie dans un instant.
                    last_err = e;
                    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    break;
                }
                bail!("invitation refusée par l'autorité : {e}");
            }
            let Some(bundle) = res.bundle else { continue };
            if bundle.mesh != inv.mesh {
                last_err = "paramètres du mesh incohérents avec l'invitation".into();
                continue;
            }
            let cert = apply_bundle(dir, &bundle)?;
            add_seeds(dir, extra_seeds)?;
            return Ok(cert);
        }
    }
    bail!("{last_err}")
}

// ---------------------------------------------------------------------------
// load
// ---------------------------------------------------------------------------

pub struct LoadedNode {
    pub config: NodeConfig,
    pub mesh: MeshParams,
    pub identity: Arc<DeviceIdentity>,
    pub wg: WgKeys,
    pub cert: SignedCert,
    pub cert_body: MemberCert,
    /// Dernière liste de révocation valide connue localement (revocations.toml).
    pub revocations: Option<SignedRevocationList>,
    /// Présent si CE nœud figure dans la liste de révocation.
    pub revoked: Option<RevokedEntry>,
    dir: PathBuf,
}

/// Charge l'état complet et revérifie le certificat.
pub fn load(dir: &Path) -> Result<LoadedNode> {
    if !dir.join(MESH_FILE).exists() || !dir.join(CERT_FILE).exists() {
        bail!(
            "nœud non configuré dans {} : utilisez `mesh init` ou `mesh request` puis `mesh join`",
            dir.display()
        );
    }
    let config: NodeConfig = read_toml(&dir.join(NODE_FILE))?;
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let cert: SignedCert = read_toml(&dir.join(CERT_FILE))?;
    let identity = load_identity(dir)?;
    let wg = load_wg(dir)?;
    let cert_body = mesh_crypto::verify_cert(&mesh.authority_key, &mesh.mesh_id, &cert, mesh_core::now_secs())
        .map_err(|e| anyhow!("certificat local invalide : {e}"))?;
    let pk: Key32 = identity.public();
    if cert_body.identity_key != pk || cert_body.wg_key != wg.public() {
        bail!("le certificat ne correspond pas aux clés locales");
    }
    let (crl, revocations) = load_revocations(dir, &mesh);
    let revoked = crl.get(&config.node_id).cloned();
    Ok(LoadedNode { config, mesh, identity: Arc::new(identity), wg, cert, cert_body, revocations, revoked, dir: dir.to_path_buf() })
}

impl LoadedNode {
    /// Ce nœud porte la clé d'autorité (fondateur, réplique d'autorité ou signataire à seuil FROST).
    pub fn is_authority(&self) -> bool {
        self.mesh.authority_key == self.identity.public() || frost::has_authority_capability(&self.dir, &self.mesh)
    }

    /// Réplique d'autorité : clé d'autorité distincte de l'identité du nœud (signe JoinResponse / RenewResponse).
    pub fn authority_signer(&self) -> Option<Arc<DeviceIdentity>> {
        if self.mesh.authority_key == self.identity.public() {
            return None;
        }
        load_authority_key(&self.dir, &self.mesh).ok().map(Arc::new)
    }

    pub fn engine_config(&self, status_file: Option<PathBuf>) -> mesh_dataplane::EngineConfig {
        mesh_dataplane::EngineConfig {
            mesh: self.mesh.clone(),
            node_id: self.config.node_id,
            identity: self.identity.clone(),
            wg: self.wg.clone(),
            cert: self.cert.clone(),
            seeds: self.config.seeds.clone(),
            persistent_keepalive: self.config.persistent_keepalive,
            status_file,
            admission: if self.is_authority() {
                Some(Arc::new(NodeAdmission::new(self.dir.clone())))
            } else {
                None
            },
            revocations: self.revocations.clone(),
            persist: Some(Arc::new(NodeStore::new(self.dir.clone()))),
            commands: None,
            relay_url: std::env::var("MESH_RELAY_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| self.config.relay_url.clone())
                .and_then(|u| resolve_relay_url(&u)),
            announce_relay_url: self.announce_relay_url(),
            authority_signer: self.authority_signer(),
            authority_cert: if self.mesh.authority_key == self.identity.public() {
                None
            } else {
                read_toml::<SignedCert>(&self.dir.join(AUTHORITY_CERT_FILE)).ok()
            },
            internal_cidrs: self.internal_cidrs(),
            relay_out: None,
            exit_offer: self.exit_offer(),
            exit: mesh_dataplane::exit::effective_exit_selection(
                &self.exit_selection(),
                policy::load_egress_policy(&self.dir).as_ref(),
                mdm::load_mdm_policy().ok().flatten().is_some_and(|m| m.is_kill_switch_locked()),
            ),
            exit_route_assumed: false,
            dns: self.dns_config(),
            ipv6: self.config.ipv6,
            capabilities: self.capabilities(),
            ssh: self.ssh_config(),
            screen: self.screen_config(),
            egress_filter: None,
        }
    }

    /// Adresse IPv6 de ce nœud dans le mesh (Contrats v21) ; `None` si `ipv6 = false` dans `node.toml`.
    pub fn mesh_ip6(&self) -> Option<std::net::Ipv6Addr> {
        self.config.ipv6.then(|| mesh_core::ipv6::mesh_ip6(&self.mesh.mesh_id, self.cert_body.mesh_ip))
    }

    /// DNS du mesh pour ce démarrage (Contrats v20) : actif si l'appareil (`node.toml` `dns`) ET le mesh (contexte signé,
    /// `MESH_DNS` de l'autorité) ne le coupent pas. Suffixe : appareil, sinon mesh, sinon `<nom-du-mesh>.mesh`.
    /// Le contexte est lu au démarrage : un changement de politique du mesh est pris en compte au démarrage suivant.
    pub fn dns_config(&self) -> mesh_dataplane::DnsConfig {
        let policy = context::load_context(&self.dir).map(|(c, _)| c.dns).unwrap_or_default();
        let ip = mesh_core::dns::dns_ip(&self.mesh.address_space);
        mesh_dataplane::DnsConfig {
            enabled: self.config.dns && !policy.off && ip.is_some(),
            ip,
            suffix: mesh_core::dns::effective_suffix(&self.mesh.name, self.config.dns_suffix.as_deref(), &policy),
            relay: false,
            upstream: Vec::new(),
            share: self.dns_share(),
            use_shared: self.config.dns_use_shared,
        }
    }

    /// DNS partagés que ce nœud annonce (Contrats v25) : `MESH_DNS_SHARE` (`domaine=serveur[,serveur];…`) l'emporte sur `node.toml`.
    /// Une valeur invalide est ignorée avec un avertissement. Ne tient PAS compte du rôle ni de la joignabilité (le moteur filtre).
    pub fn dns_share(&self) -> Vec<mesh_core::dns::DnsRoute> {
        share_from(std::env::var("MESH_DNS_SHARE").ok().as_deref(), &self.config.dns_share)
    }

    /// Sortie choisie sur ce client (persistée dans `node.toml`).
    pub fn exit_selection(&self) -> mesh_dataplane::ExitSelection {
        selection_of(&self.config)
    }

    /// Capacités annoncées dans le Hello (Contrats v28) : `files` si `[capabilities] files = true`.
    pub fn capabilities(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.config.capabilities.files {
            v.push(mesh_proto::CAP_FILES.to_string());
        }
        v
    }

    /// Capacité SSH (Contrats v29) : `None` si `[capabilities] ssh = false`. La clé d'hôte publique est lue ici ; si elle est
    /// illisible, la capacité reste annoncée (et filtrée) sans clé : `mesh ssh known-hosts` ignorera ce nœud.
    pub fn ssh_config(&self) -> Option<mesh_dataplane::SshConfig> {
        let c = &self.config.capabilities;
        if !c.ssh {
            return None;
        }
        let path = c.ssh_host_key.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(PathBuf::from).unwrap_or_else(default_ssh_host_key_path);
        let host_key = match read_ssh_host_key(&path) {
            Ok(k) => Some(k),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "clé d'hôte SSH publique indisponible : annoncée sans clé");
                None
            }
        };
        Some(mesh_dataplane::SshConfig {
            port: c.ssh_port.filter(|p| *p != 0).unwrap_or(mesh_proto::ssh::DEFAULT_SSH_PORT),
            host_key,
            allow: c.ssh_allow.clone(),
        })
    }

    /// Capacité écran (Contrats v30) : `None` si `[capabilities] screen = false`. Protocole inconnu : vnc.
    pub fn screen_config(&self) -> Option<mesh_dataplane::ScreenConfig> {
        let c = &self.config.capabilities;
        if !c.screen {
            return None;
        }
        let proto = c.screen_proto.as_deref().and_then(mesh_proto::screen::sanitize_screen_proto).unwrap_or(mesh_proto::screen::PROTO_VNC);
        Some(mesh_dataplane::ScreenConfig {
            proto: proto.to_string(),
            port: c.screen_port.filter(|p| *p != 0).unwrap_or_else(|| mesh_proto::screen::default_screen_port(proto)),
            allow: c.screen_allow.clone(),
        })
    }

    /// Dossier partagé effectif : `share_dir` de `node.toml`, sinon `<dossier d'état>/partage`.
    pub fn share_dir(&self) -> PathBuf {
        match self.config.capabilities.share_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(d) => PathBuf::from(d),
            None => self.dir.join("partage"),
        }
    }

    /// Offre de sortie locale : `MESH_EXIT_NODE=on|off` l'emporte sur `node.toml` ; IPv6 : `MESH_EXIT_IPV6=on|off`, sinon `exit_v6`
    /// (exige `ipv6 = true`) ; DNS : `MESH_EXIT_DNS`, sinon `exit_dns`.
    /// Ne tient PAS compte du rôle (le démon et le moteur le vérifient dans le certificat).
    pub fn exit_offer(&self) -> Option<mesh_dataplane::ExitOffer> {
        let on = match std::env::var("MESH_EXIT_NODE").ok().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("on" | "1" | "true" | "yes") => true,
            Some("off" | "0" | "false" | "no") => false,
            _ => self.config.exit_offer,
        };
        let v6_env = match std::env::var("MESH_EXIT_IPV6").ok().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("on" | "1" | "true" | "yes") => Some(true),
            Some("off" | "0" | "false" | "no") => Some(false),
            _ => None,
        };
        let v6 = self.config.ipv6 && v6_env.unwrap_or(self.config.exit_v6);
        on.then(|| mesh_dataplane::ExitOffer {
            v4: true,
            v6,
            dns: std::env::var("MESH_EXIT_DNS")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| self.config.exit_dns.clone())
                .and_then(|s| s.trim().parse().ok()),
        })
    }

    /// Autorité : URL de relais publique annoncée aux membres (Contrats v9), dérivée de `MESH_PUBLIC_URL`.
    pub fn announce_relay_url(&self) -> Option<String> {
        if !self.is_authority() {
            return None;
        }
        std::env::var("MESH_PUBLIC_URL").ok().and_then(|u| relay_url_from_base(u.trim()))
    }

    /// Réseaux « internes » (Contrats v9) : `MESH_INTERNAL_CIDRS` (liste séparée par des virgules), sinon `internal_cidrs`
    /// de `node.toml`, sinon [`DEFAULT_INTERNAL_CIDRS`].
    pub fn internal_cidrs(&self) -> Vec<Ipv4Net> {
        let env = std::env::var("MESH_INTERNAL_CIDRS").ok().filter(|s| !s.trim().is_empty());
        let list: Vec<String> = match (env, &self.config.internal_cidrs) {
            (Some(e), _) => e.split(',').map(|s| s.trim().to_string()).collect(),
            (None, Some(v)) => v.clone(),
            _ => return default_internal_cidrs(),
        };
        parse_cidrs(&list)
    }
}

/// Réseaux internes par défaut : LAN du homelab et pods k3s.
pub const DEFAULT_INTERNAL_CIDRS: [&str; 2] = ["192.168.0.0/16", "10.42.0.0/16"];

pub fn default_internal_cidrs() -> Vec<Ipv4Net> {
    parse_cidrs(&DEFAULT_INTERNAL_CIDRS.map(String::from))
}

/// Analyse une liste de CIDR ; les entrées invalides sont ignorées (journalisées).
pub fn parse_cidrs(list: &[String]) -> Vec<Ipv4Net> {
    list.iter()
        .filter(|s| !s.is_empty())
        .filter_map(|s| match s.parse::<Ipv4Net>() {
            Ok(n) => Some(n),
            Err(e) => {
                tracing::warn!("réseau interne « {s} » ignoré : {e}");
                None
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Révocation / renouvellement (Contrats v3)
// ---------------------------------------------------------------------------

/// Charge `revocations.toml` ; liste vide (version 0) si absent ou invalide pour ce mesh.
/// Paramètres du mesh de ce dossier d'état.
pub fn mesh_params(dir: &Path) -> Result<MeshParams> {
    read_toml(&dir.join(MESH_FILE))
}

pub fn load_revocations(dir: &Path, mesh: &MeshParams) -> (RevocationList, Option<SignedRevocationList>) {
    let path = dir.join(REVOCATIONS_FILE);
    if let Ok(signed) = read_toml::<SignedRevocationList>(&path)
        && let Ok(list) = mesh_crypto::verify_revocations(&mesh.authority_key, &mesh.mesh_id, &signed)
    {
        return (list, Some(signed));
    }
    (RevocationList::empty(mesh.mesh_id), None)
}

/// Persistance côté nœud (implémente `mesh_dataplane::Persist`) : n'écrit une liste que si elle est
/// valide (autorité du mesh) et STRICTEMENT plus récente ; remplace le certificat local après renouvellement.
pub struct NodeStore {
    dir: PathBuf,
}

impl NodeStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
}

impl mesh_dataplane::Persist for NodeStore {
    fn save_revocations(&self, crl: &SignedRevocationList) -> std::result::Result<(), String> {
        save_revocations(&self.dir, crl).map(|_| ()).map_err(|e| format!("{e:#}"))
    }
    fn save_cert(&self, cert: &SignedCert) -> std::result::Result<(), String> {
        write_toml(&self.dir.join(CERT_FILE), cert).map_err(|e| format!("{e:#}"))
    }
    fn save_authority_cert(&self, cert: &SignedCert) -> std::result::Result<(), String> {
        let path = self.dir.join(AUTHORITY_CERT_FILE);
        if path.exists() {
            return Ok(());
        }
        write_toml(&path, cert).map_err(|e| format!("{e:#}"))
    }
    fn load_context(&self) -> Option<mesh_core::SignedContext> {
        context::load_context(&self.dir).map(|(_, s)| s)
    }
    fn save_context(&self, ctx: &mesh_core::SignedContext) -> std::result::Result<(), String> {
        context::save_context(&self.dir, ctx).map(|_| ()).map_err(|e| format!("{e:#}"))
    }
    fn save_relay_url(&self, url: &str) -> std::result::Result<(), String> {
        set_relay_url_if_absent(&self.dir, url).map(|_| ()).map_err(|e| format!("{e:#}"))
    }
}

/// Vérifie puis écrit une liste ; retourne `false` si elle n'est pas plus récente que la courante.
pub fn save_revocations(dir: &Path, crl: &SignedRevocationList) -> Result<bool> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let list = mesh_crypto::verify_revocations(&mesh.authority_key, &mesh.mesh_id, crl)
        .map_err(|e| anyhow!("liste de révocation invalide : {e}"))?;
    let (cur, _) = load_revocations(dir, &mesh);
    if list.version <= cur.version {
        return Ok(false);
    }
    write_toml(&dir.join(REVOCATIONS_FILE), crl)?;
    Ok(true)
}

fn authority_identity(dir: &Path) -> Result<(MeshParams, DeviceIdentity)> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE)).map_err(|_| anyhow!("aucun mesh dans {}", dir.display()))?;
    let identity = load_authority_key(dir, &mesh).map_err(|_| anyhow!("ce nœud n'est pas l'autorité du mesh « {} »", mesh.name))?;
    Ok((mesh, identity))
}

pub(crate) fn require_authority(dir: &Path) -> Result<MeshParams> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE)).map_err(|_| anyhow!("aucun mesh dans {}", dir.display()))?;
    if !frost::has_authority_capability(dir, &mesh) {
        bail!("ce nœud n'est pas l'autorité du mesh « {} »", mesh.name);
    }
    Ok(mesh)
}

/// Clé qui signe pour l'autorité (Contrats v11), dans l'ordre : fichier chiffré `authority/authority.key.sealed`
/// (réplique, `MESH_STATE_KEY_FILE`), fichier `authority/authority.key` (réplique sans clé d'état), puis
/// `identity.key` du fondateur (autorité unique : l'identité du nœud EST la clé d'autorité). Doit correspondre à `mesh.authority_key`.
pub fn load_authority_key(dir: &Path, mesh: &MeshParams) -> Result<DeviceIdentity> {
    let sealed = dir.join(AUTHORITY_KEY_SEALED);
    let id = if sealed.exists() {
        let key = mesh_crypto::StateKey::from_env()?.ok_or(mesh_crypto::AtRestError::MissingKey)?;
        let raw = key.open(b"authority-key", &std::fs::read(&sealed)?)?;
        DeviceIdentity::from_seed(raw.try_into().map_err(|_| anyhow!("clé d'autorité : 32 octets attendus"))?)
    } else if dir.join(AUTHORITY_KEY_FILE).exists() {
        DeviceIdentity::from_seed(read_secret(&dir.join(AUTHORITY_KEY_FILE))?)
    } else {
        load_identity(dir)?
    };
    if id.public() != mesh.authority_key {
        bail!("ce nœud n'est pas l'autorité du mesh « {} »", mesh.name);
    }
    Ok(id)
}

/// Ce répertoire d'état détient la capacité d'autorité (fondateur, réplique ou signataire à seuil FROST).
pub fn is_authority(dir: &Path) -> bool {
    read_toml::<MeshParams>(&dir.join(MESH_FILE)).is_ok_and(|m| frost::has_authority_capability(dir, &m))
}

/// Écrit la clé d'autorité d'une réplique : chiffrée si une clé d'état est configurée, sinon en clair (0600).
pub fn store_authority_key(dir: &Path, seed: &[u8; 32]) -> Result<()> {
    ensure_dir(&dir.join("authority"))?;
    match mesh_crypto::StateKey::from_env()? {
        Some(k) => {
            let sealed = k.seal(b"authority-key", seed)?;
            write_bytes_secret(&dir.join(AUTHORITY_KEY_SEALED), &sealed)?;
            let _ = std::fs::remove_file(dir.join(AUTHORITY_KEY_FILE));
            Ok(())
        }
        None => write_secret(&dir.join(AUTHORITY_KEY_FILE), seed),
    }
}

fn write_bytes_secret(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)?;
    Ok(())
}

/// Résout une cible (node_id complet, préfixe hex d'au moins 4 caractères, ou nom) vers un NodeId connu de l'IPAM.
fn resolve_target(ipam: &Ipam, target: &str) -> Result<NodeId> {
    let t = target.trim();
    if let Ok(id) = t.parse::<NodeId>() {
        return Ok(id);
    }
    let mut hits: Vec<NodeId> = Vec::new();
    let lower = t.to_ascii_lowercase();
    for (k, rec) in &ipam.nodes {
        let by_name = rec.name == t;
        let by_prefix = lower.len() >= 4 && k.starts_with(&lower);
        if (by_name || by_prefix) && let Ok(id) = k.parse::<NodeId>() {
            hits.push(id);
        }
    }
    hits.dedup();
    match hits.len() {
        0 => bail!("nœud inconnu : {t}"),
        1 => Ok(hits[0]),
        n => bail!("{t} est ambigu ({n} nœuds) : utilisez le node_id complet"),
    }
}

/// Révoque un nœud (autorité uniquement) : nouvelle liste signée (version + 1), écrite sur disque.
/// Le moteur en marche doit ensuite la diffuser (`EngineCmd::Revocations`).
pub fn revoke(dir: &Path, target: &str, reason: &str) -> Result<(RevokedEntry, SignedRevocationList)> {
    let reply = authority::submit(dir, authority::AuthCmd::Revoke { target: target.to_string(), reason: reason.to_string(), now: mesh_core::now_secs() })
        .map_err(|e| anyhow!("{e}"))?;
    reply.into_revocation()
}

fn revoke_core(dir: &Path, target: &str, reason: &str, now: u64) -> Result<(RevokedEntry, SignedRevocationList)> {
    let mesh = require_authority(dir)?;
    let ipam = load_ipam(dir)?;
    let id = resolve_target(&ipam, target)?;
    // Seule la clé d'autorité elle-même est irrévocable ; une réplique votante (identité distincte) peut l'être :
    // le leader la retire alors du quorum (Contrats v13).
    if ipam.nodes.get(&id.to_string()).is_some_and(|r| r.identity_key == mesh.authority_key) {
        bail!("l'autorité ne peut pas se révoquer elle-même");
    }
    let (cur, _) = load_revocations(dir, &mesh);
    if cur.is_revoked(&id) {
        bail!("nœud déjà révoqué");
    }
    if !ipam.assigned.contains_key(&id.to_string()) && !ipam.nodes.contains_key(&id.to_string()) {
        bail!("nœud inconnu : {target}");
    }
    if cur.entries.len() >= MAX_CRL_ENTRIES {
        bail!("liste de révocation pleine ({MAX_CRL_ENTRIES} entrées, limite de la phase 1)");
    }
    let entry = RevokedEntry {
        node_id: id,
        reason: reason.chars().take(MAX_REVOCATION_REASON).collect(),
        revoked_at: now,
    };
    let mut entries = cur.entries.clone();
    entries.push(entry.clone());
    let list = RevocationList { mesh_id: mesh.mesh_id, version: cur.version + 1, entries, issued_at: now };
    let signed = frost::sign_revocations_with(dir, &mesh, &list)?;
    write_toml(&dir.join(REVOCATIONS_FILE), &signed)?;
    Ok((entry, signed))
}

#[derive(Clone, Debug)]
pub struct NodeRecord {
    pub name: String,
    pub node_id: NodeId,
    pub mesh_ip: Ipv4Addr,
    pub serial: u64,
    pub expires_at: Option<u64>,
    pub revoked: bool,
    pub owner: Option<String>,
    pub roles: Vec<String>,
    pub routes: Vec<Ipv4Net>,
}

impl NodeRecord {
    /// Rôle structurel (`Admin` ou `Endpoint`) de ce nœud.
    pub fn node_role(&self) -> mesh_core::NodeRole {
        mesh_core::node_role_from_roles(&self.roles)
    }
}

/// Certificats émis par l'autorité (`mesh nodes`).
pub fn list_nodes(dir: &Path) -> Result<Vec<NodeRecord>> {
    let mesh = require_authority(dir)?;
    let ipam = load_ipam(dir)?;
    let (crl, _) = load_revocations(dir, &mesh);
    let mut v: Vec<NodeRecord> = ipam
        .nodes
        .iter()
        .filter_map(|(k, r)| {
            let node_id = k.parse::<NodeId>().ok()?;
            Some(NodeRecord {
                name: r.name.clone(),
                node_id,
                mesh_ip: r.mesh_ip,
                serial: r.serial,
                expires_at: r.expires_at,
                revoked: crl.is_revoked(&node_id),
                owner: r.owner.clone(),
                roles: r.roles.clone(),
                routes: r.routes.clone(),
            })
        })
        .collect();
    v.sort_by_key(|a| a.mesh_ip);
    Ok(v)
}

/// Appelant identifié par son IP mesh source (API d'invitation par le mesh, Contrats v7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteCaller {
    pub name: String,
    pub node_id: NodeId,
    /// Propriétaire inscrit dans le certificat (OIDC), sinon `None`.
    pub owner: Option<String>,
    pub roles: Vec<String>,
}

impl InviteCaller {
    /// Propriétaire des codes créés : `owner` du certificat, sinon le nom du nœud.
    pub fn owner_id(&self) -> &str {
        self.owner.as_deref().unwrap_or(&self.name)
    }
    /// `admin` ou `authority` : peut aussi accorder le droit d'inviter et gérer les codes des autres.
    pub fn is_admin(&self) -> bool {
        self.roles.iter().any(|r| r == "admin" || r == "authority")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallerError {
    NotMember,
    Revoked,
    Expired,
    NoInviteRight,
    Internal(String),
}

impl std::fmt::Display for CallerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CallerError::NotMember => "appelant inconnu : n'est pas un membre du mesh",
            CallerError::Revoked => "nœud révoqué",
            CallerError::Expired => "certificat expiré",
            CallerError::NoInviteRight => "ce nœud n'a pas le droit d'inviter (rôle `invite` requis)",
            CallerError::Internal(e) => e,
        })
    }
}

/// Identifie l'appelant d'après l'IP mesh source (WireGuard garantit que l'IP source correspond au pair)
/// puis vérifie : certificat émis par l'autorité (IPAM), non révoqué, non expiré, droit d'inviter.
/// À exécuter sur l'autorité.
pub fn invite_caller(dir: &Path, ip: Ipv4Addr) -> std::result::Result<InviteCaller, CallerError> {
    let internal = |e: anyhow::Error| CallerError::Internal(format!("{e:#}"));
    let mesh = require_authority(dir).map_err(internal)?;
    let ipam = load_ipam(dir).map_err(internal)?;
    let (crl, _) = load_revocations(dir, &mesh);
    // Une même IP peut porter plusieurs certificats : un nœud remplacé (pod k8s relancé, Contrats
    // v10/v14) garde son IP, l'ancienne identité est révoquée. On retient l'identité non révoquée ;
    // « révoqué » seulement si toutes celles de cette IP le sont.
    let mut candidates = Vec::new();
    for (key, rec) in ipam.nodes.iter().filter(|(_, r)| r.mesh_ip == ip) {
        let node_id = key.parse::<NodeId>().map_err(|e| CallerError::Internal(e.to_string()))?;
        candidates.push((node_id, rec));
    }
    if candidates.is_empty() {
        return Err(CallerError::NotMember);
    }
    let (node_id, rec) = candidates
        .into_iter()
        .filter(|(id, _)| !crl.is_revoked(id))
        .max_by_key(|(_, r)| r.serial)
        .ok_or(CallerError::Revoked)?;
    if rec.expires_at.is_some_and(|e| mesh_core::now_secs() >= e) {
        return Err(CallerError::Expired);
    }
    if !mesh_core::roles_allow_invite(&rec.roles) {
        return Err(CallerError::NoInviteRight);
    }
    Ok(InviteCaller { name: rec.name.clone(), node_id, owner: rec.owner.clone(), roles: rec.roles.clone() })
}

/// Renouvellement côté autorité pour un certificat courant DÉJÀ vérifié (signature, mesh, non
/// expiré, preuve de possession). Même node_id / IP / clés / routes / rôles (ceux de l'IPAM, pas ceux
/// du certificat présenté), nouvelle série, nouvelle échéance (même politique de durée qu'à l'émission).
/// Refuse les nœuds révoqués ou inconnus.
pub fn renew_cert(dir: &Path, presented: &MemberCert) -> Result<SignedCert> {
    let reply = authority::submit(dir, authority::AuthCmd::Renew { cert: presented.clone(), now: mesh_core::now_secs() })
        .map_err(|e| anyhow!("{e}"))?;
    reply.into_cert()
}

fn renew_core(dir: &Path, presented: &MemberCert, now: u64) -> Result<SignedCert> {
    let mesh = require_authority(dir)?;
    let (crl, _) = load_revocations(dir, &mesh);
    if let Some(e) = crl.get(&presented.node_id) {
        bail!("nœud révoqué (motif : {})", e.reason);
    }
    let mut ipam = load_ipam(dir)?;
    let key = presented.node_id.to_string();
    if ipam.assigned.get(&key) != Some(&presented.mesh_ip) {
        bail!("nœud inconnu de l'autorité");
    }
    // Les certificats antérieurs à la v3 n'ont pas d'enregistrement : on le reconstruit depuis le
    // certificat présenté (signé par nous), avec la durée de vie qu'il avait.
    let mut rec = ipam.nodes.get(&key).cloned().unwrap_or_else(|| {
        let ttl = presented.expires_at.map(|e| e.saturating_sub(presented.issued_at));
        IssuedNode::from_cert(presented, ttl)
    });
    // Après une récupération FROST (`recover_with_shares`), `wg_key` vaut `[0; 32]` car `ContextMember`
    // ne porte pas la clé WireGuard : le certificat présenté (signé par l'autorité + PoP) permet de la restaurer.
    if rec.wg_key == Key32([0u8; 32]) {
        rec.wg_key = presented.wg_key;
    }
    if rec.identity_key != presented.identity_key || rec.wg_key != presented.wg_key {
        bail!("clés différentes de celles enregistrées");
    }
    let serial = ipam.next_serial;
    ipam.next_serial += 1;
    let cert = MemberCert {
        version: 1,
        mesh_id: mesh.mesh_id,
        node_id: presented.node_id,
        name: rec.name.clone(),
        identity_key: rec.identity_key,
        wg_key: rec.wg_key,
        mesh_ip: rec.mesh_ip,
        routes: rec.routes.clone(),
        roles: rec.roles.clone(),
        serial,
        issued_at: now,
        expires_at: rec.ttl_secs.filter(|t| *t > 0).map(|t| now.saturating_add(t)),
        owner: rec.owner.clone(),
        owner_sub: rec.owner_sub.clone(),
    };
    let signed = frost::sign_cert_with(dir, &mesh, &cert)?;
    ipam.nodes.insert(key, IssuedNode::from_cert(&cert, rec.ttl_secs));
    write_toml(&dir.join(IPAM_FILE), &ipam)?;
    Ok(signed)
}

/// Résumé court de l'état de migration F7 d'un répertoire de mesh (`"vers <cible> (<état>)"`, Contrats v35/v37),
/// d'après l'ordre du contexte signé (`context.toml`) et le dernier état traité (`migration.toml`).
pub fn migration_summary(dir: &Path) -> Option<String> {
    let ctx_order = load_context(dir).and_then(|(c, _)| c.federation.migration);
    let local = migration::local_state(dir);
    match (ctx_order, local) {
        (Some(o), Some(l)) if l.serial >= o.serial => Some(format!("vers {} ({})", l.to_mesh, l.state)),
        (Some(o), _) => Some(format!("vers {} (pending)", o.to_mesh.name)),
        (None, Some(l)) if !l.to_mesh.is_empty() && !l.state.is_empty() => Some(format!("vers {} ({})", l.to_mesh, l.state)),
        _ => None,
    }
}

pub fn status_file(dir: &Path) -> PathBuf {
    dir.join("status.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entree_publique_pub_analysee_et_ordonnee() {
        let ak = "ab".repeat(32);
        let u = parse_join_url(&format!("https://h/j/ABC#ak={ak}&pub=203.0.113.5:8099")).unwrap();
        // 203.0.113.0/24 est une plage de documentation : refusée comme « non globale »
        assert_eq!(u.public, None);
        let u = parse_join_url(&format!("https://h/j/ABC#ak={ak}&pub=93.184.216.34:8099&lan=192.168.1.2:8099")).unwrap();
        assert_eq!(u.public, Some("93.184.216.34:8099".parse().unwrap()));
        for bad in ["pub=192.168.1.2:8099", "pub=127.0.0.1:80", "pub=93.184.216.34", "pub=93.184.216.34:0", "pub=evil.example:80"] {
            assert_eq!(parse_join_url(&format!("https://h/j/ABC#ak={ak}&{bad}")).unwrap().public, None, "{bad}");
        }
        // un 0.3.0 ignore `pub=` : le lien reste valable sans (paramètre inconnu) ; ici, sans `pub=`, rien ne change
        assert_eq!(parse_join_url(&format!("https://h/j/ABC#ak={ak}")).unwrap().public, None);
    }

    #[test]
    fn plan_lan_puis_pub_puis_prive_puis_public() {
        let ak = "ab".repeat(32);
        let bad = "00".repeat(32);
        let link = parse_join_url(&format!("https://pub.test/j/ABC#ak={ak}&pub=93.184.216.34:8099&lan=192.168.1.20:8099")).unwrap();
        let (out, calls, err) = run_plan(&link, |b| match b {
            "http://192.168.1.20:8099" | "http://93.184.216.34:8099" | "https://pub.test" => Some(info_of(&ak, None)),
            _ => None,
        });
        assert!(err.is_none());
        assert_eq!(out[0], ("http://192.168.1.20:8099".to_string(), true));
        assert_eq!(out[1], ("http://93.184.216.34:8099".to_string(), true));
        assert_eq!(out[2], ("https://pub.test".to_string(), false));
        assert_eq!(calls[..2], ["http://192.168.1.20:8099", "http://93.184.216.34:8099"]);
        // `pub=` qui annonce une autre autorité (ou injoignable) : ignorée, repli sur le lien public
        let (out, _, err) = run_plan(&link, |b| match b {
            "http://93.184.216.34:8099" => Some(info_of(&bad, None)),
            "https://pub.test" => Some(info_of(&ak, None)),
            _ => None,
        });
        assert!(err.is_none());
        assert_eq!(out, vec![("https://pub.test".to_string(), false)]);
    }

    #[test]
    fn entrees_du_lien_selon_la_position() {
        let relay: std::net::SocketAddrV4 = "192.168.1.20:8099".parse().unwrap();
        let obs: Vec<std::net::SocketAddr> = vec!["10.0.0.1:1".parse().unwrap(), "93.184.216.34:40000".parse().unwrap()];
        // à l'intérieur : lan seulement, jamais l'IP publique du homelab
        assert_eq!(link_entries(relay, true, &obs), "&lan=192.168.1.20:8099");
        // dehors : pub = IP publique vue par les pairs + port du relais
        assert_eq!(link_entries(relay, false, &obs), "&pub=93.184.216.34:8099");
        // dehors sans endpoint public connu : lien public seul
        assert_eq!(link_entries(relay, false, &[]), "");
        // le résultat s'analyse
        let ak = "ab".repeat(32);
        let u = parse_join_url(&format!("https://h/j/A#ak={ak}{}", link_entries(relay, false, &obs))).unwrap();
        assert_eq!(u.public, Some("93.184.216.34:8099".parse().unwrap()));
    }

    #[test]
    fn relay_url_apprise_ecrite_une_fois() {
        let d = tmp();
        ensure_node_config(&d, "n", 51820).unwrap();
        assert!(set_relay_url_if_absent(&d, "wss://a.example/relay").unwrap());
        assert!(!set_relay_url_if_absent(&d, "wss://b.example/relay").unwrap(), "ne remplace pas");
        let c: NodeConfig = read_toml(&d.join(NODE_FILE)).unwrap();
        assert_eq!(c.relay_url.as_deref(), Some("wss://a.example/relay"));
    }

    #[test]
    fn reseaux_internes_par_defaut_et_analyse() {
        let d: Vec<String> = default_internal_cidrs().iter().map(|n| n.to_string()).collect();
        assert_eq!(d, ["192.168.0.0/16", "10.42.0.0/16"]);
        let v = parse_cidrs(&["10.0.0.0/8".into(), "n'importe quoi".into(), "".into()]);
        assert_eq!(v.len(), 1);
    }

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-node-test-{}", NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn init(dir: &Path, name: &str) -> MemberCert {
        init_mesh(
            dir,
            &InitOptions {
                mesh_name: name.into(),
                cidr: "10.73.0.0/16".parse().unwrap(),
                node_name: "fondateur".into(),
                listen_port: 51820,
                routes: vec![],
            },
        )
        .unwrap()
    }

    #[test]
    fn join_url_parsing() {
        let ak = "ab".repeat(32);
        let u = parse_join_url(&format!("https://mesh.example.org/j/ABC123#ak={ak}")).unwrap();
        assert_eq!(u, JoinUrl { base: "https://mesh.example.org".into(), code: "ABC123".into(), ak: ak.clone(), lan: None, lan_udp_port: 51820, public: None });
        let u = parse_join_url(&format!(" http://127.0.0.1:8081/j/XYZ/#foo=1&ak={}", ak.to_uppercase())).unwrap();
        assert_eq!((u.base.as_str(), u.code.as_str(), u.ak.as_str()), ("http://127.0.0.1:8081", "XYZ", ak.as_str()));
        // lien Blind Discover (/d/<mesh_id>/j/<code>#ak=...)
        let d = parse_join_url(&format!("https://vpn.mortier.live/d/0123456789abcdef0123456789abcdef/j/DISC01#ak={ak}")).unwrap();
        assert_eq!(
            (d.base.as_str(), d.code.as_str(), d.ak.as_str()),
            ("https://vpn.mortier.live/d/0123456789abcdef0123456789abcdef", "DISC01", ak.as_str())
        );
        assert!(parse_join_url(&format!("https://vpn.mortier.live/d//j/ABC#ak={ak}")).is_err());
        assert!(parse_join_url(&format!("https://vpn.mortier.live/d/a/b/j/ABC#ak={ak}")).is_err());
        // épinglage obligatoire, chemin et schéma stricts
        assert!(parse_join_url("https://mesh.example.org/j/ABC").is_err());
        assert!(parse_join_url(&format!("https://mesh.example.org/x/ABC#ak={ak}")).is_err());
        assert!(parse_join_url(&format!("ftp://h/j/ABC#ak={ak}")).is_err());
        assert!(parse_join_url(&format!("https://h/j/A%20B#ak={ak}")).is_err());
        assert!(is_join_url("https://h/j/A#ak=x") && !is_join_url("rminv1.abc"));
    }

    #[test]
    fn join_url_multi_entrees() {
        let ak = "ab".repeat(32);
        let u = parse_join_url(&format!("https://mesh.example.org/j/ABC#ak={ak}&lan=192.168.1.20:8099&sp=51821")).unwrap();
        assert_eq!(u.lan, Some("192.168.1.20:8099".parse().unwrap()));
        assert_eq!(u.lan_udp_port, 51821);
        assert_eq!(u.base, "https://mesh.example.org", "l'URL publique reste valide seule");
        // l'ordre des paramètres du fragment est libre ; une entrée LAN invalide est ignorée
        let u = parse_join_url(&format!("https://h/j/ABC#lan=10.0.0.5:8081&ak={ak}")).unwrap();
        assert_eq!(u.lan, Some("10.0.0.5:8081".parse().unwrap()));
        for bad in ["lan=nimporte", "lan=evil.example:80", "lan=10.0.0.5", "lan=10.0.0.5:0"] {
            assert_eq!(parse_join_url(&format!("https://h/j/ABC#ak={ak}&{bad}")).unwrap().lan, None, "{bad}");
        }
        // `lan` ne remplace jamais `ak` : sans empreinte, refus
        assert!(parse_join_url("https://h/j/ABC#lan=10.0.0.5:8081").is_err());
    }

    #[test]
    fn local_join_link_et_join_url_ipv6() {
        let ak = "ab".repeat(32);
        let addr: std::net::SocketAddr = "[2606:4700::1]:8082".parse().unwrap();
        let link = local_join_link(addr, "CODE4G", &ak, 51820);
        assert_eq!(link, format!("http://[2606:4700::1]:8082/j/CODE4G#ak={ak}&lan=[2606:4700::1]:8082"));
        let u = parse_join_url(&link).unwrap();
        assert_eq!(u.base, "http://[2606:4700::1]:8082");
        assert_eq!(u.code, "CODE4G");
        assert_eq!(u.ak, ak);
        assert_eq!(u.lan, Some(addr));
        assert_eq!(u.lan_udp_port, 51820);
        assert!(is_lan_base(&u.base));

        // Avec port UDP personnalisé et hôte IPv6 sans port
        let link_sp = local_join_link(addr, "CODE4G", &ak, 51900);
        assert_eq!(parse_join_url(&link_sp).unwrap().lan_udp_port, 51900);
        let u_noport = parse_join_url(&format!("https://[2606:4700::1]/j/CODE4G#ak={ak}")).unwrap();
        assert_eq!(u_noport.base, "https://[2606:4700::1]");
        assert!(!is_lan_base(&u_noport.base));
        // IPv6 sans crochets ou crochets invalides : refusés
        assert!(parse_join_url(&format!("http://2606:4700::1:8082/j/CODE4G#ak={ak}")).is_err());
        assert!(parse_join_url(&format!("http://[2606:4700::1/j/CODE4G#ak={ak}")).is_err());
    }

    fn info_of(ak: &str, private: Option<&str>) -> serde_json::Value {
        serde_json::json!({ "authority_fingerprint": ak, "private_url": private })
    }

    /// Consomme le plan d'essai ; `fetch` simule les réponses `/api/info` par base. Renvoie (bases proposées, appels info).
    fn run_plan(link: &JoinUrl, mut table: impl FnMut(&str) -> Option<serde_json::Value>) -> (Vec<(String, bool)>, Vec<String>, Option<String>) {
        let mut calls = vec![];
        let mut fetch = |b: &str, _t: std::time::Duration| {
            calls.push(b.to_string());
            table(b).ok_or_else(|| anyhow!("injoignable"))
        };
        let mut plan = BasePlan::new(link, &mut fetch);
        let mut out = vec![];
        let mut err = None;
        loop {
            match plan.next() {
                Ok(Some(b)) => out.push(b),
                Ok(None) => break,
                Err(e) => {
                    err = Some(e.to_string());
                    break;
                }
            }
        }
        (out, calls, err)
    }

    #[test]
    fn plan_lan_puis_prive_puis_public_avec_ak() {
        let ak = "ab".repeat(32);
        let bad = "00".repeat(32);
        let link = parse_join_url(&format!("https://pub.test/j/ABC#ak={ak}&lan=192.168.1.20:8099")).unwrap();
        let (lan, prv, publ) = ("http://192.168.1.20:8099", "https://priv.test", "https://pub.test");
        // 1. tout répond : lan, puis privée, puis publique, dans cet ordre
        let (out, _, err) = run_plan(&link, |b| match b {
            "http://192.168.1.20:8099" => Some(info_of(&ak, None)),
            "https://pub.test" => Some(info_of(&ak, Some(prv))),
            "https://priv.test" => Some(info_of(&ak, None)),
            _ => None,
        });
        assert!(err.is_none());
        assert_eq!(out, vec![(lan.to_string(), true), (prv.to_string(), false), (publ.to_string(), false)]);
        // 2. lan injoignable : privée puis publique
        let (out, calls, _) = run_plan(&link, |b| match b {
            "https://pub.test" => Some(info_of(&ak, Some(prv))),
            "https://priv.test" => Some(info_of(&ak, None)),
            _ => None,
        });
        assert_eq!(out, vec![(prv.to_string(), false), (publ.to_string(), false)]);
        assert_eq!(calls[0], lan, "lan essayée en premier");
        // 3. lan annonce une autre autorité : ignorée (aucune demande ne lui serait envoyée)
        let (out, _, err) = run_plan(&link, |b| match b {
            "http://192.168.1.20:8099" => Some(info_of(&bad, None)),
            "https://pub.test" => Some(info_of(&ak, None)),
            _ => None,
        });
        assert!(err.is_none());
        assert_eq!(out, vec![(publ.to_string(), false)]);
        // 4. privée annonçant une autre autorité : ignorée, repli sur la publique
        let (out, _, _) = run_plan(&link, |b| match b {
            "https://pub.test" => Some(info_of(&ak, Some(prv))),
            "https://priv.test" => Some(info_of(&bad, None)),
            _ => None,
        });
        assert_eq!(out, vec![(publ.to_string(), false)]);
        // 5. publique avec une autre autorité : abandon avant tout envoi
        let (out, _, err) = run_plan(&link, |b| (b == "https://pub.test").then(|| info_of(&bad, None)));
        assert!(out.is_empty());
        assert!(err.unwrap().contains("empreinte"));
        // 6. rien ne répond : la publique est tout de même tentée (l'`ak` du bundle fait foi ensuite)
        let (out, _, err) = run_plan(&link, |_| None);
        assert!(err.is_none());
        assert_eq!(out, vec![(publ.to_string(), false)]);
        // 7. sans lan : on ne contacte pas d'entrée LAN
        let link = parse_join_url(&format!("https://pub.test/j/ABC#ak={ak}")).unwrap();
        let (_, calls, _) = run_plan(&link, |_| None);
        assert_eq!(calls, vec![publ.to_string()]);
    }

    #[test]
    fn roles_par_defaut_du_reseau() {
        assert_eq!(parse_default_roles(" member , invite,invite"), vec!["member", "invite"]);
        // exit et authority ne sont jamais donnés par défaut
        assert_eq!(parse_default_roles("member,exit,authority,admin"), vec!["member"]);
        assert!(parse_default_roles("").is_empty());
        let inv = parse_default_roles("member,invite");
        assert_eq!(enroll_roles(false, &[]), vec!["member"]);
        assert_eq!(enroll_roles(false, &inv), vec!["member", "invite"]);
        assert_eq!(enroll_roles(true, &[]), vec!["member", "invite"]);
    }

    #[test]
    fn droit_d_inviter_et_appelant() {
        let (a, b, c) = (tmp(), tmp(), tmp());
        let auth = init(&a, "m");
        let ip_of = |d: &Path, name: &str, roles: Vec<String>, owner: Option<(String, String)>| {
            let req = create_join_request(d, name, 51820).unwrap();
            admit(&a, &req, &AdmitOptions { roles, owner, ..Default::default() }).unwrap().0
        };
        // l'autorité elle-même : authority + admin impliquent invite
        let me = invite_caller(&a, auth.mesh_ip).unwrap();
        assert!(me.is_admin());
        // sans droit : refusé ; avec le rôle invite : accepté (propriétaire = nom du nœud, sinon owner du certificat)
        let plain = ip_of(&b, "tel-simple", vec![], None);
        assert!(!plain.can_invite());
        assert_eq!(invite_caller(&a, plain.mesh_ip), Err(CallerError::NoInviteRight));
        let inv = ip_of(&c, "tel-alice", vec!["member".into(), "invite".into()], None);
        assert!(inv.can_invite());
        let who = invite_caller(&a, inv.mesh_ip).unwrap();
        assert_eq!((who.owner_id(), who.is_admin()), ("tel-alice", false));
        let d = tmp();
        let owned = ip_of(&d, "tel-bob", vec!["invite".into()], Some(("bob".into(), "sub-bob".into())));
        assert_eq!(invite_caller(&a, owned.mesh_ip).unwrap().owner_id(), "bob");
        // IP inconnue : pas un membre
        assert_eq!(invite_caller(&a, "10.73.9.9".parse().unwrap()), Err(CallerError::NotMember));
        // révoqué : refusé même avec le droit
        revoke(&a, "tel-alice", "perdu").unwrap();
        assert_eq!(invite_caller(&a, inv.mesh_ip), Err(CallerError::Revoked));
        // même IP reprise par une nouvelle identité (pod remplacé) : l'identité active est retenue,
        // l'ancienne révoquée ne masque plus l'appelant (incident du 2026-11-25 : 403 « nœud révoqué »)
        let mut ipam = load_ipam(&a).unwrap();
        let old = ipam.nodes.values().find(|r| r.name == "tel-alice").unwrap().clone();
        let new_id = NodeId::random().unwrap();
        ipam.nodes.insert(new_id.to_string(), IssuedNode { serial: ipam.next_serial, ..old });
        write_toml(&a.join(IPAM_FILE), &ipam).unwrap();
        let who = invite_caller(&a, inv.mesh_ip).unwrap();
        assert_eq!((who.node_id, who.name.as_str()), (new_id, "tel-alice"));
        // un nœud non autorité ne peut pas répondre
        assert!(matches!(invite_caller(&b, plain.mesh_ip), Err(CallerError::Internal(_))));
    }

    #[test]
    fn portal_droit_d_inviter_dans_le_certificat() {
        let (a, b) = (tmp(), tmp());
        init(&a, "m");
        let req = create_join_request(&b, "tel", 51820).unwrap();
        let (cert, _, _) = admit_portal(&a, &req, ("alice".into(), "alice@x".into()), true).unwrap();
        assert!(cert.can_invite() && cert.roles.contains(&"member".to_string()));
    }

    #[test]
    fn portal_admission_and_ak_check() {
        let (a, b) = (tmp(), tmp());
        init(&a, "m");
        let req = create_join_request(&b, "tel", 51820).unwrap();
        let (cert, bundle, _) = admit_portal(&a, &req, ("alice".into(), "alice@x".into()), false).unwrap();
        assert_eq!(cert.owner.as_deref(), Some("alice"));
        assert_eq!(cert.owner_sub.as_deref(), Some("alice@x"));
        let ak = mesh_core::authority_fingerprint(&bundle.mesh.authority_key);
        check_bundle_authority(&bundle, &ak).unwrap();
        check_bundle_authority(&bundle, &ak.to_uppercase()).unwrap();
        assert!(check_bundle_authority(&bundle, &"00".repeat(32)).is_err());
        // un jeton falsifié est refusé
        assert!(admit_portal(&a, "rmjoin1.AAAA", ("x".into(), "x".into()), false).is_err());
    }

    #[test]
    fn full_flow() {
        let (a, b, c) = (tmp(), tmp(), tmp());
        let f = init(&a, "m");
        assert_eq!(f.mesh_ip, Ipv4Addr::new(10, 73, 0, 1));
        assert!(init_mesh(&a, &InitOptions {
            mesh_name: "x".into(), cidr: "10.1.0.0/16".parse().unwrap(),
            node_name: "x".into(), listen_port: 1, routes: vec![],
        }).is_err());

        let req = create_join_request(&b, "laptop", 51820).unwrap();
        assert!(req.starts_with("rmjoin1."));
        let (cert, tok) = admit(&a, &req, &AdmitOptions {
            routes: vec!["192.168.1.0/24".parse().unwrap()],
            seeds: vec!["1.2.3.4:51820".into()],
            ..Default::default()
        }).unwrap();
        assert_eq!(cert.mesh_ip, Ipv4Addr::new(10, 73, 0, 2));
        assert_eq!(cert.serial, 2);
        let joined = join(&b, &tok).unwrap();
        assert_eq!(joined, cert);

        let nb = load(&b).unwrap();
        let na = load(&a).unwrap();
        assert_eq!(nb.mesh.mesh_id, na.mesh.mesh_id);
        assert_eq!(nb.cert_body.mesh_ip, Ipv4Addr::new(10, 73, 0, 2));
        assert_eq!(na.cert_body.mesh_ip, Ipv4Addr::new(10, 73, 0, 1));
        assert_eq!(nb.config.seeds, vec!["1.2.3.4:51820".to_string()]);
        // Contrats v9 : le certificat de l'autorité est stocké et transmis au moteur du membre, pas à celui de l'autorité.
        let ac: SignedCert = read_toml(&b.join(AUTHORITY_CERT_FILE)).expect("authority_cert.toml écrit à l'enrôlement");
        assert_eq!(mesh_crypto::verify_cert(&nb.mesh.authority_key, &nb.mesh.mesh_id, &ac, mesh_core::now_secs()).unwrap().mesh_ip, Ipv4Addr::new(10, 73, 0, 1));
        assert!(nb.engine_config(None).authority_cert.is_some());
        assert!(na.engine_config(None).authority_cert.is_none());

        // Ré-admission : même IP, nouveau serial.
        let (cert2, _) = admit(&a, &req, &AdmitOptions::default()).unwrap();
        assert_eq!(cert2.mesh_ip, cert.mesh_ip);
        assert_eq!(cert2.serial, 3);

        // IP explicite : hors CIDR, prise, libre.
        let req_c = create_join_request(&c, "tel", 51820).unwrap();
        assert!(admit(&a, &req_c, &AdmitOptions { ip: Some("192.168.0.5".parse().unwrap()), ..Default::default() }).is_err());
        assert!(admit(&a, &req_c, &AdmitOptions { ip: Some("10.73.0.1".parse().unwrap()), ..Default::default() }).is_err());
        let (cc, _) = admit(&a, &req_c, &AdmitOptions { ip: Some("10.73.5.5".parse().unwrap()), ..Default::default() }).unwrap();
        assert_eq!(cc.mesh_ip, Ipv4Addr::new(10, 73, 5, 5));
    }

    #[test]
    fn error_cases() {
        let (a, a2, b) = (tmp(), tmp(), tmp());
        init(&a, "m1");
        init(&a2, "m2");
        let req = create_join_request(&b, "n", 51820).unwrap();

        // admit sur un nœud non autorité
        let (_, tok) = admit(&a, &req, &AdmitOptions::default()).unwrap();
        join(&b, &tok).unwrap();
        let req_c = create_join_request(&tmp(), "c", 51820).unwrap();
        assert!(admit(&b, &req_c, &AdmitOptions::default()).is_err());

        // mauvais mesh : b est déjà dans m1
        let (_, tok2) = admit(&a2, &req, &AdmitOptions::default()).unwrap();
        assert!(join(&b, &tok2).is_err());

        // token altéré
        let mut bad = tok.clone();
        let n = bad.len();
        let last = if bad.ends_with('A') { "B" } else { "A" };
        bad.replace_range(n - 1.., last);
        let d = tmp();
        let _ = create_join_request(&d, "d", 51820).unwrap();
        assert!(join(&d, &bad).is_err());

        // certificat destiné à une autre identité
        assert!(join(&d, &tok).is_err());
        // demande altérée
        let mut badreq = req.clone();
        let n = badreq.len();
        badreq.replace_range(n - 3.., "AAA");
        assert!(admit(&a, &badreq, &AdmitOptions::default()).is_err());
    }

    fn online(dir: &Path, invite: &str, name: &str) -> (JoinRequestBody, mesh_proto::OnlineJoin) {
        let req = create_join_request(dir, name, 51820).unwrap();
        let request: JoinRequest = mesh_core::decode_token(JOIN_REQUEST_PREFIX, &req).unwrap();
        let body = mesh_crypto::verify_join_request(&request).unwrap();
        let invite: Invite = mesh_core::decode_token(INVITE_PREFIX, invite).unwrap();
        (body, mesh_proto::OnlineJoin { request, invite, id_token: None })
    }

    #[test]
    fn invites_admission_rules() {
        use mesh_dataplane::Admission;
        let (a, other, b, c) = (tmp(), tmp(), tmp(), tmp());
        init(&a, "m");
        init(&other, "m");
        let o = InviteOptions { ttl_secs: 60, max_uses: 1, roles: vec!["x".into()], routes: vec![], seeds: vec!["1.2.3.4:5".into()], cert_ttl_secs: None, require_oidc: None };
        let inv = create_invite(&a, &o).unwrap();
        assert!(inv.starts_with("rminv1."));
        let adm = NodeAdmission::new(a.clone());

        let (body, j) = online(&b, &inv, "b");
        let bundle = adm.admit_online(&body, &j).unwrap();
        assert_eq!(bundle.cert.decode_unverified().unwrap().roles, vec!["x".to_string()]);
        // même nœud (réponse perdue) : accepté sans consommer un nouvel usage
        assert!(adm.admit_online(&body, &j).is_ok());
        // épuisée pour un autre nœud
        let (body_c, j_c) = online(&c, &inv, "c");
        assert!(adm.admit_online(&body_c, &j_c).unwrap_err().contains("épuisée"));
        // invitation d'une AUTRE autorité (même nom de mesh) : refusée
        let foreign = create_invite(&other, &o).unwrap();
        let (body_c, j_c) = online(&c, &foreign, "c");
        assert!(adm.admit_online(&body_c, &j_c).is_err());
        // invitation expirée
        let mut j_exp = j_c.clone();
        let mut ib = j_exp.invite.decode_unverified().unwrap();
        let ident = load_identity(&a).unwrap();
        ib = InviteBody { mesh: read_toml(&a.join(MESH_FILE)).unwrap(), expires_at: 1, ..ib };
        j_exp.invite = mesh_crypto::sign_invite(&ident, &ib).unwrap();
        assert!(adm.admit_online(&body_c, &j_exp).is_err());
        // non-autorité ne peut pas créer d'invitation
        assert!(create_invite(&b, &o).is_err());
    }

    #[test]
    fn oidc_admission_rules() {
        use base64::Engine as _;
        use mesh_dataplane::Admission;
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING as ALG, EcdsaKeyPair, KeyPair};
        let enc = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let rng = SystemRandom::new();
        let pk = EcdsaKeyPair::generate_pkcs8(&ALG, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ALG, pk.as_ref(), &rng).unwrap();
        let issuer = "http://127.0.0.1:9/realms/t";
        mesh_oidc::JwksCache::global()
            .set_keys(issuer, vec![mesh_oidc::Jwk::Ec { kid: Some("k".into()), point: kp.public_key().as_ref().to_vec() }]);
        let token = |user: &str, groups: &[&str], exp_delta: i64, aud: &str| {
            let now = mesh_core::now_secs() as i64;
            let h = enc(br#"{"alg":"ES256","kid":"k"}"#);
            let c = serde_json::json!({"iss":issuer,"aud":aud,"azp":aud,"sub":format!("sub-{user}"),"exp":now+exp_delta,"iat":now,
                "preferred_username":user,"groups":groups});
            let p = enc(c.to_string().as_bytes());
            let sig = kp.sign(&rng, format!("{h}.{p}").as_bytes()).unwrap();
            format!("{h}.{p}.{}", enc(sig.as_ref()))
        };

        let a = tmp();
        init(&a, "m");
        // sans OIDC configuré : invitation normale, pas d'exigence
        let o = InviteOptions { ttl_secs: 60, max_uses: 10, roles: vec![], routes: vec![], seeds: vec!["1.2.3.4:5".into()], cert_ttl_secs: None, require_oidc: None };
        assert!(create_invite(&a, &InviteOptions { require_oidc: Some(true), ..o.clone() }).is_err());
        let plain = create_invite(&a, &o).unwrap();
        assert!(!mesh_core::decode_token::<Invite>(INVITE_PREFIX, &plain).unwrap().decode_unverified().unwrap().requires_oidc);

        set_oidc(&a, &OidcConfig { issuer: issuer.into(), client_id: "rust-mesh".into(), allowed_groups: vec!["mesh-users".into()], allowed_emails: vec![] }).unwrap();
        let inv = create_invite(&a, &o).unwrap();
        let ib = mesh_core::decode_token::<Invite>(INVITE_PREFIX, &inv).unwrap().decode_unverified().unwrap();
        assert!(ib.requires_oidc);
        assert_eq!(ib.oidc_client_id.as_deref(), Some("rust-mesh"));
        let adm = NodeAdmission::new(a.clone());
        let try_join = |name: &str, tok: Option<String>| {
            let d = tmp();
            let (body, mut j) = online(&d, &inv, name);
            j.id_token = tok;
            adm.admit_online(&body, &j)
        };
        assert!(try_join("n0", None).unwrap_err().contains("ID token absent"));
        assert!(try_join("n1", Some(token("bob", &[], 300, "rust-mesh"))).unwrap_err().contains("non autorisé"));
        assert!(try_join("n2", Some(token("alice", &["/mesh-users"], -3600, "rust-mesh"))).unwrap_err().contains("expiré"));
        assert!(try_join("n3", Some(token("alice", &["/mesh-users"], 300, "autre"))).unwrap_err().contains("aud"));
        let t = token("alice", &["/mesh-users"], 300, "rust-mesh");
        let forged = format!("{}x", t);
        assert!(try_join("n4", Some(forged)).is_err());
        let bundle = try_join("n5", Some(t)).unwrap();
        let c = bundle.cert.decode_unverified().unwrap();
        assert_eq!(c.owner.as_deref(), Some("alice"));
        assert_eq!(c.owner_sub.as_deref(), Some("sub-alice"));
        let nodes = list_nodes(&a).unwrap();
        assert!(nodes.iter().any(|n| n.owner.as_deref() == Some("alice")));
        // le renouvellement conserve le propriétaire
        let renewed = renew_cert(&a, &c).unwrap().decode_unverified().unwrap();
        assert_eq!(renewed.owner.as_deref(), Some("alice"));
        // invitation sans OIDC explicite sur un mesh configuré
        let open = create_invite(&a, &InviteOptions { require_oidc: Some(false), ..o.clone() }).unwrap();
        assert!(!mesh_core::decode_token::<Invite>(INVITE_PREFIX, &open).unwrap().decode_unverified().unwrap().requires_oidc);
        clear_oidc(&a).unwrap();
        assert!(load_oidc(&a).unwrap().is_none());
    }

    fn enroll(a: &Path, b: &Path, name: &str, ttl_secs: Option<u64>) -> MemberCert {
        let req = create_join_request(b, name, 51820).unwrap();
        let (cert, tok) = admit(a, &req, &AdmitOptions { ttl_secs, ..Default::default() }).unwrap();
        join(b, &tok).unwrap();
        cert
    }

    #[test]
    fn revoke_flow_persistence_and_refusals() {
        use mesh_dataplane::{Admission, Persist};
        let (a, b, c) = (tmp(), tmp(), tmp());
        init(&a, "m");
        let cb = enroll(&a, &b, "bob", None);
        let cc = enroll(&a, &c, "carol", None);
        assert!(load(&b).unwrap().revoked.is_none());

        // nom, préfixe, inconnu, soi-même
        assert!(revoke(&a, "nobody", "x").is_err());
        let self_id = load(&a).unwrap().config.node_id.to_string();
        assert!(revoke(&a, &self_id, "x").unwrap_err().to_string().contains("elle-même"));
        let (e, signed) = revoke(&a, "bob", "téléphone perdu").unwrap();
        assert_eq!(e.node_id, cb.node_id);
        assert!(revoke(&a, &cb.node_id.to_string(), "x").unwrap_err().to_string().contains("déjà"));
        let (e2, signed2) = revoke(&a, &cc.node_id.to_string()[..8], &"r".repeat(200)).unwrap();
        assert_eq!(e2.reason.chars().count(), MAX_REVOCATION_REASON);
        let na = load(&a).unwrap();
        let list = na.revocations.as_ref().unwrap().decode_unverified().unwrap();
        assert_eq!((list.version, list.entries.len()), (2, 2));

        // l'autorité refuse admission et renouvellement d'un révoqué
        let req = create_join_request(&b, "bob", 51820).unwrap();
        assert!(admit(&a, &req, &AdmitOptions::default()).unwrap_err().to_string().contains("révoqué"));
        assert!(NodeAdmission::new(a.clone()).renew(&cb).unwrap_err().contains("révoqué"));

        // côté B : persistance monotone, rejet d'une liste d'une autre autorité, détection de l'auto-révocation
        let store = NodeStore::new(b.clone());
        assert!(load(&b).unwrap().revoked.is_none());
        store.save_revocations(&signed2).unwrap(); // v2 : contient B
        let nb = load(&b).unwrap();
        assert_eq!(nb.revoked.as_ref().map(|e| e.node_id), Some(cb.node_id));
        store.save_revocations(&signed).unwrap(); // version inférieure : ignorée sans erreur
        assert_eq!(load(&b).unwrap().revocations.unwrap().decode_unverified().unwrap().version, 2);
        let other = tmp();
        init(&other, "m");
        enroll(&other, &tmp(), "z", None);
        let (_, foreign) = revoke(&other, "z", "x").unwrap();
        assert!(store.save_revocations(&foreign).is_err());
    }

    /// Simule le changement de mesh d'Android : sauvegarde `node.toml` et `cert.toml` dans `backup-N/`, retire
    /// `node.toml`, `cert.toml`, `mesh.toml` ; les clés sont conservées (ou non, si `keep_keys` est faux).
    fn android_backup(dir: &Path, n: u32, keep_keys: bool) {
        let bk = dir.join(format!("backup-{n}"));
        std::fs::create_dir_all(&bk).unwrap();
        for f in ["cert.toml", "mesh.toml", "node.toml"] {
            std::fs::copy(dir.join(f), bk.join(f)).unwrap();
            std::fs::remove_file(dir.join(f)).unwrap();
        }
        if !keep_keys {
            for f in ["identity.key", "wireguard.key"] {
                std::fs::rename(dir.join(f), bk.join(f)).unwrap();
            }
        }
    }

    fn revoked_ids(a: &Path) -> Vec<NodeId> {
        list_nodes(a).unwrap().into_iter().filter(|n| n.revoked).map(|n| n.node_id).collect()
    }

    #[test]
    fn remplacement_avec_preuve_revoque_l_ancienne_identite() {
        let (a, b) = (tmp(), tmp());
        init(&a, "m");
        let old = enroll(&a, &b, "tablette", None);
        // Android : même clé d'identité, nouveau node_id après sauvegarde.
        android_backup(&b, 1, true);
        let req = create_join_request(&b, "tablette", 51820).unwrap();
        let (new, tok) = admit(&a, &req, &AdmitOptions::default()).unwrap();
        assert_ne!(new.node_id, old.node_id);
        assert_eq!(revoked_ids(&a), vec![old.node_id], "l'ancienne identité est révoquée");
        assert_eq!(new.mesh_ip, old.mesh_ip, "l'adresse est réutilisée");
        let (mesh, _) = authority_identity(&a).unwrap();
        let (crl, _) = load_revocations(&a, &mesh);
        assert_eq!(crl.version, 1, "une seule montée de CRL");
        join(&b, &tok).unwrap();
        assert_eq!(load(&b).unwrap().config.node_id, new.node_id);
        // Seconde adhésion identique : l'ancien est déjà révoqué, rien ne casse ni ne remonte la CRL.
        let req = create_join_request(&b, "tablette", 51820).unwrap();
        admit(&a, &req, &AdmitOptions::default()).unwrap();
        assert_eq!(load_revocations(&a, &mesh).0.version, 1);
    }

    #[test]
    fn remplacement_avec_ancienne_cle_differente() {
        let (a, b) = (tmp(), tmp());
        init(&a, "m");
        let old = enroll(&a, &b, "tel", None);
        android_backup(&b, 1, false); // les anciennes clés partent avec la sauvegarde
        let req = create_join_request(&b, "tel", 51820).unwrap(); // nouvelles clés
        let (new, _) = admit(&a, &req, &AdmitOptions::default()).unwrap();
        assert_ne!(new.identity_key, old.identity_key);
        assert_eq!(revoked_ids(&a), vec![old.node_id]);
    }

    #[test]
    fn sans_preuve_ou_preuve_invalide_rien_n_est_revoque() {
        let (a, b, c) = (tmp(), tmp(), tmp());
        init(&a, "m");
        let victim = enroll(&a, &b, "victime", None);
        // Sans preuve : un autre appareil s'enrôle, la victime reste.
        let cc = enroll(&a, &c, "intrus", None);
        assert!(revoked_ids(&a).is_empty());
        // Preuve forgée : l'intrus signe avec SA clé un remplacement de la victime.
        let (identity, wg) = ensure_keys(&c).unwrap();
        let cfg: NodeConfig = read_toml(&c.join(NODE_FILE)).unwrap();
        let mut body = new_join_body(&c, &identity, &wg, &cfg).unwrap();
        body.replaces.push(mesh_crypto::sign_replace_proof(&identity, &victim.node_id, &body).unwrap());
        let req = mesh_crypto::sign_join_request(&identity, &body).unwrap();
        let token = mesh_core::encode_token(JOIN_REQUEST_PREFIX, &req).unwrap();
        admit(&a, &token, &AdmitOptions::default()).unwrap();
        assert!(revoked_ids(&a).is_empty(), "la clé de l'intrus ne prouve rien sur la victime");
        // Preuve valide mais rejouée sur une autre demande (autre created_at) : refusée aussi.
        let (vid, _) = ensure_keys(&b).unwrap();
        let mut other = body.clone();
        other.replaces.clear();
        other.created_at += 1;
        let p = mesh_crypto::sign_replace_proof(&vid, &victim.node_id, &body).unwrap();
        other.replaces.push(p);
        let req = mesh_crypto::sign_join_request(&identity, &other).unwrap();
        let token = mesh_core::encode_token(JOIN_REQUEST_PREFIX, &req).unwrap();
        admit(&a, &token, &AdmitOptions::default()).unwrap();
        assert!(revoked_ids(&a).is_empty(), "une preuve est liée à sa demande");
        // L'autorité ne peut pas être révoquée par ce biais.
        let auth_id = load(&a).unwrap().config.node_id;
        let mut b2 = body.clone();
        b2.replaces.clear();
        let (aid, _) = ensure_keys(&a).unwrap();
        b2.replaces.push(mesh_crypto::sign_replace_proof(&aid, &auth_id, &b2).unwrap());
        let req = mesh_crypto::sign_join_request(&identity, &b2).unwrap();
        let token = mesh_core::encode_token(JOIN_REQUEST_PREFIX, &req).unwrap();
        admit(&a, &token, &AdmitOptions::default()).unwrap();
        assert!(revoked_ids(&a).is_empty());
        let _ = cc;
    }

    #[test]
    fn renewal_policy() {
        use mesh_dataplane::Admission;
        let (a, b) = (tmp(), tmp());
        init(&a, "m");
        let c1 = enroll(&a, &b, "bob", Some(60));
        assert_eq!(c1.expires_at, Some(c1.issued_at + 60));
        let adm = NodeAdmission::new(a.clone());
        let tok = adm.renew(&c1).unwrap();
        let c2 = tok.decode_unverified().unwrap();
        assert!(c2.serial > c1.serial);
        assert_eq!((c2.node_id, c2.mesh_ip, c2.identity_key, c2.wg_key), (c1.node_id, c1.mesh_ip, c1.identity_key, c1.wg_key));
        assert_eq!(c2.expires_at.unwrap() - c2.issued_at, 60, "même politique de durée");
        // l'ancien certificat peut encore renouveler mais NE ressuscite pas de privilèges : champs pris dans l'IPAM
        assert!(adm.renew(&c1).is_ok());
        // inconnu : refusé
        let fake = MemberCert { node_id: NodeId::random().unwrap(), ..c1.clone() };
        assert!(adm.renew(&fake).unwrap_err().contains("inconnu"));
        // clés différentes : refusé
        let wrong = MemberCert { wg_key: Key32([1; 32]), ..c1.clone() };
        assert!(adm.renew(&wrong).is_err());
        // nœud non autorité
        assert!(renew_cert(&b, &c1).is_err());
        // TTL par défaut de l'autorité (node.toml) et via invitation
        let mut cfg: NodeConfig = read_toml(&a.join(NODE_FILE)).unwrap();
        cfg.cert_ttl_secs = Some(3600);
        write_toml(&a.join(NODE_FILE), &cfg).unwrap();
        let e = tmp();
        let c3 = enroll(&a, &e, "eve", None);
        assert_eq!(c3.expires_at, Some(c3.issued_at + 3600));
        // liste des nœuds
        let nodes = list_nodes(&a).unwrap();
        assert_eq!(nodes.len(), 3);
        assert!(nodes.iter().any(|n| n.name == "bob" && n.serial >= c2.serial));
        assert!(nodes.iter().all(|n| !n.revoked));
    }

    #[test]
    fn url_de_relais_depuis_le_lien() {
        assert_eq!(relay_url_from_base("https://mesh.mortier.live/").as_deref(), Some("wss://mesh.mortier.live/relay"));
        assert_eq!(
            relay_url_from_base("https://vpn.mortier.live/d/0123456789abcdef").as_deref(),
            Some("wss://vpn.mortier.live/d/0123456789abcdef/relay")
        );
        assert_eq!(
            resolve_relay_url("https://vpn.mortier.live/d/0123456789abcdef").as_deref(),
            Some("wss://vpn.mortier.live/d/0123456789abcdef/relay")
        );
        assert_eq!(
            resolve_relay_url("wss://vpn.mortier.live/d/0123456789abcdef/relay").as_deref(),
            Some("wss://vpn.mortier.live/d/0123456789abcdef/relay")
        );
        assert_eq!(relay_url_from_base("http://1.2.3.4:8081").as_deref(), Some("ws://1.2.3.4:8081/relay"));
        assert_eq!(relay_url_from_base("ftp://x"), None);
    }

    #[test]
    fn sorties_par_nom_et_mode_persistes() {
        use mesh_dataplane::ExitMode;
        let (a, b) = (tmp(), tmp());
        init(&a, "m1");
        let req = create_join_request(&b, "tel", 51820).unwrap();
        let (_cert, tok) = admit(&a, &req, &AdmitOptions::default()).unwrap();
        join(&b, &tok).unwrap();
        // une seule sortie par nom : mode fixe
        let sel = set_exit_choice(&b, vec!["rust-mesh-0".into()], false, None).unwrap();
        assert_eq!((sel.names.clone(), sel.mode, sel.node), (vec!["rust-mesh-0".to_string()], ExitMode::Fixed, None));
        let sel = load(&b).unwrap().exit_selection();
        assert_eq!(sel.names, vec!["rust-mesh-0".to_string()]);
        // plusieurs, ou toutes : passage en auto
        let sel = set_exit_choice(&b, vec!["a".into(), "b".into()], false, None).unwrap();
        assert_eq!(sel.mode, ExitMode::Auto);
        let sel = set_exit_choice(&b, vec![], true, Some(ExitMode::Balance)).unwrap();
        assert_eq!((sel.all, sel.mode), (true, ExitMode::Balance));
        assert_eq!(load(&b).unwrap().exit_selection().mode, ExitMode::Balance);
        let sel = set_exit_mode(&b, ExitMode::Fixed).unwrap();
        assert_eq!(sel.mode, ExitMode::Fixed);
        // choix par identifiant (ancien) : efface les noms ; les options ne touchent pas au choix
        let id = NodeId([7; 16]);
        let sel = set_exit_selection(&b, Some(id), None, None).unwrap();
        assert_eq!((sel.node, sel.names.is_empty(), sel.all), (Some(id), true, false));
        set_exit_choice(&b, vec!["x".into()], false, None).unwrap();
        let sel = set_exit_options(&b, Some(true), None).unwrap();
        assert_eq!((sel.names, sel.kill_switch, sel.node), (vec!["x".to_string()], true, None));
        // retrait
        let sel = set_exit_choice(&b, vec![], false, None).unwrap();
        assert!(!sel.wanted());
    }

    #[test]
    fn selection_de_sortie_persistee_et_roles() {
        let (a, b) = (tmp(), tmp());
        init(&a, "m1");
        let req = create_join_request(&b, "tel", 51820).unwrap();
        let (cert, tok) = admit(&a, &req, &AdmitOptions::default()).unwrap();
        join(&b, &tok).unwrap();
        // défauts : aucune sortie, kill switch coupé, réseau local conservé, pas d'offre
        let n = load(&b).unwrap();
        let sel = n.exit_selection();
        assert_eq!((sel.node, sel.kill_switch, sel.allow_lan), (None, false, true));
        assert!(n.engine_config(None).exit.node.is_none());

        // sélection persistée, relue au chargement suivant et transmise au moteur
        let exit_id = NodeId([7; 16]);
        set_exit_selection(&b, Some(exit_id), Some(true), Some(false)).unwrap();
        let sel = load(&b).unwrap().engine_config(None).exit;
        assert_eq!((sel.node, sel.kill_switch, sel.allow_lan), (Some(exit_id), true, false));
        // les options seules ne changent pas la sortie
        set_exit_options(&b, Some(false), None).unwrap();
        let sel = load(&b).unwrap().exit_selection();
        assert_eq!((sel.node, sel.kill_switch, sel.allow_lan), (Some(exit_id), false, false));
        // retrait
        set_exit_selection(&b, None, None, None).unwrap();
        assert_eq!(load(&b).unwrap().exit_selection().node, None);
        // un node.toml 0.3.2 (sans ces champs) se relit avec les défauts
        let text = std::fs::read_to_string(b.join(NODE_FILE)).unwrap();
        let legacy: String = text.lines().filter(|l| !l.starts_with("exit_")).map(|l| format!("{l}\n")).collect();
        std::fs::write(b.join(NODE_FILE), legacy).unwrap();
        let sel = load(&b).unwrap().exit_selection();
        assert_eq!((sel.node, sel.kill_switch, sel.allow_lan), (None, false, true));

        // offre : opt-in local persisté
        assert!(load(&b).unwrap().exit_offer().is_none());
        set_exit_offer(&b, true, Some(Some("9.9.9.9".parse().unwrap()))).unwrap();
        let o = load(&b).unwrap().exit_offer().unwrap();
        assert!(o.v4 && o.v6);
        assert_eq!(o.dns, Some("9.9.9.9".parse().unwrap()));
        set_exit_offer(&b, false, None).unwrap();
        assert!(load(&b).unwrap().exit_offer().is_none());

        // capacités (Contrats v28) : défaut sans partage, opt-in persisté, annoncé au moteur, node.toml ancien relu
        let n = load(&b).unwrap();
        assert!(n.capabilities().is_empty() && n.engine_config(None).capabilities.is_empty());
        assert_eq!(n.share_dir(), b.join("partage"));
        assert!(set_files_share(&b, true, Some("relatif/dossier".into()), None, None).is_err(), "chemin relatif refusé");
        let partage = b.join("mon-partage").to_string_lossy().to_string();
        set_files_share(&b, true, Some(partage.clone()), Some(vec!["portable".into()]), Some(true)).unwrap();
        let n = load(&b).unwrap();
        assert_eq!(n.engine_config(None).capabilities, vec!["files".to_string()]);
        assert_eq!((n.share_dir(), n.config.capabilities.files_allow.clone()), (PathBuf::from(&partage), vec!["portable".to_string()]));
        assert!(n.config.capabilities.files_write);
        let text = std::fs::read_to_string(b.join(NODE_FILE)).unwrap();
        assert!(text.contains("[capabilities]"), "{text}");
        set_files_share(&b, false, None, None, None).unwrap();
        assert!(load(&b).unwrap().capabilities().is_empty());
        let text = std::fs::read_to_string(b.join(NODE_FILE)).unwrap();
        let legacy: String = text.lines().take_while(|l| !l.starts_with("[capabilities]")).map(|l| format!("{l}\n")).collect();
        std::fs::write(b.join(NODE_FILE), legacy).unwrap();
        assert!(load(&b).unwrap().capabilities().is_empty(), "node.toml 0.8.0 sans [capabilities]");

        // capacité SSH (Contrats v29) : défaut sans SSH, opt-in persisté, clé d'hôte PUBLIQUE seulement
        assert!(load(&b).unwrap().ssh_config().is_none() && load(&b).unwrap().engine_config(None).ssh.is_none());
        assert!(set_ssh_share(&b, true, Some(0), None).is_err(), "port 0 refusé");
        let pubkey = b.join("hote.pub");
        let ligne = {
            use base64::Engine as _;
            let mut blob = vec![0, 0, 0, 11];
            blob.extend_from_slice(b"ssh-ed25519");
            blob.extend_from_slice(&[0, 0, 0, 32]);
            blob.extend([4u8; 32]);
            format!("ssh-ed25519 {}", base64::engine::general_purpose::STANDARD.encode(blob))
        };
        std::fs::write(&pubkey, format!("{ligne} root@h\n")).unwrap();
        update_node_config(&b, |c| c.capabilities.ssh_host_key = Some(pubkey.to_string_lossy().to_string())).unwrap();
        set_ssh_share(&b, true, Some(2222), Some(vec!["portable".into()])).unwrap();
        let s = load(&b).unwrap().engine_config(None).ssh.expect("ssh annoncé");
        assert_eq!((s.port, s.host_key.as_deref(), s.allow.clone()), (2222, Some(ligne.as_str()), vec!["portable".to_string()]));
        set_ssh_share(&b, true, Some(22), None).unwrap();
        assert_eq!(load(&b).unwrap().ssh_config().unwrap().port, 22, "port 22 : valeur par défaut, non écrite");
        assert!(!std::fs::read_to_string(b.join(NODE_FILE)).unwrap().contains("ssh_port"));
        // clé privée ou fichier sans `.pub` : jamais lu ; fichier absent : annoncé sans clé
        let privee = b.join("ssh_host_ed25519_key");
        std::fs::write(&privee, "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n").unwrap();
        assert!(read_ssh_host_key(&privee).is_err(), "sans extension .pub : refusé sans lecture");
        let faux = b.join("faux.pub");
        std::fs::write(&faux, std::fs::read_to_string(&privee).unwrap()).unwrap();
        assert!(format!("{:#}", read_ssh_host_key(&faux).unwrap_err()).contains("PRIVÉE"));
        update_node_config(&b, |c| c.capabilities.ssh_host_key = Some(b.join("absente.pub").to_string_lossy().to_string())).unwrap();
        assert_eq!(load(&b).unwrap().ssh_config().unwrap().host_key, None);
        set_ssh_share(&b, false, None, None).unwrap();
        assert!(load(&b).unwrap().ssh_config().is_none());
        update_node_config(&b, |c| c.capabilities = CapabilitiesConfig::default()).unwrap();

        // capacité écran (Contrats v30) : défaut sans écran, vnc/5900 par défaut, rdp/3389, port et liste persistés
        assert!(load(&b).unwrap().screen_config().is_none() && load(&b).unwrap().engine_config(None).screen.is_none());
        assert!(set_screen_share(&b, true, None, Some(0), None).is_err(), "port 0 refusé");
        assert!(set_screen_share(&b, true, Some("x11"), None, None).is_err(), "protocole inconnu refusé");
        set_screen_share(&b, true, None, None, None).unwrap();
        let sc = load(&b).unwrap().engine_config(None).screen.expect("écran annoncé");
        assert_eq!((sc.proto.as_str(), sc.port, sc.allow.is_empty()), ("vnc", 5900, true));
        assert!(!std::fs::read_to_string(b.join(NODE_FILE)).unwrap().contains("screen_p"), "défauts non écrits");
        set_screen_share(&b, true, Some("RDP"), None, Some(vec!["portable".into()])).unwrap();
        let sc = load(&b).unwrap().screen_config().unwrap();
        assert_eq!((sc.proto.as_str(), sc.port, sc.allow.clone()), ("rdp", 3389, vec!["portable".to_string()]));
        set_screen_share(&b, true, None, Some(3390), None).unwrap();
        assert_eq!(load(&b).unwrap().screen_config().unwrap().port, 3390, "le protocole rdp est conservé");
        set_screen_share(&b, true, Some("vnc"), None, None).unwrap();
        assert_eq!(load(&b).unwrap().screen_config().unwrap().port, 5900, "changer de protocole sans port : port par défaut");
        set_screen_share(&b, true, None, Some(5901), None).unwrap();
        assert_eq!(load(&b).unwrap().screen_config().unwrap().port, 5901);
        // ssh et écran coexistent
        set_ssh_share(&b, true, None, None).unwrap();
        assert!(load(&b).unwrap().ssh_config().is_some() && load(&b).unwrap().screen_config().is_some());
        set_screen_share(&b, false, None, None, None).unwrap();
        assert!(load(&b).unwrap().screen_config().is_none() && load(&b).unwrap().ssh_config().is_some());
        update_node_config(&b, |c| c.capabilities = CapabilitiesConfig::default()).unwrap();

        // rôle `exit` : accordé par l'autorité, repris au renouvellement (nouvelle série)
        assert!(!cert.roles.iter().any(|r| r == "exit"));
        assert!(set_role(&a, "tel", "superadmin", true).is_err(), "rôle non géré");
        let rec = set_role(&a, "tel", "exit", true).unwrap();
        assert!(rec.roles.contains(&"exit".to_string()));
        let renewed = renew_cert(&a, &cert).unwrap();
        let body = renewed.decode_unverified().unwrap();
        assert!(body.can_exit() && body.serial > cert.serial);
        set_role(&a, "tel", "dns", true).unwrap();
        let after_dns = renew_cert(&a, &cert).unwrap().decode_unverified().unwrap();
        assert!(after_dns.can_dns() && after_dns.can_exit(), "rôle `dns` accordé comme `exit`");
        set_role(&a, "tel", "dns", false).unwrap();
        set_role(&a, "tel", "exit", false).unwrap();
        assert!(!renew_cert(&a, &cert).unwrap().decode_unverified().unwrap().can_exit());
        assert!(set_role(&a, "inconnu", "exit", true).is_err());
        // étiquettes (tag:<nom>) : accordées, normalisées, reprises au renouvellement et dans le contexte
        let rec = set_tag(&a, "tel", "Serveur_1", false).unwrap();
        assert!(rec.roles.contains(&"tag:serveur_1".to_string()));
        let after_tag = renew_cert(&a, &cert).unwrap().decode_unverified().unwrap();
        assert!(after_tag.has_tag("serveur_1") && after_tag.has_tag("TAG:SERVEUR_1"));
        assert!(load_context(&a).unwrap().0.member(&cert.node_id).unwrap().roles.contains(&"tag:serveur_1".to_string()));
        set_tag(&a, "tel", "tag:serveur_1", true).unwrap();
        assert!(!renew_cert(&a, &cert).unwrap().decode_unverified().unwrap().has_tag("serveur_1"));
        assert!(set_tag(&a, "tel", "mauvais tag!", false).is_err());
        // l'autorité elle-même : certificat local ré-émis
        let before = load(&a).unwrap().cert_body.serial;
        set_role(&a, &load(&a).unwrap().config.node_id.to_string(), "exit", true).unwrap();
        let after = load(&a).unwrap().cert_body;
        assert!(after.can_exit() && after.serial > before && after.roles.contains(&"authority".to_string()));
    }

    #[test]
    fn dns_du_mesh_ip_reservee_et_options() {
        let (a, b) = (tmp(), tmp());
        init(&a, "Mon Mesh");
        let req = create_join_request(&b, "tel", 51820).unwrap();
        // l'adresse du résolveur n'est jamais attribuée, même demandée explicitement
        let err = admit(&a, &req, &AdmitOptions { ip: Some("10.73.255.254".parse().unwrap()), ..Default::default() }).unwrap_err();
        assert!(err.to_string().contains("résolveur DNS"), "{err}");
        let (cert, tok) = admit(&a, &req, &AdmitOptions::default()).unwrap();
        assert_ne!(cert.mesh_ip, "10.73.255.254".parse::<Ipv4Addr>().unwrap());
        join(&b, &tok).unwrap();
        // défauts : actif, suffixe <mesh>.mesh, adresse magique
        let c = load(&b).unwrap().dns_config();
        assert!(c.enabled);
        assert_eq!(c.ip, Some("10.73.255.254".parse().unwrap()));
        assert_eq!(c.suffix, "mon-mesh.mesh");
        // niveau appareil
        set_dns(&b, false, None).unwrap();
        assert!(!load(&b).unwrap().dns_config().enabled);
        set_dns(&b, true, Some(Some("Corp.LAN".into()))).unwrap();
        let c = load(&b).unwrap().dns_config();
        assert!(c.enabled && c.suffix == "corp.lan");
        assert!(set_dns(&b, true, Some(Some(" . ".into()))).is_err());
        set_dns(&b, true, Some(None)).unwrap();
        assert_eq!(load(&b).unwrap().dns_config().suffix, "mon-mesh.mesh");
        // un node.toml ancien (sans ces champs) : DNS actif
        let text = std::fs::read_to_string(b.join(NODE_FILE)).unwrap();
        let legacy: String = text.lines().filter(|l| !l.starts_with("dns")).map(|l| format!("{l}\n")).collect();
        std::fs::write(b.join(NODE_FILE), legacy).unwrap();
        assert!(load(&b).unwrap().dns_config().enabled);
    }

    /// Contrats v25 : `node.toml` (`dns_share`, `dns_use_shared`), variable `MESH_DNS_SHARE` et commandes d'édition.
    #[test]
    fn dns_partages_node_toml_et_variable() {
        let (a, b) = (tmp(), tmp());
        init(&a, "Mon Mesh");
        let req = create_join_request(&b, "tel", 51820).unwrap();
        let (_, tok) = admit(&a, &req, &AdmitOptions::default()).unwrap();
        join(&b, &tok).unwrap();
        // défauts : rien d'annoncé, utilisation des DNS partagés activée
        let c = load(&b).unwrap().dns_config();
        assert!(c.share.is_empty() && c.use_shared);
        // ajout (domaine normalisé), remplacement, retrait
        add_dns_share(&b, "Priv.Example.Internal.", &["192.168.100.200".into()]).unwrap();
        add_dns_share(&b, "lab.home", &["10.0.0.1".into(), "10.0.0.2".into()]).unwrap();
        let c = load(&b).unwrap().dns_config();
        assert_eq!(c.share.len(), 2);
        assert_eq!(c.share[0].domain, "priv.example.internal");
        add_dns_share(&b, "priv.example.internal", &["192.168.100.201".into()]).unwrap();
        let share = load(&b).unwrap().dns_config().share;
        assert_eq!(share.len(), 2);
        assert_eq!(share.iter().find(|r| r.domain == "priv.example.internal").unwrap().servers, ["192.168.100.201".parse::<std::net::IpAddr>().unwrap()]);
        assert!(add_dns_share(&b, "pas valide", &["1.1.1.1".into()]).is_err());
        assert!(add_dns_share(&b, "a.b", &["pas-une-ip".into()]).is_err());
        assert!(add_dns_share(&b, "a.b", &[]).is_err());
        assert!(remove_dns_share(&b, "LAB.home").unwrap());
        assert!(!remove_dns_share(&b, "lab.home").unwrap());
        assert_eq!(load(&b).unwrap().dns_config().share.len(), 1);
        // le node.toml relu après écriture reste valide (tableau de tables en dernier)
        let text = std::fs::read_to_string(b.join(NODE_FILE)).unwrap();
        assert!(text.contains("[[dns_share]]") && text.contains("priv.example.internal"), "{text}");
        // utilisation des DNS partagés
        set_dns_use_shared(&b, false).unwrap();
        assert!(!load(&b).unwrap().dns_config().use_shared);
        // un node.toml ancien (sans ces champs) : utilisation activée, rien d'annoncé
        let legacy: String = text.lines().take_while(|l| !l.starts_with("[[")).filter(|l| !l.starts_with("dns_")).map(|l| format!("{l}\n")).collect();
        std::fs::write(b.join(NODE_FILE), legacy).unwrap();
        let c = load(&b).unwrap().dns_config();
        assert!(c.use_shared && c.share.is_empty());
    }

    #[test]
    fn mesh_dns_share_l_emporte_sur_node_toml() {
        let cfg = vec![DnsShareEntry { domain: "toml.lan".into(), servers: vec!["10.0.0.9".into()] }, DnsShareEntry { domain: "mauvais domaine".into(), servers: vec!["10.0.0.9".into()] }];
        let from_toml = share_from(None, &cfg);
        assert_eq!(from_toml.len(), 1, "l'entrée invalide est ignorée");
        assert_eq!(from_toml[0].domain, "toml.lan");
        assert_eq!(share_from(Some("  "), &cfg), from_toml, "variable vide : node.toml");
        let env = share_from(Some("priv.example.internal=192.168.100.200;lab.home=10.0.0.1,10.0.0.2"), &cfg);
        assert_eq!(env.len(), 2);
        assert_eq!(env[0].domain, "priv.example.internal");
        assert!(share_from(Some("n'importe quoi"), &cfg).is_empty(), "variable invalide : ignorée, pas de repli silencieux");
    }

    #[test]
    fn option_ipv6_et_adresse_du_noeud() {
        let (a, b) = (tmp(), tmp());
        init(&a, "Mon Mesh");
        let req = create_join_request(&b, "tel", 51820).unwrap();
        let (_, tok) = admit(&a, &req, &AdmitOptions::default()).unwrap();
        join(&b, &tok).unwrap();
        // défaut : actif ; l'adresse se déduit du mesh_id et de l'IPv4 du certificat
        let n = load(&b).unwrap();
        assert!(n.config.ipv6 && n.engine_config(None).ipv6);
        assert_eq!(n.mesh_ip6(), Some(mesh_core::ipv6::mesh_ip6(&n.mesh.mesh_id, n.cert_body.mesh_ip)));
        // `ipv6 = false` : IPv4 seul
        update_node_config(&b, |c| c.ipv6 = false).unwrap();
        let n = load(&b).unwrap();
        assert!(!n.engine_config(None).ipv6);
        assert_eq!(n.mesh_ip6(), None);
        // un node.toml ancien (sans le champ) : IPv6 actif
        let text = std::fs::read_to_string(b.join(NODE_FILE)).unwrap();
        let legacy: String = text.lines().filter(|l| !l.starts_with("ipv6")).map(|l| format!("{l}\n")).collect();
        std::fs::write(b.join(NODE_FILE), legacy).unwrap();
        assert!(load(&b).unwrap().config.ipv6);

        // Contrats v36 : set_ipv6, set_exit_offer_v6, et exit_offer().unwrap().v6 suit ipv6 && exit_v6
        set_exit_offer(&b, true, None).unwrap();
        assert!(load(&b).unwrap().exit_offer().unwrap().v6);
        set_exit_offer_v6(&b, false).unwrap();
        assert!(!load(&b).unwrap().exit_offer().unwrap().v6);
        set_exit_offer_v6(&b, true).unwrap();
        assert!(load(&b).unwrap().exit_offer().unwrap().v6);
        set_ipv6(&b, false).unwrap();
        assert!(!load(&b).unwrap().config.ipv6);
        assert!(!load(&b).unwrap().exit_offer().unwrap().v6, "IPv6 coupé : la sortie n'annonce pas v6");
        set_ipv6(&b, true).unwrap();
        assert!(load(&b).unwrap().exit_offer().unwrap().v6);
    }
}
