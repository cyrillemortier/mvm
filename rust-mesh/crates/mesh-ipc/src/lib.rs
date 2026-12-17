//! IPC entre le démon et ses clients (CLI, tray, …).
//!
//! Protocole : une connexion = une requête JSON sur une ligne, une réponse JSON sur une ligne.
//! Unix : socket `/run/rust-mesh/meshd.sock` (macOS : `/var/run/rust-mesh/meshd.sock`) ; Windows : named pipe `\\.\pipe\rust-mesh`.
//! Surchargeable par `MESH_SOCKET`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    Status,
    Up,
    Down,
    /// `replace` (Contrats v31) : l'ancien comportement (remplace le mesh unique) ; sinon le mesh s'ajoute aux meshes rejoints.
    Join { invite: String, name: Option<String>, #[serde(default)] replace: bool },
    Leave,
    /// Liste des meshes rejoints par cet appareil (Contrats v31) ; réponse : `meshes`.
    Meshes,
    /// Vise un mesh précis (nom, uuid ou préfixe d'uuid, Contrats v31) : la requête interne s'applique à ce mesh seulement.
    OnMesh { mesh: String, req: Box<Request> },
    InviteCreate {
        ttl_secs: u64,
        max_uses: u32,
        routes: Vec<Ipv4Net>,
        roles: Vec<String>,
        /// Durée de vie (secondes) des certificats émis via l'invitation ; absent : politique de l'autorité.
        #[serde(default)]
        cert_ttl_secs: Option<u64>,
        /// Exiger OIDC : absent = oui si le mesh a une configuration OIDC (Contrats v4).
        #[serde(default)]
        require_oidc: Option<bool>,
    },
    /// Autorité : définit la configuration OIDC du mesh.
    OidcSet {
        issuer: String,
        client_id: String,
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default)]
        emails: Vec<String>,
    },
    /// Autorité : affiche la configuration OIDC (réponse : `oidc`, absente si non configuré).
    OidcShow,
    /// Autorité : supprime la configuration OIDC.
    OidcClear,
    /// Autorité : révoque un nœud (node_id complet/préfixe ou nom).
    Revoke { target: String, #[serde(default)] reason: Option<String> },
    /// Autorité : liste des certificats émis.
    Nodes,
    /// Choisit la sortie Internet de ce client (nom, node_id complet ou préfixe d'un nœud de `exit_nodes`). À chaud.
    /// Contrats v26 : plusieurs noms séparés par des virgules, `auto` (toutes, élection de la plus rapide) ou `all`
    /// (toutes, mode inchangé) ; le choix est retenu par NOM.
    ExitUse { target: String },
    /// Mode de choix entre plusieurs sorties (Contrats v26) : `fixe`, `auto` ou `repartition`.
    ExitMode { mode: String },
    /// Retire la sortie : le trafic repasse en direct.
    ExitOff,
    /// Options de la sortie (kill switch, réseau local) ; `None` : inchangé.
    ExitOptions {
        #[serde(default)]
        kill_switch: Option<bool>,
        #[serde(default)]
        allow_lan: Option<bool>,
    },
    /// Offre (ou retire l'offre) d'une sortie Internet sur ce nœud (rôle `exit` requis). `dns` : résolveur annoncé,
    /// chaîne vide pour l'effacer, absent pour ne pas y toucher. `v6` : offre aussi l'IPv6 (NAT66, Contrats v36).
    ExitOffer {
        on: bool,
        #[serde(default)]
        dns: Option<String>,
        #[serde(default)]
        v6: Option<bool>,
    },
    /// Active ou coupe l'IPv6 dans le mesh sur cet appareil (Contrats v21/v36). Persistant ; redémarre le moteur s'il tourne.
    Ipv6 { on: bool },
    /// Active ou coupe le DNS du mesh sur cet appareil (Contrats v20). `suffix` : suffixe imposé, chaîne vide pour l'effacer,
    /// absent pour ne pas y toucher. Le démon redémarre le moteur s'il tourne.
    Dns {
        on: bool,
        #[serde(default)]
        suffix: Option<String>,
    },
    /// DNS partagés (Contrats v25) : `op` = `add` (domaine + serveurs), `rm` (domaine), `use-on` / `use-off` (utiliser les DNS
    /// partagés des autres nœuds). Persistant ; le démon redémarre le moteur s'il tourne. La liste vient du statut.
    DnsShare {
        op: String,
        #[serde(default)]
        domain: Option<String>,
        #[serde(default)]
        servers: Vec<String>,
    },
    /// Partage de fichiers de ce nœud (Contrats v28) : `on`/`off` (capacité `files`), dossier partagé (chemin absolu choisi par
    /// la CLI : le démon tourne souvent sous un autre compte), liste d'accès élargi (`allow`, remplace l'existante), suppression
    /// distante (`write`). Persistant ; le démon redémarre le moteur s'il tourne. L'état vient du statut (`capabilities`).
    Share {
        on: bool,
        #[serde(default)]
        dir: Option<String>,
        #[serde(default)]
        allow: Option<Vec<String>>,
        #[serde(default)]
        write: Option<bool>,
    },
    /// Accès SSH par le mesh (Contrats v29) : `on`/`off` (capacité `ssh`, serveur SSH du système), port du serveur, liste d'accès
    /// élargi (`allow`, remplace l'existante). Persistant ; le démon redémarre le moteur s'il tourne. L'état vient du statut.
    ShareSsh {
        on: bool,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        allow: Option<Vec<String>>,
    },
    /// Écran à distance par le mesh (Contrats v30) : `on`/`off` (capacité `screen`, serveur VNC ou RDP du système), protocole (`vnc`/`rdp`),
    /// port du serveur, liste d'accès élargi (`allow`, remplace l'existante). Persistant ; le démon redémarre le moteur s'il tourne.
    ShareScreen {
        on: bool,
        #[serde(default)]
        proto: Option<String>,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        allow: Option<Vec<String>>,
    },
    /// Autorité : accorde (ou retire) un rôle (`exit`, `dns`, `invite`, `authority` ou `tag:<nom>`) à un nœud ; effectif à son prochain renouvellement.
    Grant {
        target: String,
        role: String,
        #[serde(default)]
        remove: bool,
    },
    /// Demande un renouvellement immédiat du certificat de ce nœud (prise en compte d'un rôle accordé).
    Renew,
    /// Liste les demandes de consentement en attente et sessions actives de prise de contrôle (`v0.13.0`).
    ConsentList,
    /// Accepte une demande de prise de contrôle en attente (`Endpoint`, `v0.13.0`).
    ConsentAccept {
        id: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    /// Refuse une demande de prise de contrôle en attente (`Endpoint`, `v0.13.0`).
    ConsentDeny { id: String },
    /// Révoque une session de prise de contrôle active (ou toutes si `id` est `None`, `v0.13.0`).
    ConsentRevoke {
        #[serde(default)]
        id: Option<String>,
    },
    /// Initie une demande signée de prise de contrôle (`Admin → Endpoint`, `v0.13.0`).
    ConsentRequest {
        target: String,
        kind: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    /// Statut de la Ceinture Egress et des passerelles multi-sites (`v0.15.0`).
    EgressStatus,
    /// Affiche la politique Egress & Multi-Sites répliquée (`v0.15.0`).
    EgressPolicyShow,
    /// Met à jour la politique Egress & Multi-Sites (`Admin` / autorité uniquement, `v0.15.0`).
    EgressPolicySet { policy: mesh_core::EgressPolicy },
    /// Liste les derniers événements d'audit / alertes Egress (`v0.15.0`).
    EgressEvents {
        #[serde(default)]
        limit: Option<usize>,
    },
    /// Liste les modules sidecars activés, leur état et leur source de téléchargement P2P vs Tower (`v0.16.0`).
    ModulesList,
    /// Vérifie l'intégrité (signature / SHA-256) des modules sidecars installés localement (`v0.16.0`).
    ModulesVerify,
    /// Affiche la politique Ingress anti-ransomware & quarantaine (`v0.14.0`).
    IngressPolicyShow,
    /// Met à jour la politique Ingress anti-ransomware (`Admin` / autorité uniquement, `v0.14.0`).
    IngressPolicySet { policy: mesh_core::IngressPolicy },
    /// Place immédiatement un nœud en quarantaine anti-ransomware (`Admin` / autorité, `v0.14.0`).
    Quarantine {
        target: String,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        allow_admin_forensic: Option<bool>,
    },
    /// Lève la quarantaine d'un nœud (`Admin` / autorité, `v0.14.0`).
    Unquarantine { target: String },
    /// Affiche la politique de déploiement des sidecars par Groupe / Bâtiment / Sous-réseau / Machine.
    ModulesFleetPolicyShow,
    /// Met à jour la politique complète de déploiement des sidecars sur la flotte (`Admin` / `GroupAdmin`).
    ModulesFleetPolicySet { policy: mesh_core::ModulesFleetPolicy },
    /// Active ou désactive un module sidecar sur une portée donnée (Groupe, Bâtiment, Sous-réseau, Machine).
    ModuleToggle {
        module_id: String,
        scope: mesh_core::ModuleDeploymentScope,
        enabled: bool,
        #[serde(default)]
        propagation: Option<mesh_core::ModulePropagationMode>,
    },
    /// Active ou désactive le verrouillage strict du LAN physique (`Strict Mesh Firewall`, `v0.16.0`).
    StrictFirewallSet { enabled: bool },
    /// Exporte le journal d'audit signé au format SIEM CEF (`v0.16.0`).
    AuditExportCef,
    /// Expédie la dernière entrée du journal d'audit signé vers un collecteur SIEM (`v0.16.0`).
    AuditForwardSiem { sink: String },
    /// Collecte l'inventaire matériel, OS et applicatif du nœud (`App & Fleet Manager`, `v0.16.0`).
    AppFleetInventory,
    /// Applique (ou simule avec `dry_run`) la politique applicative de flotte (`v0.16.0`).
    AppFleetApply {
        #[serde(default)]
        dry_run: bool,
    },
    /// Envoie un message de chat P2P signé (canal direct pair, salon ou support, `v0.16.0`).
    ChatSend { channel: String, body: String },
    /// Lit l'historique local des messages P2P d'un canal (ou de tous les canaux si vide, `v0.16.0`).
    ChatHistory {
        #[serde(default)]
        channel: String,
    },
    /// Pilote un appel Audio/Vidéo/Écran P2P overlay-only (`call`, `hangup`, `list`, `v0.16.0`).
    CallAction {
        kind: String,
        target: String,
        #[serde(default)]
        audio: bool,
        #[serde(default)]
        video: bool,
        #[serde(default)]
        screen: bool,
    },
    /// Envoie une action de support enrichi (curseur, annotation, chat, explorateur) validée par consentement et auditée (`v0.16.0`).
    RemoteSupportPing {
        peer: mesh_core::NodeId,
        kind: String,
        payload: String,
    },
}

/// Une ligne de `mesh nodes`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NodeInfo {
    pub name: String,
    pub node_id: String,
    pub mesh_ip: std::net::Ipv4Addr,
    pub serial: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    pub revoked: bool,
    /// Propriétaire humain authentifié par OIDC (Contrats v4).
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Ce que l'humain doit faire pour s'authentifier (device flow OIDC).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthPrompt {
    pub verification_uri: String,
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    pub user_code: String,
    pub expires_in: u64,
}

/// Configuration OIDC du mesh (réponse de `OidcShow`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OidcInfo {
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub emails: Vec<String>,
}

/// Un mesh rejoint par l'appareil (Contrats v31).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MeshInfo {
    pub name: String,
    pub uuid: String,
    /// Plage IPv4 du mesh (CIDR).
    pub range: String,
    pub mesh_ip: Option<std::net::Ipv4Addr>,
    /// Interface TUN du mesh (`mesh0`, `mesh1`…), si connue.
    #[serde(default)]
    pub interface: Option<String>,
    /// État du démon pour ce mesh (`running`, `stopped`, `joining`, …).
    pub state: String,
    #[serde(default)]
    pub status: Option<DaemonStatus>,
    /// État d'une migration F7 en cours ou exécutée sur ce mesh (Contrats v35/v37), si présent.
    #[serde(default)]
    pub migration: Option<String>,
}

/// Compte-rendu d'exécution `AppFleetApply` retourné par IPC (`v0.16.0`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFleetApplySummary {
    pub executed_actions: usize,
    pub skipped_idempotent: usize,
    pub rejected_untrusted: usize,
    #[serde(default)]
    pub rejected_reasons: Vec<String>,
    pub dry_run: bool,
    #[serde(default)]
    pub planned_targets: Vec<String>,
}

/// Résumé d'un appel Audio/Vidéo P2P suivi par le hub du démon (`v0.16.0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallInfo {
    pub call_id: String,
    pub caller: mesh_core::NodeId,
    pub callee: mesh_core::NodeId,
    pub audio: bool,
    pub video: bool,
    pub screen_share: bool,
    pub phase: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Response {
    /// Meshes rejoints (Contrats v31) : réponse de `Meshes`, et de `Status` sans sélection.
    #[serde(default)]
    pub meshes: Option<Vec<MeshInfo>>,
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub status: Option<DaemonStatus>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub nodes: Option<Vec<NodeInfo>>,
    /// `Join` : authentification humaine en attente (l'adhésion continue en arrière-plan).
    #[serde(default)]
    pub prompt: Option<AuthPrompt>,
    #[serde(default)]
    pub oidc: Option<OidcInfo>,
    /// État des consentements de prise de contrôle (`ConsentList` / `ConsentAccept` / `ConsentDeny`, `v0.13.0`).
    #[serde(default)]
    pub consents: Option<mesh_dataplane::ConsentSnapshot>,
    /// Politique Egress & Multi-Sites (`EgressPolicyShow` / `EgressPolicySet`, `v0.15.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_policy: Option<mesh_core::EgressPolicy>,
    /// Statut Egress (`EgressStatus`, `v0.15.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_status: Option<mesh_core::EgressStatusSnapshot>,
    /// Événements d'audit et alertes Egress (`EgressEvents`, `v0.15.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_events: Option<Vec<mesh_core::EgressAuditEvent>>,
    /// Statut des modules sidecars (`ModulesList` / `ModulesVerify`, `v0.16.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modules_status: Option<mesh_core::ModulesStatusSnapshot>,
    /// Politique Ingress anti-ransomware & quarantaine (`IngressPolicyShow` / `IngressPolicySet` / `Quarantine`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_policy: Option<mesh_core::IngressPolicy>,
    /// Politique de déploiement des sidecars par Groupe / Bâtiment / Sous-réseau / Machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modules_fleet_policy: Option<mesh_core::ModulesFleetPolicy>,
    /// Export du journal d'audit au format CEF (`AuditExportCef`, `v0.16.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_export: Option<String>,
    /// Inventaire matériel, OS et applicatif du nœud (`AppFleetInventory`, `v0.16.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_fleet_inventory: Option<mesh_core::NodeInventoryReport>,
    /// Politique App & Fleet active (`AppFleetInventory` / `AppFleetApply`, `v0.16.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_fleet_policy: Option<mesh_core::AppFleetPolicy>,
    /// Compte-rendu d'exécution App & Fleet (`AppFleetApply`, `v0.16.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_fleet_apply: Option<AppFleetApplySummary>,
    /// Historique des messages de chat P2P (`ChatSend` / `ChatHistory`, `v0.16.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_messages: Option<Vec<mesh_proto::chat::P2pChatEnvelope>>,
    /// Appels A/V P2P suivis par le hub (`CallAction`, `v0.16.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_calls: Option<Vec<CallInfo>>,
}

impl Response {
    pub fn ok() -> Self {
        Self { ok: true, ..Default::default() }
    }
    pub fn err(msg: impl Into<String>) -> Self {
        Self { ok: false, error: Some(msg.into()), ..Default::default() }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// "needs-join" | "joining" | "recovery" | "stopped" | "starting" | "running" | "revoked" | "error"
    /// (`recovery` : quorum perdu, une ancre publique existe mais aucune réplique ne porte le mesh : récupération nécessaire).
    /// (`joining` : adhésion en cours, éventuellement en attente d'authentification — voir `pending_auth`).
    pub state: String,
    /// Présent en état `joining` quand l'humain doit s'authentifier.
    #[serde(default)]
    pub pending_auth: Option<AuthPrompt>,
    #[serde(default)]
    pub error: Option<String>,
    pub is_authority: bool,
    #[serde(default)]
    pub mesh: Option<mesh_dataplane::Status>,
    /// Position de cette réplique dans le quorum Raft (absent hors autorité répliquée), Contrats v15.
    #[serde(default)]
    pub raft: Option<RaftInfo>,
}

/// Position d'une réplique d'autorité dans le quorum Raft : de quoi décider si le pod est « prêt » (`mesh ready`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaftInfo {
    /// Cette réplique est votante dans le membership qu'elle connaît.
    pub voter: bool,
    pub leader: bool,
    /// Un leader est connu (cette réplique ou une autre).
    pub leader_known: bool,
    /// Dernier index appliqué à la machine à états.
    pub last_applied: Option<u64>,
    /// Dernier index du journal reçu du leader (ou écrit par lui).
    pub last_log: Option<u64>,
    pub voters: usize,
}

impl RaftInfo {
    /// `None` si la réplique est prête : leader, ou votante ayant appliqué tout le journal reçu du leader.
    /// Sinon la raison, affichée par `mesh ready`. Une réplique relancée (vide) n'est pas votante tant que le leader ne l'a pas
    /// admise, puis n'est prête qu'une fois l'instantané installé et le journal rattrapé : le pod suivant d'une mise à jour
    /// progressive n'est donc arrêté qu'après le retour du précédent dans le quorum.
    pub fn not_ready_reason(&self) -> Option<String> {
        if self.leader {
            return None;
        }
        if !self.voter {
            return Some("pas encore votant du quorum Raft".into());
        }
        if !self.leader_known {
            return Some("aucun leader connu (élection en cours ou quorum perdu)".into());
        }
        match (self.last_applied, self.last_log) {
            (None, _) => Some("état de l'autorité pas encore reçu du leader".into()),
            (Some(a), Some(l)) if a < l => Some(format!("rattrapage du leader en cours (appliqué {a} sur {l})")),
            _ => None,
        }
    }
}

impl DaemonStatus {
    /// `Ok` si le démon est actif et, pour une réplique d'autorité Raft, à jour dans le quorum ; sinon la raison.
    pub fn readiness(&self) -> std::result::Result<(), String> {
        if self.state != "running" {
            return Err(match &self.error {
                Some(e) => format!("démon « {} » : {e}", self.state),
                None => format!("démon « {} »", self.state),
            });
        }
        match self.raft.as_ref().and_then(RaftInfo::not_ready_reason) {
            Some(r) => Err(r),
            None => Ok(()),
        }
    }
}

pub fn default_endpoint() -> String {
    if let Some(s) = std::env::var_os("MESH_SOCKET").filter(|s| !s.is_empty()) {
        return s.to_string_lossy().into_owned();
    }
    // macOS : pas de /run (racine en lecture seule), /var/run est le répertoire d'exécution.
    #[cfg(target_os = "macos")]
    {
        "/var/run/rust-mesh/meshd.sock".to_string()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "/run/rust-mesh/meshd.sock".to_string()
    }
    #[cfg(windows)]
    {
        r"\\.\pipe\rust-mesh".to_string()
    }
}

#[cfg(target_os = "macos")]
const NOT_RUNNING: &str = "le démon ne tourne pas : sudo launchctl kickstart -k system/com.rustmesh.agent";
#[cfg(all(unix, not(target_os = "macos")))]
const NOT_RUNNING: &str = "le démon ne tourne pas : sudo systemctl start rust-mesh";
#[cfg(not(unix))]
const NOT_RUNNING: &str = "le démon ne tourne pas : démarrez le service « RustMesh » (net start RustMesh)";

fn friendly(e: std::io::Error, endpoint: &str) -> anyhow::Error {
    use std::io::ErrorKind::*;
    match e.kind() {
        NotFound | ConnectionRefused => anyhow!("{NOT_RUNNING}"),
        PermissionDenied => anyhow!(
            "accès refusé à {endpoint} : ajoutez-vous au groupe rust-mesh (sudo usermod -aG rust-mesh $USER) puis reconnectez-vous"
        ),
        _ => anyhow!("connexion au démon ({endpoint}) : {e}"),
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: S, req: &Request) -> Result<Response> {
    let (r, mut w) = tokio::io::split(stream);
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    w.flush().await?;
    let mut reader = BufReader::new(r);
    let mut resp = String::new();
    let n = reader.read_line(&mut resp).await?;
    if n == 0 {
        return Err(anyhow!("le démon a fermé la connexion sans répondre"));
    }
    serde_json::from_str(resp.trim()).context("réponse du démon invalide")
}

#[cfg(unix)]
pub async fn call(endpoint: &str, req: &Request) -> Result<Response> {
    let s = tokio::net::UnixStream::connect(endpoint).await.map_err(|e| friendly(e, endpoint))?;
    exchange(s, req).await
}

#[cfg(windows)]
pub async fn call(endpoint: &str, req: &Request) -> Result<Response> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let mut tries = 0;
    let client = loop {
        match ClientOptions::new().open(endpoint) {
            Ok(c) => break c,
            // ERROR_PIPE_BUSY
            Err(e) if e.raw_os_error() == Some(231) && tries < 20 => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(e) => return Err(friendly(e, endpoint)),
        }
    };
    exchange(client, req).await
}

/// Version bloquante pour les interfaces graphiques (runtime current-thread interne).
pub fn call_blocking(endpoint: &str, req: &Request) -> Result<Response> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(call(endpoint, req))
}

type Handler = Arc<dyn Fn(Request) -> Pin<Box<dyn Future<Output = Response> + Send>> + Send + Sync>;

#[cfg(unix)]
fn check_unix_peer_auth(req: &Request, peer_uid: Option<u32>, daemon_euid: u32) -> std::result::Result<(), String> {
    if let Request::OnMesh { req: inner, .. } = req {
        return check_unix_peer_auth(inner, peer_uid, daemon_euid);
    }
    // En exécution non-root (tests ou démon utilisateur), l'appelant doit partager le même UID (ou être root).
    let Some(uid) = peer_uid else {
        return Err("impossible d'identifier l'appelant IPC (SO_PEERCRED)".into());
    };
    if daemon_euid == 0 && uid != 0 {
        match req {
            Request::Grant { .. }
            | Request::Revoke { .. }
            | Request::OidcSet { .. }
            | Request::OidcClear
            | Request::InviteCreate { .. } => {
                return Err("commande d'autorité réservée à root (UID 0)".into());
            }
            Request::Share { dir: Some(d), .. } => {
                use std::os::unix::fs::MetadataExt;
                let p = std::path::Path::new(d);
                let meta = std::fs::symlink_metadata(p)
                    .map_err(|e| format!("dossier partagé inaccessible : {e}"))?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err("le dossier partagé doit être un répertoire réel (pas un lien symbolique)".into());
                }
                if meta.uid() != uid {
                    return Err(format!(
                        "le dossier partagé doit appartenir à votre UID ({uid}), propriétaire actuel : {}",
                        meta.uid()
                    ));
                }
                let canon = std::fs::canonicalize(p)
                    .map_err(|e| format!("résolution du dossier partagé impossible : {e}"))?;
                if let Ok(rd) = std::fs::read_dir(&canon) {
                    for entry in rd.flatten() {
                        if let Ok(ft) = entry.file_type()
                            && ft.is_symlink()
                        {
                            let target = std::fs::canonicalize(entry.path());
                            if !target.is_ok_and(|t| t.starts_with(&canon)) {
                                return Err(format!(
                                    "lien symbolique sortant du dossier partagé refusé : {}",
                                    entry.path().display()
                                ));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    #[cfg(unix)] peer_uid: Option<u32>,
    handler: Handler,
) {
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r.take(64 * 1024));
    let mut line = String::new();
    let read = tokio::time::timeout(std::time::Duration::from_secs(10), reader.read_line(&mut line)).await;
    let resp = match read {
        Ok(Ok(n)) if n > 0 => match serde_json::from_str::<Request>(line.trim()) {
            Ok(req) => {
                #[cfg(unix)]
                {
                    // SAFETY : geteuid() est toujours sûr et sans effet de bord.
                    let euid = unsafe { libc::geteuid() };
                    if let Err(why) = check_unix_peer_auth(&req, peer_uid, euid) {
                        tracing::warn!(?peer_uid, reason = %why, "requête IPC refusée (SO_PEERCRED)");
                        Response::err(why)
                    } else {
                        handler(req).await
                    }
                }
                #[cfg(not(unix))]
                {
                    handler(req).await
                }
            }
            Err(e) => Response::err(format!("requête invalide : {e}")),
        },
        _ => return,
    };
    if let Ok(mut out) = serde_json::to_vec(&resp) {
        out.push(b'\n');
        let _ = w.write_all(&out).await;
        let _ = w.flush().await;
    }
}

#[cfg(unix)]
fn set_socket_perms(path: &str) {
    use std::ffi::CString;
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)) {
        tracing::warn!(socket = path, error = %e, "chmod 0660 du socket IPC impossible");
    }
    let (Ok(grp), Ok(cpath)) = (CString::new("rust-mesh"), CString::new(path)) else { return };
    // SAFETY : getgrnam_r est thread-safe (tampon local dédié) ; chown reçoit une chaîne C valide.
    unsafe {
        let mut grp_buf: libc::group = std::mem::zeroed();
        let mut buf = vec![0u8; 4096];
        let mut result: *mut libc::group = std::ptr::null_mut();
        let rc = libc::getgrnam_r(
            grp.as_ptr(),
            &mut grp_buf,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        );
        if rc == 0 && !result.is_null() {
            let gid = (*result).gr_gid;
            if libc::chown(cpath.as_ptr(), u32::MAX as libc::uid_t, gid) != 0 {
                tracing::warn!("chown du socket vers le groupe rust-mesh impossible");
            }
        }
    }
}

#[cfg(unix)]
pub async fn serve<H>(endpoint: &str, handler: H, mut shutdown: watch::Receiver<bool>) -> Result<()>
where
    H: Fn(Request) -> Pin<Box<dyn Future<Output = Response> + Send>> + Send + Sync + 'static,
{
    let handler: Handler = Arc::new(handler);
    let path = std::path::Path::new(endpoint);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).with_context(|| format!("création de {}", parent.display()))?;
    }
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path).with_context(|| format!("bind de {endpoint}"))?;
    set_socket_perms(endpoint);
    tracing::info!(socket = endpoint, "IPC prête");
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    loop {
        tokio::select! {
            r = listener.accept() => match r {
                Ok((stream, _)) => {
                    if let Ok(permit) = sem.clone().try_acquire_owned() {
                        let peer_uid = stream.peer_cred().ok().map(|c| c.uid());
                        let h = handler.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_conn(stream, peer_uid, h).await;
                        });
                    } else {
                        tracing::warn!("IPC : limite de connexions simultanées atteinte");
                    }
                }
                Err(e) => tracing::debug!(error = %e, "accept IPC"),
            },
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() { break; }
            }
        }
    }
    let _ = std::fs::remove_file(path);
    Ok(())
}

#[cfg(windows)]
fn create_secured_pipe(
    endpoint: &str,
    first: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    // DACL SDDL explicite : accès complet réservé à SYSTEM (SY) et Administrators (BA).
    let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)\0".encode_utf16().collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY : sddl est une chaîne UTF-16 terminée par NUL ; sd est libéré par LocalFree après création.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first).reject_remote_clients(true);
    let res = unsafe { opts.create_with_security_attributes_raw(endpoint, &mut sa as *mut _ as *mut c_void) };
    unsafe {
        LocalFree(sd as _);
    }
    res
}

#[cfg(windows)]
pub async fn serve<H>(endpoint: &str, handler: H, mut shutdown: watch::Receiver<bool>) -> Result<()>
where
    H: Fn(Request) -> Pin<Box<dyn Future<Output = Response> + Send>> + Send + Sync + 'static,
{
    let handler: Handler = Arc::new(handler);
    let mut server = create_secured_pipe(endpoint, true)
        .with_context(|| format!("création du pipe {endpoint}"))?;
    tracing::info!(pipe = endpoint, "IPC prête (DACL SYSTEM+Administrators)");
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    loop {
        tokio::select! {
            r = server.connect() => {
                if let Err(e) = r {
                    tracing::debug!(error = %e, "connexion pipe");
                    continue;
                }
                let next = create_secured_pipe(endpoint, false)?;
                let conn = std::mem::replace(&mut server, next);
                if let Ok(permit) = sem.clone().try_acquire_owned() {
                    let h = handler.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_conn(conn, h).await;
                    });
                } else {
                    tracing::warn!("IPC : limite de connexions simultanées atteinte");
                }
            }
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() { break; }
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip() {
        let path = std::env::temp_dir().join(format!("mesh-ipc-test-{}.sock", std::process::id()));
        let ep = path.to_string_lossy().into_owned();
        let (tx, rx) = watch::channel(false);
        let ep2 = ep.clone();
        let srv = tokio::spawn(async move {
            serve(
                &ep2,
                |req| {
                    Box::pin(async move {
                        match req {
                            Request::Join { invite, .. } => Response { ok: true, token: Some(invite), ..Default::default() },
                            Request::Status => Response {
                                ok: true,
                                status: Some(DaemonStatus { state: "stopped".into(), ..Default::default() }),
                                ..Default::default()
                            },
                            _ => Response::err("non"),
                        }
                    })
                },
                rx,
            )
            .await
        });
        for _ in 0..50 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let r = call(&ep, &Request::Join { invite: "abc".into(), name: None, replace: false }).await.unwrap();
        assert!(r.ok);
        assert_eq!(r.token.as_deref(), Some("abc"));
        let r = call(&ep, &Request::Status).await.unwrap();
        assert_eq!(r.status.unwrap().state, "stopped");
        let r = call(&ep, &Request::Down).await.unwrap();
        assert!(!r.ok);
        tx.send(true).unwrap();
        srv.await.unwrap().unwrap();
        let e = call(&ep, &Request::Up).await.unwrap_err();
        assert!(e.to_string().contains("le démon ne tourne pas"));
        let j = serde_json::to_string(&Request::InviteCreate { ttl_secs: 1, max_uses: 1, routes: vec![], roles: vec![], cert_ttl_secs: None, require_oidc: None }).unwrap();
        assert!(j.contains("\"cmd\":\"invite-create\""));
        // compatibilité : un ancien client n'envoie pas cert_ttl_secs / reason
        let old: Request = serde_json::from_str(r#"{"cmd":"invite-create","ttl_secs":1,"max_uses":1,"routes":[],"roles":[]}"#).unwrap();
        assert!(matches!(old, Request::InviteCreate { cert_ttl_secs: None, .. }));
        let r: Request = serde_json::from_str(r#"{"cmd":"revoke","target":"bob"}"#).unwrap();
        assert_eq!(r, Request::Revoke { target: "bob".into(), reason: None });
        assert_eq!(serde_json::to_string(&Request::Nodes).unwrap(), r#"{"cmd":"nodes"}"#);
    }
}

#[cfg(test)]
mod ready_tests {
    use super::*;

    fn info(voter: bool, leader: bool, known: bool, applied: Option<u64>, log: Option<u64>) -> RaftInfo {
        RaftInfo { voter, leader, leader_known: known, last_applied: applied, last_log: log, voters: 3 }
    }

    #[test]
    fn pret_seulement_une_fois_rattrape() {
        // Le leader est prêt.
        assert!(info(true, true, true, Some(5), Some(5)).not_ready_reason().is_none());
        // Réplique relancée vide : pas votante, puis votante sans état, puis en rattrapage, puis prête.
        assert!(info(false, false, true, None, None).not_ready_reason().unwrap().contains("votant"));
        assert!(info(true, false, false, Some(3), Some(3)).not_ready_reason().unwrap().contains("leader"));
        assert!(info(true, false, true, None, None).not_ready_reason().unwrap().contains("pas encore reçu"));
        assert!(info(true, false, true, Some(3), Some(9)).not_ready_reason().unwrap().contains("rattrapage"));
        assert!(info(true, false, true, Some(9), Some(9)).not_ready_reason().is_none());
    }

    #[test]
    fn la_disponibilite_suit_l_etat_du_demon_et_du_quorum() {
        let run = |raft| DaemonStatus { state: "running".into(), raft, ..Default::default() };
        assert!(run(None).readiness().is_ok(), "hors Raft : prêt dès que le démon tourne");
        assert!(run(Some(info(true, false, true, Some(1), Some(4)))).readiness().is_err());
        assert!(run(Some(info(true, false, true, Some(4), Some(4)))).readiness().is_ok());
        let rec = DaemonStatus { state: "recovery".into(), error: Some("quorum perdu : récupération nécessaire".into()), ..Default::default() };
        assert!(rec.readiness().unwrap_err().contains("quorum perdu"));
    }
}
