//! CLI `mesh` : gestion du nœud et démon de données.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ipnet::Ipv4Net;
use mesh_ipc::{Request, Response};
use mesh_node::{AdmitOptions, InitOptions};

#[derive(Parser)]
#[command(
    name = "mesh",
    version,
    about = "VPN mesh WireGuard en espace utilisateur"
)]
struct Cli {
    /// Répertoire d'état (défaut : dépend de l'OS, ou RUST_MESH_DIR)
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    /// Journaux plus bavards (-v : debug, -vv : trace)
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,
    /// Mesh visé (nom, uuid ou préfixe d'uuid) quand l'appareil en a rejoint plusieurs ; sans option : le seul mesh
    #[arg(long, global = true, value_name = "NOM|UUID")]
    mesh: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Crée un nouveau mesh (ce nœud devient l'autorité)
    Init {
        #[arg(long)]
        mesh_name: String,
        #[arg(long, default_value = "10.73.0.0/16")]
        cidr: Ipv4Net,
        /// Nom de ce nœud (défaut : nom d'hôte)
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = 51820)]
        port: u16,
        /// Sous-réseau routé par ce nœud (répétable)
        #[arg(long = "route")]
        routes: Vec<Ipv4Net>,
    },
    /// Génère une demande d'adhésion (token rmjoin1.)
    Request {
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = 51820)]
        port: u16,
    },
    /// Admet un nœud (sur l'autorité) et produit le token rmadmit1.
    Admit {
        token: String,
        #[arg(long)]
        ip: Option<Ipv4Addr>,
        #[arg(long = "route")]
        routes: Vec<Ipv4Net>,
        #[arg(long = "seed")]
        seeds: Vec<String>,
        #[arg(long)]
        ttl_days: Option<u64>,
        /// Durée de vie en secondes (prioritaire sur --ttl-days)
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    /// Applique un token d'admission (hors ligne)
    Apply { token: String },
    /// Rejoint un mesh avec une invitation en ligne (via le démon)
    Join {
        /// Invitation `rminv1.…` (ou token `rmadmit1.…` : appliqué hors ligne)
        invite: String,
        #[arg(long)]
        name: Option<String>,
        /// Remplace le mesh unique de l'appareil au lieu d'en ajouter un (ancien comportement)
        #[arg(long)]
        replace: bool,
    },
    /// Accords de fédération avec d'autres meshes (Contrats v32) : lecture seule ; création et révocation dans la console
    Federation {
        #[command(subcommand)]
        cmd: FedCmd,
    },
    /// Liste les meshes rejoints par cet appareil (nom, uuid, plage, IP, état)
    Meshes {
        #[arg(long)]
        json: bool,
    },
    /// Quitte un mesh (oublie mesh.toml/cert.toml) ; avec plusieurs meshes : `mesh leave <nom|uuid>`
    Leave {
        /// Nom, uuid ou préfixe d'uuid du mesh à quitter (équivaut à --mesh)
        target: Option<String>,
    },
    /// Démarre le mesh (via le démon)
    Up,
    /// Arrête le mesh (via le démon)
    Down,
    /// Crée une invitation (autorité uniquement, via le démon)
    Invite {
        /// Durée de validité : 30m, 1h, 2d… (défaut : 1h ; 15m avec --qr)
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long, default_value_t = 1)]
        uses: u32,
        #[arg(long = "route")]
        routes: Vec<Ipv4Net>,
        /// Rôle inscrit dans le certificat (répétable) ; `invite` donne le droit d'inviter un appareil
        #[arg(long = "role", alias = "roles")]
        roles: Vec<String>,
        /// Durée de vie des certificats émis (30d, 12h, 60s…), renouvelés automatiquement.
        /// Défaut : politique de l'autorité (`cert_ttl_secs` de node.toml), sinon sans expiration
        /// (30d recommandé).
        #[arg(long)]
        cert_ttl: Option<String>,
        /// Exiger l'authentification OIDC (défaut automatique : oui si le mesh a OIDC configuré)
        #[arg(long, conflicts_with = "no_oidc")]
        oidc: bool,
        /// Invitation sans authentification OIDC (même si le mesh en a une)
        #[arg(long)]
        no_oidc: bool,
        /// Crée un code d'enrôlement par le mesh (API de l'autorité, droit `invite` requis) et affiche le lien + un QR
        #[arg(long, conflicts_with_all = ["routes", "cert_ttl", "oidc", "no_oidc"])]
        qr: bool,
        /// Avec --qr : ajoute l'entrée du relais local (MESH_RELAY_ADDR) au lien : `lan=<ip:port>` dans le réseau interne,
        /// `pub=<IP publique>:<port>` hors réseau interne (Contrats v9)
        #[arg(long, requires = "qr")]
        lan: Option<String>,
        /// Avec --qr : le nœud admis reçoit le droit d'inviter (administrateurs seulement)
        #[arg(long, requires = "qr")]
        can_invite: bool,
        /// Avec --qr : note associée au code
        #[arg(long, requires = "qr")]
        note: Option<String>,
    },
    /// Invitation & relais éphémère Blind Discover (`https://vpn.mortier.live/d/<mesh_id>`)
    Discover {
        #[command(subcommand)]
        cmd: DiscoverCmd,
    },
    /// Configuration de l'authentification humaine OIDC / Keycloak (autorité, via le démon)
    Oidc {
        #[command(subcommand)]
        cmd: OidcCmd,
    },
    /// Gestion de la licence réseau (`mesh license status|set|upgrade`)
    License {
        #[command(subcommand)]
        cmd: LicenseCmd,
    },
    /// Consentement explicite pour la prise de contrôle à distance (`mesh consent list|accept|deny|revoke|request`)
    Consent {
        #[command(subcommand)]
        cmd: ConsentCmd,
    },
    /// Gestion des rôles structurels (`mesh role set <nœud> <admin|endpoint> [--id-token <jwt>]`)
    Role {
        #[command(subcommand)]
        cmd: RoleCmd,
    },
    /// Politique réseau distribuée, profils ACL santé & verrouillage MDM (`mesh policy show|preset`)
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Journal d'audit chaîné SHA-256 & signé Ed25519 (`mesh audit verify|export`)
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// Ceinture Egress & Topologie Multi-Sites (`mesh egress status|show|mode|filter|allow-domain|block-domain|site|events|killswitch-plan`)
    Egress {
        #[command(subcommand)]
        cmd: EgressCmd,
    },
    /// Modules sidecars signés Ed25519 & distribution P2P Mesh-First (`mesh modules list|status|verify`)
    Modules {
        #[command(subcommand)]
        cmd: ModulesCmd,
    },
    /// Pare-feu strict du LAN physique hors tunnel (`mesh firewall strict <on|off>`)
    Firewall {
        #[command(subcommand)]
        cmd: FirewallCmd,
    },
    /// App & Fleet Manager : inventaire, déploiement et signature Ed25519 de paquets (`mesh fleet inventory|apply|sign`)
    Fleet {
        #[command(subcommand)]
        cmd: FleetCmd,
    },
    /// Support distant enrichi consenti (`mesh remote cursor|annotate|chat|ls <pair> <arg>`)
    Remote {
        #[command(subcommand)]
        cmd: RemoteCmd,
    },
    /// Messagerie P2P souveraine et appels Audio/Vidéo overlay-only (`mesh chat send|history|call|hangup`)
    Chat {
        #[command(subcommand)]
        cmd: ChatCmd,
    },
    /// Générateur déclaratif du Pack « SI Souverain » on-premise (`mesh si-souverain init ...`)
    SiSouverain {
        #[command(subcommand)]
        cmd: SiSouverainCmd,
    },
    /// Ouvre le sidecar graphique d'administration (`mesh-admin-gui`) pour modifier les machines du réseau
    AdminGui {
        /// Adresse d'écoute locale (loopback par défaut, port 0 = aléatoire)
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        /// Ne pas ouvrir automatiquement la fenêtre applicative
        #[arg(long, default_value_t = false)]
        no_open: bool,
    },
    /// Place immédiatement un nœud en quarantaine anti-ransomware (< 1 s, Admin uniquement)
    Quarantine {
        /// Nom ou node_id (complet ou préfixe >= 4 hex)
        target: String,
        #[arg(long)]
        reason: Option<String>,
        /// Coupe même l'accès forensic des nœuds Admin
        #[arg(long, default_value_t = false)]
        no_forensic: bool,
    },
    /// Lève la quarantaine anti-ransomware d'un nœud (Admin uniquement)
    Unquarantine { target: String },
    /// Révoque un nœud (autorité uniquement, via le démon)
    Revoke {
        /// node_id (complet ou préfixe d'au moins 4 caractères) ou nom du nœud
        target: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Accorde un rôle à un nœud (autorité, via le démon) : `admin`, `endpoint`, `egress-gateway`, `site-gateway`,
    /// `invite`, `relay`, `exit`, `dns`, `authority` ou `tag:<nom>`.
    /// Pris en compte au prochain renouvellement du certificat (`mesh renew` sur ce nœud pour le hâter).
    Grant {
        /// node_id (complet ou préfixe d'au moins 4 caractères) ou nom du nœud
        target: String,
        /// Rôle : `admin`, `endpoint`, `egress-gateway`, `site-gateway`, `invite`, `relay`, `exit`, `dns`, `authority` ou `tag:<nom>`
        role: String,
        /// Retire le rôle au lieu de l'accorder
        #[arg(long)]
        remove: bool,
    },
    /// Pose ou retire une étiquette (`tag:<nom>`) sur un nœud (autorité, via le démon, Contrats v37)
    Tag {
        /// node_id (complet ou préfixe d'au moins 4 caractères) ou nom du nœud
        target: String,
        /// Étiquette (`serveur` ou `tag:serveur`, 1..=32 caractères parmi [a-z0-9_-])
        tag: String,
        /// Retire l'étiquette au lieu de la poser
        #[arg(long)]
        remove: bool,
    },
    /// Signature à seuil FROST 2-sur-3 de l'autorité et parts de secours (Contrats v13/v37)
    Frost {
        #[command(subcommand)]
        cmd: FrostCmd,
    },
    /// Récupère l'autorité d'un mesh après perte totale du quorum à partir du dernier context.toml et de 2 parts de secours
    Recover {
        /// Deux fichiers de parts FROST (ex. `--with-shares part4.toml part5.toml`)
        #[arg(long, required = true, num_args = 2)]
        with_shares: Vec<PathBuf>,
    },
    /// Redemande tout de suite le certificat de ce nœud à l'autorité (prise en compte d'un rôle accordé)
    Renew,
    /// Partage de CE nœud dans le mesh : fichiers (`mesh share on|off`), SSH (`mesh share ssh on|off`) ou écran (`mesh share screen on|off`), sans argument : état
    Share {
        /// `on` ou `off` (fichiers), ou `ssh` / `screen` suivi de `on` ou `off` ; absent : affiche l'état
        state: Option<String>,
        /// Avec `ssh` ou `screen` : `on` ou `off`
        sub: Option<String>,
        /// Avec `ssh` ou `screen` : port du serveur du système (SSH : 22 ; écran : 5900 en vnc, 3389 en rdp)
        #[arg(long)]
        port: Option<u16>,
        /// Avec `screen` : protocole du serveur de bureau à distance du système, `vnc` (défaut) ou `rdp`
        #[arg(long)]
        proto: Option<String>,
        /// Dossier partagé (défaut : ~/rust-mesh-partage, créé)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Nœuds autorisés EN PLUS du même propriétaire (fichiers, ou SSH / écran avec `ssh` / `screen`) : noms séparés par des virgules, `*` = tout membre du mesh (`--allow ''` : aucun)
        #[arg(long)]
        allow: Option<String>,
        /// Autorise les pairs à supprimer des fichiers du dossier partagé
        #[arg(long)]
        write: Option<bool>,
    },
    /// SSH vers les nœuds du mesh sans gérer de clés d'hôte : `mesh ssh known-hosts`, `mesh ssh [utilisateur@]<nœud> [-- args ssh]`
    Ssh {
        #[command(subcommand)]
        cmd: SshCmd,
    },
    /// Ouvre l'écran d'un nœud qui l'offre (capacité `screen`) avec le client VNC ou RDP du système : `mesh screen <nœud>`
    Screen {
        /// Nom du nœud (voir `mesh status`)
        node: String,
    },
    /// Fichiers des autres appareils du mesh : `ls <nœud>[:/chemin]`, `get <nœud>:<chemin> [dest]`, `put <fichier> <nœud>[:/chemin]`
    Files {
        #[command(subcommand)]
        cmd: FilesCmd,
    },
    /// Sortie Internet : liste des nœuds de sortie, choix sur ce client, offre sur ce nœud
    Exit {
        #[command(subcommand)]
        cmd: ExitCmd,
    },
    /// DNS du mesh : résoudre `<nom-du-nœud>.<suffixe>` (par défaut `<mesh>.mesh`) depuis cet appareil
    Dns {
        #[command(subcommand)]
        cmd: DnsCmd,
    },
    /// IPv6 dans le mesh (adresse ULA /64, résolveur DNS, sortie NAT66, Contrats v21/v36)
    Ipv6 {
        #[command(subcommand)]
        cmd: Ipv6Cmd,
    },
    /// Liste les certificats émis par l'autorité (via le démon)
    Nodes {
        #[arg(long)]
        json: bool,
    },
    /// Exécute le démon au premier plan (systemd, container)
    Daemon,
    /// Sonde de disponibilité (readinessProbe) : code 0 seulement si le démon est actif et, pour une réplique d'autorité Raft,
    /// leader ou votante ayant rattrapé le journal du leader ; sinon code 1 et la raison sur stderr
    Ready,
    /// Affiche l'état du démon
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Affiche l'identité, l'IP et le mesh
    Show {
        /// Nœud à décrire (nom ou préfixe du node_id, depuis le registre d'une réplique d'autorité) ; sans argument, ce nœud
        node: Option<String>,
    },
}

#[derive(Subcommand)]
enum FrostCmd {
    /// Génère un jeu de 3 parts votantes FROST 2-sur-3 (`voter-1.toml`, `voter-2.toml`, `voter-3.toml`)
    Dkg {
        /// Dossier de sortie pour `voter-1.toml`, `voter-2.toml`, `voter-3.toml` (défaut : répertoire d'état)
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Émet une part de secours (`id >= 4`) par partage réparable (RTS) à partir de deux parts existantes, sans reconstituer la clé
    BackupShare {
        #[arg(long)]
        share1: PathBuf,
        #[arg(long)]
        share2: PathBuf,
        #[arg(long)]
        id: u16,
        #[arg(long)]
        out: PathBuf,
    },
    /// Affiche si l'autorité locale fonctionne par clé unique ou par seuil FROST (`authority/frost-public.toml`)
    Status,
}

#[derive(Subcommand)]
enum DnsCmd {
    /// Active le DNS du mesh sur cet appareil (persisté, redémarre le moteur)
    On {
        /// Suffixe des noms (défaut : celui du mesh, sinon `<nom-du-mesh>.mesh`) ; `-` l'efface
        #[arg(long)]
        suffix: Option<String>,
    },
    /// Coupe le DNS du mesh sur cet appareil (persisté, redémarre le moteur)
    Off,
    /// Affiche l'état du DNS du mesh : activé, suffixe, adresse du résolveur, DNS partagés reçus et annoncés
    Status {
        #[arg(long)]
        json: bool,
    },
    /// DNS partagés que CE nœud annonce aux autres (rôle `dns` requis : `mesh grant <nœud> dns`) ; persistant, effectif au
    /// redémarrage du moteur (fait par la commande)
    Share {
        #[command(subcommand)]
        cmd: ShareCmd,
    },
    /// Utiliser (on) ou ignorer (off) les DNS partagés annoncés par les autres nœuds (persistant, redémarre le moteur)
    Shared {
        /// `on` ou `off`
        state: String,
    },
}

#[derive(Subcommand)]
enum SshCmd {
    /// Écrit sur la sortie standard les lignes `known_hosts` des nœuds qui annoncent la capacité `ssh` (clés publiques du mesh)
    KnownHosts,
    /// `mesh ssh [utilisateur@]<nœud> [-- args ssh]` : lance `ssh` vers l'IP mesh du nœud, avec les clés d'hôte du mesh
    #[command(external_subcommand)]
    Connect(Vec<String>),
}

#[derive(Subcommand)]
enum FilesCmd {
    /// Liste un dossier d'un pair (qui annonce `files`) : `mesh files ls portable:/docs`
    Ls {
        /// `<nœud>` ou `<nœud>:/chemin`
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Télécharge un fichier : `mesh files get portable:/docs/a.pdf [destination]`
    Get {
        /// `<nœud>:<chemin>`
        target: String,
        /// Fichier ou dossier de destination (défaut : dossier courant)
        dest: Option<PathBuf>,
    },
    /// Dépose un fichier : `mesh files put ./a.pdf portable:/docs/` (chemin finissant par `/` : garde le nom du fichier)
    Put {
        file: PathBuf,
        /// `<nœud>` ou `<nœud>:/chemin`
        target: String,
    },
    /// Supprime un fichier du pair (si ce pair a activé `--write`)
    Rm {
        /// `<nœud>:<chemin>`
        target: String,
    },
}

#[derive(Subcommand)]
enum ShareCmd {
    /// Annonce que les noms finissant par <domaine> se résolvent auprès de ces serveurs (joignables par le mesh : IP mesh de ce
    /// nœud ou IP d'une route qu'il annonce), ex. `mesh dns share add priv.example.internal 192.168.100.200`
    Add {
        /// Domaine (`.` : DNS par défaut)
        domain: String,
        /// Serveurs DNS (adresses IPv4)
        #[arg(required = true, num_args = 1..)]
        servers: Vec<String>,
    },
    /// Retire l'annonce d'un domaine
    Rm { domain: String },
    /// Liste les DNS partagés configurés sur ce nœud et dit s'ils sont annoncés
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ExitCmd {
    /// Liste les nœuds de sortie du mesh (annonce valide d'un nœud ayant le rôle `exit`)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Fait passer tout le trafic de cet appareil par un nœud de sortie (à chaud, persisté)
    Use {
        /// nom(s) séparés par des virgules (ou node_id / préfixe de 4 caractères au moins) de `mesh exit list` ;
        /// `auto` : toutes les sorties, la plus rapide est élue ; `all` : toutes les sorties (mode inchangé). Retenu par NOM.
        target: String,
        /// Bloque l'Internet si la sortie est injoignable (au lieu de repasser en direct)
        #[arg(long, conflicts_with = "no_kill_switch")]
        kill_switch: bool,
        #[arg(long)]
        no_kill_switch: bool,
        /// Les réseaux locaux restent hors du tunnel (défaut : oui)
        #[arg(long, conflicts_with = "no_lan")]
        lan: bool,
        /// Le réseau local passe aussi par la sortie (Android seulement ; sans effet sous Linux)
        #[arg(long)]
        no_lan: bool,
    },
    /// Mode de choix entre plusieurs sorties : `fixe` (la première), `auto` (la plus rapide, avec hystérésis), `repartition` (par flux)
    Mode {
        /// `fixe`, `auto` ou `repartition`
        mode: String,
    },
    /// Sortie(s) choisie(s), mode, sortie élue et RTT de chacune
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Retire la sortie : le trafic repasse en direct
    Off,
    /// Options de la sortie choisie : kill switch, accès au réseau local
    Set {
        #[arg(long)]
        kill_switch: Option<bool>,
        #[arg(long)]
        allow_lan: Option<bool>,
    },
    /// Offre (on) ou retire (off) une sortie Internet sur CE nœud (Linux ; rôle `exit` accordé par l'autorité requis)
    Offer {
        /// `on` ou `off`
        state: String,
        /// Résolveur DNS annoncé aux clients (vide : aucun)
        #[arg(long)]
        dns: Option<String>,
        /// Active l'offre de sortie IPv6 (NAT66, défaut si IPv6 est actif)
        #[arg(long, conflicts_with = "no_v6")]
        v6: bool,
        /// Désactive l'offre de sortie IPv6 (IPv4 seul)
        #[arg(long)]
        no_v6: bool,
    },
}

#[derive(Subcommand)]
enum Ipv6Cmd {
    /// Active l'IPv6 dans le mesh sur cet appareil (persisté, redémarre le moteur)
    On,
    /// Coupe l'IPv6 dans le mesh sur cet appareil (persisté, redémarre le moteur)
    Off,
    /// Affiche l'état IPv6 du nœud (adresse ULA, DNS IPv6, sortie IPv6, pairs avec IPv6)
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum LicenseCmd {
    /// Affiche l'état de la licence réseau (code, palier, quota, débit, expiration, lien billing)
    Status,
    /// Installe ou remplace le certificat réseau signé (`rmlic1.…`)
    Set {
        /// Jeton certificat signé (`rmlic1.…`)
        token: String,
    },
    /// Affiche le lien de renouvellement ou de changement de palier
    Upgrade,
}

fn print_modules_snapshot(snap: &mesh_core::ModulesStatusSnapshot) {
    println!("Modules sidecars (Mesh-First + PQ ML-KEM-768) :");
    println!(
        "  Activés (licence) : {}",
        if snap.enabled_modules.is_empty() {
            "(aucun)".to_string()
        } else {
            snap.enabled_modules.join(", ")
        }
    );
    println!(
        "  Distribution      : {} pair(s) mesh (P2P), {} Tower (PQ), {} cache local",
        snap.mesh_peer_downloads, snap.tower_downloads, snap.local_cache_hits
    );
    if snap.modules.is_empty() {
        println!("  Sidecars actifs   : (aucun)");
        return;
    }
    println!(
        "  {:<12} {:<10} {:<10} {:<13} {:<8} SHA-256",
        "MODULE", "ÉTAT", "VERSION", "SOURCE", "VÉRIFIÉ"
    );
    for m in &snap.modules {
        let src = match (m.source, m.source_peer.as_deref()) {
            (Some(s), Some(p)) => format!("{s}({p})"),
            (Some(s), None) => s.to_string(),
            (None, _) => "-".to_string(),
        };
        let sha_short = if m.sha256.len() >= 12 {
            &m.sha256[..12]
        } else if m.sha256.is_empty() {
            "-"
        } else {
            &m.sha256
        };
        println!(
            "  {:<12} {:<10} {:<10} {:<13} {:<8} {}",
            m.id,
            m.state,
            if m.version.is_empty() {
                "-"
            } else {
                &m.version
            },
            src,
            if m.verified { "oui" } else { "non" },
            sha_short
        );
        if let Some(err) = &m.last_error {
            println!("    erreur : {err}");
        }
    }
}

fn parse_on_off(raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "oui" | "enable" => Ok(true),
        "off" | "false" | "0" | "non" | "disable" => Ok(false),
        other => bail!("valeur attendue `on` ou `off` (reçu « {other} »)"),
    }
}

fn resolve_cli_peer_node_id(ep: &str, peer: &str) -> Result<mesh_core::NodeId> {
    let t = peer.trim();
    if let Ok(id) = t.parse::<mesh_core::NodeId>() {
        return Ok(id);
    }
    let lower = t.to_ascii_lowercase();
    if let Ok(r) = ipc(ep, Request::Nodes)
        && let Some(nodes) = r.nodes
    {
        let hits: Vec<String> = nodes
            .into_iter()
            .filter(|n| {
                n.name.eq_ignore_ascii_case(t)
                    || n.node_id == lower
                    || (lower.len() >= 4 && n.node_id.starts_with(&lower))
            })
            .map(|n| n.node_id)
            .collect();
        if let [one] = hits.as_slice() {
            return one
                .parse()
                .map_err(|e| anyhow::anyhow!("node_id invalide : {e}"));
        }
    }
    if let Ok(r) = ipc(ep, Request::Status)
        && let Some(st) = r.status.and_then(|s| s.mesh)
    {
        let hits: Vec<String> = st
            .peers
            .into_iter()
            .filter(|p| {
                p.name.eq_ignore_ascii_case(t)
                    || p.node_id == lower
                    || (lower.len() >= 4 && p.node_id.starts_with(&lower))
            })
            .map(|p| p.node_id)
            .collect();
        if let [one] = hits.as_slice() {
            return one
                .parse()
                .map_err(|e| anyhow::anyhow!("node_id invalide : {e}"));
        }
    }
    bail!("pair « {t} » introuvable ou ambigu")
}

fn parse_ttl_secs(raw: &str) -> Result<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(h) = s.strip_suffix('h') {
        return Ok(h.parse::<u64>()? * 3600);
    }
    if let Some(m) = s.strip_suffix('m') {
        return Ok(m.parse::<u64>()? * 60);
    }
    if let Some(sec) = s.strip_suffix('s') {
        return Ok(sec.parse::<u64>()?);
    }
    Ok(s.parse::<u64>()?)
}

#[derive(Subcommand)]
enum ConsentCmd {
    /// Liste les demandes en attente et sessions actives de prise de contrôle
    List,
    /// Accepte une demande de prise de contrôle en attente (`Endpoint`)
    Accept {
        /// Identifiant de la demande
        id: String,
        /// Durée accordée (ex. `30m`, `1h`, `600s` ; défaut : durée demandée)
        #[arg(long)]
        ttl: Option<String>,
    },
    /// Refuse une demande de prise de contrôle en attente (`Endpoint`)
    Deny {
        /// Identifiant de la demande
        id: String,
    },
    /// Révoque une session active (ou toutes si aucun identifiant n'est fourni)
    Revoke {
        /// Identifiant de la session à révoquer (absent : toutes)
        id: Option<String>,
    },
    /// Demande une session de prise de contrôle sur un `Endpoint` (`Admin` requis)
    Request {
        /// Nom ou identifiant du nœud cible
        target: String,
        /// Type de session : `ssh` ou `screen`
        kind: String,
        /// Durée demandée (ex. `30m`, `1h` ; défaut `30m`)
        #[arg(long, default_value = "30m")]
        ttl: String,
    },
}

#[derive(Subcommand)]
enum RoleCmd {
    /// Définit le rôle structurel (`admin` ou `endpoint`) d'un nœud (optionnellement via jeton OIDC Entra/Keycloak)
    Set {
        /// Nom ou identifiant du nœud
        node: String,
        /// Nouveau rôle : `admin` ou `endpoint`
        role: String,
        /// Jeton ID OIDC (Entra ID / Keycloak) pour élévation vérifiée + journal d'audit
        #[arg(long)]
        id_token: Option<String>,
    },
}

#[derive(Subcommand)]
enum ModulesCmd {
    /// Liste les modules sidecars activés, leur état et leur source (P2P mesh vs Tower PQ)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Affiche le statut détaillé des modules sidecars et les compteurs de distribution Mesh-First
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Vérifie l'intégrité SHA-256 des modules sidecars installés localement
    Verify {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Affiche la politique réseau distribuée (`NetworkPolicy`) et la politique MDM locale éventuelle
    Show,
    /// Applique un profil ACL métier Santé *fail-closed* (`soignant`, `secretariat`, `imagerie`, `serveurs`)
    Preset {
        /// Profil métier Santé : `soignant`, `secretariat`, `imagerie` ou `serveurs`
        profile: String,
        /// Affiche la politique générée sans la persister
        #[arg(long)]
        dry_run: bool,
        /// Sortie JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum FirewallCmd {
    /// Active ou désactive le verrouillage strict du LAN physique hors tunnel (`strict_lan_lock`)
    Strict {
        /// État souhaité (`on` ou `off`)
        state: String,
    },
}

#[derive(Subcommand)]
enum FleetCmd {
    /// Collecte et affiche l'inventaire matériel, OS et applicatif du nœud local
    Inventory {
        #[arg(long)]
        json: bool,
    },
    /// Vérifie (Ed25519/SHA-256) et applique la politique App & Fleet (`AppFleetPolicy`)
    Apply {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Signe un manifeste de paquet (`RUST-MESH-APP-PKG-V1\0`) ou un script (`--script`) avec la clé Ed25519 locale (`Admin`)
    Sign {
        /// Fichier JSON ou TOML du manifeste `SignedPackageSpec` (ou `SignedAdminScript` avec `--script`)
        file: PathBuf,
        /// Fichier de sortie optionnel (absent : affiche le manifeste signé sur stdout)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Signer un `SignedAdminScript` au lieu d'un `SignedPackageSpec`
        #[arg(long)]
        script: bool,
    },
}

#[derive(Subcommand)]
enum RemoteCmd {
    /// Déplace le curseur distant visible sur l'écran du pair (`x,y` normalisés dans `0.0..=1.0`)
    Cursor { peer: String, coords: String },
    /// Pose une annotation graphique sur l'écran du pair (`x,y[,#hex]`)
    Annotate { peer: String, spec: String },
    /// Envoie un message de mini-chat support dans la session de prise en main active
    Chat { peer: String, message: String },
    /// Liste un répertoire relatif autorisé dans la session de support (`path`, défaut `.`)
    Ls {
        peer: String,
        #[arg(default_value = ".")]
        path: String,
    },
}

#[derive(Subcommand)]
enum ChatCmd {
    /// Envoie un message P2P signé vers un pair (nom/node_id) ou un salon (`#general`, `support:<id>`)
    Send { target: String, message: String },
    /// Affiche l'historique local des messages P2P d'un canal (ou tous les canaux)
    History {
        target: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Démarre un appel Audio/Vidéo/Partage d'écran P2P overlay-only vers un pair
    Call {
        peer: String,
        #[arg(long)]
        video: bool,
        #[arg(long)]
        screen: bool,
    },
    /// Raccroche un appel P2P en cours par son identifiant (`call-id`)
    Hangup { call_id: String },
}

#[derive(Subcommand)]
enum SiSouverainCmd {
    /// Génère `.env.si-souverain`, `compose.override.yml` et `unbound-si-souverain-zone.conf` pour le Pack SI Souverain On-Premise
    Init {
        #[arg(long)]
        domain: String,
        #[arg(long, visible_alias = "mesh-ip")]
        bind_ip: std::net::IpAddr,
        #[arg(long)]
        admin_email: String,
        #[arg(long)]
        matrix: bool,
        #[arg(long)]
        entra_id: bool,
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Vérifie l'intégrité cryptographique (chaînage SHA-256 + signatures Ed25519) du journal d'audit
    Verify {
        /// Fichier JSONL d'audit à vérifier (défaut : `<state_dir>/authority/signed-audit.jsonl`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Sortie JSON
        #[arg(long)]
        json: bool,
    },
    /// Exporte le journal d'audit signé au format SIEM JSON Lines (`jsonl`), Syslog RFC 5424 (`syslog`) ou CEF (`cef`)
    Export {
        /// Format d'export : `jsonl` (`json`), `syslog` (RFC 5424) ou `cef` (Common Event Format)
        #[arg(long, default_value = "jsonl")]
        format: String,
        /// Fichier JSONL d'audit source (défaut : `<state_dir>/authority/signed-audit.jsonl`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Nom d'hôte inscrit dans les messages Syslog RFC 5424
        #[arg(long)]
        hostname: Option<String>,
    },
    /// Expédie la dernière entrée du journal d'audit signé vers un collecteur SIEM (`udp://host:514`, `tcp://host:514`, `file:///path`)
    Forward {
        sink: String,
        /// Fichier JSONL d'audit source optionnel (hors démon)
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        hostname: Option<String>,
    },
}

#[derive(Subcommand)]
enum EgressCmd {
    /// Affiche le statut Egress courant (mode, Kill-Switch, passerelle, compteurs)
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Affiche la politique Egress & Multi-Sites complète
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Configure le mode de sortie (`direct`, `optional-exit`, `forced-exit`) et le verrouillage Kill-Switch
    Mode {
        /// Mode : `direct`, `optional-exit` ou `forced-exit`
        mode: String,
        /// Nom ou node_id d'une passerelle EgressGateway (répétable)
        #[arg(long = "gateway")]
        gateways: Vec<String>,
        /// Verrouiller le Kill-Switch (empêche un Endpoint de le couper)
        #[arg(long)]
        lock_kill_switch: Option<bool>,
        /// Autoriser le LAN local hors tunnel
        #[arg(long)]
        allow_lan: Option<bool>,
    },
    /// Configure la politique de filtrage Egress sans MITM TLS (DNS, DoH/DoT, SNI, exfiltration)
    Filter {
        #[arg(long)]
        enable: Option<bool>,
        /// Applique le préréglage santé (whitelist ANS/MSSanté/Ameli + blacklist clouds grand public)
        #[arg(long)]
        preset_health: bool,
        /// Serveur DNS amont (ex. Unbound DNSSEC 127.0.0.1, répétable)
        #[arg(long = "upstream")]
        upstreams: Vec<std::net::IpAddr>,
        #[arg(long)]
        upstream_port: Option<u16>,
        #[arg(long)]
        block_dot: Option<bool>,
        #[arg(long)]
        block_doh: Option<bool>,
        #[arg(long)]
        block_direct_dns: Option<bool>,
        #[arg(long)]
        block_raw_ip: Option<bool>,
        #[arg(long)]
        sni: Option<bool>,
        /// Seuil d'alerte d'upload par Endpoint en Mo/heure (0 = désactivé)
        #[arg(long)]
        upload_alert_mb: Option<u64>,
    },
    /// Ajoute ou retire un domaine de la liste blanche métier (ex. `*.esante.gouv.fr`)
    AllowDomain {
        domain: String,
        #[arg(long)]
        remove: bool,
    },
    /// Ajoute ou retire un domaine de la liste noire (ex. `wetransfer.com`, `||dropbox.com^`)
    BlockDomain {
        domain: String,
        #[arg(long)]
        remove: bool,
    },
    /// Gère les passerelles de site multi-sites (`SiteGateway`)
    Site {
        #[command(subcommand)]
        cmd: EgressSiteCmd,
    },
    /// Affiche les derniers événements d'audit et alertes Egress
    Events {
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Génère et affiche le plan Kill-Switch (`nftables` Linux, WFP Windows, `pf` macOS)
    KillswitchPlan {
        /// OS cible (`linux`, `windows`, `macos`) ; défaut : OS courant
        #[arg(long)]
        os: Option<String>,
        /// Interface tunnel (défaut : `mesh0`)
        #[arg(long, default_value = "mesh0")]
        iface: String,
    },
    /// Applique un préréglage de liste blanche Egress (`sante-fr`, `m365`, `sante-m365`)
    Preset {
        /// Préréglage : `sante-fr`, `m365` ou `sante-m365`
        name: String,
    },
    /// Active ou désactive la validation DNSSEC stricte dans le proxy DNS Egress (`on` ou `off`)
    Dnssec {
        /// État souhaité (`on` ou `off`)
        state: String,
    },
    /// Génère une configuration Unbound DNSSEC durcie (avec DoT européen optionnel)
    UnboundConf {
        #[arg(long, default_value = "10.73.0.1")]
        listen: std::net::IpAddr,
        #[arg(long, default_value_t = 5353)]
        port: u16,
        #[arg(long)]
        rpz_file: Option<String>,
        #[arg(long)]
        dot_eu: bool,
    },
}

#[derive(Subcommand)]
enum EgressSiteCmd {
    /// Liste les passerelles de site configurées
    List,
    /// Ajoute ou met à jour une passerelle de site (`SiteGateway`)
    Add {
        site_id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        gateway: String,
        #[arg(long = "route")]
        routes: Vec<Ipv4Net>,
        #[arg(long = "allow-site")]
        allow_sites: Vec<String>,
        #[arg(long, default_value_t = true)]
        egress_via_parent: bool,
    },
    /// Supprime une passerelle de site
    Rm { site_id: String },
}

#[derive(Subcommand)]
enum OidcCmd {
    /// Définit l'émetteur OIDC (ex. https://sso.example.org/realms/homelab) et le client public
    Set {
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        client_id: String,
        /// Groupe (claim `groups`) autorisé à s'enrôler (répétable) ; sans --group ni --email : tout utilisateur du realm
        #[arg(long = "group")]
        groups: Vec<String>,
        /// E-mail autorisé (répétable)
        #[arg(long = "email")]
        emails: Vec<String>,
    },
    /// Affiche la configuration OIDC
    Show,
    /// Supprime la configuration OIDC (les nouvelles invitations ne l'exigeront plus)
    Clear,
}

fn main() {
    let cli = Cli::parse();
    init_logging(cli.verbose);
    if let Err(e) = run(cli) {
        eprintln!("erreur : {e:#}");
        std::process::exit(1);
    }
}

fn init_logging(verbose: u8) {
    use tracing_subscriber::EnvFilter;
    let level = match verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let filter = if std::env::var_os("RUST_LOG").is_some() {
        EnvFilter::from_default_env()
    } else {
        EnvFilter::new(level)
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn run(cli: Cli) -> Result<()> {
    let dir = cli
        .state_dir
        .or_else(|| {
            std::env::var_os("MESH_STATE_DIR")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(mesh_platform::default_state_dir);
    let ep = mesh_ipc::default_endpoint();
    let _ = MESH_SEL.set(cli.mesh.clone().filter(|s| !s.trim().is_empty()));
    match cli.cmd {
        Cmd::Init {
            mesh_name,
            cidr,
            name,
            port,
            routes,
        } => {
            let node_name = name.unwrap_or_else(mesh_daemon::hostname);
            let cert = mesh_node::init_mesh(
                &dir,
                &InitOptions {
                    mesh_name: mesh_name.clone(),
                    cidr,
                    node_name,
                    listen_port: port,
                    routes,
                },
            )?;
            eprintln!("Mesh « {mesh_name} » créé dans {}", dir.display());
            eprintln!("Nœud : {} ({})", cert.name, cert.node_id);
            eprintln!("IP mesh : {}", cert.mesh_ip);
            eprintln!(
                "Prochaine étape : `mesh daemon` (root) puis `mesh up`, et `mesh invite` pour ajouter des nœuds."
            );
            Ok(())
        }
        Cmd::Request { name, port } => {
            let token = mesh_node::create_join_request(&dir, &name, port)?;
            eprintln!(
                "Demande d'adhésion créée. Transmettez ce token à l'autorité (`mesh admit`) :"
            );
            println!("{token}");
            Ok(())
        }
        Cmd::Admit {
            token,
            ip,
            routes,
            seeds,
            ttl_days,
            ttl_secs,
        } => {
            let (cert, bundle) = mesh_node::admit(
                &dir,
                &token,
                &AdmitOptions {
                    ip,
                    routes,
                    roles: vec![],
                    seeds,
                    ttl_days,
                    ttl_secs,
                    owner: None,
                    replace_name: None,
                },
            )?;
            eprintln!(
                "Nœud admis : {} ({}) -> {} (série {})",
                cert.name,
                cert.node_id.short(),
                cert.mesh_ip,
                cert.serial
            );
            eprintln!("Transmettez ce token au nœud (`mesh join`) :");
            println!("{bundle}");
            Ok(())
        }
        Cmd::Apply { token } => {
            let cert = mesh_node::join(&dir, &token)?;
            eprintln!("Mesh rejoint : {} -> {}", cert.name, cert.mesh_ip);
            eprintln!("Lancez `mesh up` pour démarrer le mesh.");
            Ok(())
        }
        Cmd::Join {
            invite,
            name,
            replace,
        } => {
            if invite.trim().starts_with(mesh_core::ADMISSION_PREFIX) {
                let cert = mesh_node::join(&dir, &invite)?;
                eprintln!("Mesh rejoint : {} -> {}", cert.name, cert.mesh_ip);
                return Ok(());
            }
            let r = ipc(
                &ep,
                Request::Join {
                    invite: invite.trim().to_string(),
                    name,
                    replace,
                },
            )?;
            if let Some(p) = r.prompt {
                // Adhésion en attente de l'humain : le démon continue en arrière-plan.
                eprintln!("Authentification requise. Ouvrez dans un navigateur :");
                eprintln!(
                    "  {}",
                    p.verification_uri_complete
                        .as_deref()
                        .unwrap_or(&p.verification_uri)
                );
                eprintln!(
                    "Code de l'appareil : {}  (valable {} s)",
                    p.user_code, p.expires_in
                );
                eprintln!("En attente de l'authentification…");
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    let st = ipc_all(&ep, Request::Status)?
                        .status
                        .context("réponse sans statut")?;
                    if st.state != "joining" {
                        if let Some(e) = st
                            .error
                            .filter(|_| st.state == "needs-join" || st.state == "error")
                        {
                            bail!("{e}");
                        }
                        break;
                    }
                }
            }
            eprintln!("Mesh rejoint et démarré.");
            Ok(())
        }
        Cmd::Federation {
            cmd: FedCmd::Ls { json },
        } => federation_ls(&ep, json),
        Cmd::Meshes { json } => meshes_cmd(&ep, json),
        Cmd::Leave { target } => {
            match target.or_else(|| MESH_SEL.get().cloned().flatten()) {
                Some(m) => ipc_all(
                    &ep,
                    Request::OnMesh {
                        mesh: m,
                        req: Box::new(Request::Leave),
                    },
                )?,
                None => ipc_all(&ep, Request::Leave)?,
            };
            eprintln!("Mesh quitté.");
            Ok(())
        }
        Cmd::Up => {
            ipc(&ep, Request::Up)?;
            eprintln!("Mesh démarré.");
            Ok(())
        }
        Cmd::Down => {
            ipc(&ep, Request::Down)?;
            eprintln!("Mesh arrêté.");
            Ok(())
        }
        Cmd::Invite {
            ttl,
            uses,
            qr: true,
            lan,
            can_invite,
            note,
            roles,
            ..
        } => {
            let ttl = ttl.unwrap_or_else(|| "15m".into());
            let can_invite = can_invite || roles.iter().any(|r| r == mesh_core::ROLE_INVITE);
            invite_qr(
                &ep,
                parse_ttl(&ttl)?,
                uses,
                note.unwrap_or_default(),
                can_invite,
                lan,
            )
        }
        Cmd::Invite {
            ttl,
            uses,
            routes,
            roles,
            cert_ttl,
            oidc,
            no_oidc,
            ..
        } => {
            let ttl = ttl.unwrap_or_else(|| "1h".into());
            let ttl_secs = parse_ttl(&ttl)?;
            let cert_ttl_secs = cert_ttl.as_deref().map(parse_ttl).transpose()?;
            let r = ipc(
                &ep,
                Request::InviteCreate {
                    ttl_secs,
                    max_uses: uses,
                    routes,
                    roles,
                    cert_ttl_secs,
                    require_oidc: if oidc {
                        Some(true)
                    } else if no_oidc {
                        Some(false)
                    } else {
                        None
                    },
                },
            )?;
            eprintln!(
                "Invitation valable {ttl}, {uses} utilisation(s). Sur l'autre nœud : `mesh join <invitation>`"
            );
            println!("{}", r.token.unwrap_or_default());
            Ok(())
        }
        Cmd::Discover { cmd } => discover_cmd(&mesh_state_dir(&dir)?, cmd),
        Cmd::Oidc { cmd } => match cmd {
            OidcCmd::Set {
                issuer,
                client_id,
                groups,
                emails,
            } => {
                ipc(
                    &ep,
                    Request::OidcSet {
                        issuer,
                        client_id,
                        groups,
                        emails,
                    },
                )?;
                eprintln!(
                    "OIDC configuré : les prochaines invitations exigeront l'authentification (--no-oidc pour l'éviter)."
                );
                Ok(())
            }
            OidcCmd::Show => {
                match ipc(&ep, Request::OidcShow)?.oidc {
                    None => println!("OIDC non configuré."),
                    Some(o) => {
                        println!("Émetteur  : {}", o.issuer);
                        println!("Client ID : {}", o.client_id);
                        println!(
                            "Groupes   : {}",
                            if o.groups.is_empty() {
                                "(tous)".into()
                            } else {
                                o.groups.join(", ")
                            }
                        );
                        if !o.emails.is_empty() {
                            println!("E-mails   : {}", o.emails.join(", "));
                        }
                    }
                }
                Ok(())
            }
            OidcCmd::Clear => {
                ipc(&ep, Request::OidcClear)?;
                eprintln!("Configuration OIDC supprimée.");
                Ok(())
            }
        },
        Cmd::License { cmd } => match cmd {
            LicenseCmd::Status => {
                match mesh_node::license::status_summary(&dir) {
                    None => {
                        println!(
                            "Aucune licence installée dans {} (palier Free par défaut ≤ 10 machines).",
                            dir.display()
                        );
                        println!("Pour activer un certificat : mesh license set <rmlic1.…>");
                    }
                    Some((pol, active, url)) => {
                        println!("Code réseau : {}", pol.network_code);
                        println!("Palier      : {}", pol.plan.as_str());
                        println!("Statut      : {}", pol.status.as_str());
                        println!("Quota       : {active} / {} machines", pol.max_devices);
                        println!(
                            "Débit       : {}",
                            if pol.bandwidth_kbps == 0 {
                                "illimité".to_string()
                            } else {
                                format!("bridé à {} Kbit/s", pol.bandwidth_kbps)
                            }
                        );
                        println!(
                            "Expiration  : {}",
                            if pol.expires_at == 0 {
                                "illimitée".to_string()
                            } else {
                                pol.expires_at.to_string()
                            }
                        );
                        println!("Gestion     : {url}");
                        if let Some(n) = pol.notice {
                            println!("Note        : {n}");
                        }
                    }
                }
                Ok(())
            }
            LicenseCmd::Set { token } => {
                let body = mesh_node::license::save_license_cert(&dir, &token)?;
                println!(
                    "Licence enregistrée : {} (palier {}, quota {} machines).",
                    body.network_code,
                    body.plan.as_str(),
                    body.max_devices
                );
                println!(
                    "Gestion / upgrade : {}",
                    mesh_node::license::billing_url(&body.network_code)
                );
                Ok(())
            }
            LicenseCmd::Upgrade => {
                match mesh_node::license::status_summary(&dir) {
                    Some((_, _, url)) => println!("Renouvellement / upgrade : {url}"),
                    None => println!("Offres & tarifs : https://vpn.mortier.live/#tarifs"),
                }
                Ok(())
            }
        },
        Cmd::Consent { cmd } => match cmd {
            ConsentCmd::List => {
                let r = ipc(&ep, Request::ConsentList)?;
                let snap = r.consents.unwrap_or_default();
                println!(
                    "Mode sans écran (unattended) : {}",
                    if snap.unattended {
                        "oui"
                    } else {
                        "non (consentement explicite requis)"
                    }
                );
                if snap.pending.is_empty() {
                    println!("Demandes en attente : aucune");
                } else {
                    println!("Demandes en attente :");
                    for p in &snap.pending {
                        println!(
                            "  - {} | admin={} | type={} | durée={}s | expire={}",
                            p.request_id, p.admin_name, p.kind, p.requested_ttl_secs, p.expires_at
                        );
                    }
                }
                if snap.active.is_empty() {
                    println!("Sessions actives    : aucune");
                } else {
                    println!("Sessions actives :");
                    for a in &snap.active {
                        println!(
                            "  - {} | admin={} | type={} | expire={}",
                            a.request_id, a.admin_name, a.kind, a.expires_at
                        );
                    }
                }
                Ok(())
            }
            ConsentCmd::Accept { id, ttl } => {
                let ttl_secs = ttl.as_deref().map(parse_ttl_secs).transpose()?;
                ipc(
                    &ep,
                    Request::ConsentAccept {
                        id: id.clone(),
                        ttl_secs,
                    },
                )?;
                println!("Consentement « {id} » accepté : accès ouvert dans ServiceGuard.");
                Ok(())
            }
            ConsentCmd::Deny { id } => {
                ipc(&ep, Request::ConsentDeny { id: id.clone() })?;
                println!("Consentement « {id} » refusé.");
                Ok(())
            }
            ConsentCmd::Revoke { id } => {
                let r = ipc(&ep, Request::ConsentRevoke { id })?;
                let n = r.token.unwrap_or_else(|| "0".into());
                println!("{n} session(s) de prise de contrôle révoquée(s).");
                Ok(())
            }
            ConsentCmd::Request { target, kind, ttl } => {
                let ttl_secs = Some(parse_ttl_secs(&ttl)?);
                let r = ipc(
                    &ep,
                    Request::ConsentRequest {
                        target: target.clone(),
                        kind: kind.clone(),
                        ttl_secs,
                    },
                )?;
                let req_id = r.token.unwrap_or_default();
                println!(
                    "Demande de prise de contrôle ({kind}) envoyée à « {target} » (id : {req_id}). En attente du consentement de l'Endpoint."
                );
                Ok(())
            }
        },
        Cmd::Role { cmd } => match cmd {
            RoleCmd::Set {
                node,
                role,
                id_token,
            } => {
                let parsed: mesh_core::NodeRole =
                    role.parse().map_err(|e: String| anyhow::anyhow!("{e}"))?;
                if let Some(tok) = id_token {
                    let (rec, id) = mesh_node::policy::elevate_role_with_oidc(
                        &dir,
                        &node,
                        parsed,
                        &tok,
                        None,
                        mesh_core::now_secs(),
                    )?;
                    println!(
                        "Rôle de « {} » défini à {} par SSO ({}).",
                        rec.name,
                        rec.node_role(),
                        id.owner
                    );
                } else {
                    let r = ipc(
                        &ep,
                        Request::Grant {
                            target: node.clone(),
                            role: parsed.as_str().into(),
                            remove: false,
                        },
                    )?;
                    let roles = r
                        .nodes
                        .and_then(|n| n.into_iter().next())
                        .map(|n| n.roles.join(", "))
                        .unwrap_or_default();
                    println!("Rôle structurel de « {node} » défini à {parsed} (rôles : {roles}).");
                }
                Ok(())
            }
        },
        Cmd::Policy { cmd } => match cmd {
            PolicyCmd::Show => {
                if let Some(pol) = mesh_node::policy::load_network_policy(&dir) {
                    println!("Politique réseau (v{}) :", pol.version);
                    println!(
                        "  Ancres          : {}",
                        if pol.anchor_urls.is_empty() {
                            "(aucune)".into()
                        } else {
                            pol.anchor_urls.join(", ")
                        }
                    );
                    println!("  Rôle par défaut : {}", pol.default_role);
                    println!(
                        "  Consentement    : {} (TTL {}s)",
                        if pol.require_remote_consent {
                            "requis"
                        } else {
                            "facultatif"
                        },
                        pol.consent_ttl_secs
                    );
                    if let Some(sso) = &pol.sso {
                        println!(
                            "  SSO             : {} ({}, groupes admin : {:?})",
                            sso.provider, sso.issuer, sso.admin_groups
                        );
                    }
                    if let Some(eg) = &pol.egress {
                        println!(
                            "  Egress          : mode={}, kill_switch_locked={}, filtrage={}, sites={}",
                            eg.mode,
                            eg.kill_switch_locked,
                            eg.filter.enabled,
                            eg.site_gateways.len()
                        );
                    }
                    if let Some(acl) = &pol.health_acl {
                        println!(
                            "  ACL Santé       : preset={} ({}), défaut={:?}, règles={}",
                            acl.active_preset,
                            acl.active_preset.label(),
                            acl.default_action,
                            acl.flow_rules.len()
                        );
                    }
                } else {
                    println!("Aucune NetworkPolicy définie localement.");
                }
                if let Ok(Some(mdm)) = mesh_node::mdm::load_mdm_policy() {
                    println!(
                        "Politique MDM verrouillée ({}) :",
                        mesh_node::mdm::default_mdm_policy_path().display()
                    );
                    println!("  Réseau verrouillé : {}", mdm.locked_network);
                    println!("  Ancre verrouillée : {}", mdm.locked_anchor);
                    println!("  Rôle forcé        : {}", mdm.forced_role);
                    println!("  Unattended        : {}", mdm.unattended);
                    println!("  Kill-Switch lock  : {}", mdm.is_kill_switch_locked());
                }
                Ok(())
            }
            PolicyCmd::Preset {
                profile,
                dry_run,
                json,
            } => {
                let parsed: mesh_core::HealthProfile = profile
                    .parse()
                    .map_err(|e: String| anyhow::anyhow!("{e}"))?;
                let acl = mesh_core::HealthAclPolicy::for_preset(parsed);
                acl.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
                if dry_run {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&acl)?);
                    } else {
                        println!(
                            "Aperçu du profil ACL Santé « {} » ({}) :",
                            parsed,
                            parsed.label()
                        );
                        println!(
                            "  Politique par défaut : fail-closed ({:?})",
                            acl.default_action
                        );
                        if let Some(r) = acl.profile_rules(parsed) {
                            println!(
                                "  Internet direct      : {}",
                                if r.allow_direct_internet {
                                    "autorisé"
                                } else {
                                    "interdit"
                                }
                            );
                            println!(
                                "  Internet via Egress  : {}",
                                if r.allow_egress_internet {
                                    "autorisé"
                                } else {
                                    "interdit"
                                }
                            );
                            println!(
                                "  Prise en main        : {} (consentement={}, TTL max={}s)",
                                if r.allow_remote_control {
                                    "autorisée"
                                } else {
                                    "interdite"
                                },
                                r.require_remote_consent,
                                r.max_remote_ttl_secs
                            );
                            println!(
                                "  Transfert fichiers   : {}",
                                if r.allow_file_transfer {
                                    "consenti"
                                } else {
                                    "interdit"
                                }
                            );
                        }
                    }
                    return Ok(());
                }
                let node = mesh_node::load(&dir)?;
                let updated = mesh_node::policy::apply_health_preset(
                    &dir,
                    parsed,
                    node.mesh.mesh_id,
                    Some(node.config.node_id),
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&updated)?);
                } else {
                    println!(
                        "Profil ACL Santé « {} » ({}) appliqué sur le mesh « {} » (NetworkPolicy v{}, fail-closed).",
                        parsed,
                        parsed.label(),
                        node.mesh.name,
                        updated.version
                    );
                }
                Ok(())
            }
        },
        Cmd::Audit { cmd } => match cmd {
            AuditCmd::Verify { file, json } => {
                let res = if let Some(path) = file {
                    let store =
                        mesh_audit::AuditStore::open(path, mesh_audit::RetentionPolicy::default());
                    store.verify(None)
                } else {
                    mesh_node::policy::verify_signed_audit(&dir)
                };
                match res {
                    Ok(report) => {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&report)?);
                        } else {
                            println!(
                                "Chaîne d'audit VALIDE : {} entrée(s) vérifiée(s) (seq {:?}..={:?}, dernier hash : {}).",
                                report.entries_checked,
                                report.first_seq,
                                report.last_seq,
                                report.last_hash.as_deref().unwrap_or("(vide)")
                            );
                        }
                        Ok(())
                    }
                    Err(e) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "valid": false,
                                    "error": e.to_string(),
                                }))?
                            );
                        }
                        anyhow::bail!("intégrité de la chaîne d'audit compromise : {e}");
                    }
                }
            }
            AuditCmd::Export {
                format,
                file,
                hostname,
            } => {
                let fmt = format.trim().to_ascii_lowercase();
                let host = hostname.unwrap_or_else(|| {
                    mesh_node::load(&dir)
                        .map(|n| n.config.name)
                        .unwrap_or_else(|_| "rust-mesh".into())
                });
                let output = match fmt.as_str() {
                    "json" | "jsonl" => {
                        if let Some(path) = file {
                            mesh_audit::AuditStore::open(
                                path,
                                mesh_audit::RetentionPolicy::default(),
                            )
                            .export_jsonl()?
                        } else {
                            mesh_node::policy::export_signed_audit_jsonl(&dir)?
                        }
                    }
                    "syslog" | "rfc5424" => {
                        if let Some(path) = file {
                            mesh_audit::AuditStore::open(
                                path,
                                mesh_audit::RetentionPolicy::default(),
                            )
                            .export_syslog_rfc5424(&host, "rust-mesh")?
                        } else {
                            mesh_node::policy::export_signed_audit_syslog(&dir, &host)?
                        }
                    }
                    "cef" => {
                        if let Some(path) = file {
                            mesh_audit::AuditStore::open(
                                path,
                                mesh_audit::RetentionPolicy::default(),
                            )
                            .export_cef(env!("CARGO_PKG_VERSION"))?
                        } else if let Ok(r) = ipc(&ep, Request::AuditExportCef) {
                            r.audit_export.unwrap_or_default()
                        } else {
                            mesh_node::policy::export_signed_audit_cef(
                                &dir,
                                env!("CARGO_PKG_VERSION"),
                            )?
                        }
                    }
                    other => anyhow::bail!(
                        "format d'export inconnu « {other} » (attendu : jsonl, syslog ou cef)"
                    ),
                };
                print!("{output}");
                Ok(())
            }
            AuditCmd::Forward {
                sink,
                file,
                hostname,
            } => {
                if let Some(path) = file {
                    let parsed = mesh_node::policy::parse_siem_sink(&sink)?;
                    let host = hostname.unwrap_or_else(|| "rust-mesh".into());
                    let store =
                        mesh_audit::AuditStore::open(path, mesh_audit::RetentionPolicy::default());
                    let entries = store.load_entries()?;
                    if let Some(last) = entries.last() {
                        store.forward_entry(last, &parsed, &host)?;
                        println!(
                            "Dernière entrée d'audit (seq={}) expédiée vers {sink}.",
                            last.payload.seq
                        );
                    } else {
                        println!("Journal d'audit vide : rien à expédier.");
                    }
                } else {
                    let r = ipc(&ep, Request::AuditForwardSiem { sink: sink.clone() })?;
                    if r.token.as_deref() == Some("empty") {
                        println!("Journal d'audit vide : rien à expédier.");
                    } else {
                        println!("Dernière entrée d'audit expédiée vers {sink}.");
                    }
                }
                Ok(())
            }
        },
        Cmd::Modules { cmd } => match cmd {
            ModulesCmd::List { json } | ModulesCmd::Status { json } => {
                let r = ipc(&ep, Request::ModulesList)?;
                let snap = r.modules_status.unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&snap)?);
                } else {
                    print_modules_snapshot(&snap);
                }
                Ok(())
            }
            ModulesCmd::Verify { json } => {
                let r = ipc(&ep, Request::ModulesVerify)?;
                let snap = r.modules_status.unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&snap)?);
                } else {
                    print_modules_snapshot(&snap);
                }
                let failed: Vec<&str> = snap
                    .modules
                    .iter()
                    .filter(|m| m.enabled && !m.verified)
                    .map(|m| m.id.as_str())
                    .collect();
                if !failed.is_empty() {
                    bail!(
                        "vérification intégrité échouée pour : {}",
                        failed.join(", ")
                    );
                }
                Ok(())
            }
        },
        Cmd::AdminGui { listen, no_open } => {
            let bin_name = if cfg!(windows) {
                "mesh-admin-gui.exe"
            } else {
                "mesh-admin-gui"
            };
            let candidate = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join(bin_name)))
                .filter(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from(bin_name));
            let mut cmd = std::process::Command::new(&candidate);
            cmd.arg("--listen").arg(&listen);
            if !no_open {
                cmd.arg("--open");
            }
            cmd.env("RUSTMESH_IPC_SOCKET", &ep);
            let status = cmd.status().with_context(|| {
                format!(
                    "impossible de lancer le sidecar `{}` (vérifiez qu'il est installé à côté de `mesh` ou dans le PATH)",
                    candidate.display()
                )
            })?;
            if !status.success() {
                bail!("mesh-admin-gui s'est terminé avec le code {status}");
            }
            Ok(())
        }
        Cmd::Quarantine {
            target,
            reason,
            no_forensic,
        } => {
            ipc(
                &ep,
                Request::Quarantine {
                    target: target.clone(),
                    reason,
                    allow_admin_forensic: Some(!no_forensic),
                },
            )?;
            println!("Nœud « {target} » placé en quarantaine anti-ransomware.");
            Ok(())
        }
        Cmd::Unquarantine { target } => {
            ipc(
                &ep,
                Request::Unquarantine {
                    target: target.clone(),
                },
            )?;
            println!("Quarantaine levée pour « {target} ».");
            Ok(())
        }
        Cmd::Egress { cmd } => match cmd {
            EgressCmd::Status { json } => {
                let r = ipc(&ep, Request::EgressStatus)?;
                let st = r.egress_status.unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("Ceinture Egress :");
                    println!("  Mode              : {}", st.mode);
                    println!(
                        "  Kill-Switch lock  : {}",
                        if st.kill_switch_locked {
                            "verrouillé"
                        } else {
                            "libre"
                        }
                    );
                    println!(
                        "  Kill-Switch OS    : {}",
                        if st.kill_switch_applied {
                            "appliqué"
                        } else {
                            "inactif"
                        }
                    );
                    println!(
                        "  Proxy DNS Egress  : {}",
                        if st.dns_proxy_running {
                            "actif"
                        } else {
                            "arrêté"
                        }
                    );
                    println!(
                        "  Passerelle active : {}",
                        st.active_gateway.as_deref().unwrap_or("(aucune)")
                    );
                    println!(
                        "  Filtrage sans MITM: {}",
                        if st.filter_enabled {
                            "actif"
                        } else {
                            "inactif"
                        }
                    );
                    println!("  Passerelles site  : {}", st.site_gateways_count);
                    println!(
                        "  Paquets / alertes : {} autorisés, {} bloqués, {} alertes upload",
                        st.stats.allowed, st.blocked_packets, st.upload_alerts
                    );
                }
                Ok(())
            }
            EgressCmd::Show { json } => {
                let r = ipc(&ep, Request::EgressPolicyShow)?;
                let pol = r.egress_policy.unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&pol)?);
                } else {
                    println!("Politique Egress :");
                    println!("  Mode              : {}", pol.mode);
                    println!(
                        "  Passerelles       : {}",
                        if pol.egress_gateways.is_empty() {
                            "(auto)".into()
                        } else {
                            pol.egress_gateways.join(", ")
                        }
                    );
                    println!("  Kill-Switch lock  : {}", pol.kill_switch_locked);
                    println!("  LAN autorisé      : {}", pol.allow_lan);
                    println!("  Filtrage actif    : {}", pol.filter.enabled);
                    println!(
                        "  DNS amont         : {:?} (port {}, DNSSEC={})",
                        pol.filter.upstream_dns,
                        pol.filter.upstream_port,
                        pol.filter.require_dnssec
                    );
                    println!(
                        "  Anti-contournement: DoT={}, DoH={}, DNS direct={}",
                        pol.filter.block_dot, pol.filter.block_doh, pol.filter.block_direct_dns
                    );
                    println!(
                        "  SNI passif        : {}, IP brutes bloquées={}, ports TCP={:?}",
                        pol.filter.sni_inspection,
                        pol.filter.block_raw_ip_connections,
                        pol.filter.allowed_tcp_ports
                    );
                    println!(
                        "  Seuil upload      : {} Mo/h",
                        pol.filter.upload_alert_mb_per_hour
                    );
                    println!(
                        "  Liste blanche ({}) : {:?}",
                        pol.filter.whitelist_domains.len(),
                        pol.filter.whitelist_domains
                    );
                    println!(
                        "  Liste noire ({})   : {:?}",
                        pol.filter.blacklist_domains.len(),
                        pol.filter.blacklist_domains
                    );
                    println!("  Sites ({})         :", pol.site_gateways.len());
                    for s in &pol.site_gateways {
                        println!(
                            "    - {} ({}) via {} routes={:?} acl={:?}",
                            s.site_id,
                            s.site_name,
                            s.gateway_node,
                            s.advertised_routes,
                            s.allowed_peer_sites
                        );
                    }
                }
                Ok(())
            }
            EgressCmd::Mode {
                mode,
                gateways,
                lock_kill_switch,
                allow_lan,
            } => {
                let parsed: mesh_core::EgressMode =
                    mode.parse().map_err(|e: String| anyhow::anyhow!("{e}"))?;
                let mut pol = ipc(&ep, Request::EgressPolicyShow)?
                    .egress_policy
                    .unwrap_or_default();
                pol.mode = parsed;
                if !gateways.is_empty() {
                    pol.egress_gateways = gateways;
                }
                if let Some(lock) = lock_kill_switch {
                    pol.kill_switch_locked = lock;
                }
                if let Some(lan) = allow_lan {
                    pol.allow_lan = lan;
                }
                ipc(
                    &ep,
                    Request::EgressPolicySet {
                        policy: pol.clone(),
                    },
                )?;
                eprintln!(
                    "Mode Egress mis à jour : {} (kill_switch_locked={}).",
                    pol.mode, pol.kill_switch_locked
                );
                Ok(())
            }
            EgressCmd::Filter {
                enable,
                preset_health,
                upstreams,
                upstream_port,
                block_dot,
                block_doh,
                block_direct_dns,
                block_raw_ip,
                sni,
                upload_alert_mb,
            } => {
                let mut pol = ipc(&ep, Request::EgressPolicyShow)?
                    .egress_policy
                    .unwrap_or_default();
                if preset_health {
                    pol.filter = mesh_core::EgressFilterPolicy::health_preset();
                }
                if let Some(v) = enable {
                    pol.filter.enabled = v;
                }
                if !upstreams.is_empty() {
                    pol.filter.upstream_dns = upstreams;
                }
                if let Some(p) = upstream_port {
                    pol.filter.upstream_port = p;
                }
                if let Some(v) = block_dot {
                    pol.filter.block_dot = v;
                }
                if let Some(v) = block_doh {
                    pol.filter.block_doh = v;
                }
                if let Some(v) = block_direct_dns {
                    pol.filter.block_direct_dns = v;
                }
                if let Some(v) = block_raw_ip {
                    pol.filter.block_raw_ip_connections = v;
                }
                if let Some(v) = sni {
                    pol.filter.sni_inspection = v;
                }
                if let Some(mb) = upload_alert_mb {
                    pol.filter.upload_alert_mb_per_hour = mb;
                }
                ipc(
                    &ep,
                    Request::EgressPolicySet {
                        policy: pol.clone(),
                    },
                )?;
                eprintln!(
                    "Politique de filtrage Egress mise à jour (actif={}).",
                    pol.filter.enabled
                );
                Ok(())
            }
            EgressCmd::AllowDomain { domain, remove } => {
                let mut pol = ipc(&ep, Request::EgressPolicyShow)?
                    .egress_policy
                    .unwrap_or_default();
                if remove {
                    pol.filter
                        .whitelist_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain));
                } else if !pol
                    .filter
                    .whitelist_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&domain))
                {
                    pol.filter.whitelist_domains.push(domain.clone());
                }
                ipc(&ep, Request::EgressPolicySet { policy: pol })?;
                eprintln!(
                    "Domaine « {domain} » {} de la liste blanche.",
                    if remove { "retiré" } else { "ajouté" }
                );
                Ok(())
            }
            EgressCmd::BlockDomain { domain, remove } => {
                let mut pol = ipc(&ep, Request::EgressPolicyShow)?
                    .egress_policy
                    .unwrap_or_default();
                if remove {
                    pol.filter
                        .blacklist_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&domain));
                } else if !pol
                    .filter
                    .blacklist_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&domain))
                {
                    pol.filter.blacklist_domains.push(domain.clone());
                }
                ipc(&ep, Request::EgressPolicySet { policy: pol })?;
                eprintln!(
                    "Domaine « {domain} » {} de la liste noire.",
                    if remove { "retiré" } else { "ajouté" }
                );
                Ok(())
            }
            EgressCmd::Site { cmd } => match cmd {
                EgressSiteCmd::List => {
                    let pol = ipc(&ep, Request::EgressPolicyShow)?
                        .egress_policy
                        .unwrap_or_default();
                    if pol.site_gateways.is_empty() {
                        println!("Aucune passerelle de site configurée.");
                    } else {
                        for s in &pol.site_gateways {
                            println!(
                                "{} ({}) — passerelle={} routes={:?} acl={:?} egress_parent={}",
                                s.site_id,
                                s.site_name,
                                s.gateway_node,
                                s.advertised_routes,
                                s.allowed_peer_sites,
                                s.allow_egress_via_parent
                            );
                        }
                    }
                    Ok(())
                }
                EgressSiteCmd::Add {
                    site_id,
                    name,
                    gateway,
                    routes,
                    allow_sites,
                    egress_via_parent,
                } => {
                    let mut pol = ipc(&ep, Request::EgressPolicyShow)?
                        .egress_policy
                        .unwrap_or_default();
                    pol.site_gateways
                        .retain(|s| !s.site_id.eq_ignore_ascii_case(&site_id));
                    pol.site_gateways.push(mesh_core::SiteGatewayConfig {
                        site_id: site_id.clone(),
                        site_name: name.unwrap_or_else(|| site_id.clone()),
                        gateway_node: gateway,
                        advertised_routes: routes,
                        advertised_routes_v6: Vec::new(),
                        allowed_peer_sites: allow_sites,
                        allow_egress_via_parent: egress_via_parent,
                        subnet_acls: Vec::new(),
                    });
                    ipc(&ep, Request::EgressPolicySet { policy: pol })?;
                    eprintln!("Passerelle de site « {site_id} » enregistrée.");
                    Ok(())
                }
                EgressSiteCmd::Rm { site_id } => {
                    let mut pol = ipc(&ep, Request::EgressPolicyShow)?
                        .egress_policy
                        .unwrap_or_default();
                    let before = pol.site_gateways.len();
                    pol.site_gateways
                        .retain(|s| !s.site_id.eq_ignore_ascii_case(&site_id));
                    if pol.site_gateways.len() == before {
                        bail!("site « {site_id} » introuvable");
                    }
                    ipc(&ep, Request::EgressPolicySet { policy: pol })?;
                    eprintln!("Passerelle de site « {site_id} » supprimée.");
                    Ok(())
                }
            },
            EgressCmd::Events { limit, json } => {
                let events = ipc(&ep, Request::EgressEvents { limit: Some(limit) })?
                    .egress_events
                    .unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&events)?);
                } else if events.is_empty() {
                    println!("Aucun événement Egress enregistré.");
                } else {
                    for ev in &events {
                        println!(
                            "[{}] {} {} {} port={} proto={} bytes={} ({})",
                            ev.timestamp,
                            ev.action,
                            ev.endpoint_id,
                            ev.domain_or_sni.as_deref().unwrap_or("-"),
                            ev.dst_port,
                            ev.protocol,
                            ev.bytes,
                            ev.reason
                        );
                    }
                }
                Ok(())
            }
            EgressCmd::KillswitchPlan { os, iface } => {
                let target = match os {
                    Some(s) => s
                        .parse::<mesh_egress::TargetOs>()
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                    None => mesh_egress::TargetOs::current(),
                };
                let pol = mesh_node::policy::load_egress_policy(&dir).unwrap_or_default();
                let cfg = mesh_egress::KillSwitchConfig {
                    tunnel_interface: iface,
                    allow_lan: pol.allow_lan,
                    block_direct_dns: pol.filter.block_direct_dns,
                    block_dot: pol.filter.block_dot,
                    locked: pol.kill_switch_locked,
                    ..Default::default()
                };
                let plan = mesh_egress::KillSwitchPlan::build(target, &cfg);
                println!(
                    "# Kill-Switch ({}, backend={})\n{}",
                    plan.os, plan.backend, plan.ruleset
                );
                Ok(())
            }
            EgressCmd::Preset { name } => {
                let mut pol = ipc(&ep, Request::EgressPolicyShow)?
                    .egress_policy
                    .unwrap_or_default();
                match name.trim().to_ascii_lowercase().as_str() {
                    "sante-fr" | "sante" | "health" => {
                        pol.filter = mesh_core::EgressFilterPolicy::health_preset();
                    }
                    "m365" | "microsoft365" => {
                        pol.apply_microsoft365_preset();
                    }
                    "sante-m365" | "sante+m365" => {
                        pol.apply_sante_m365_bundle();
                    }
                    other => anyhow::bail!(
                        "preset Egress inconnu « {other} » (attendu : sante-fr, m365, sante-m365)"
                    ),
                }
                ipc(
                    &ep,
                    Request::EgressPolicySet {
                        policy: pol.clone(),
                    },
                )?;
                println!(
                    "Preset Egress « {name} » appliqué ({} domaine(s) en liste blanche, filtrage={}).",
                    pol.filter.whitelist_domains.len(),
                    pol.filter.enabled
                );
                Ok(())
            }
            EgressCmd::Dnssec { state } => {
                let enabled = parse_on_off(&state)?;
                let mut pol = ipc(&ep, Request::EgressPolicyShow)?
                    .egress_policy
                    .unwrap_or_default();
                pol.filter.set_dnssec(enabled);
                ipc(&ep, Request::EgressPolicySet { policy: pol })?;
                println!(
                    "Validation DNSSEC stricte Egress : {}.",
                    if enabled { "activée" } else { "désactivée" }
                );
                Ok(())
            }
            EgressCmd::UnboundConf {
                listen,
                port,
                rpz_file,
                dot_eu,
            } => {
                let conf = mesh_egress::dns_proxy::generate_unbound_dnssec_conf(
                    listen,
                    port,
                    rpz_file.as_deref(),
                    dot_eu,
                );
                print!("{conf}");
                Ok(())
            }
        },
        Cmd::Firewall { cmd } => match cmd {
            FirewallCmd::Strict { state } => {
                let enabled = parse_on_off(&state)?;
                ipc(&ep, Request::StrictFirewallSet { enabled })?;
                println!(
                    "Strict Mesh Firewall (LAN Lock) : {}.",
                    if enabled { "activé" } else { "désactivé" }
                );
                Ok(())
            }
        },
        Cmd::Fleet { cmd } => match cmd {
            FleetCmd::Inventory { json } => {
                let r = ipc(&ep, Request::AppFleetInventory)?;
                let inv = r.app_fleet_inventory.unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&inv)?);
                } else {
                    println!(
                        "Inventaire du nœud {} ({}) :",
                        inv.hostname,
                        inv.node_id.short()
                    );
                    println!(
                        "  OS / Noyau   : {} / {} ({})",
                        inv.os, inv.kernel, inv.arch
                    );
                    println!(
                        "  CPU / RAM    : {} cœur(s), {} Mo RAM, {} Go libres",
                        inv.cpu_cores, inv.total_ram_mb, inv.disk_free_gb
                    );
                    println!("  Agent        : {}", inv.agent_version);
                    println!(
                        "  Paquets      : {} installé(s)",
                        inv.installed_packages.len()
                    );
                    for p in &inv.installed_packages {
                        println!("    - {} {} ({})", p.name, p.version, p.manager);
                    }
                    println!("  Scripts      : {:?}", inv.applied_script_ids);
                }
                Ok(())
            }
            FleetCmd::Apply { dry_run, json } => {
                let r = ipc(&ep, Request::AppFleetApply { dry_run })?;
                let sum = r.app_fleet_apply.unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&sum)?);
                } else {
                    println!(
                        "App & Fleet ({}) : {} exécutée(s), {} déjà conforme(s), {} rejetée(s).",
                        if sum.dry_run { "dry-run" } else { "apply" },
                        sum.executed_actions,
                        sum.skipped_idempotent,
                        sum.rejected_untrusted
                    );
                    if !sum.planned_targets.is_empty() {
                        println!("  Cibles planifiées : {}", sum.planned_targets.join(", "));
                    }
                    for reason in &sum.rejected_reasons {
                        println!("  Rejet : {reason}");
                    }
                }
                Ok(())
            }
            FleetCmd::Sign { file, out, script } => {
                let st_dir = mesh_state_dir(&dir)?;
                let node = mesh_node::load(&st_dir)?;
                let raw = std::fs::read_to_string(&file)
                    .with_context(|| format!("lecture de {} impossible", file.display()))?;
                let is_toml = file
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
                let rendered = if script {
                    let mut spec: mesh_core::SignedAdminScript = if is_toml {
                        toml::from_str(&raw).context("manifeste SignedAdminScript TOML invalide")?
                    } else {
                        serde_json::from_str(&raw)
                            .context("manifeste SignedAdminScript JSON invalide")?
                    };
                    mesh_modules::app_fleet_runner::sign_admin_script(&node.identity, &mut spec);
                    if is_toml {
                        toml::to_string_pretty(&spec)?
                    } else {
                        serde_json::to_string_pretty(&spec)?
                    }
                } else {
                    let mut spec: mesh_core::SignedPackageSpec = if is_toml {
                        toml::from_str(&raw).context("manifeste SignedPackageSpec TOML invalide")?
                    } else {
                        serde_json::from_str(&raw)
                            .context("manifeste SignedPackageSpec JSON invalide")?
                    };
                    mesh_modules::app_fleet_runner::sign_package_spec(&node.identity, &mut spec);
                    if is_toml {
                        toml::to_string_pretty(&spec)?
                    } else {
                        serde_json::to_string_pretty(&spec)?
                    }
                };
                if let Some(dest) = out {
                    std::fs::write(&dest, format!("{rendered}\n"))
                        .with_context(|| format!("écriture de {} impossible", dest.display()))?;
                    eprintln!("Manifeste signé Ed25519 écrit dans {}.", dest.display());
                } else {
                    println!("{rendered}");
                }
                Ok(())
            }
        },
        Cmd::Remote { cmd } => {
            let (peer_str, kind, payload) = match cmd {
                RemoteCmd::Cursor { peer, coords } => (peer, "cursor".to_string(), coords),
                RemoteCmd::Annotate { peer, spec } => (peer, "annotate".to_string(), spec),
                RemoteCmd::Chat { peer, message } => (peer, "chat".to_string(), message),
                RemoteCmd::Ls { peer, path } => (peer, "ls".to_string(), path),
            };
            let peer_id = resolve_cli_peer_node_id(&ep, &peer_str)?;
            ipc(
                &ep,
                Request::RemoteSupportPing {
                    peer: peer_id,
                    kind: kind.clone(),
                    payload,
                },
            )?;
            println!("Action support « {kind} » transmise et auditée pour {peer_id}.");
            Ok(())
        }
        Cmd::Chat { cmd } => match cmd {
            ChatCmd::Send { target, message } => {
                let r = ipc(
                    &ep,
                    Request::ChatSend {
                        channel: target.clone(),
                        body: message,
                    },
                )?;
                let count = r.chat_messages.map(|m| m.len()).unwrap_or(0);
                println!(
                    "Message P2P signé envoyé sur « {target} » ({count} message(s) dans le canal)."
                );
                Ok(())
            }
            ChatCmd::History { target, json } => {
                let r = ipc(
                    &ep,
                    Request::ChatHistory {
                        channel: target.unwrap_or_default(),
                    },
                )?;
                let msgs = r.chat_messages.unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&msgs)?);
                } else if msgs.is_empty() {
                    println!("Aucun message P2P enregistré.");
                } else {
                    for m in &msgs {
                        let sender = m
                            .sender_identity
                            .as_ref()
                            .map(|i| i.display_name.as_str())
                            .unwrap_or("pair");
                        println!(
                            "[{}] {} ({}): {}",
                            m.sent_at_unix_ms,
                            sender,
                            m.sender_node.short(),
                            m.body
                        );
                    }
                }
                Ok(())
            }
            ChatCmd::Call {
                peer,
                video,
                screen,
            } => {
                let r = ipc(
                    &ep,
                    Request::CallAction {
                        kind: "call".into(),
                        target: peer.clone(),
                        audio: true,
                        video,
                        screen,
                    },
                )?;
                let cid = r.token.unwrap_or_default();
                println!(
                    "Appel P2P overlay-only démarré vers « {peer} » (call_id={}, video={}, screen={}).",
                    cid, video, screen
                );
                Ok(())
            }
            ChatCmd::Hangup { call_id } => {
                ipc(
                    &ep,
                    Request::CallAction {
                        kind: "hangup".into(),
                        target: call_id.clone(),
                        audio: false,
                        video: false,
                        screen: false,
                    },
                )?;
                println!("Appel « {call_id} » raccroché.");
                Ok(())
            }
        },
        Cmd::SiSouverain { cmd } => match cmd {
            SiSouverainCmd::Init {
                domain,
                bind_ip,
                admin_email,
                matrix,
                entra_id,
                out_dir,
            } => {
                let cfg = mesh_core::si_souverain::SiSouverainConfig {
                    variant: if matrix {
                        mesh_core::si_souverain::CollaborationVariant::OpenCloudMatrix
                    } else {
                        mesh_core::si_souverain::CollaborationVariant::NextcloudHubTalk
                    },
                    enable_matrix_element: matrix,
                    domain,
                    mesh_bind_ip: bind_ip,
                    admin_email,
                    entra_id_federation: entra_id,
                };
                cfg.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
                std::fs::create_dir_all(&out_dir)?;
                let env_path = out_dir.join(".env.si-souverain");
                let compose_path = out_dir.join("compose.override.yml");
                let unbound_path = out_dir.join("unbound-si-souverain-zone.conf");
                std::fs::write(&env_path, cfg.render_env_file())?;
                std::fs::write(&compose_path, cfg.render_compose_override())?;
                std::fs::write(&unbound_path, cfg.render_unbound_local_zone())?;
                println!(
                    "Pack SI Souverain On-Premise initialisé dans {} :",
                    out_dir.display()
                );
                println!("  - {}", env_path.display());
                println!("  - {}", compose_path.display());
                println!("  - {}", unbound_path.display());
                println!("Endpoints overlay :");
                for (svc, url) in cfg.service_endpoints() {
                    println!("  {svc}: {url}");
                }
                Ok(())
            }
        },
        Cmd::Revoke { target, reason } => {
            ipc(
                &ep,
                Request::Revoke {
                    target: target.clone(),
                    reason,
                },
            )?;
            eprintln!("Nœud « {target} » révoqué : la liste est diffusée aux pairs connectés.");
            Ok(())
        }
        Cmd::Grant {
            target,
            role,
            remove,
        } => {
            let r = ipc(
                &ep,
                Request::Grant {
                    target: target.clone(),
                    role: role.clone(),
                    remove,
                },
            )?;
            let roles = r
                .nodes
                .and_then(|n| n.into_iter().next())
                .map(|n| n.roles.join(", "))
                .unwrap_or_default();
            eprintln!(
                "Rôle « {role} » {} pour « {target} » (rôles : {roles}).",
                if remove { "retiré" } else { "accordé" }
            );
            eprintln!(
                "Effectif au prochain renouvellement du certificat : `mesh renew` sur ce nœud pour le hâter."
            );
            Ok(())
        }
        Cmd::Tag {
            target,
            tag,
            remove,
        } => {
            let norm = mesh_core::normalize_tag(&tag).ok_or_else(|| {
                anyhow::anyhow!(
                    "étiquette invalide : « {tag} » (1..=32 caractères parmi [a-z0-9_-])"
                )
            })?;
            let r = ipc(
                &ep,
                Request::Grant {
                    target: target.clone(),
                    role: norm.clone(),
                    remove,
                },
            )?;
            let roles = r
                .nodes
                .and_then(|n| n.into_iter().next())
                .map(|n| n.roles.join(", "))
                .unwrap_or_default();
            eprintln!(
                "Étiquette « {norm} » {} pour « {target} » (rôles : {roles}).",
                if remove { "retirée" } else { "posée" }
            );
            eprintln!(
                "Effective au prochain renouvellement du certificat : `mesh renew` sur ce nœud pour le hâter."
            );
            Ok(())
        }
        Cmd::Frost { cmd } => frost_cmd(&mesh_state_dir(&dir)?, cmd),
        Cmd::Recover { with_shares } => recover_cmd(&mesh_state_dir(&dir)?, &with_shares),
        Cmd::Renew => {
            ipc(&ep, Request::Renew)?;
            eprintln!(
                "Renouvellement demandé (suivre les journaux du démon ; `mesh show` affiche les rôles)."
            );
            Ok(())
        }
        Cmd::Share {
            state,
            sub,
            port,
            proto,
            dir,
            allow,
            write,
        } => match state.as_deref() {
            Some("ssh") if proto.is_none() => share_ssh_cmd(&ep, sub, port, allow),
            Some("screen") => share_screen_cmd(&ep, sub, proto, port, allow),
            _ if sub.is_some() || port.is_some() || proto.is_some() => {
                bail!(
                    "usage : `mesh share on|off` (fichiers), `mesh share ssh on|off [--port N]` ou `mesh share screen on|off [--proto vnc|rdp] [--port N]`"
                )
            }
            _ => share_cmd(&ep, state, dir, allow, write),
        },
        Cmd::Ssh { cmd } => ssh_cmd(&ep, cmd),
        Cmd::Screen { node } => screen_cmd(&ep, &node),
        Cmd::Files { cmd } => files_cmd(&ep, cmd),
        Cmd::Exit { cmd } => exit_cmd(&ep, cmd),
        Cmd::Dns { cmd } => dns_cmd(&ep, cmd),
        Cmd::Ipv6 { cmd } => ipv6_cmd(&ep, cmd),
        Cmd::Nodes { json } => nodes(&ep, json),
        Cmd::Show { node: None } => show(&mesh_state_dir(&dir)?),
        Cmd::Show { node: Some(t) } => show_node(&mesh_state_dir(&dir)?, &t),
        Cmd::Status { json } => status(&ep, json),
        Cmd::Ready => ready(&ep),
        Cmd::Daemon => daemon(dir, ep),
    }
}

fn frost_cmd(state_dir: &std::path::Path, cmd: FrostCmd) -> Result<()> {
    match cmd {
        FrostCmd::Dkg { out_dir } => {
            let bundles = mesh_node::frost::init_frost_quorum(state_dir)?;
            let out = out_dir.unwrap_or_else(|| state_dir.to_path_buf());
            std::fs::create_dir_all(&out)
                .with_context(|| format!("création de {}", out.display()))?;
            for b in &bundles {
                let p = out.join(format!("voter-{}.toml", b.share_id));
                b.save(&p)?;
                println!("{}", p.display());
            }
            let gk = bundles[0].group_key()?;
            eprintln!(
                "Quorum FROST 2-sur-3 initialisé (clé de groupe : {}, 3 parts écrites dans {}).",
                mesh_core::authority_fingerprint(&gk),
                out.display()
            );
            Ok(())
        }
        FrostCmd::BackupShare {
            share1,
            share2,
            id,
            out,
        } => {
            let s1 = mesh_node::frost::FrostShareBundle::load(&share1)?;
            let s2 = mesh_node::frost::FrostShareBundle::load(&share2)?;
            let backup = mesh_node::frost::issue_backup_share(&s1, &s2, id)?;
            backup.save(&out)?;
            eprintln!(
                "Part de secours FROST #{} émise (RTS, sans reconstitution de la clé) -> {}",
                backup.share_id,
                out.display()
            );
            println!("{}", out.display());
            Ok(())
        }
        FrostCmd::Status => {
            if let Some(pub_b) = mesh_node::frost::FrostPublicBundle::load(state_dir) {
                let has_share = state_dir.join(mesh_node::frost::FROST_SHARE_FILE).exists();
                println!(
                    "Autorité : seuil FROST {}-sur-{} (clé de groupe : {}, part locale : {})",
                    pub_b.min_signers,
                    pub_b.max_signers,
                    mesh_core::authority_fingerprint(&pub_b.group_key),
                    if has_share { "présente" } else { "absente" }
                );
            } else if mesh_node::is_authority(state_dir) {
                println!("Autorité : clé unique");
            } else {
                println!("Autorité : non (appareil membre)");
            }
            Ok(())
        }
    }
}

fn recover_cmd(state_dir: &std::path::Path, shares: &[PathBuf]) -> Result<()> {
    if shares.len() < 2 {
        bail!(
            "deux fichiers de parts de secours sont requis (--with-shares <part1.toml> <part2.toml>)"
        );
    }
    let s1 = mesh_node::frost::FrostShareBundle::load(&shares[0])?;
    let s2 = mesh_node::frost::FrostShareBundle::load(&shares[1])?;
    let signed = mesh_node::frost::recover_with_shares(state_dir, &s1, &s2)?;
    let ctx = signed
        .decode_unverified()
        .map_err(|e| anyhow::anyhow!("contexte récupéré illisible : {e}"))?;
    println!(
        "Autorité récupérée par seuil FROST (parts #{} et #{}) : {} membre(s) restauré(s), contexte signé v{}.",
        s1.share_id,
        s2.share_id,
        ctx.members.len(),
        ctx.version
    );
    Ok(())
}

/// `mesh invite --qr` : crée un code par l'API d'invitation de l'autorité (par le mesh ; en local si nous le sommes)
/// et affiche le lien `https://…/j/<code>#ak=…[&lan=…]` avec un QR en caractères Unicode.
fn invite_qr(
    ep: &str,
    ttl_secs: u64,
    uses: u32,
    note: String,
    can_invite: bool,
    lan: Option<String>,
) -> Result<()> {
    if let Some(l) = &lan {
        l.parse::<std::net::SocketAddrV4>()
            .with_context(|| format!("--lan invalide : {l} (attendu ip:port)"))?;
    }
    let ds = ipc(ep, Request::Status)?
        .status
        .context("réponse sans statut")?;
    let st = ds
        .mesh
        .context("le mesh n'est pas démarré (`mesh up`) : l'API d'invitation passe par le mesh")?;
    let auth = st
        .authority_ip
        .context("autorité injoignable : IP mesh inconnue (pair non connecté ?)")?;
    let port: u16 = std::env::var("MESH_WEB_PORT")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(8080);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(15)))
        .build()
        .into();
    let mut resp = agent
        .post(&format!("http://{auth}:{port}/api/mesh/codes"))
        .header("X-Requested-With", "mesh-portal")
        .content_type("application/json")
        .send(serde_json::json!({ "ttl_secs": ttl_secs, "max_uses": uses, "note": note, "can_invite": can_invite }).to_string())
        .map_err(|e| anyhow::anyhow!("autorité injoignable ({auth}:{port}) : {e} — l'autorité est-elle en 0.2.1 ou plus ?"))?;
    let code = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    if code != 200 {
        let msg = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v["error"].as_str().map(String::from))
            .unwrap_or_else(|| text.trim().to_string());
        bail!(
            "l'autorité refuse (HTTP {code}){}",
            if msg.is_empty() {
                String::new()
            } else {
                format!(" : {msg}")
            }
        );
    }
    let v: serde_json::Value = serde_json::from_str(&text).context("réponse illisible")?;
    let mut url = v["url"].as_str().context("réponse sans lien")?.to_string();
    if let Some(l) = &lan {
        // Contrats v9 : dans le réseau interne -> `lan=` ; hors réseau -> `pub=<IP publique>:<port du relais>`.
        let relay: std::net::SocketAddrV4 = l.parse().context("--lan invalide")?;
        let entries = mesh_node::link_entries(relay, st.internal_network, &st.observed_endpoints);
        if entries.is_empty() {
            eprintln!(
                "Aucun endpoint public connu pour l'instant : le lien ne porte que l'adresse publique de l'autorité."
            );
        }
        url.push_str(&entries);
        if !entries.is_empty() && st.listen_port != 51820 {
            url.push_str(&format!("&sp={}", st.listen_port));
        }
    }
    let qr = qrcode::QrCode::new(url.as_bytes())
        .map_err(|e| anyhow::anyhow!("génération du QR : {e}"))?;
    let art = qr
        .render::<qrcode::render::unicode::Dense1x2>()
        .quiet_zone(true)
        .build();
    eprintln!(
        "Lien valable {} s, {uses} utilisation(s). Sur l'autre appareil : scanner le QR, ou `mesh join <lien>`",
        ttl_secs
    );
    eprintln!("{art}");
    println!("{url}");
    Ok(())
}

fn parse_ttl(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86_400),
        _ => (s, 1),
    };
    let n: u64 = num
        .parse()
        .with_context(|| format!("durée invalide : {s} (ex. 30m, 1h, 2d)"))?;
    Ok(n * mult)
}

/// Appel IPC ; une réponse `ok: false` devient une erreur.
/// Mesh visé par `--mesh` (Contrats v31), posé une fois au démarrage.
static MESH_SEL: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// Appel du démon qui vise UN mesh : `--mesh` enveloppe la requête (`OnMesh`) ; sans option, le démon applique la commande au
/// seul mesh, et un statut qui montre plusieurs meshes est refusé comme ambigu (erreur claire qui les nomme).
fn ipc(endpoint: &str, req: Request) -> Result<Response> {
    let sel = MESH_SEL.get().cloned().flatten();
    let is_status = matches!(req, Request::Status);
    let req = wrap_for_mesh(sel.as_deref(), req);
    let targeted = matches!(req, Request::OnMesh { .. });
    let r = ipc_all(endpoint, req)?;
    if is_status && !targeted {
        reject_ambiguous(&r)?;
    }
    Ok(r)
}

/// `--mesh` enveloppe la requête (`OnMesh`) ; l'adhésion, la liste et les requêtes déjà ciblées restent telles quelles.
fn wrap_for_mesh(sel: Option<&str>, req: Request) -> Request {
    match sel {
        Some(m)
            if !matches!(
                req,
                Request::Join { .. } | Request::Meshes | Request::OnMesh { .. }
            ) =>
        {
            Request::OnMesh {
                mesh: m.to_string(),
                req: Box::new(req),
            }
        }
        _ => req,
    }
}

/// Un statut qui montre plusieurs meshes sans sélection est ambigu pour une commande qui vise un mesh.
fn reject_ambiguous(r: &Response) -> Result<()> {
    if let Some(m) = r.meshes.as_ref().filter(|m| m.len() > 1) {
        let names: Vec<&str> = m.iter().map(|x| x.name.as_str()).collect();
        bail!(
            "plusieurs meshes sur cet appareil ({}) : précisez --mesh <nom|uuid>",
            names.join(", ")
        );
    }
    Ok(())
}

/// Appel du démon sans sélection de mesh (statut de tous les meshes, adhésion, liste).
fn ipc_all(endpoint: &str, req: Request) -> Result<Response> {
    let r = mesh_ipc::call_blocking(endpoint, &req)?;
    if !r.ok {
        bail!("{}", r.error.unwrap_or_else(|| "échec".into()));
    }
    Ok(r)
}

/// Répertoire d'état du mesh visé pour les commandes hors ligne (`mesh show`) : celui de `meshes/<uuid>/` quand l'appareil a
/// des meshes (Contrats v31), sinon la racine (ancien état).
fn mesh_state_dir(root: &std::path::Path) -> Result<PathBuf> {
    let list = mesh_node::meshes::list_meshes(root);
    if list.is_empty() {
        return Ok(root.to_path_buf());
    }
    let sel = MESH_SEL.get().cloned().flatten();
    let e = match sel.as_deref() {
        Some(s) => mesh_node::meshes::resolve(&list, s)?,
        None => mesh_node::meshes::default_mesh(&list)?,
    };
    Ok(e.dir.clone())
}

#[derive(Subcommand)]
enum DiscoverCmd {
    /// Ouvre un salon Blind Discover éphémère, affiche le lien et traite les demandes d'adhésion en attente
    Invite {
        /// URL de base du service Blind Discover
        #[arg(long, default_value = mesh_core::discover::DEFAULT_DISCOVER_BASE_URL)]
        url: String,
        /// Durée de vie du salon en secondes
        #[arg(long, default_value_t = mesh_core::discover::DEFAULT_DISCOVER_TTL_SECS)]
        ttl: u64,
        /// Durée maximale d'attente (secondes) de la boucle de scrutation
        #[arg(long, default_value_t = 120)]
        wait_secs: u64,
    },
    /// Génère le manifeste Kubernetes YAML d'un Pod relais éphémère isolé pour ce mesh
    PodManifest {
        /// Namespace Kubernetes cible
        #[arg(long, default_value = "mvm-discover-cloud")]
        namespace: String,
        /// Domaine public exposé par le Pod relais
        #[arg(long, default_value = "discover.mortier.live")]
        domain: String,
        /// Durée de vie (activeDeadlineSeconds) en secondes
        #[arg(long, default_value_t = mesh_core::discover::DEFAULT_DISCOVER_TTL_SECS)]
        ttl: u64,
    },
}

fn discover_cmd(state_dir: &std::path::Path, cmd: DiscoverCmd) -> Result<()> {
    match cmd {
        DiscoverCmd::Invite {
            url,
            ttl,
            wait_secs,
        } => {
            let resp = mesh_node::discover_client::register_discover(state_dir, &url, ttl)?;
            if let Ok(qr) = qrcode::QrCode::new(resp.join_url.as_bytes()) {
                let art = qr
                    .render::<qrcode::render::unicode::Dense1x2>()
                    .quiet_zone(true)
                    .build();
                eprintln!("{art}");
            }
            eprintln!(
                "Salon Blind Discover actif (relais WSS : {}, expire à {}) :",
                resp.ephemeral_relay_wss, resp.expires_at
            );
            println!("{}", resp.join_url);
            if wait_secs == 0 {
                return Ok(());
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
            let mut total_admitted = 0usize;
            while std::time::Instant::now() < deadline && mesh_core::now_secs() < resp.expires_at {
                match mesh_node::discover_client::poll_discover_once(state_dir, &url) {
                    Ok(n) if n > 0 => {
                        total_admitted += n;
                        eprintln!(
                            "Pair(s) admis via Blind Discover : +{n} (total : {total_admitted})"
                        );
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("avertissement scrutation Discover : {e:#}"),
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            Ok(())
        }
        DiscoverCmd::PodManifest {
            namespace,
            domain,
            ttl,
        } => {
            let node = mesh_node::load(state_dir)?;
            let mut spec = mesh_core::discover::EphemeralRelayPodSpec::new(
                node.mesh.mesh_id,
                node.mesh.authority_key,
                &namespace,
                &domain,
            );
            spec.ttl_secs = ttl;
            print!("{}", spec.render_k8s_yaml());
            Ok(())
        }
    }
}

#[derive(Subcommand)]
enum FedCmd {
    /// Liste les accords de fédération connus de ce mesh (pair, exports dans chaque sens, expiration, état)
    Ls {
        #[arg(long)]
        json: bool,
    },
}

fn exports_text(e: &mesh_core::federation::Exports) -> String {
    let mut v = Vec::new();
    if !e.roles.is_empty() {
        v.push(format!("rôles {}", e.roles.join(",")));
    }
    if !e.nodes.is_empty() {
        v.push(format!("nœuds {}", e.nodes.join(",")));
    }
    if !e.subnets.is_empty() {
        v.push(format!(
            "réseaux {}",
            e.subnets
                .iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if e.exits {
        v.push("sorties".into());
    }
    if v.is_empty() {
        "rien".into()
    } else {
        v.join(" ")
    }
}

/// Flux d'un accord vu par ce nœud, depuis son démarrage (Contrats v34).
fn traffic_text(t: &mesh_core::federation::FederationTraffic) -> String {
    format!(
        "entrant {} ({} paquets) · sortant {} ({} paquets) · pairs vus {} (direct {}, relais {}) · sorties partagées utilisées {}",
        human_bytes(t.rx_bytes),
        t.rx_packets,
        human_bytes(t.tx_bytes),
        t.tx_packets,
        t.peers_seen,
        t.peers_direct,
        t.peers_relay,
        t.exits_used
    )
}

/// `mesh federation ls` : accords annoncés par le contexte signé du mesh (état local du nœud).
fn federation_ls(ep: &str, json: bool) -> Result<()> {
    let st = ipc(ep, Request::Status)?
        .status
        .context("réponse sans statut")?
        .mesh
        .context("le mesh n'est pas démarré (`mesh up`)")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&st.federations)?);
        return Ok(());
    }
    if st.federations.is_empty() {
        println!("Aucun accord de fédération.");
        return Ok(());
    }
    for f in &st.federations {
        let now = mesh_core::now_secs();
        let left = if f.not_after > now {
            format!("expire dans {}", human_span(f.not_after - now))
        } else {
            "expiré".to_string()
        };
        println!(
            "{} ({}) · {} · {}{}\n  nous exportons : {}\n  il exporte     : {}",
            f.peer_name,
            f.peer_ipv4_range,
            f.state,
            left,
            f.revoked_by
                .as_ref()
                .map(|b| format!(" · révoqué par {b}"))
                .unwrap_or_default(),
            exports_text(&f.exports_out),
            exports_text(&f.exports_in)
        );
        if f.signed_by_local.is_some() || f.signed_by_peer.is_some() {
            println!(
                "  approuvé par   : nous {} · eux {}",
                f.signed_by_local.as_deref().unwrap_or("(sans Keycloak)"),
                f.signed_by_peer.as_deref().unwrap_or("(sans Keycloak)")
            );
        }
        println!("  flux           : {}", traffic_text(&f.traffic));
    }
    Ok(())
}

/// Formate une ligne de `mesh meshes` (avec `[migration : …]` si une migration F7 est présente).
fn format_mesh_line(m: &mesh_ipc::MeshInfo) -> String {
    let state = match &m.migration {
        Some(mig) => format!("{} [migration : {mig}]", m.state),
        None => m.state.clone(),
    };
    format!(
        "{:<20} {:<36} {:<18} {:<15} {:<8} {}",
        m.name,
        m.uuid,
        m.range,
        m.mesh_ip
            .map(|i| i.to_string())
            .unwrap_or_else(|| "-".into()),
        m.interface.as_deref().unwrap_or("-"),
        state
    )
}

/// `mesh meshes` : meshes rejoints (nom, uuid, plage, IP, état).
fn meshes_cmd(ep: &str, json: bool) -> Result<()> {
    let r = ipc_all(ep, Request::Meshes)?;
    let list = r.meshes.unwrap_or_default();
    if json {
        let v: Vec<_> = list
            .iter()
            .map(|m| serde_json::json!({"name": m.name, "uuid": m.uuid, "range": m.range, "mesh_ip": m.mesh_ip, "interface": m.interface, "state": m.state, "migration": m.migration}))
            .collect();
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }
    if list.is_empty() {
        println!("Aucun mesh : `mesh join <lien>`.");
        return Ok(());
    }
    println!(
        "{:<20} {:<36} {:<18} {:<15} {:<8} ÉTAT",
        "NOM", "UUID", "PLAGE", "IP", "IFACE"
    );
    for m in &list {
        println!("{}", format_mesh_line(m));
    }
    Ok(())
}

fn dns_cmd(ep: &str, cmd: DnsCmd) -> Result<()> {
    match cmd {
        DnsCmd::On { suffix } => {
            let suffix = suffix.map(|s| if s.trim() == "-" { String::new() } else { s });
            ipc(ep, Request::Dns { on: true, suffix })?;
            eprintln!("DNS du mesh activé sur cet appareil (`mesh dns status` pour le suffixe).");
            Ok(())
        }
        DnsCmd::Off => {
            ipc(
                ep,
                Request::Dns {
                    on: false,
                    suffix: None,
                },
            )?;
            eprintln!("DNS du mesh coupé sur cet appareil.");
            Ok(())
        }
        DnsCmd::Status { json } => {
            let st = ipc(ep, Request::Status)?
                .status
                .context("réponse sans statut")?
                .mesh
                .context("le mesh n'est pas démarré (`mesh up`)")?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "dns_enabled": st.dns_enabled, "dns_suffix": st.dns_suffix, "dns_ip": st.dns_ip,
                        "dns_use_shared": st.dns_use_shared, "dns_shared": st.dns_shared, "dns_share_own": st.dns_share_own,
                    }))?
                );
            } else {
                print!("{}", format_dns_status(&st));
            }
            Ok(())
        }
        DnsCmd::Share { cmd } => match cmd {
            ShareCmd::Add { domain, servers } => {
                ipc(
                    ep,
                    Request::DnsShare {
                        op: "add".into(),
                        domain: Some(domain.clone()),
                        servers,
                    },
                )?;
                eprintln!(
                    "DNS partagé « {domain} » enregistré, moteur redémarré. Il n'est annoncé que si ce nœud a le rôle `dns` (`mesh grant <nœud> dns`, puis `mesh renew`)"
                );
                eprintln!(
                    "et si chaque serveur est joignable par le mesh à travers ce nœud (`mesh dns share list` dit ce qui est annoncé)."
                );
                Ok(())
            }
            ShareCmd::Rm { domain } => {
                ipc(
                    ep,
                    Request::DnsShare {
                        op: "rm".into(),
                        domain: Some(domain.clone()),
                        servers: Vec::new(),
                    },
                )?;
                eprintln!("DNS partagé « {domain} » retiré.");
                Ok(())
            }
            ShareCmd::List { json } => {
                let st = ipc(ep, Request::Status)?
                    .status
                    .context("réponse sans statut")?
                    .mesh
                    .context("le mesh n'est pas démarré (`mesh up`)")?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &serde_json::json!({ "configured": st.dns_share_cfg, "announced": st.dns_share_own })
                        )?
                    );
                } else {
                    print!("{}", format_share_list(&st));
                }
                Ok(())
            }
        },
        DnsCmd::Shared { state } => {
            let on = match state.as_str() {
                "on" => true,
                "off" => false,
                other => bail!("attendu `on` ou `off`, pas « {other} »"),
            };
            ipc(
                ep,
                Request::DnsShare {
                    op: if on { "use-on" } else { "use-off" }.into(),
                    domain: None,
                    servers: Vec::new(),
                },
            )?;
            eprintln!(
                "DNS partagés du mesh {} sur cet appareil.",
                if on { "utilisés" } else { "ignorés" }
            );
            Ok(())
        }
    }
}

fn servers_text(s: &[std::net::IpAddr]) -> String {
    s.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Texte de `mesh dns status`.
fn format_dns_status(st: &mesh_dataplane::Status) -> String {
    let mut out = match (st.dns_enabled, st.dns_ip) {
        (true, Some(ip)) => format!("DNS du mesh : activé\nSuffixe      : {}\nRésolveur    : {ip}\nExemple      : ping {}.{}\n", st.dns_suffix, st.node_name.to_lowercase(), st.dns_suffix),
        _ => "DNS du mesh : désactivé (`mesh dns on` ; ou coupé pour tout le mesh par l'autorité : MESH_DNS=off)\n".to_string(),
    };
    out.push_str(&format!(
        "DNS partagés des autres nœuds : {}\n",
        if st.dns_use_shared {
            "utilisés (`mesh dns shared off` pour les ignorer)"
        } else {
            "ignorés (`mesh dns shared on`)"
        }
    ));
    if st.dns_shared.is_empty() {
        out.push_str("  Aucun DNS partagé reçu (un nœud avec le rôle `dns` en annonce : `mesh dns share add`).\n");
    }
    for d in &st.dns_shared {
        out.push_str(&format!(
            "  {} -> {} ({}) : {}\n",
            d.domain,
            d.node,
            servers_text(&d.servers),
            if d.used { "utilisé" } else { "non utilisé" }
        ));
    }
    if !st.dns_share_cfg.is_empty() {
        out.push_str("DNS partagés annoncés par ce nœud :\n");
        out.push_str(&format_share_list(st));
    }
    out
}

/// Texte de `mesh dns share list` : ce qui est configuré et si le moteur l'annonce.
fn format_share_list(st: &mesh_dataplane::Status) -> String {
    if st.dns_share_cfg.is_empty() {
        return "Aucun DNS partagé configuré sur ce nœud (`mesh dns share add <domaine> <serveur>…`).\n".to_string();
    }
    let mut out = String::new();
    for r in &st.dns_share_cfg {
        let state = match st.dns_share_own.iter().find(|a| a.domain == r.domain) {
            Some(a) if a.servers == r.servers => "annoncé".to_string(),
            Some(a) => format!("annoncé en partie ({})", servers_text(&a.servers)),
            None => "NON annoncé (rôle `dns` manquant ou serveur injoignable par ce nœud : voir les journaux)".to_string(),
        };
        out.push_str(&format!(
            "  {} -> {} : {state}\n",
            r.domain,
            servers_text(&r.servers)
        ));
    }
    out
}

fn ipv6_cmd(ep: &str, cmd: Ipv6Cmd) -> Result<()> {
    match cmd {
        Ipv6Cmd::On => {
            ipc(ep, Request::Ipv6 { on: true })?;
            eprintln!("IPv6 du mesh activé sur cet appareil.");
            Ok(())
        }
        Ipv6Cmd::Off => {
            ipc(ep, Request::Ipv6 { on: false })?;
            eprintln!("IPv6 du mesh désactivé sur cet appareil.");
            Ok(())
        }
        Ipv6Cmd::Status { json } => {
            let st = ipc(ep, Request::Status)?
                .status
                .context("réponse sans statut")?
                .mesh
                .context("le mesh n'est pas démarré (`mesh up`)")?;
            let peers_v6 = st.peers.iter().filter(|p| p.mesh_ip6.is_some()).count();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "enabled": st.mesh_ip6.is_some(),
                        "mesh_ip6": st.mesh_ip6,
                        "dns_ip6": st.dns_ip6,
                        "exit_route_v6": st.exit_route_v6,
                        "exit_offering_v6": st.exit_offering_v6,
                        "peers_v6": peers_v6,
                    }))?
                );
            } else {
                print!("{}", format_ipv6_status(&st));
            }
            Ok(())
        }
    }
}

/// Texte de `mesh ipv6 status` (Contrats v36).
fn format_ipv6_status(st: &mesh_dataplane::Status) -> String {
    let mut out = match st.mesh_ip6 {
        Some(ip6) => format!("IPv6 du mesh : activé\nAdresse ULA  : {ip6}\n"),
        None => "IPv6 du mesh : désactivé (`mesh ipv6 on`)\n".to_string(),
    };
    if let Some(dns6) = st.dns_ip6 {
        out.push_str(&format!("Résolveur    : {dns6}\n"));
    }
    if st.exit_route_on {
        out.push_str(&format!(
            "Sortie IPv6  : {}\n",
            if st.exit_route_v6 {
                "par le tunnel (NAT66)"
            } else {
                "bloquée (sortie IPv4 seule)"
            }
        ));
    }
    if st.exit_offering {
        out.push_str(&format!(
            "Offre IPv6   : {}\n",
            if st.exit_offering_v6 {
                "active (NAT66)"
            } else {
                "désactivée (`mesh exit offer on --v6`)"
            }
        ));
    }
    let peers_v6 = st.peers.iter().filter(|p| p.mesh_ip6.is_some()).count();
    out.push_str(&format!("Pairs IPv6   : {peers_v6} / {}\n", st.peers.len()));
    out
}

fn exit_cmd(ep: &str, cmd: ExitCmd) -> Result<()> {
    match cmd {
        ExitCmd::List { json } => {
            let st = ipc(ep, Request::Status)?
                .status
                .context("réponse sans statut")?
                .mesh
                .context("le mesh n'est pas démarré (`mesh up`)")?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "exit_nodes": st.exit_nodes, "exit_selected": st.exit_selected })
                    )?
                );
                return Ok(());
            }
            print!("{}", format_exit_list(&st));
            Ok(())
        }
        ExitCmd::Use {
            target,
            kill_switch,
            no_kill_switch,
            lan,
            no_lan,
        } => {
            let opts = (kill_switch || no_kill_switch, lan || no_lan);
            ipc(
                ep,
                Request::ExitUse {
                    target: target.clone(),
                },
            )?;
            if opts.0 || opts.1 {
                ipc(
                    ep,
                    Request::ExitOptions {
                        kill_switch: opts.0.then_some(kill_switch),
                        allow_lan: opts.1.then_some(lan),
                    },
                )?;
            }
            eprintln!(
                "Tout le trafic de cet appareil passe désormais par « {target} » (`mesh exit status` pour le détail, `mesh exit off` pour revenir en direct)."
            );
            eprintln!("Attention : ce nœud voit votre trafic Internet en clair.");
            Ok(())
        }
        ExitCmd::Mode { mode } => {
            ipc(ep, Request::ExitMode { mode: mode.clone() })?;
            eprintln!("Mode de sortie : {mode}.");
            Ok(())
        }
        ExitCmd::Status { json } => {
            let st = ipc(ep, Request::Status)?
                .status
                .context("réponse sans statut")?
                .mesh
                .context("le mesh n'est pas démarré (`mesh up`)")?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "exit_mode": st.exit_mode, "exit_set": st.exit_set, "exit_all": st.exit_all, "exit_elected": st.exit_elected,
                        "exit_selected": st.exit_selected, "exit_route_on": st.exit_route_on, "exit_route_v6": st.exit_route_v6, "exit_nodes": st.exit_nodes,
                    }))?
                );
                return Ok(());
            }
            print!("{}", format_exit_status(&st));
            Ok(())
        }
        ExitCmd::Off => {
            ipc(ep, Request::ExitOff)?;
            eprintln!("Sortie retirée : le trafic repasse en direct.");
            Ok(())
        }
        ExitCmd::Set {
            kill_switch,
            allow_lan,
        } => {
            ipc(
                ep,
                Request::ExitOptions {
                    kill_switch,
                    allow_lan,
                },
            )?;
            Ok(())
        }
        ExitCmd::Offer {
            state,
            dns,
            v6,
            no_v6,
        } => {
            let on = match state.as_str() {
                "on" => true,
                "off" => false,
                s => bail!("`on` ou `off` attendu, pas « {s} »"),
            };
            ipc(
                ep,
                Request::ExitOffer {
                    on,
                    dns,
                    v6: (v6 || no_v6).then_some(v6),
                },
            )?;
            eprintln!(
                "{}",
                if on {
                    "Ce nœud offre une sortie Internet (NAT + ip_forward, annonce dans le Hello)."
                } else {
                    "Ce nœud n'offre plus de sortie Internet."
                }
            );
            Ok(())
        }
    }
}

/// Texte de `mesh exit status` (Contrats v26) : choix, mode, sortie élue, RTT de chacune.
fn format_exit_status(st: &mesh_dataplane::Status) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let mode = if st.exit_mode.is_empty() {
        "fixe"
    } else {
        st.exit_mode.as_str()
    };
    let choix = if st.exit_all {
        "toutes les sorties".to_string()
    } else if !st.exit_set.is_empty() {
        st.exit_set.join(", ")
    } else if st.exit_selected.is_some() {
        "une sortie choisie par identifiant (ancien choix)".to_string()
    } else {
        "aucune".to_string()
    };
    let _ = writeln!(out, "Choix : {choix}\nMode : {mode}");
    let elue = st
        .exit_nodes
        .iter()
        .find(|n| n.elected)
        .map(|n| n.name.as_str());
    match (mode, elue) {
        ("repartition", _) => {
            let v: Vec<&str> = st
                .exit_nodes
                .iter()
                .filter(|n| n.elected)
                .map(|n| n.name.as_str())
                .collect();
            let _ = writeln!(
                out,
                "Répartition sur : {}",
                if v.is_empty() {
                    "-".to_string()
                } else {
                    v.join(", ")
                }
            );
        }
        (_, Some(n)) => {
            let _ = writeln!(out, "Sortie élue : {n}");
        }
        _ => {
            let _ = writeln!(out, "Sortie élue : aucune");
        }
    }
    let route = match (st.exit_route_on, st.exit_route_v6) {
        (true, true) => "par le tunnel (IPv4 + IPv6)",
        (true, false) => "par le tunnel",
        (false, _) => "directe",
    };
    let _ = writeln!(out, "Route par défaut : {route}");
    if !st.exit_nodes.is_empty() {
        let _ = writeln!(out, "\n  {:<16} {:<11} {:>8}", "NOM", "ÉTAT", "RTT");
        for n in &st.exit_nodes {
            let rtt = n
                .rtt_ms
                .map(|r| format!("{r} ms"))
                .unwrap_or_else(|| "-".into());
            let _ = writeln!(
                out,
                "{} {:<16} {:<11} {:>8}",
                if n.elected { "*" } else { " " },
                n.name,
                if n.online { "en ligne" } else { "hors ligne" },
                rtt
            );
        }
    }
    out
}

/// Tableau de `mesh exit list` : `*` devant la sortie choisie.
fn format_exit_list(st: &mesh_dataplane::Status) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    if st.exit_nodes.is_empty() {
        out.push_str("Aucun nœud de sortie dans ce mesh (rôle `exit` accordé par l'autorité : `mesh grant <nœud> exit`, offre : `mesh exit offer on`).\n");
        return out;
    }
    let _ = writeln!(
        out,
        "  {:<16} {:<15} {:<11} {:<9} {:>8} {:<16} DNS",
        "NOM", "IP MESH", "ÉTAT", "CHEMIN", "RTT", "HANDSHAKE"
    );
    for n in &st.exit_nodes {
        let ip = n
            .mesh_ip
            .map(|i| i.to_string())
            .unwrap_or_else(|| "-".into());
        let path = match n.path.as_str() {
            "relay" => "relais",
            "lan" => "direct",
            "internet" => "direct",
            _ => "-",
        };
        let rtt = n
            .rtt_ms
            .map(|r| format!("{r} ms"))
            .unwrap_or_else(|| "-".into());
        let hs = n
            .last_handshake_secs
            .map(human_age)
            .unwrap_or_else(|| "jamais".into());
        let dns = n.dns.map(|d| d.to_string()).unwrap_or_else(|| "-".into());
        let v6 = if n.v6 { "  IPv4+IPv6" } else { "" };
        let _ = writeln!(
            out,
            "{} {:<16} {:<15} {:<11} {:<9} {:>8} {:<16} {dns}{v6}",
            if n.selected { "*" } else { " " },
            n.name,
            ip,
            if n.online { "en ligne" } else { "hors ligne" },
            path,
            rtt,
            hs
        );
    }
    if st.exit_selected.is_some() {
        let _ = writeln!(
            out,
            "\nSortie active : {} ; kill switch : {} ; réseau local : {}",
            if st.exit_route_on {
                "oui"
            } else {
                "non (repli direct)"
            },
            if st.exit_kill_switch { "oui" } else { "non" },
            if st.exit_allow_lan {
                "hors tunnel"
            } else {
                "dans le tunnel"
            }
        );
    }
    out
}

fn nodes(endpoint: &str, json: bool) -> Result<()> {
    let r = ipc(endpoint, Request::Nodes)?;
    let list = r.nodes.unwrap_or_default();
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    let now = mesh_core::now_secs();
    println!(
        "{:<16} {:<15} {:<34} {:>6} {:<14} {:<16} ÉTAT",
        "NOM", "IP MESH", "NODE_ID", "SÉRIE", "EXPIRE", "PROPRIÉTAIRE"
    );
    for n in &list {
        let exp = match n.expires_at {
            None => "jamais".to_string(),
            Some(e) if e <= now => "expiré".to_string(),
            Some(e) => format!("dans {}", human_span(e - now)),
        };
        println!(
            "{:<16} {:<15} {:<34} {:>6} {:<14} {:<16} {}",
            n.name,
            n.mesh_ip,
            n.node_id,
            n.serial,
            exp,
            n.owner.as_deref().unwrap_or("-"),
            if n.revoked { "RÉVOQUÉ" } else { "actif" }
        );
    }
    Ok(())
}

fn human_span(secs: u64) -> String {
    if secs < 120 {
        format!("{secs}s")
    } else if secs < 7200 {
        format!("{}m", secs / 60)
    } else if secs < 172_800 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}j", secs / 86_400)
    }
}

/// `mesh show <nœud>` : enregistrement d'un nœud dans le registre de cette réplique d'autorité (nom ou préfixe du node_id).
fn show_node(dir: &std::path::Path, target: &str) -> Result<()> {
    let own = mesh_node::load(dir)?;
    if own.config.name == target
        || (target.len() >= 4
            && own
                .config
                .node_id
                .to_string()
                .starts_with(&target.to_ascii_lowercase()))
    {
        return show(dir);
    }
    let nodes = mesh_node::list_nodes(dir).map_err(|e| {
        anyhow::anyhow!("registre indisponible (réservé aux répliques d'autorité) : {e:#}")
    })?;
    let lower = target.to_ascii_lowercase();
    let hits: Vec<_> = nodes
        .iter()
        .filter(|n| {
            n.name == target || (lower.len() >= 4 && n.node_id.to_string().starts_with(&lower))
        })
        .collect();
    let n = match hits.as_slice() {
        [n] => n,
        [] => anyhow::bail!("nœud inconnu : {target}"),
        _ => anyhow::bail!(
            "{target} est ambigu ({} nœuds) : utilisez le node_id complet",
            hits.len()
        ),
    };
    println!("Nœud      : {} ({})", n.name, n.node_id);
    println!("IP mesh   : {}", n.mesh_ip);
    println!("Rôles     : {}", n.roles.join(", "));
    if let Some(o) = &n.owner {
        println!("Propriétaire : {o} (OIDC)");
    }
    println!("Série     : {}", n.serial);
    match n.expires_at {
        Some(e) => println!("Expire    : epoch {e}"),
        None => println!("Expire    : jamais"),
    }
    if n.revoked {
        println!("RÉVOQUÉ");
    }
    Ok(())
}

fn show(dir: &std::path::Path) -> Result<()> {
    let n = mesh_node::load(dir)?;
    let c = &n.cert_body;
    println!("Mesh      : {} ({})", n.mesh.name, n.mesh.mesh_id);
    println!("Espace    : {}", n.mesh.address_space);
    println!("Nœud      : {} ({})", n.config.name, n.config.node_id);
    println!("IP mesh   : {}", c.mesh_ip);
    println!("Rôles     : {}", c.roles.join(", "));
    if !c.routes.is_empty() {
        let r: Vec<String> = c.routes.iter().map(|r| r.to_string()).collect();
        println!("Routes    : {}", r.join(", "));
    }
    if let Some(o) = &c.owner {
        println!("Propriétaire : {o} (OIDC)");
    }
    println!("Série     : {}", c.serial);
    match c.expires_at {
        Some(e) => println!("Expire    : epoch {e}"),
        None => println!("Expire    : jamais"),
    }
    println!("Identité  : {}", c.identity_key);
    println!("Clé WG    : {}", c.wg_key);
    println!("Port UDP  : {}", n.config.listen_port);
    println!(
        "Autorité  : {}",
        if n.mesh.authority_key == c.identity_key {
            "oui"
        } else {
            "non"
        }
    );
    if let Some(r) = &n.revoked {
        println!(
            "RÉVOQUÉ   : {}",
            if r.reason.is_empty() {
                "(motif non précisé)"
            } else {
                &r.reason
            }
        );
    }
    if !n.config.seeds.is_empty() {
        println!("Seeds     : {}", n.config.seeds.join(", "));
    }
    Ok(())
}

/// Dossier partagé par défaut : `~/rust-mesh-partage` du compte qui lance la commande (sous `sudo`, celui de l'utilisateur d'origine).
fn default_share_dir() -> Result<PathBuf> {
    let home = std::env::var("SUDO_USER")
        .ok()
        .filter(|u| !u.is_empty() && u != "root")
        .map(|u| PathBuf::from(format!("/home/{u}")))
        .filter(|p| p.is_dir())
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from)
        })
        .context("dossier personnel introuvable : indiquez --dir")?;
    Ok(home.join("rust-mesh-partage"))
}

fn share_cmd(
    ep: &str,
    state: Option<String>,
    dir: Option<PathBuf>,
    allow: Option<String>,
    write: Option<bool>,
) -> Result<()> {
    let on = match state.as_deref() {
        None => {
            let ds = ipc(ep, Request::Status)?
                .status
                .context("réponse sans statut")?;
            let on = ds
                .mesh
                .as_ref()
                .is_some_and(|m| m.capabilities.iter().any(|c| c == "files"));
            println!(
                "Partage de fichiers : {}",
                if on {
                    "actif (`mesh share off` pour l'arrêter)"
                } else {
                    "inactif (`mesh share on` pour l'activer)"
                }
            );
            return Ok(());
        }
        Some("on") => true,
        Some("off") => false,
        Some(s) => bail!("`on` ou `off` attendu, pas « {s} »"),
    };
    // Le dossier est choisi et créé ICI (avec les droits de l'utilisateur) : le démon tourne souvent sous un autre compte.
    let dir = if on && dir.is_none() {
        Some(default_share_dir()?)
    } else {
        dir
    };
    let dir = match dir {
        Some(d) => {
            std::fs::create_dir_all(&d).with_context(|| format!("création de {}", d.display()))?;
            Some(std::path::absolute(&d)?.to_string_lossy().to_string())
        }
        None => None,
    };
    let allow = allow.map(|a| {
        a.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
    });
    ipc(
        ep,
        Request::Share {
            on,
            dir: dir.clone(),
            allow,
            write,
        },
    )?;
    if on {
        eprintln!(
            "Partage de fichiers activé{} : accessible aux appareils du même propriétaire, DANS le mesh seulement (port {}).",
            dir.map(|d| format!(" ({d})")).unwrap_or_default(),
            mesh_web::FILES_PORT
        );
    } else {
        eprintln!("Partage de fichiers désactivé.");
    }
    Ok(())
}

fn share_ssh_cmd(
    ep: &str,
    sub: Option<String>,
    port: Option<u16>,
    allow: Option<String>,
) -> Result<()> {
    let on = match sub.as_deref() {
        None => {
            let ds = ipc(ep, Request::Status)?
                .status
                .context("réponse sans statut")?;
            match ds
                .mesh
                .as_ref()
                .filter(|m| m.capabilities.iter().any(|c| c == "ssh"))
            {
                Some(m) => println!(
                    "SSH par le mesh : actif, port {}{} (`mesh share ssh off` pour l'arrêter)",
                    m.ssh_port.unwrap_or(22),
                    m.ssh_host_key
                        .as_deref()
                        .and_then(|k| mesh_proto::ssh::SshHostKey::parse(k).ok())
                        .map(|k| format!(", clé d'hôte {}", k.fingerprint()))
                        .unwrap_or_else(|| {
                            ", SANS clé d'hôte lisible (voir `ssh_host_key` de node.toml)".into()
                        })
                ),
                None => println!("SSH par le mesh : inactif (`mesh share ssh on` pour l'activer)"),
            }
            return Ok(());
        }
        Some("on") => true,
        Some("off") => false,
        Some(s) => bail!("`on` ou `off` attendu après `ssh`, pas « {s} »"),
    };
    if port == Some(0) {
        bail!("port SSH invalide : 0");
    }
    let allow = allow.map(|a| {
        a.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
    });
    ipc(ep, Request::ShareSsh { on, port, allow })?;
    if on {
        eprintln!(
            "SSH par le mesh activé : le serveur SSH du système (sshd) reste à lancer ; le port n'est joignable par le mesh que par les appareils du même propriétaire (ou `--allow`)."
        );
    } else {
        eprintln!("SSH par le mesh désactivé.");
    }
    Ok(())
}

fn share_screen_cmd(
    ep: &str,
    sub: Option<String>,
    proto: Option<String>,
    port: Option<u16>,
    allow: Option<String>,
) -> Result<()> {
    let on = match sub.as_deref() {
        None => {
            let ds = ipc(ep, Request::Status)?
                .status
                .context("réponse sans statut")?;
            match ds
                .mesh
                .as_ref()
                .filter(|m| m.capabilities.iter().any(|c| c == "screen"))
            {
                Some(m) => println!(
                    "Écran par le mesh : actif, {} sur le port {} (`mesh share screen off` pour l'arrêter)",
                    m.screen_proto.as_deref().unwrap_or("vnc"),
                    m.screen_port.unwrap_or(5900)
                ),
                None => {
                    println!("Écran par le mesh : inactif (`mesh share screen on` pour l'activer)")
                }
            }
            return Ok(());
        }
        Some("on") => true,
        Some("off") => false,
        Some(s) => bail!("`on` ou `off` attendu après `screen`, pas « {s} »"),
    };
    if port == Some(0) {
        bail!("port d'écran invalide : 0");
    }
    if let Some(p) = proto.as_deref()
        && mesh_proto::screen::sanitize_screen_proto(p).is_none()
    {
        bail!("protocole d'écran inconnu : « {p} » (`vnc` ou `rdp`)");
    }
    let allow = allow.map(|a| {
        a.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
    });
    ipc(
        ep,
        Request::ShareScreen {
            on,
            proto,
            port,
            allow,
        },
    )?;
    if on {
        eprintln!(
            "Écran par le mesh activé : le serveur VNC ou RDP du système reste à lancer, de préférence à l'écoute sur l'IP mesh seulement ; \
             le port n'est joignable par le mesh que par les appareils du même propriétaire (ou `--allow`)."
        );
    } else {
        eprintln!("Écran par le mesh désactivé.");
    }
    Ok(())
}

/// Nœud cible de `mesh screen` : IP mesh (IPv4 de préférence), protocole et port annoncés.
#[derive(Debug, PartialEq, Eq)]
struct ScreenTarget {
    name: String,
    ip: String,
    proto: String,
    port: u16,
}

/// Résout `node` dans le statut : doit être un pair qui annonce `screen` (protocole et port assainis).
fn screen_target(st: &mesh_dataplane::Status, node: &str) -> Result<ScreenTarget> {
    let node = node
        .strip_suffix(&format!(".{}", st.dns_suffix))
        .filter(|_| !st.dns_suffix.is_empty())
        .unwrap_or(node);
    let Some(p) = st.peers.iter().find(|p| p.name.eq_ignore_ascii_case(node)) else {
        if st.node_name.eq_ignore_ascii_case(node) {
            bail!("« {node} » est ce nœud : ouvrez l'écran d'un AUTRE appareil");
        }
        bail!("nœud « {node} » inconnu (`mesh status` liste les pairs)");
    };
    let scr = p
        .capabilities
        .iter()
        .any(|c| c == "screen")
        .then(|| mesh_proto::screen::sanitize_screen(p.screen_proto.as_deref(), p.screen_port))
        .flatten();
    let Some((proto, port)) = scr else {
        bail!(
            "« {} » n'offre pas son écran par le mesh (`mesh share screen on` sur ce nœud)",
            p.name
        );
    };
    let ip = p
        .mesh_ip
        .map(|i| i.to_string())
        .or_else(|| p.mesh_ip6.map(|i| i.to_string()))
        .with_context(|| format!("« {} » n'a pas d'IP mesh", p.name))?;
    Ok(ScreenTarget {
        name: p.name.clone(),
        ip,
        proto: proto.to_string(),
        port,
    })
}

/// Clients de bureau à distance essayés, dans l'ordre, pour chaque protocole : (protocole, binaire, arguments avec `{ip}`, `{port}`,
/// `{host}` = `ip:port` (IPv6 entre crochets), `{url}`).
const SCREEN_CLIENTS: &[(&str, &str, &[&str])] = &[
    ("vnc", "vncviewer", &["{ip}::{port}"]),
    ("vnc", "remmina", &["-c", "{url}"]),
    ("vnc", "xdg-open", &["{url}"]),
    ("rdp", "xfreerdp3", &["/v:{host}"]),
    ("rdp", "xfreerdp", &["/v:{host}"]),
    ("rdp", "remmina", &["-c", "{url}"]),
];

fn screen_host(t: &ScreenTarget) -> String {
    if t.ip.contains(':') {
        format!("[{}]:{}", t.ip, t.port)
    } else {
        format!("{}:{}", t.ip, t.port)
    }
}

fn screen_url(t: &ScreenTarget) -> String {
    format!("{}://{}", t.proto, screen_host(t))
}

fn screen_fill(arg: &str, t: &ScreenTarget) -> String {
    arg.replace("{url}", &screen_url(t))
        .replace("{host}", &screen_host(t))
        .replace("{ip}", &t.ip)
        .replace("{port}", &t.port.to_string())
}

/// Choisit le premier client adapté au protocole parmi les binaires `available` : (programme, arguments). Fonction pure.
fn screen_client(t: &ScreenTarget, available: &[&str]) -> Option<(String, Vec<String>)> {
    SCREEN_CLIENTS
        .iter()
        .find(|(proto, bin, _)| *proto == t.proto && available.contains(bin))
        .map(|(_, bin, args)| {
            (
                bin.to_string(),
                args.iter().map(|a| screen_fill(a, t)).collect(),
            )
        })
}

/// Binaires de `SCREEN_CLIENTS` présents dans le PATH.
fn screen_clients_in_path() -> Vec<&'static str> {
    let dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    SCREEN_CLIENTS
        .iter()
        .map(|(_, b, _)| *b)
        .filter(|b| dirs.iter().any(|d| d.join(b).is_file()))
        .collect()
}

fn screen_cmd(ep: &str, node: &str) -> Result<()> {
    let st = ipc(ep, Request::Status)?
        .status
        .context("réponse sans statut")?
        .mesh
        .context("le mesh n'est pas démarré (`mesh up`)")?;
    let t = screen_target(&st, node)?;
    let avail = screen_clients_in_path();
    match screen_client(&t, &avail) {
        Some((prog, args)) => {
            eprintln!(
                "Écran de {} ({}) : {} {}",
                t.name,
                screen_url(&t),
                prog,
                args.join(" ")
            );
            let status = std::process::Command::new(&prog)
                .args(&args)
                .status()
                .with_context(|| format!("lancement de `{prog}`"))?;
            std::process::exit(status.code().unwrap_or(1));
        }
        None => {
            let (hint, ex) = if t.proto == "rdp" {
                (
                    "un client RDP (FreeRDP, Remmina)",
                    format!("xfreerdp /v:{}", screen_host(&t)),
                )
            } else {
                (
                    "un client VNC (TigerVNC, Remmina)",
                    format!("vncviewer {}::{}", t.ip, t.port),
                )
            };
            println!(
                "Aucun client {} trouvé dans le PATH : installez {hint}, ou ouvrez {} avec celui de votre choix.",
                t.proto.to_uppercase(),
                screen_url(&t)
            );
            println!("Exemple : {ex}");
            Ok(())
        }
    }
}

/// Nom et adresses d'un nœud qui annonce `ssh` avec sa clé d'hôte (soi-même ou un pair).
struct SshHost {
    name: String,
    ip4: Option<Ipv4Addr>,
    ip6: Option<std::net::Ipv6Addr>,
    port: u16,
    key: String,
}

/// Nœuds du statut (ce nœud compris) qui annoncent `ssh` et portent une clé d'hôte publique valide (forme canonique).
fn ssh_hosts(st: &mesh_dataplane::Status) -> Vec<SshHost> {
    let key = |k: &Option<String>| k.as_deref().and_then(mesh_proto::ssh::sanitize_host_key);
    let mut v = Vec::new();
    if st.capabilities.iter().any(|c| c == "ssh")
        && let Some(key) = key(&st.ssh_host_key)
    {
        v.push(SshHost {
            name: st.node_name.clone(),
            ip4: st.mesh_ip,
            ip6: st.mesh_ip6,
            port: st.ssh_port.unwrap_or(22),
            key,
        });
    }
    for p in &st.peers {
        if p.capabilities.iter().any(|c| c == "ssh")
            && let Some(key) = key(&p.ssh_host_key)
        {
            v.push(SshHost {
                name: p.name.clone(),
                ip4: p.mesh_ip,
                ip6: p.mesh_ip6,
                port: p.ssh_port.unwrap_or(22),
                key,
            });
        }
    }
    v
}

/// Lignes `known_hosts` : `<nom>.<suffixe>,<ip4>,<ip6> ssh-ed25519 AAAA…` (forme `[hôte]:port` si le port n'est pas 22).
fn known_hosts_lines(st: &mesh_dataplane::Status) -> Vec<String> {
    ssh_hosts(st)
        .into_iter()
        .map(|h| {
            let mut names = vec![if st.dns_suffix.is_empty() {
                h.name.to_lowercase()
            } else {
                format!("{}.{}", h.name.to_lowercase(), st.dns_suffix)
            }];
            names.extend(h.ip4.map(|i| i.to_string()));
            names.extend(h.ip6.map(|i| i.to_string()));
            let pat: Vec<String> = names
                .into_iter()
                .map(|n| {
                    if h.port == 22 {
                        n
                    } else {
                        format!("[{n}]:{}", h.port)
                    }
                })
                .collect();
            format!("{} {}", pat.join(","), h.key)
        })
        .collect()
}

/// Arguments de `ssh` pour joindre `target` (`[utilisateur@]nœud`) : IP mesh, clés d'hôte du mesh seulement, vérification stricte.
fn ssh_args(
    st: &mesh_dataplane::Status,
    target: &str,
    extra: &[String],
    known_hosts: &std::path::Path,
) -> Result<Vec<String>> {
    let (user, node) = match target.rsplit_once('@') {
        Some((u, n)) if !u.is_empty() => (Some(u), n),
        _ => (None, target),
    };
    let node = node
        .strip_suffix(&format!(".{}", st.dns_suffix))
        .filter(|_| !st.dns_suffix.is_empty())
        .unwrap_or(node);
    if node.is_empty() || node.starts_with('-') {
        bail!("nœud invalide : « {target} »");
    }
    if let Some(u) = user
        && (u.starts_with('-') || u.chars().any(|c| c.is_control() || c.is_whitespace()))
    {
        bail!("nom d'utilisateur SSH invalide : « {u} »");
    }
    let known: Vec<SshHost> = ssh_hosts(st);
    let host = known.iter().find(|h| h.name.eq_ignore_ascii_case(node)).with_context(|| {
        let annonce = st.peers.iter().find(|p| p.name.eq_ignore_ascii_case(node)).map(|p| p.capabilities.iter().any(|c| c == "ssh"));
        match annonce {
            None if !st.node_name.eq_ignore_ascii_case(node) => format!("nœud « {node} » inconnu (`mesh status` liste les pairs)"),
            Some(true) => format!("« {node} » annonce ssh mais sans clé d'hôte publique lisible : impossible de vérifier son identité"),
            _ => format!("« {node} » n'offre pas SSH par le mesh (`mesh share ssh on` sur ce nœud)"),
        }
    })?;
    let ip = host
        .ip4
        .map(|i| i.to_string())
        .or_else(|| host.ip6.map(|i| i.to_string()))
        .with_context(|| format!("« {node} » n'a pas d'IP mesh"))?;
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut a = vec![
        "-o".to_string(),
        format!("UserKnownHostsFile={}", known_hosts.display()),
        "-o".into(),
        format!("GlobalKnownHostsFile={null}"),
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
        "-o".into(),
        "HostKeyAlgorithms=ssh-ed25519".into(),
    ];
    if host.port != 22 {
        a.extend(["-p".to_string(), host.port.to_string()]);
    }
    a.push(match user {
        Some(u) => format!("{u}@{ip}"),
        None => ip,
    });
    // Les arguments de l'utilisateur viennent après la destination (comportement d'ssh : options puis commande).
    a.extend(extra.iter().cloned());
    Ok(a)
}

fn ssh_cmd(ep: &str, cmd: SshCmd) -> Result<()> {
    let st = || -> Result<mesh_dataplane::Status> {
        ipc(ep, Request::Status)?
            .status
            .context("réponse sans statut")?
            .mesh
            .context("le mesh n'est pas démarré (`mesh up`)")
    };
    match cmd {
        SshCmd::KnownHosts => {
            let lines = known_hosts_lines(&st()?);
            if lines.is_empty() {
                eprintln!(
                    "Aucun nœud n'annonce SSH avec une clé d'hôte (`mesh share ssh on` sur le nœud concerné)."
                );
            }
            for l in lines {
                println!("{l}");
            }
            Ok(())
        }
        SshCmd::Connect(args) => {
            let (target, rest) = args
                .split_first()
                .context("usage : mesh ssh [utilisateur@]<nœud> [-- args ssh]")?;
            let rest: Vec<String> = match rest.first().map(String::as_str) {
                Some("--") => rest[1..].to_vec(),
                _ => rest.to_vec(),
            };
            let st = st()?;
            // Fichier known_hosts éphémère (nom aléatoire, droits 0600), supprimé à la fin de la session.
            let rnd = mesh_core::NodeId::random()
                .map(|n| n.short())
                .unwrap_or_else(|_| "0".into());
            let path =
                std::env::temp_dir().join(format!("mesh-known-hosts-{}-{rnd}", std::process::id()));
            let ssh_args = ssh_args(&st, target, &rest, &path)?;
            {
                use std::io::Write;
                let mut o = std::fs::OpenOptions::new();
                o.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
                let mut f = o
                    .open(&path)
                    .with_context(|| format!("création de {}", path.display()))?;
                for l in known_hosts_lines(&st) {
                    writeln!(f, "{l}")?;
                }
            }
            let status = std::process::Command::new("ssh").args(&ssh_args).status();
            let _ = std::fs::remove_file(&path);
            let status = status.context("lancement de `ssh` (est-il installé ?)")?;
            std::process::exit(status.code().unwrap_or(255));
        }
    }
}

/// Résout un nom de nœud en adresse du serveur de fichiers (via le statut du démon) ; refuse un pair qui n'annonce pas `files`.
fn files_peer(ep: &str, node: &str) -> Result<std::net::SocketAddr> {
    let ds = ipc(ep, Request::Status)?
        .status
        .context("réponse sans statut")?;
    let st = ds.mesh.context("le mesh n'est pas démarré (`mesh up`)")?;
    let (ip, caps, name) = if st.node_name.eq_ignore_ascii_case(node) {
        (st.mesh_ip, st.capabilities.clone(), st.node_name.clone())
    } else {
        let p = st
            .peers
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(node))
            .with_context(|| format!("nœud « {node} » inconnu (`mesh status` liste les pairs)"))?;
        (p.mesh_ip, p.capabilities.clone(), p.name.clone())
    };
    if !caps.iter().any(|c| c == "files") {
        bail!("« {name} » n'offre pas le partage de fichiers (`mesh share on` sur ce nœud)");
    }
    let ip = ip.with_context(|| format!("« {name} » n'a pas d'IP mesh"))?;
    Ok(mesh_web::files_client::addr(ip.into()))
}

fn bar(done: u64, total: Option<u64>) {
    use std::io::Write;
    let line = match total {
        Some(t) if t > 0 => {
            let pct = (done.min(t) * 100 / t) as usize;
            format!(
                "[{:<30}] {pct:>3} %  {} / {}",
                "#".repeat(pct * 30 / 100),
                human_bytes(done),
                human_bytes(t)
            )
        }
        _ => human_bytes(done),
    };
    eprint!("\r{line}   ");
    let _ = std::io::stderr().flush();
}

fn files_cmd(ep: &str, cmd: FilesCmd) -> Result<()> {
    use mesh_web::files_client as fc;
    match cmd {
        FilesCmd::Ls { target, json } => {
            let (node, path) = fc::parse_target(&target).map_err(anyhow::Error::msg)?;
            let addr = files_peer(ep, &node)?;
            let l = fc::list(addr, &path).map_err(anyhow::Error::msg)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "path": l.path, "entries": l.entries.iter().map(|e| serde_json::json!({ "name": e.name, "size": e.size, "modified": e.modified, "dir": e.dir })).collect::<Vec<_>>() })
                    )?
                );
                return Ok(());
            }
            println!("{node}:{}", l.path);
            if l.entries.is_empty() {
                println!("(vide)");
            }
            for e in &l.entries {
                println!(
                    "{:>10}  {}{}",
                    if e.dir {
                        "-".to_string()
                    } else {
                        human_bytes(e.size)
                    },
                    e.name,
                    if e.dir { "/" } else { "" }
                );
            }
            Ok(())
        }
        FilesCmd::Get { target, dest } => {
            let (node, path) = fc::parse_target(&target).map_err(anyhow::Error::msg)?;
            let name = path
                .rsplit('/')
                .next()
                .filter(|n| !n.is_empty())
                .context("indiquez le fichier : <nœud>:<chemin>")?
                .to_string();
            let dest = match dest {
                Some(d) if d.is_dir() => d.join(&name),
                Some(d) => d,
                None => PathBuf::from(&name),
            };
            let addr = files_peer(ep, &node)?;
            let n = fc::get(addr, &path, &dest, &mut bar).map_err(|e| anyhow::anyhow!("{e}"))?;
            eprintln!("\n{} reçu ({}).", dest.display(), human_bytes(n));
            Ok(())
        }
        FilesCmd::Put { file, target } => {
            let (node, mut path) = fc::parse_target(&target).map_err(anyhow::Error::msg)?;
            if path.ends_with('/') {
                let name = file
                    .file_name()
                    .context("nom de fichier invalide")?
                    .to_string_lossy();
                path.push_str(&name);
            }
            let addr = files_peer(ep, &node)?;
            let n = fc::put(addr, &path, &file, &mut bar).map_err(|e| anyhow::anyhow!("{e}"))?;
            eprintln!("\n{node}:{path} déposé ({}).", human_bytes(n));
            Ok(())
        }
        FilesCmd::Rm { target } => {
            let (node, path) = fc::parse_target(&target).map_err(anyhow::Error::msg)?;
            if path == "/" {
                bail!("indiquez le fichier : <nœud>:<chemin>");
            }
            fc::delete(files_peer(ep, &node)?, &path).map_err(anyhow::Error::msg)?;
            eprintln!("{node}:{path} supprimé.");
            Ok(())
        }
    }
}

fn human_bytes(b: u64) -> String {
    const U: [&str; 4] = ["o", "Kio", "Mio", "Gio"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} o")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn human_age(secs: u64) -> String {
    if secs < 60 {
        format!("il y a {secs}s")
    } else if secs < 3600 {
        format!("il y a {}m{}s", secs / 60, secs % 60)
    } else {
        format!("il y a {}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// `mesh ready` : code 0 si prêt, 1 sinon (raison sur stderr).
fn ready(endpoint: &str) -> Result<()> {
    let ds = ipc(endpoint, Request::Status)?
        .status
        .context("réponse sans statut")?;
    match ds.readiness() {
        Ok(()) => Ok(()),
        Err(why) => {
            eprintln!("pas prêt : {why}");
            std::process::exit(1);
        }
    }
}

fn status(endpoint: &str, json: bool) -> Result<()> {
    // Sans --mesh, tous les meshes sont affichés (Contrats v31).
    let sel = MESH_SEL.get().cloned().flatten();
    let r = if sel.is_some() {
        ipc(endpoint, Request::Status)?
    } else {
        ipc_all(endpoint, Request::Status)?
    };
    if sel.is_none()
        && let Some(list) = r.meshes.as_ref().filter(|m| m.len() > 1)
    {
        if json {
            let v: Vec<_> = list
                .iter()
                .map(|m| serde_json::json!({"name": m.name, "uuid": m.uuid, "status": m.status}))
                .collect();
            println!("{}", serde_json::to_string_pretty(&v)?);
            return Ok(());
        }
        for (i, m) in list.iter().enumerate() {
            if i > 0 {
                println!();
            }
            println!("=== Mesh « {} » ({}) ===", m.name, m.uuid);
            if let Some(ds) = m.status.clone() {
                print_status(ds)?;
            }
        }
        // Adhésion en cours ou échouée pendant que d'autres meshes tournent.
        if let Some(ds) = r
            .status
            .filter(|d| d.state == "joining" || d.state == "needs-join")
        {
            println!();
            println!("=== Adhésion ===");
            print_status(ds)?;
        }
        return Ok(());
    }
    let ds = r.status.context("réponse sans statut")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&ds)?);
        return Ok(());
    }
    print_status(ds)
}

fn print_status(ds: mesh_ipc::DaemonStatus) -> Result<()> {
    let label = match ds.state.as_str() {
        "needs-join" => "aucun mesh : `mesh join <invitation>`",
        "joining" if ds.pending_auth.is_some() => "en attente d'authentification",
        "joining" => "adhésion en cours",
        "stopped" => "arrêté (`mesh up`)",
        "starting" => "démarrage",
        "running" => "actif",
        "revoked" => "RÉVOQUÉ par l'autorité",
        "recovery" => "QUORUM PERDU : récupération nécessaire (aucun nouveau mesh fondé)",
        _ => "erreur",
    };
    println!(
        "Démon : {label}{}",
        if ds.is_authority { " [autorité]" } else { "" }
    );
    if let Some(e) = &ds.error {
        println!("Erreur : {e}");
    }
    if let Some(p) = &ds.pending_auth {
        println!(
            "Ouvrez : {}",
            p.verification_uri_complete
                .as_deref()
                .unwrap_or(&p.verification_uri)
        );
        println!("Code   : {}  (valable {} s)", p.user_code, p.expires_in);
    }
    let Some(st) = ds.mesh else { return Ok(()) };
    let now = mesh_core::now_secs();
    let age = now.saturating_sub(st.updated_at);
    if age > 10 {
        eprintln!("attention : état vieux de {age}s (démon arrêté ?)");
    }
    println!("Mesh : {}", st.mesh_name);
    if !st.mesh_uuid.is_empty() {
        println!(
            "UUID : {}  (hôte public : {}.<domaine>)",
            st.mesh_uuid, st.mesh_uuid
        );
    }
    println!(
        "Nœud : {} ({})",
        st.node_name,
        st.node_id.chars().take(8).collect::<String>()
    );
    print!("{}", format_ip_lines(&st));
    println!("Port : {}", st.listen_port);
    println!(
        "Contexte du mesh : v{} (liste de révocation v{})",
        st.ctx_version, st.crl_version
    );
    if let Some(sel) = st
        .exit_nodes
        .iter()
        .find(|n| n.elected)
        .or_else(|| st.exit_nodes.iter().find(|n| n.selected))
    {
        let m = match st.exit_mode.as_str() {
            "auto" => " (auto)",
            "repartition" => " (répartition)",
            _ => "",
        };
        println!(
            "Sortie : {}{m}{}",
            sel.name,
            if st.exit_route_on {
                ""
            } else {
                " (injoignable : trafic direct)"
            }
        );
    } else if st.exit_selected.is_some() {
        println!("Sortie : choisie mais inconnue (hors ligne ?)");
    }
    if st.exit_offering {
        println!(
            "{}",
            if st.exit_offering_v6 {
                "Offre une sortie Internet (IPv4 + IPv6)"
            } else {
                "Offre une sortie Internet"
            }
        );
    }
    if !st.capabilities.is_empty() {
        println!("Capacités offertes : {}", st.capabilities.join(", "));
    }
    if st.capabilities.iter().any(|c| c == "ssh") {
        let fp = st
            .ssh_host_key
            .as_deref()
            .and_then(|k| mesh_proto::ssh::SshHostKey::parse(k).ok())
            .map(|k| k.fingerprint());
        println!(
            "SSH  : port {}, clé d'hôte {}",
            st.ssh_port.unwrap_or(22),
            fp.as_deref().unwrap_or("indisponible")
        );
    }
    if st.capabilities.iter().any(|c| c == "screen") {
        println!(
            "Écran: {} sur le port {}",
            st.screen_proto.as_deref().unwrap_or("vnc"),
            st.screen_port.unwrap_or(5900)
        );
    }
    if st.dns_enabled {
        println!(
            "DNS  : <nom>.{} via {}",
            st.dns_suffix,
            st.dns_ip.map(|i| i.to_string()).unwrap_or_default()
        );
    }
    if !st.observed_endpoints.is_empty() {
        let v: Vec<String> = st
            .observed_endpoints
            .iter()
            .map(|e| e.to_string())
            .collect();
        println!("Vu par les pairs : {}", v.join(", "));
    }
    print!("{}", format_nat_lines(&st));
    println!();
    if st.peers.is_empty() {
        println!("Aucun pair.");
        return Ok(());
    }
    println!(
        "{:<16} {:<15} {:<22} {:<12} {:<16} {:>10} {:>10}  {:<39} CAPACITÉS",
        "PAIR", "IP MESH", "ENDPOINT", "ÉTAT", "HANDSHAKE", "RX", "TX", "IPV6"
    );
    for p in &st.peers {
        let ip = p
            .mesh_ip
            .map(|i| i.to_string())
            .unwrap_or_else(|| "-".into());
        let ep = match (p.endpoint, p.path.as_str()) {
            (_, "relay") => "(relais)".to_string(),
            (Some(e), _) => e.to_string(),
            (None, _) => "-".to_string(),
        };
        let hs = p
            .last_handshake_secs
            .map(human_age)
            .unwrap_or_else(|| "jamais".into());
        let state = if p.offline {
            "hors ligne"
        } else {
            p.state.as_str()
        };
        let ip6 = p
            .mesh_ip6
            .map(|i| i.to_string())
            .unwrap_or_else(|| "-".into());
        let caps = if p.capabilities.is_empty() {
            "-".to_string()
        } else {
            // `ssh:<port>` : le port SSH annoncé (Contrats v29).
            p.capabilities
                .iter()
                .map(|c| match c.as_str() {
                    "ssh" => format!("ssh:{}", p.ssh_port.unwrap_or(22)),
                    "screen" => format!("screen:{}", p.screen_proto.as_deref().unwrap_or("vnc")),
                    _ => c.clone(),
                })
                .collect::<Vec<_>>()
                .join(",")
        };
        println!(
            "{:<16} {:<15} {:<22} {:<12} {:<16} {:>10} {:>10}  {:<39} {}",
            p.name,
            ip,
            ep,
            state,
            hs,
            human_bytes(p.rx_bytes),
            human_bytes(p.tx_bytes),
            ip6,
            caps
        );
    }
    Ok(())
}

/// Lignes `NAT` et `Public` de `mesh status` (Contrats v22) : type de NAT IPv4 et endpoints publics (IPv4 vues par les
/// pairs, IPv6 globales) ; vide si rien n'est connu.
fn format_nat_lines(st: &mesh_dataplane::Status) -> String {
    let mut t = format!("NAT  : {}\n", st.nat_type.label());
    if !st.public_endpoints.is_empty() {
        let v: Vec<String> = st.public_endpoints.iter().map(|e| e.to_string()).collect();
        t.push_str(&format!("Public : {}\n", v.join(", ")));
    }
    t
}

/// Lignes `IP` et `IPv6` de `mesh status` (Contrats v21) ; la ligne IPv6 n'apparaît que si l'IPv6 est actif.
fn format_ip_lines(st: &mesh_dataplane::Status) -> String {
    let mut t = match st.mesh_ip {
        Some(ip) => format!("IP   : {ip}\n"),
        None => "IP   : -\n".to_string(),
    };
    if let Some(ip6) = st.mesh_ip6 {
        t.push_str(&format!("IPv6 : {ip6}\n"));
    }
    t
}

fn daemon(dir: PathBuf, endpoint: String) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            wait_signal().await;
            tracing::info!("arrêt demandé");
            let _ = stop_tx.send(true);
        });
        mesh_daemon::run(
            mesh_daemon::DaemonOptions {
                state_dir: dir,
                endpoint,
                env: mesh_daemon::EnvConfig::from_env(),
            },
            stop_rx,
        )
        .await
    })
}

async fn wait_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Contrats v28 : la CLI `mesh files` / `mesh share` analyse `<nœud>[:/chemin]`.
    #[test]
    fn cli_fichiers_analyse_noeud_et_chemin() {
        let p = |a: &[&str]| {
            Cli::try_parse_from(std::iter::once("mesh").chain(a.iter().copied())).map(|c| c.cmd)
        };
        match p(&["files", "get", "portable:/docs/a b.pdf", "/tmp"]).unwrap() {
            Cmd::Files {
                cmd: FilesCmd::Get { target, dest },
            } => {
                assert_eq!(
                    mesh_web::files_client::parse_target(&target).unwrap(),
                    ("portable".into(), "/docs/a b.pdf".into())
                );
                assert_eq!(dest, Some(PathBuf::from("/tmp")));
            }
            _ => panic!("files get attendu"),
        }
        assert!(matches!(
            p(&["files", "ls", "portable"]).unwrap(),
            Cmd::Files {
                cmd: FilesCmd::Ls { .. }
            }
        ));
        match p(&["files", "put", "./a.pdf", "tel:/docs/"]).unwrap() {
            Cmd::Files {
                cmd: FilesCmd::Put { file, target },
            } => assert_eq!(
                (file, target.as_str()),
                (PathBuf::from("./a.pdf"), "tel:/docs/")
            ),
            _ => panic!("files put attendu"),
        }
        assert!(p(&["files", "get"]).is_err());
        assert!(matches!(
            p(&["share", "on", "--allow", "*"]).unwrap(),
            Cmd::Share {
                state: Some(_),
                allow: Some(_),
                ..
            }
        ));
        assert!(matches!(
            p(&["share"]).unwrap(),
            Cmd::Share { state: None, .. }
        ));
    }

    fn cle_ssh(n: u8) -> String {
        let mut blob = vec![0, 0, 0, 11];
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&[0, 0, 0, 32]);
        blob.extend([n; 32]);
        let t = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut o = String::new();
        for c in blob.chunks(3) {
            let v = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    o.push(t[((v >> (18 - 6 * i)) & 63) as usize] as char)
                } else {
                    o.push('=')
                }
            }
        }
        format!("ssh-ed25519 {o}")
    }

    fn statut_ssh() -> mesh_dataplane::Status {
        let pair = |name: &str, ip: u8, caps: &[&str], port: Option<u16>, key: Option<String>| {
            mesh_dataplane::PeerStatus {
                name: name.into(),
                mesh_ip: Some(Ipv4Addr::new(10, 73, 0, ip)),
                mesh_ip6: Some(format!("fd00::{ip}").parse().unwrap()),
                capabilities: caps.iter().map(|c| c.to_string()).collect(),
                ssh_port: port,
                ssh_host_key: key,
                ..Default::default()
            }
        };
        mesh_dataplane::Status {
            node_name: "moi".into(),
            mesh_ip: Some(Ipv4Addr::new(10, 73, 0, 1)),
            dns_suffix: "homelab.mesh".into(),
            peers: vec![
                pair(
                    "Serveur",
                    2,
                    &["ssh", "files"],
                    None,
                    Some(format!("{} root@serveur", cle_ssh(2))),
                ),
                pair("alt", 3, &["ssh"], Some(2222), Some(cle_ssh(3))),
                pair("sanscle", 4, &["ssh"], Some(22), None),
                pair("nossh", 5, &["files"], None, Some(cle_ssh(5))),
                pair("fausse", 6, &["ssh"], None, Some("ssh-ed25519 !!!".into())),
            ],
            ..Default::default()
        }
    }

    /// Contrats v29 : `known_hosts` ne couvre que les pairs qui annoncent ssh AVEC une clé publique valide ; port non standard entre crochets.
    #[test]
    fn known_hosts_des_pairs_ssh() {
        let l = known_hosts_lines(&statut_ssh());
        assert_eq!(l.len(), 2, "{l:?}");
        assert_eq!(
            l[0],
            format!("serveur.homelab.mesh,10.73.0.2,fd00::2 {}", cle_ssh(2)),
            "commentaire retiré, nom en minuscules"
        );
        assert_eq!(
            l[1],
            format!(
                "[alt.homelab.mesh]:2222,[10.73.0.3]:2222,[fd00::3]:2222 {}",
                cle_ssh(3)
            )
        );
        let mut st = statut_ssh();
        st.dns_suffix.clear();
        assert!(known_hosts_lines(&st)[0].starts_with("serveur,10.73.0.2,"));
        // ce nœud lui-même, s'il annonce ssh
        st.capabilities = vec!["ssh".into()];
        st.ssh_host_key = Some(cle_ssh(1));
        assert_eq!(known_hosts_lines(&st).len(), 3);
    }

    /// Contrats v29 : `mesh ssh` vise l'IP mesh, impose le known_hosts généré et la vérification stricte ; refuse un nœud sans ssh.
    #[test]
    fn ssh_arguments_et_refus() {
        let st = statut_ssh();
        let kh = std::path::Path::new("/tmp/kh");
        let a = ssh_args(&st, "root@serveur", &[], kh).unwrap();
        assert_eq!(a.last().unwrap(), "root@10.73.0.2");
        assert!(
            a.contains(&"UserKnownHostsFile=/tmp/kh".to_string())
                && a.contains(&"StrictHostKeyChecking=yes".to_string())
        );
        assert!(
            a.contains(&"HostKeyAlgorithms=ssh-ed25519".to_string())
                && !a.contains(&"-p".to_string())
        );
        let a = ssh_args(
            &st,
            "ALT.homelab.mesh",
            &["-L".into(), "8080:localhost:80".into()],
            kh,
        )
        .unwrap();
        assert_eq!(
            &a[a.len() - 5..],
            ["-p", "2222", "10.73.0.3", "-L", "8080:localhost:80"]
        );
        let err = |t: &str| format!("{:#}", ssh_args(&st, t, &[], kh).unwrap_err());
        assert!(err("nossh").contains("n'offre pas SSH"));
        assert!(err("sanscle").contains("sans clé d'hôte"));
        assert!(err("fausse").contains("sans clé d'hôte"));
        assert!(err("inconnu").contains("inconnu"));
        assert!(
            err("-oProxyCommand=x").contains("invalide"),
            "pas d'injection d'option par le nom du nœud"
        );
    }

    /// Contrats v29 : analyse de `mesh ssh …` et `mesh share ssh …`.
    #[test]
    fn cli_ssh() {
        let p = |a: &[&str]| {
            Cli::try_parse_from(std::iter::once("mesh").chain(a.iter().copied())).map(|c| c.cmd)
        };
        assert!(matches!(
            p(&["ssh", "known-hosts"]).unwrap(),
            Cmd::Ssh {
                cmd: SshCmd::KnownHosts
            }
        ));
        match p(&["ssh", "root@portable", "--", "-p", "2200", "ls"]).unwrap() {
            Cmd::Ssh {
                cmd: SshCmd::Connect(a),
            } => assert_eq!(a, ["root@portable", "--", "-p", "2200", "ls"]),
            _ => panic!("ssh <nœud> attendu"),
        }
        match p(&["share", "ssh", "on", "--port", "2222", "--allow", "a,b"]).unwrap() {
            Cmd::Share {
                state,
                sub,
                port,
                allow,
                ..
            } => assert_eq!(
                (state.as_deref(), sub.as_deref(), port, allow.as_deref()),
                (Some("ssh"), Some("on"), Some(2222), Some("a,b"))
            ),
            _ => panic!("share ssh attendu"),
        }
        assert!(matches!(
            p(&["share", "ssh"]).unwrap(),
            Cmd::Share { sub: None, .. }
        ));
        assert!(p(&["share", "on"]).is_ok());
        assert!(p(&["ssh"]).is_err());
    }

    fn statut_ecran() -> mesh_dataplane::Status {
        let pair = |name: &str, ip: u8, caps: &[&str], proto: Option<&str>, port: Option<u16>| {
            mesh_dataplane::PeerStatus {
                name: name.into(),
                mesh_ip: Some(Ipv4Addr::new(10, 73, 0, ip)),
                mesh_ip6: Some(format!("fd00::{ip}").parse().unwrap()),
                capabilities: caps.iter().map(|c| c.to_string()).collect(),
                screen_proto: proto.map(Into::into),
                screen_port: port,
                ..Default::default()
            }
        };
        mesh_dataplane::Status {
            node_name: "moi".into(),
            dns_suffix: "homelab.mesh".into(),
            peers: vec![
                pair("Bureau", 2, &["ssh", "screen"], Some("vnc"), Some(5900)),
                pair("winpc", 3, &["screen"], Some("rdp"), None),
                pair("nossh", 4, &["files"], None, None),
                pair("louche", 5, &["screen"], Some("x11"), Some(6000)),
            ],
            ..Default::default()
        }
    }

    /// Contrats v30 : `mesh screen` n'ouvre que les pairs qui annoncent `screen` avec un protocole reconnu.
    #[test]
    fn ecran_cible() {
        let st = statut_ecran();
        let t = screen_target(&st, "bureau.homelab.mesh").unwrap();
        assert_eq!(
            (t.name.as_str(), t.ip.as_str(), t.proto.as_str(), t.port),
            ("Bureau", "10.73.0.2", "vnc", 5900)
        );
        assert_eq!(screen_url(&t), "vnc://10.73.0.2:5900");
        let w = screen_target(&st, "WINPC").unwrap();
        assert_eq!(
            (w.proto.as_str(), w.port),
            ("rdp", 3389),
            "port par défaut du protocole"
        );
        let err = |n: &str| format!("{:#}", screen_target(&st, n).unwrap_err());
        assert!(err("nossh").contains("n'offre pas"));
        assert!(
            err("louche").contains("n'offre pas"),
            "protocole inconnu : ignoré"
        );
        assert!(err("fantome").contains("inconnu"));
        assert!(err("moi").contains("ce nœud"));
        let v6 = ScreenTarget {
            name: "x".into(),
            ip: "fd00::2".into(),
            proto: "rdp".into(),
            port: 3390,
        };
        assert_eq!(screen_url(&v6), "rdp://[fd00::2]:3390");
    }

    /// Contrats v30 : choix du client selon le protocole et les binaires disponibles (fonction pure).
    #[test]
    fn ecran_choix_du_client() {
        let vnc = ScreenTarget {
            name: "b".into(),
            ip: "10.73.0.2".into(),
            proto: "vnc".into(),
            port: 5901,
        };
        let rdp = ScreenTarget {
            name: "w".into(),
            ip: "10.73.0.3".into(),
            proto: "rdp".into(),
            port: 3389,
        };
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            screen_client(&vnc, &["xdg-open", "remmina", "vncviewer"]),
            Some(("vncviewer".into(), s(&["10.73.0.2::5901"]))),
            "ordre de préférence"
        );
        assert_eq!(
            screen_client(&vnc, &["xdg-open", "remmina"]),
            Some(("remmina".into(), s(&["-c", "vnc://10.73.0.2:5901"])))
        );
        assert_eq!(
            screen_client(&vnc, &["xdg-open"]),
            Some(("xdg-open".into(), s(&["vnc://10.73.0.2:5901"])))
        );
        assert_eq!(
            screen_client(&rdp, &["xfreerdp", "remmina"]),
            Some(("xfreerdp".into(), s(&["/v:10.73.0.3:3389"])))
        );
        assert_eq!(
            screen_client(&rdp, &["xfreerdp3", "xfreerdp"]).unwrap().0,
            "xfreerdp3"
        );
        assert_eq!(
            screen_client(&rdp, &["remmina"]),
            Some(("remmina".into(), s(&["-c", "rdp://10.73.0.3:3389"])))
        );
        assert_eq!(
            screen_client(&rdp, &["vncviewer", "xdg-open"]),
            None,
            "un client VNC ne sert pas au RDP, ni xdg-open"
        );
        assert_eq!(screen_client(&vnc, &[]), None);
        let v6 = ScreenTarget {
            ip: "fd00::2".into(),
            ..rdp
        };
        assert_eq!(
            screen_client(&v6, &["xfreerdp"]).unwrap().1,
            s(&["/v:[fd00::2]:3389"])
        );
    }

    /// Contrats v30 : analyse de `mesh screen <nœud>` et `mesh share screen …`.
    #[test]
    fn cli_ecran() {
        let p = |a: &[&str]| {
            Cli::try_parse_from(std::iter::once("mesh").chain(a.iter().copied())).map(|c| c.cmd)
        };
        assert!(
            matches!(p(&["screen", "bureau"]).unwrap(), Cmd::Screen { node } if node == "bureau")
        );
        assert!(p(&["screen"]).is_err());
        match p(&[
            "share", "screen", "on", "--proto", "rdp", "--port", "3390", "--allow", "a,b",
        ])
        .unwrap()
        {
            Cmd::Share {
                state,
                sub,
                port,
                proto,
                allow,
                ..
            } => {
                assert_eq!(
                    (
                        state.as_deref(),
                        sub.as_deref(),
                        port,
                        proto.as_deref(),
                        allow.as_deref()
                    ),
                    (
                        Some("screen"),
                        Some("on"),
                        Some(3390),
                        Some("rdp"),
                        Some("a,b")
                    )
                )
            }
            _ => panic!("share screen attendu"),
        }
        assert!(matches!(
            p(&["share", "screen"]).unwrap(),
            Cmd::Share { sub: None, .. }
        ));
        // SSH et fichiers inchangés
        assert!(p(&["share", "ssh", "off"]).is_ok() && p(&["share", "on"]).is_ok());
    }

    #[test]
    fn liste_des_sorties() {
        let mut st = mesh_dataplane::Status::default();
        assert!(format_exit_list(&st).contains("Aucun nœud de sortie"));
        st.exit_nodes = vec![
            mesh_dataplane::ExitNodeStatus {
                node_id: "ab".repeat(16),
                name: "paris".into(),
                mesh_ip: Some("10.73.0.4".parse().unwrap()),
                online: true,
                path: "relay".into(),
                rtt_ms: Some(42),
                last_handshake_secs: Some(3),
                dns: Some("1.1.1.1".parse().unwrap()),
                selected: true,
                ..Default::default()
            },
            mesh_dataplane::ExitNodeStatus {
                node_id: "cd".repeat(16),
                name: "tokyo".into(),
                ..Default::default()
            },
        ];
        st.exit_selected = Some("ab".repeat(16));
        let t = format_exit_list(&st);
        let l: Vec<&str> = t.lines().collect();
        assert!(
            l[1].starts_with("* paris")
                && l[1].contains("en ligne")
                && l[1].contains("relais")
                && l[1].contains("42 ms")
                && l[1].contains("1.1.1.1"),
            "{t}"
        );
        assert!(
            l[2].starts_with("  tokyo") && l[2].contains("hors ligne"),
            "{t}"
        );
    }

    #[test]
    fn statut_des_sorties_multiples() {
        let mut st = mesh_dataplane::Status {
            exit_mode: "auto".into(),
            exit_all: true,
            exit_route_on: true,
            ..Default::default()
        };
        st.exit_nodes = vec![
            mesh_dataplane::ExitNodeStatus {
                name: "rust-mesh-0".into(),
                online: true,
                rtt_ms: Some(12),
                selected: true,
                elected: true,
                ..Default::default()
            },
            mesh_dataplane::ExitNodeStatus {
                name: "tokyo".into(),
                online: true,
                rtt_ms: Some(180),
                selected: true,
                ..Default::default()
            },
        ];
        let t = format_exit_status(&st);
        assert!(
            t.contains("Choix : toutes les sorties")
                && t.contains("Mode : auto")
                && t.contains("Sortie élue : rust-mesh-0"),
            "{t}"
        );
        assert!(
            t.contains("* rust-mesh-0") && t.contains("12 ms") && t.contains("180 ms"),
            "{t}"
        );
        st.exit_mode = "repartition".into();
        assert!(format_exit_status(&st).contains("Répartition sur : rust-mesh-0"));
    }

    #[test]
    fn statut_ipv6() {
        let mut st = mesh_dataplane::Status {
            mesh_ip: Some("10.73.0.5".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(
            format_ip_lines(&st),
            "IP   : 10.73.0.5\n",
            "IPv6 coupé : pas de ligne IPv6"
        );
        st.mesh_ip6 = Some("fd12:3456:789a::a49:5".parse().unwrap());
        assert_eq!(
            format_ip_lines(&st),
            "IP   : 10.73.0.5\nIPv6 : fd12:3456:789a::a49:5\n"
        );
        // Contrats v22 : NAT et endpoints publics
        assert_eq!(format_nat_lines(&st), "NAT  : inconnu\n");
        st.nat_type = mesh_dataplane::nat::NatKind::Dependant;
        st.public_endpoints = vec![
            "51.15.0.1:40000".parse().unwrap(),
            "[2606:4700::7]:51820".parse().unwrap(),
        ];
        assert_eq!(
            format_nat_lines(&st),
            "NAT  : dépendant (symétrique)\nPublic : 51.15.0.1:40000, [2606:4700::7]:51820\n"
        );
    }

    #[test]
    fn cli_ipv6_et_exit_offer_v6() {
        assert!(matches!(
            Cli::try_parse_from(["mesh", "ipv6", "on"]).unwrap().cmd,
            Cmd::Ipv6 { cmd: Ipv6Cmd::On }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "ipv6", "off"]).unwrap().cmd,
            Cmd::Ipv6 { cmd: Ipv6Cmd::Off }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "ipv6", "status"]).unwrap().cmd,
            Cmd::Ipv6 {
                cmd: Ipv6Cmd::Status { json: false }
            }
        ));
        match Cli::try_parse_from(["mesh", "exit", "offer", "on", "--no-v6"])
            .unwrap()
            .cmd
        {
            Cmd::Exit {
                cmd: ExitCmd::Offer {
                    state, v6, no_v6, ..
                },
            } => assert_eq!((state.as_str(), v6, no_v6), ("on", false, true)),
            _ => panic!("exit offer attendu"),
        }
        match Cli::try_parse_from(["mesh", "exit", "offer", "on", "--v6"])
            .unwrap()
            .cmd
        {
            Cmd::Exit {
                cmd: ExitCmd::Offer {
                    state, v6, no_v6, ..
                },
            } => assert_eq!((state.as_str(), v6, no_v6), ("on", true, false)),
            _ => panic!("exit offer attendu"),
        }
        assert!(Cli::try_parse_from(["mesh", "exit", "offer", "on", "--v6", "--no-v6"]).is_err());
    }

    #[test]
    fn statut_dns() {
        let mut st = mesh_dataplane::Status {
            node_name: "Latitude7330".into(),
            ..Default::default()
        };
        assert!(format_dns_status(&st).contains("désactivé"));
        st.dns_enabled = true;
        st.dns_suffix = "homelab.mesh".into();
        st.dns_ip = Some("10.73.255.254".parse().unwrap());
        let t = format_dns_status(&st);
        assert!(t.contains("10.73.255.254") && t.contains("ping latitude7330.homelab.mesh"));
    }

    #[test]
    fn statut_dns_partages() {
        let mut st = mesh_dataplane::Status {
            node_name: "Pod".into(),
            dns_use_shared: true,
            ..Default::default()
        };
        assert!(format_dns_status(&st).contains("Aucun DNS partagé reçu"));
        st.dns_shared = vec![
            mesh_dataplane::SharedDnsStatus {
                domain: "priv.example.internal".into(),
                node_id: "ab".into(),
                node: "rust-mesh-0".into(),
                servers: vec!["192.168.100.200".parse().unwrap()],
                used: true,
            },
            mesh_dataplane::SharedDnsStatus {
                domain: "priv.example.internal".into(),
                node_id: "cd".into(),
                node: "rust-mesh-1".into(),
                servers: vec!["10.73.0.3".parse().unwrap()],
                used: false,
            },
        ];
        let t = format_dns_status(&st);
        assert!(
            t.contains("priv.example.internal -> rust-mesh-0 (192.168.100.200) : utilisé"),
            "{t}"
        );
        assert!(t.contains("rust-mesh-1 (10.73.0.3) : non utilisé"), "{t}");
        // annonce locale : configurée mais pas annoncée (rôle manquant)
        let r = mesh_core::dns::parse_dns_route("lab.home=10.0.0.1").unwrap();
        st.dns_share_cfg = vec![r.clone()];
        let t = format_share_list(&st);
        assert!(t.contains("NON annoncé"), "{t}");
        st.dns_share_own = vec![r];
        assert!(format_share_list(&st).contains("lab.home -> 10.0.0.1 : annoncé"));
        st.dns_use_shared = false;
        assert!(format_dns_status(&st).contains("ignorés"));
    }
}

#[cfg(test)]
mod federation_tests {
    use super::*;
    use clap::Parser;

    fn info(n: &str) -> mesh_ipc::MeshInfo {
        mesh_ipc::MeshInfo {
            name: n.into(),
            uuid: format!("uuid-{n}"),
            range: "10.0.0.0/16".into(),
            state: "running".into(),
            ..Default::default()
        }
    }

    #[test]
    fn flux_d_un_accord_en_texte() {
        let t = mesh_core::federation::FederationTraffic {
            rx_bytes: 2048,
            tx_bytes: 0,
            rx_packets: 3,
            tx_packets: 0,
            peers_seen: 2,
            peers_direct: 1,
            peers_relay: 1,
            exits_used: 1,
            peers: vec![],
        };
        let s = traffic_text(&t);
        assert!(
            s.contains("entrant")
                && s.contains("(3 paquets)")
                && s.contains("pairs vus 2 (direct 1, relais 1)")
                && s.contains("sorties partagées utilisées 1"),
            "{s}"
        );
    }

    #[test]
    fn mesh_option_globale_et_join_replace() {
        let c = Cli::try_parse_from(["mesh", "--mesh", "maison", "exit", "status"]).unwrap();
        assert_eq!(c.mesh.as_deref(), Some("maison"));
        let c = Cli::try_parse_from(["mesh", "status", "--mesh", "bureau"]).unwrap();
        assert_eq!(c.mesh.as_deref(), Some("bureau"));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "join", "lien", "--replace"])
                .unwrap()
                .cmd,
            Cmd::Join { replace: true, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "join", "lien"]).unwrap().cmd,
            Cmd::Join { replace: false, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "meshes"]).unwrap().cmd,
            Cmd::Meshes { json: false }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "federation", "ls", "--json"])
                .unwrap()
                .cmd,
            Cmd::Federation {
                cmd: FedCmd::Ls { json: true }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "leave", "maison"])
                .unwrap()
                .cmd,
            Cmd::Leave { target: Some(_) }
        ));
    }

    #[test]
    fn selection_enveloppe_la_requete_sauf_join_et_liste() {
        assert_eq!(wrap_for_mesh(None, Request::Nodes), Request::Nodes);
        match wrap_for_mesh(Some("m"), Request::Nodes) {
            Request::OnMesh { mesh, req } => assert!(mesh == "m" && *req == Request::Nodes),
            r => panic!("{r:?}"),
        }
        assert_eq!(wrap_for_mesh(Some("m"), Request::Meshes), Request::Meshes);
        assert!(matches!(
            wrap_for_mesh(
                Some("m"),
                Request::Join {
                    invite: "x".into(),
                    name: None,
                    replace: false
                }
            ),
            Request::Join { .. }
        ));
        // sérialisation IPC aller-retour (forme sur le fil)
        let j = serde_json::to_string(&wrap_for_mesh(Some("m"), Request::Renew)).unwrap();
        assert_eq!(
            serde_json::from_str::<Request>(&j).unwrap(),
            wrap_for_mesh(Some("m"), Request::Renew)
        );
    }

    #[test]
    fn plusieurs_meshes_sans_option_est_ambigu() {
        let r = Response {
            ok: true,
            meshes: Some(vec![info("maison"), info("bureau")]),
            ..Default::default()
        };
        let e = reject_ambiguous(&r).unwrap_err().to_string();
        assert!(
            e.contains("--mesh") && e.contains("maison") && e.contains("bureau"),
            "{e}"
        );
        let one = Response {
            ok: true,
            meshes: Some(vec![info("maison")]),
            ..Default::default()
        };
        assert!(reject_ambiguous(&one).is_ok());
        assert!(reject_ambiguous(&Response::ok()).is_ok());
    }

    #[test]
    fn cli_tag_frost_recover_et_migration_meshes() {
        let mut m = info("atelier");
        assert!(!format_mesh_line(&m).contains("[migration :"));
        m.migration = Some("vers maison (joined)".into());
        assert!(format_mesh_line(&m).contains("running [migration : vers maison (joined)]"));

        match Cli::try_parse_from(["mesh", "tag", "portable", "Serveur_1", "--remove"])
            .unwrap()
            .cmd
        {
            Cmd::Tag {
                target,
                tag,
                remove,
            } => assert_eq!(
                (target.as_str(), tag.as_str(), remove),
                ("portable", "Serveur_1", true)
            ),
            _ => panic!("Cmd::Tag attendu"),
        }
        assert!(matches!(
            Cli::try_parse_from(["mesh", "frost", "dkg", "--out-dir", "/tmp"])
                .unwrap()
                .cmd,
            Cmd::Frost {
                cmd: FrostCmd::Dkg { out_dir: Some(_) }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "mesh",
                "frost",
                "backup-share",
                "--share1",
                "a.toml",
                "--share2",
                "b.toml",
                "--id",
                "4",
                "--out",
                "c.toml"
            ])
            .unwrap()
            .cmd,
            Cmd::Frost {
                cmd: FrostCmd::BackupShare { id: 4, .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "frost", "status"])
                .unwrap()
                .cmd,
            Cmd::Frost {
                cmd: FrostCmd::Status
            }
        ));
        match Cli::try_parse_from(["mesh", "recover", "--with-shares", "p4.toml", "p5.toml"])
            .unwrap()
            .cmd
        {
            Cmd::Recover { with_shares } => assert_eq!(with_shares.len(), 2),
            _ => panic!("Cmd::Recover attendu"),
        }
    }

    #[test]
    fn cli_v016_sous_commandes() {
        assert!(matches!(
            Cli::try_parse_from(["mesh", "audit", "export", "--format", "cef"]).unwrap().cmd,
            Cmd::Audit { cmd: AuditCmd::Export { format, .. } } if format == "cef"
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "audit", "forward", "udp://127.0.0.1:514"]).unwrap().cmd,
            Cmd::Audit { cmd: AuditCmd::Forward { sink, .. } } if sink == "udp://127.0.0.1:514"
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "firewall", "strict", "on"]).unwrap().cmd,
            Cmd::Firewall { cmd: FirewallCmd::Strict { state } } if state == "on"
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "fleet", "inventory"])
                .unwrap()
                .cmd,
            Cmd::Fleet {
                cmd: FleetCmd::Inventory { .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "fleet", "apply", "--dry-run"])
                .unwrap()
                .cmd,
            Cmd::Fleet {
                cmd: FleetCmd::Apply { dry_run: true, .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "remote", "cursor", "poste-1", "0.2,0.8"]).unwrap().cmd,
            Cmd::Remote { cmd: RemoteCmd::Cursor { peer, coords } } if peer == "poste-1" && coords == "0.2,0.8"
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "egress", "preset", "sante-m365"]).unwrap().cmd,
            Cmd::Egress { cmd: EgressCmd::Preset { name } } if name == "sante-m365"
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "egress", "dnssec", "on"]).unwrap().cmd,
            Cmd::Egress { cmd: EgressCmd::Dnssec { state } } if state == "on"
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "mesh",
                "egress",
                "unbound-conf",
                "--listen",
                "10.73.0.1",
                "--port",
                "5353",
                "--dot-eu"
            ])
            .unwrap()
            .cmd,
            Cmd::Egress {
                cmd: EgressCmd::UnboundConf {
                    port: 5353,
                    dot_eu: true,
                    ..
                }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "chat", "send", "general", "bonjour"]).unwrap().cmd,
            Cmd::Chat { cmd: ChatCmd::Send { target, message } } if target == "general" && message == "bonjour"
        ));
        assert!(matches!(
            Cli::try_parse_from(["mesh", "chat", "call", "alice", "--video", "--screen"]).unwrap().cmd,
            Cmd::Chat { cmd: ChatCmd::Call { peer, video: true, screen: true } } if peer == "alice"
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "mesh",
                "si-souverain",
                "init",
                "--domain",
                "cabinet.lan",
                "--bind-ip",
                "10.73.0.10",
                "--admin-email",
                "admin@cabinet.lan",
                "--matrix",
                "--entra-id"
            ])
            .unwrap()
            .cmd,
            Cmd::SiSouverain {
                cmd: SiSouverainCmd::Init {
                    matrix: true,
                    entra_id: true,
                    ..
                }
            }
        ));
    }
}
