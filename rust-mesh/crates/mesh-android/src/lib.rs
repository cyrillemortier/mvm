//! Pont JNI Android pour rust-mesh (`libmesh_android.so`).
//!
//! La logique pure (JSON de config, machine d'état démarrage/arrêt) est
//! séparée de la glue JNI, fine, située en bas du fichier.
//!
//! Les erreurs de `nativeRequest` sont renvoyées sous la forme `"ERROR: ..."`
//! (le token `rmjoin1.` ne commence jamais ainsi).
//! Le journal `tracing` du moteur part vers logcat (tag `rust-mesh`, niveau INFO) via
//! la petite couche de `logcat.rs` (initialisée au premier appel JNI).

mod logcat;

use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::path::Path;
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use mesh_dataplane::Status;
use tokio::sync::watch;

const DEFAULT_PORT: u16 = 51820;

// ---------------------------------------------------------------------------
// Logique pure
// ---------------------------------------------------------------------------

/// JSON de configuration du VpnService.
/// Seul l'address_space du mesh est connu au démarrage : les routes de
/// sous-réseaux des pairs ne sont apprises qu'ensuite (il faut ré-établir le VPN).
pub fn config_json(
    address: std::net::Ipv4Addr,
    prefix: u8,
    mtu: u16,
    routes: &[String],
    listen_port: u16,
) -> String {
    serde_json::json!({
        "address": address.to_string(),
        "prefix": prefix,
        "mtu": mtu,
        "routes": routes,
        "listenPort": listen_port,
    })
    .to_string()
}

/// DNS par défaut d'une sortie qui n'en annonce pas : joints à travers le tunnel (jamais le résolveur du réseau local).
pub const DEFAULT_EXIT_DNS: [&str; 2] = ["1.1.1.1", "9.9.9.9"];

/// Bloc `exit` du JSON de configuration (Contrats v12/v36) : ce que `VpnService.Builder` doit faire quand une sortie est
/// choisie. `include` / `includeV6` : routes à ajouter ; `exclude` / `excludeV6` : réseaux locaux à sortir du tunnel
/// (`excludeRoute`, Android 13+) ; `complement` : routes IPv4 équivalentes pour Android < 13 (tout 0.0.0.0/0 SAUF `exclude`).
/// `keep` / `keep6` : réseaux qui doivent rester dans le tunnel même s'ils sont locaux (espace du mesh).
pub fn exit_json(sel: &mesh_dataplane::ExitSelection, keep: &[ipnet::Ipv4Net]) -> Option<serde_json::Value> {
    exit_json_with_v6(sel, keep, &[])
}

pub fn exit_json_with_v6(sel: &mesh_dataplane::ExitSelection, keep: &[ipnet::Ipv4Net], keep6: &[ipnet::Ipv6Net]) -> Option<serde_json::Value> {
    use mesh_dataplane::exit;
    if !sel.wanted() {
        return None;
    }
    let exclude = exit::lan_exclusions(sel.allow_lan, keep);
    let exclude6 = exit::lan_exclusions6(sel.allow_lan, keep6);
    let complement = if exclude.is_empty() { Vec::new() } else { exit::complement(&exclude) };
    let strs = |v: &[ipnet::Ipv4Net]| v.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    let strs6 = |v: &[ipnet::Ipv6Net]| v.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    Some(serde_json::json!({
        "selected": sel.node.map(|n| n.to_string()).unwrap_or_else(|| if sel.all { "*".to_string() } else { sel.names.join(",") }),
        "mode": sel.mode.as_str(),
        "allowLan": sel.allow_lan,
        "killSwitch": sel.kill_switch,
        "include": [exit::default_net().to_string()],
        "exclude": strs(&exclude),
        "includeV6": [exit::default_net6().to_string()],
        "excludeV6": strs6(&exclude6),
        "complement": strs(&complement),
        "dns": DEFAULT_EXIT_DNS,
        "blockV6": true,
    }))
}

/// Bloc `meshDns` du JSON de configuration (Contrats v20) : `enabled` tient compte du mesh et de `node.toml` ; l'application
/// y ajoute son propre interrupteur (Paramètres). `ip` et `suffix` alimentent `addDnsServer` et `addSearchDomain`.
pub fn mesh_dns_json(c: &mesh_dataplane::DnsConfig) -> serde_json::Value {
    serde_json::json!({
        "enabled": c.enabled,
        "ip": c.ip.map(|i| i.to_string()),
        "suffix": c.suffix,
    })
}

/// Active le DNS du mesh pour CE démarrage (`dns_on` : interrupteur de l'application) ; les requêtes hors suffixe sont
/// relayées (le DNS du VPN reçoit tout sur Android) vers `upstream` (DNS du réseau sous-jacent, séparés par des virgules).
/// `dns_shared` : interrupteur « Utiliser les DNS partagés du mesh » (Contrats v25) ; les domaines partagés par les pairs
/// passent avant le relais générique, à travers le tunnel (le socket n'est pas protégé).
pub fn apply_dns(dns: &mut mesh_dataplane::DnsConfig, dns_on: bool, dns_shared: bool, upstream: &str) {
    dns.enabled = dns.enabled && dns_on;
    dns.use_shared = dns.use_shared && dns_shared;
    dns.relay = true;
    dns.upstream = upstream.split(',').filter_map(|s| s.trim().parse().ok()).collect();
}

/// Bloc `ipv6` du JSON de configuration (Contrats v21) : adresse du nœud (`addAddress(address, prefix)` en /64) et route du
/// /48 du mesh (`addRoute(network, routePrefix)`). `None` : IPv6 coupé (`ipv6 = false` dans `node.toml`), IPv4 seul.
pub fn ipv6_json(enabled: bool, mesh_id: &mesh_core::MeshId, mesh_ip: std::net::Ipv4Addr) -> Option<serde_json::Value> {
    enabled.then(|| {
        let prefix = mesh_core::ipv6::mesh_prefix(mesh_id);
        serde_json::json!({
            "address": mesh_core::ipv6::node_ip6(&prefix, mesh_ip).to_string(),
            "prefix": 64,
            "network": prefix.network().to_string(),
            "routePrefix": prefix.prefix_len(),
        })
    })
}

/// Fichier de persistance des routes de sous-réseaux apprises des pairs (`192.168.100.0/24`…).
const PEER_ROUTES_FILE: &str = "peer-routes.txt";

/// Routes de sous-réseaux des pairs apprises par le moteur en marche (par dossier d'état).
static LEARNED_ROUTES: Mutex<Vec<ipnet::Ipv4Net>> = Mutex::new(Vec::new());

/// `RouteSink` Android : mémorise et persiste les sous-réseaux annoncés par les pairs (ex. `192.168.100.0/24`
/// de `rust-mesh-0`) afin que `op_config` les ajoute à `VpnService.Builder.addRoute` (et à `keep` avec une sortie)
/// et que `MeshVpnService` reconstruise le TUN dès qu'une nouvelle route de sous-réseau est apprise.
struct AndroidRoutes {
    dir: std::path::PathBuf,
}

impl mesh_dataplane::RouteSink for AndroidRoutes {
    fn set_routes(&self, routes: &[ipnet::Ipv4Net]) {
        if routes.is_empty() {
            // `State::shutdown` appelle `set_routes(&[])` lors de `stopMesh()` juste avant que `startMesh()`
            // ne relise `peer_routes_of` pour reconstruire le `VpnService` : ne pas effacer les routes apprises.
            return;
        }
        let mut v: Vec<ipnet::Ipv4Net> = routes.to_vec();
        v.sort();
        v.dedup();
        *LEARNED_ROUTES.lock().unwrap_or_else(|e| e.into_inner()) = v.clone();
        let text = v.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n");
        let _ = std::fs::write(self.dir.join(PEER_ROUTES_FILE), text);
    }
}

/// Sous-réseaux joignables via les pairs du mesh : certificat de l'autorité (`authority_cert.toml`), routes
/// persistées dans `peer-routes.txt` et routes apprises en mémoire par le moteur courant.
fn peer_routes_of(dir: &Path, node: &mesh_node::LoadedNode) -> Vec<ipnet::Ipv4Net> {
    let space = node.mesh.address_space;
    let own = &node.cert_body.routes;
    let keep_net = |n: &ipnet::Ipv4Net| n.prefix_len() > 0 && !space.contains(n) && !own.contains(n);
    let mut out: Vec<ipnet::Ipv4Net> = Vec::new();
    if let Some(sc) = node.engine_config(None).authority_cert
        && let Ok(c) = sc.decode_unverified()
    {
        for r in &c.routes {
            if keep_net(r) && !out.contains(r) {
                out.push(*r);
            }
        }
    }
    if let Ok(txt) = std::fs::read_to_string(dir.join(PEER_ROUTES_FILE)) {
        for line in txt.lines() {
            if let Ok(r) = line.trim().parse::<ipnet::Ipv4Net>()
                && keep_net(&r)
                && !out.contains(&r)
            {
                out.push(r);
            }
        }
    }
    for r in LEARNED_ROUTES.lock().unwrap_or_else(|e| e.into_inner()).iter() {
        if keep_net(r) && !out.contains(r) {
            out.push(*r);
        }
    }
    out.sort();
    out.dedup();
    out
}

fn op_config(dir: &Path) -> anyhow::Result<String> {
    let node = mesh_node::load(dir)?;
    let space = node.mesh.address_space;
    let peer_routes = peer_routes_of(dir, &node);
    let mut all_routes = vec![space.to_string()];
    all_routes.extend(peer_routes.iter().map(ToString::to_string));
    let mut keep = vec![space];
    keep.extend(peer_routes);
    let mut v: serde_json::Value = serde_json::from_str(&config_json(
        node.cert_body.mesh_ip,
        space.prefix_len(),
        node.config.mtu,
        &all_routes,
        node.config.listen_port,
    ))?;
    if let Some(x) = exit_json_with_v6(&node.exit_selection(), &keep, &[mesh_core::ipv6::mesh_prefix(&node.mesh.mesh_id)]) {
        v["exit"] = x;
    }
    v["meshDns"] = mesh_dns_json(&node.dns_config());
    if let Some(x) = ipv6_json(node.config.ipv6, &node.mesh.mesh_id, node.cert_body.mesh_ip) {
        v["ipv6"] = x;
    }
    Ok(v.to_string())
}

/// Choisit (id hexadécimal) ou retire (chaîne vide) la sortie ; `kill_switch` / `allow_lan` : -1 inchangé, 0 non, 1 oui.
/// Le VPN doit ensuite être reconstruit (Kotlin) pour que les routes suivent.
fn op_exit_set(dir: &Path, node: &str, kill_switch: i32, allow_lan: i32) -> String {
    let flag = |v: i32| (v >= 0).then_some(v != 0);
    let id = if node.trim().is_empty() {
        None
    } else {
        match node.trim().parse::<mesh_core::NodeId>() {
            Ok(i) => Some(i),
            Err(e) => return serde_json::json!({ "ok": false, "error": format!("node_id invalide : {e}") }).to_string(),
        }
    };
    let r = match id {
        Some(_) => mesh_node::set_exit_selection(dir, id, flag(kill_switch), flag(allow_lan)),
        None => mesh_node::set_exit_selection(dir, None, flag(kill_switch), flag(allow_lan)),
    };
    match r {
        Ok(s) => serde_json::json!({ "ok": true, "selected": s.node.map(|n| n.to_string()), "killSwitch": s.kill_switch, "allowLan": s.allow_lan }),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }),
    }
    .to_string()
}

/// Choix de sorties par NOM (Contrats v26) : `choice` vide = aucune, `*` = toutes, sinon des noms séparés par des virgules ;
/// `mode` vide = inchangé, sinon `fixe`, `auto` ou `repartition`. `kill_switch` / `allow_lan` : -1 inchangé, 0 non, 1 oui.
fn op_exit_choice(dir: &Path, choice: &str, mode: &str, kill_switch: i32, allow_lan: i32) -> String {
    let flag = |v: i32| (v >= 0).then_some(v != 0);
    let mode = match mode.trim() {
        "" => None,
        m => match mesh_dataplane::ExitMode::parse(m) {
            Some(m) => Some(m),
            None => return serde_json::json!({ "ok": false, "error": format!("mode « {m} » inconnu") }).to_string(),
        },
    };
    let choice = choice.trim();
    let all = choice == "*";
    let names: Vec<String> = if all { Vec::new() } else { choice.split(',').map(str::trim).filter(|n| !n.is_empty()).map(str::to_string).collect() };
    let r = mesh_node::set_exit_choice(dir, names, all, mode).and_then(|_| mesh_node::set_exit_options(dir, flag(kill_switch), flag(allow_lan)));
    match r {
        Ok(s) => serde_json::json!({ "ok": true, "names": s.names, "all": s.all, "mode": s.mode.as_str(), "killSwitch": s.kill_switch, "allowLan": s.allow_lan }),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }),
    }
    .to_string()
}

/// Sortie choisie, options et rôle (VPN arrêté : lu dans `node.toml`).
fn op_exit_state(dir: &Path) -> String {
    match mesh_node::load(dir) {
        Ok(n) => {
            let s = n.exit_selection();
            serde_json::json!({
                "ok": true,
                "selected": s.node.map(|x| x.to_string()),
                "killSwitch": s.kill_switch,
                "allowLan": s.allow_lan,
                "names": s.names,
                "all": s.all,
                "mode": s.mode.as_str(),
            })
        }
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }),
    }
    .to_string()
}

fn op_join(dir: &Path, token: &str) -> String {
    match mesh_node::join(dir, token.trim()) {
        Ok(cert) => serde_json::json!({
            "ok": true,
            "meshIp": cert.mesh_ip.to_string(),
            "meshName": cert.name,
        }),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }),
    }
    .to_string()
}

/// Rejoint un mesh via une invitation `rminv1.` (runtime tokio temporaire).
/// Nécessite `mesh_node::join_with_invite` : activer la feature `join-invite`
/// (désactivée par défaut tant que la fonction n'existe pas dans mesh-node).
fn op_join_invite(dir: &Path, invite: &str, name: &str) -> String {
    logcat::init();
    let _ = std::fs::create_dir_all(dir);
    let res: anyhow::Result<(String, String)> = (|| {
        #[cfg(feature = "join-invite")]
        {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let cert = rt.block_on(mesh_node::join_with_invite(
                dir,
                invite.trim(),
                name,
                DEFAULT_PORT,
            ))?;
            Ok((cert.mesh_ip.to_string(), cert.name))
        }
        #[cfg(not(feature = "join-invite"))]
        {
            let _ = (dir, invite, name);
            anyhow::bail!("non disponible (join_with_invite absent)")
        }
    })();
    match res {
        Ok((ip, mesh)) => serde_json::json!({ "ok": true, "meshIp": ip, "meshName": mesh }),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }),
    }
    .to_string()
}

/// Prompt du device flow OIDC (Keycloak) lors d'une adhésion en cours (Contrats v34 / L4).
static JOIN_PROMPT: Mutex<Option<mesh_node::DevicePrompt>> = Mutex::new(None);
/// Drapeau d'annulation du device flow OIDC partagé avec `JoinHooks.cancel`.
static JOIN_CANCEL: Mutex<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>> = Mutex::new(None);

/// Adhésion par lien d'enrôlement `https://hôte/j/<code>#ak=…` (Contrats v5) : HTTPS, sans UDP.
fn op_join_url(dir: &Path, url: &str, name: &str) -> String {
    logcat::init();
    let _ = std::fs::create_dir_all(dir);
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    *JOIN_PROMPT.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *JOIN_CANCEL.lock().unwrap_or_else(|e| e.into_inner()) = Some(cancel.clone());
    let hooks = mesh_node::JoinHooks {
        on_prompt: std::sync::Arc::new(|p| {
            *JOIN_PROMPT.lock().unwrap_or_else(|e| e.into_inner()) = Some(p.clone());
        }),
        cancel,
    };
    let res: anyhow::Result<(String, String)> = (|| {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let cert = rt.block_on(mesh_node::join_with_url_hooks(dir, url, name, DEFAULT_PORT, &[], hooks))?;
        let mesh = mesh_node::load(dir).map(|n| n.mesh.name).unwrap_or_default();
        Ok((cert.mesh_ip.to_string(), mesh))
    })();
    *JOIN_PROMPT.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *JOIN_CANCEL.lock().unwrap_or_else(|e| e.into_inner()) = None;
    match res {
        Ok((ip, mesh)) => serde_json::json!({ "ok": true, "meshIp": ip, "meshName": mesh }),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }),
    }
    .to_string()
}

/// État du prompt OIDC (device flow Keycloak) pendant `op_join_url`.
pub fn op_join_prompt() -> String {
    match JOIN_PROMPT.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        Some(p) => serde_json::json!({
            "pending": true,
            "verificationUri": p.verification_uri,
            "verificationUriComplete": p.verification_uri_complete,
            "userCode": p.user_code,
            "expiresIn": p.expires_in,
        }),
        None => serde_json::json!({ "pending": false }),
    }
    .to_string()
}

/// Annule l'attente du device flow OIDC en cours et efface le prompt.
pub fn op_join_cancel() {
    if let Some(c) = JOIN_CANCEL.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        c.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    *JOIN_PROMPT.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Active ou coupe l'IPv6 dans le mesh (`node.toml` `ipv6`, Contrats v21/v36), effectif au redémarrage du VPN.
pub fn op_set_ipv6(dir: &Path, on: bool) -> String {
    match mesh_node::set_ipv6(dir, on) {
        Ok(()) => serde_json::json!({ "ok": true, "ipv6": on }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }).to_string(),
    }
}

fn op_request(dir: &Path, name: &str) -> String {
    let _ = std::fs::create_dir_all(dir);
    match mesh_node::create_join_request(dir, name, DEFAULT_PORT) {
        Ok(t) => t,
        Err(e) => format!("ERROR: {e:#}"),
    }
}

/// Crée le socket UDP d'écoute et renvoie son fd brut (propriété transférée), -1 si échec.
fn op_create_socket(dir: &Path) -> i32 {
    logcat::init();
    let port = match mesh_node::load(dir) {
        Ok(n) => n.config.listen_port,
        Err(e) => {
            tracing::error!("create_socket: {e:#}");
            return -1;
        }
    };
    // Double pile `[::]` (Contrats v22) : un seul socket pour l'IPv4 et l'IPv6 de l'underlay (4G/5G, box) ; le
    // fd reste protégé côté Kotlin (`VpnService.protect`). Repli sur `0.0.0.0` si l'IPv6 est indisponible.
    let dual = (|| -> std::io::Result<std::net::UdpSocket> {
        use socket2::{Domain, Protocol, Socket, Type};
        let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_only_v6(false)?;
        s.bind(&std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into())?;
        Ok(s.into())
    })();
    let sock = match dual {
        Ok(s) => Ok(s),
        Err(e) => {
            tracing::warn!("socket double pile indisponible ({e}) : IPv4 seul");
            std::net::UdpSocket::bind(("0.0.0.0", port))
        }
    };
    match sock {
        Ok(s) => s.into_raw_fd(),
        Err(e) => {
            tracing::error!("bind udp {port}: {e}");
            -1
        }
    }
}

/// Identité locale (certificat + contexte signé local éventuel) : fonctionne VPN arrêté.
/// `canInvite` = droit d'inviter (Contrats v7) ; `isAdmin` = rôle explicite `admin` ou `authority`.
fn op_identity(dir: &Path) -> String {
    match mesh_node::load(dir) {
        Ok(n) => {
            let is_authority = n.mesh.authority_key == n.identity.public();
            let has_explicit_admin = |roles: &[String]| {
                roles.iter().any(|r| r == "admin" || r == "authority")
            };
            let effective_roles = mesh_node::context::load_context(dir)
                .and_then(|(ctx, _)| {
                    ctx.members
                        .into_iter()
                        .find(|m| m.node_id == n.cert_body.node_id)
                        .map(|m| m.roles)
                })
                .unwrap_or_else(|| n.cert_body.roles.clone());
            let is_admin = is_authority || has_explicit_admin(&effective_roles);
            serde_json::json!({
                "ok": true,
                "meshIp": n.cert_body.mesh_ip.to_string(),
                "roles": effective_roles,
                "canInvite": n.cert_body.can_invite(),
                "isAuthority": is_authority,
                "isAdmin": is_admin,
                "revoked": n.revoked.is_some(),
                "relayUrl": n.config.relay_url,
            })
        }
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }),
    }
    .to_string()
}

const MESH_API_PORT: u16 = 8080;

fn api_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into()
}

/// Appelle l'API d'invitation de l'autorité par le mesh (le socket sortant de l'app passe par le VPN :
/// l'IP de l'autorité est dans le CIDR du mesh). `method` : POST (création) ou DELETE (révocation).
fn op_invite_call(authority_ip: &str, method: &str, path: &str, body: Option<String>) -> String {
    let err = |m: String| serde_json::json!({ "ok": false, "error": m }).to_string();
    if authority_ip.parse::<std::net::Ipv4Addr>().is_err() {
        return err("autorité inconnue (VPN non connecté ?)".into());
    }
    let url = format!("http://{authority_ip}:{MESH_API_PORT}{path}");
    let agent = api_agent();
    let res = match (method, body) {
        ("POST", Some(b)) => agent.post(&url).header("X-Requested-With", "mesh-portal").content_type("application/json").send(b),
        ("DELETE", _) => agent.delete(&url).header("X-Requested-With", "mesh-portal").call(),
        _ => return err("méthode invalide".into()),
    };
    let mut resp = match res {
        Ok(r) => r,
        Err(e) => return err(format!("autorité injoignable : {e} (l'autorité est peut-être antérieure à la version 0.2.1)")),
    };
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    if status != 200 {
        let msg = match status {
            403 => "l'autorité refuse : ce nœud n'a pas le droit d'inviter".to_string(),
            404 => "l'autorité ne propose pas encore l'invitation par le mesh (version trop ancienne)".to_string(),
            429 => "trop de codes actifs : révoquez-en avant d'en créer".to_string(),
            s => format!("l'autorité a répondu HTTP {s}"),
        };
        return err(msg);
    }
    let mut v: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::json!({}));
    v["ok"] = serde_json::json!(true);
    v.to_string()
}

fn op_invite_create(authority_ip: &str, ttl_secs: u64, uses: u32, note: &str) -> String {
    let body = serde_json::json!({ "ttl_secs": ttl_secs, "max_uses": uses, "note": note }).to_string();
    op_invite_call(authority_ip, "POST", "/api/mesh/codes", Some(body))
}

fn op_invite_revoke(authority_ip: &str, id: &str) -> String {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return serde_json::json!({ "ok": false, "error": "identifiant invalide" }).to_string();
    }
    op_invite_call(authority_ip, "DELETE", &format!("/api/mesh/codes/{id}"), None)
}

// ---------------------------------------------------------------------------
// Partage de fichiers (Contrats v28)
// ---------------------------------------------------------------------------

/// Progression du transfert en cours (octets faits, total ; 0 = inconnu), lue par l'interface.
static FILES_DONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static FILES_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn files_progress() -> String {
    use std::sync::atomic::Ordering::Relaxed;
    format!("{}/{}", FILES_DONE.load(Relaxed), FILES_TOTAL.load(Relaxed))
}

/// Active ou coupe le partage d'un dossier (`node.toml`), pris en compte au prochain démarrage du VPN ; sans `on` (`""`) : état.
/// `share_dir` : dossier de l'application (chemin absolu), créé.
fn op_files_share(dir: &Path, on: &str, share_dir: &str) -> String {
    let res: anyhow::Result<serde_json::Value> = (|| {
        match on {
            "1" | "0" => {
                if !share_dir.is_empty() {
                    std::fs::create_dir_all(share_dir)?;
                }
                let sd = (!share_dir.is_empty()).then(|| share_dir.to_string());
                mesh_node::set_files_share(dir, on == "1", sd, None, None)?;
            }
            _ => {}
        }
        let n = mesh_node::load(dir)?;
        Ok(serde_json::json!({ "on": n.config.capabilities.files, "dir": n.share_dir().to_string_lossy(), "allow": n.config.capabilities.files_allow }))
    })();
    match res {
        Ok(mut v) => {
            v["ok"] = serde_json::json!(true);
            v.to_string()
        }
        Err(e) => jerr(e),
    }
}

/// Opérations du client de fichiers, par le tunnel (le socket sortant de l'app passe par le VPN). `op` : `list` (path),
/// `get` (path -> fichier local `local`), `put` (fichier local `local` -> path), `delete` (path).
fn op_files(op: &str, ip: &str, path: &str, local: &str) -> String {
    use mesh_web::files_client as fc;
    use std::sync::atomic::Ordering::Relaxed;
    let Ok(ip) = ip.parse::<std::net::IpAddr>() else { return jerr("adresse du pair invalide") };
    let addr = fc::addr(ip);
    FILES_DONE.store(0, Relaxed);
    FILES_TOTAL.store(0, Relaxed);
    let mut prog = |d: u64, t: Option<u64>| {
        FILES_DONE.store(d, Relaxed);
        FILES_TOTAL.store(t.unwrap_or(0), Relaxed);
    };
    let res: Result<serde_json::Value, String> = match op {
        "list" => fc::list(addr, path).map(|l| {
            serde_json::json!({ "path": l.path, "entries": l.entries.iter().map(|e| serde_json::json!({ "name": e.name, "size": e.size, "modified": e.modified, "dir": e.dir })).collect::<Vec<_>>() })
        }),
        "get" => fc::get(addr, path, Path::new(local), &mut prog).map(|n| serde_json::json!({ "size": n })),
        "put" => fc::put(addr, path, Path::new(local), &mut prog).map(|n| serde_json::json!({ "size": n })),
        "delete" => fc::delete(addr, path).map(|_| serde_json::json!({})),
        _ => Err("opération inconnue".into()),
    };
    match res {
        Ok(mut v) => {
            v["ok"] = serde_json::json!(true);
            v.to_string()
        }
        Err(e) => jerr(e),
    }
}

/// Matrice du QR : première ligne = largeur, puis une ligne de `0`/`1` par rangée (sans marge).
fn op_qr(text: &str) -> String {
    match qrcode::QrCode::new(text.as_bytes()) {
        Ok(c) => {
            let w = c.width();
            let mut out = format!("{w}");
            for row in c.to_colors().chunks(w) {
                out.push('\n');
                out.extend(row.iter().map(|c| if *c == qrcode::Color::Dark { '1' } else { '0' }));
            }
            out
        }
        Err(e) => format!("ERROR: {e}"),
    }
}

/// Relais d'enrôlement en cours (arrêté à la fermeture du QR ou à l'expiration).
struct RelayHandle {
    stop: watch::Sender<bool>,
    thread: JoinHandle<()>,
}

static RELAY: Mutex<Option<RelayHandle>> = Mutex::new(None);

fn relay_stop() {
    let h = RELAY.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(h) = h {
        let _ = h.stop.send(true);
        let _ = h.thread.join();
    }
}

/// Démarre le relais sur `bind_ip` (adresse locale IPv4 ou IPv6 du téléphone) : port `port` si libre, sinon éphémère.
/// Il relaie `/j/…`, `/api/info`, `/api/enroll`, `assetlinks` à l'autorité par le tunnel mesh.
fn op_relay_start(bind_ip: &str, port: u16, authority_ip: &str) -> String {
    let err = |m: String| serde_json::json!({ "ok": false, "error": m }).to_string();
    let Ok(bind) = bind_ip.parse::<std::net::IpAddr>() else { return err("adresse locale invalide".into()) };
    let Ok(auth) = authority_ip.parse::<std::net::Ipv4Addr>() else { return err("autorité inconnue (VPN non connecté ?)".into()) };
    relay_stop();
    let listener = match std::net::TcpListener::bind((bind, port)).or_else(|_| std::net::TcpListener::bind((bind, 0))) {
        Ok(l) => l,
        Err(e) => return err(format!("relais impossible : {e}")),
    };
    let _ = listener.set_nonblocking(true);
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => return err(format!("{e}")),
    };
    let (stop, rx) = watch::channel(false);
    let thread = std::thread::Builder::new().name("mesh-relay".into()).spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() else { return };
        rt.block_on(async move {
            let Ok(l) = tokio::net::TcpListener::from_std(listener) else { return };
            let cfg = mesh_web::RelayConfig::new(std::sync::Arc::new(move || Some(std::net::SocketAddr::from((auth, MESH_API_PORT)))));
            if let Err(e) = mesh_web::serve_relay(l, cfg, rx).await {
                tracing::warn!("relais : {e}");
            }
        });
    });
    match thread {
        Ok(thread) => {
            *RELAY.lock().unwrap_or_else(|e| e.into_inner()) = Some(RelayHandle { stop, thread });
            serde_json::json!({ "ok": true, "addr": addr.to_string(), "port": addr.port() }).to_string()
        }
        Err(e) => err(format!("{e}")),
    }
}


// ---------------------------------------------------------------------------
// Mesh créé sur l'appareil (Contrats v27) : autorité locale, serveur d'enrôlement Wi-Fi, réglages
// ---------------------------------------------------------------------------

/// Canal de commandes du moteur en marche (révocations diffusées aux pairs) ; vide VPN arrêté.
static ENGINE_CMD: Mutex<Option<tokio::sync::mpsc::UnboundedSender<mesh_dataplane::EngineCmd>>> = Mutex::new(None);

fn engine_send(cmd: mesh_dataplane::EngineCmd) -> bool {
    ENGINE_CMD.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|tx| tx.send(cmd).is_ok())
}

/// Serveur d'enrôlement local de l'autorité Android (routes publiques seulement) et son état de portail.
struct PortalHandle {
    stop: watch::Sender<bool>,
    thread: JoinHandle<()>,
    state: std::sync::Arc<mesh_web::PortalState>,
    addr: std::net::SocketAddr,
    udp_port: u16,
    owner: String,
}

static PORTAL: Mutex<Option<PortalHandle>> = Mutex::new(None);

fn portal_stop() {
    let h = PORTAL.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(h) = h {
        let _ = h.stop.send(true);
        let _ = h.thread.join();
    }
}

fn jerr(m: impl std::fmt::Display) -> String {
    serde_json::json!({ "ok": false, "error": format!("{m:#}") }).to_string()
}

fn member_json(n: &mesh_node::NodeRecord, self_id: &str) -> serde_json::Value {
    serde_json::json!({
        "name": n.name, "nodeId": n.node_id.to_string(), "meshIp": n.mesh_ip.to_string(),
        "roles": n.roles, "revoked": n.revoked, "self": n.node_id.to_string() == self_id,
    })
}

/// Démarre le serveur d'enrôlement de l'autorité sur `bind_ip:port` (port occupé : éphémère). Aucune URL publique : le lien porte l'adresse locale (IPv4 ou IPv6).
fn op_portal_start(dir: &Path, bind_ip: &str, port: u16) -> String {
    let Ok(bind) = bind_ip.parse::<std::net::IpAddr>() else { return jerr("adresse locale invalide") };
    let node = match mesh_node::load(dir) {
        Ok(n) if n.is_authority() => n,
        Ok(_) => return jerr("cet appareil n'est pas l'autorité du réseau"),
        Err(e) => return jerr(e),
    };
    portal_stop();
    let listener = match std::net::TcpListener::bind((bind, port)).or_else(|_| std::net::TcpListener::bind((bind, 0))) {
        Ok(l) => l,
        Err(e) => return jerr(format!("serveur d'invitation impossible : {e}")),
    };
    let _ = listener.set_nonblocking(true);
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => return jerr(e),
    };
    let state = match mesh_web::PortalState::new(mesh_web::PortalConfig { addr: addr.to_string(), state_dir: dir.to_path_buf(), ..Default::default() }) {
        Ok(s) => s,
        Err(e) => return jerr(e),
    };
    state.set_crl_sink(std::sync::Arc::new(|crl| {
        engine_send(mesh_dataplane::EngineCmd::Revocations(crl));
    }));
    let (stop, rx) = watch::channel(false);
    let st = state.clone();
    let thread = std::thread::Builder::new().name("mesh-portal".into()).spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() else { return };
        rt.block_on(async move {
            let Ok(l) = tokio::net::TcpListener::from_std(listener) else { return };
            if let Err(e) = mesh_web::serve_public(l, st, rx).await {
                tracing::warn!("serveur d'invitation : {e}");
            }
        });
    });
    match thread {
        Ok(thread) => {
            *PORTAL.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(PortalHandle { stop, thread, state, addr, udp_port: node.config.listen_port, owner: node.config.name.clone() });
            serde_json::json!({ "ok": true, "addr": addr.to_string(), "port": addr.port() }).to_string()
        }
        Err(e) => jerr(e),
    }
}

/// Crée un code d'enrôlement local et renvoie le lien `http://<ip Wi-Fi>:<port>/j/<code>#ak=…&lan=…` (aucune URL publique).
fn op_local_invite(ttl_secs: u64, uses: u32, note: &str) -> String {
    let guard = PORTAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some(p) = guard.as_ref() else { return jerr("serveur d'invitation non démarré") };
    match p.state.create_local_code(&p.owner, ttl_secs, uses, note) {
        Ok(mut v) => {
            let link = mesh_node::local_join_link(p.addr, v["code"].as_str().unwrap_or(""), v["ak"].as_str().unwrap_or(""), p.udp_port);
            v["url"] = serde_json::json!(link);
            v["ok"] = serde_json::json!(true);
            v.as_object_mut().map(|o| o.remove("code"));
            v.to_string()
        }
        Err(e) => jerr(match e {
            mesh_web::codes::CodeError::Limit(m) => m.to_string(),
            other => other.to_string(),
        }),
    }
}

fn op_local_invite_revoke(id: &str) -> String {
    let guard = PORTAL.lock().unwrap_or_else(|e| e.into_inner());
    let ok = guard.as_ref().is_some_and(|p| p.state.revoke_local_code(id));
    serde_json::json!({ "ok": ok }).to_string()
}

/// Création et administration du mesh de cet appareil. `op` : `create` (a = nom du réseau, b = nom de l'appareil, c = plage ou vide),
/// `info`, `default_roles` (a = rôles séparés par des virgules), `revoke` (a = nœud), `grant` (a = nœud, b = rôle, c = `1`/`0`).
fn op_mesh_admin(dir: &Path, op: &str, a: &str, b: &str, c: &str) -> String {
    logcat::init();
    let res: anyhow::Result<serde_json::Value> = (|| match op {
        "create" => {
            let cidr = match c.trim() {
                "" => None,
                s => Some(s.parse::<ipnet::Ipv4Net>().map_err(|e| anyhow::anyhow!("plage invalide : {e}"))?),
            };
            if dir.join("mesh.toml").exists() {
                anyhow::bail!("cet appareil est déjà membre d'un réseau");
            }
            let cert = mesh_node::create::create_mesh(
                dir,
                &mesh_node::create::CreateOptions { mesh_name: a.into(), node_name: b.into(), cidr, listen_port: DEFAULT_PORT, default_roles: vec![] },
            )?;
            let n = mesh_node::load(dir)?;
            Ok(serde_json::json!({ "meshName": n.mesh.name, "meshIp": cert.mesh_ip.to_string(), "cidr": n.mesh.address_space.to_string() }))
        }
        "info" => {
            let s = mesh_node::create::mesh_summary(dir)?;
            Ok(serde_json::json!({
                "meshName": s.name, "cidr": s.cidr.to_string(), "defaultRoles": s.default_roles,
                "members": s.members.iter().map(|m| member_json(m, &s.self_node_id)).collect::<Vec<_>>(),
            }))
        }
        "default_roles" => {
            let roles: Vec<String> = a.split(',').map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
            Ok(serde_json::json!({ "defaultRoles": mesh_node::create::set_default_roles(dir, &roles)? }))
        }
        "revoke" => {
            let (entry, crl) = mesh_node::revoke(dir, a, "révoqué depuis l'application")?;
            let live = engine_send(mesh_dataplane::EngineCmd::Revocations(crl));
            Ok(serde_json::json!({ "revoked": entry.node_id.to_string(), "broadcast": live }))
        }
        "grant" => {
            let rec = mesh_node::set_role(dir, a, b, c == "1")?;
            Ok(serde_json::json!({ "name": rec.name, "roles": rec.roles }))
        }
        "discover_register" => {
            let base_url = if a.trim().is_empty() {
                mesh_core::discover::DEFAULT_DISCOVER_BASE_URL
            } else {
                a.trim()
            };
            let ttl_secs = b
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|t| *t > 0)
                .unwrap_or(mesh_core::discover::DEFAULT_DISCOVER_TTL_SECS);
            let resp = mesh_node::discover_client::register_discover(dir, base_url, ttl_secs)?;
            Ok(serde_json::json!({
                "mesh_discover_base": resp.mesh_discover_base,
                "join_url": resp.join_url,
                "ephemeral_relay_wss": resp.ephemeral_relay_wss,
                "expires_at": resp.expires_at,
            }))
        }
        "discover_poll" => {
            let base_url = if a.trim().is_empty() {
                mesh_core::discover::DEFAULT_DISCOVER_BASE_URL
            } else {
                a.trim()
            };
            let admitted = mesh_node::discover_client::poll_discover_once(dir, base_url)?;
            Ok(serde_json::json!({ "admitted": admitted }))
        }
        other => anyhow::bail!("opération inconnue : {other}"),
    })();
    match res {
        Ok(mut v) => {
            v["ok"] = serde_json::json!(true);
            v.to_string()
        }
        Err(e) => jerr(e),
    }
}

/// Instance en cours d'exécution.
struct Running {
    shutdown: watch::Sender<bool>,
    status: watch::Receiver<Status>,
    thread: JoinHandle<()>,
}

/// Signal « prêt » envoyé par le corps du thread après initialisation.
pub type Ready = mpsc::Sender<Result<(), String>>;

/// Machine d'état démarrage/arrêt, idempotente.
pub struct Controller {
    inner: Mutex<Option<Running>>,
}

impl Controller {
    pub const fn new() -> Self {
        Self { inner: Mutex::new(None) }
    }

    /// Lance `body` sur un thread dédié. Renvoie true si l'instance tourne
    /// (déjà démarrée ou démarrée maintenant). `body` doit signaler `ready`.
    pub fn start<F>(&self, body: F) -> bool
    where
        F: FnOnce(watch::Receiver<bool>, watch::Sender<Status>, Ready) + Send + 'static,
    {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(r) = guard.as_ref() {
            if !r.thread.is_finished() {
                return true;
            }
            // Instance terminée toute seule : on nettoie et on redémarre.
            if let Some(r) = guard.take() {
                let _ = r.thread.join();
            }
        }
        let (sd_tx, sd_rx) = watch::channel(false);
        let (st_tx, st_rx) = watch::channel(Status::default());
        let (rd_tx, rd_rx) = mpsc::channel();
        let thread = match std::thread::Builder::new()
            .name("mesh-engine".into())
            .spawn(move || body(sd_rx, st_tx, rd_tx))
        {
            Ok(t) => t,
            Err(_) => return false,
        };
        match rd_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => {
                *guard = Some(Running { shutdown: sd_tx, status: st_rx, thread });
                true
            }
            _ => {
                let _ = sd_tx.send(true);
                let _ = thread.join();
                false
            }
        }
    }

    /// Arrête l'instance (no-op si absente).
    pub fn stop(&self) {
        let r = match self.inner.lock() {
            Ok(mut g) => g.take(),
            Err(p) => p.into_inner().take(),
        };
        if let Some(r) = r {
            let _ = r.shutdown.send(true);
            let _ = r.thread.join();
        }
    }

    /// JSON du dernier `Status` (`{}` si arrêté).
    pub fn status_json(&self) -> String {
        let g = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        match g.as_ref() {
            Some(r) => serde_json::to_string(&*r.status.borrow()).unwrap_or_else(|_| "{}".into()),
            None => "{}".into(),
        }
    }
}

impl Default for Controller {
    fn default() -> Self {
        Self::new()
    }
}

static CONTROLLER: Controller = Controller::new();

/// Serveur de fichiers à lancer avec le moteur (Contrats v28).
struct FilesServe {
    ip4: std::net::Ipv4Addr,
    ip6: Option<std::net::Ipv6Addr>,
    cfg: mesh_web::FilesConfig,
}

/// Corps du thread moteur : runtime tokio + Engine::run.
#[allow(clippy::too_many_arguments)]
fn run_engine(
    dir: std::path::PathBuf,
    mut cfg: mesh_dataplane::EngineConfig,
    files: Option<FilesServe>,
    tun_fd: OwnedFd,
    udp_fd: OwnedFd,
    shutdown: watch::Receiver<bool>,
    status: watch::Sender<Status>,
    ready: Ready,
) {
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            let _ = ready.send(Err(format!("runtime: {e}")));
            return;
        }
    };
    rt.block_on(async move {
        // SAFETY : fd TUN valide fourni par VpnService (détaché côté Kotlin) ; on en prend la propriété.
        let tun = match unsafe { tun_rs::AsyncDevice::from_fd(tun_fd.into_raw_fd()) } {
            Ok(t) => t,
            Err(e) => {
                let _ = ready.send(Err(format!("tun: {e}")));
                return;
            }
        };
        let std_udp = std::net::UdpSocket::from(udp_fd);
        let udp = match std_udp
            .set_nonblocking(true)
            .and_then(|_| tokio::net::UdpSocket::from_std(std_udp))
        {
            Ok(u) => u,
            Err(e) => {
                let _ = ready.send(Err(format!("udp: {e}")));
                return;
            }
        };
        let _ = ready.send(Ok(()));
        let routes = std::sync::Arc::new(AndroidRoutes { dir });
        // Renouvellement du certificat à chaque démarrage du VPN : un certificat sans échéance ne se
        // renouvelle jamais seul, et Android n'a pas de `mesh renew` ; sans cela un rôle accordé après
        // l'enrôlement (`mesh grant <nœud> invite|exit`) n'arrivait jamais. Le certificat renouvelé est
        // enregistré par `persist` (NodeStore). `_cmd_tx` reste vivant tant que le moteur tourne.
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let _ = cmd_tx.send(mesh_dataplane::EngineCmd::RenewNow);
        cfg.commands = Some(cmd_rx);
        // Les actions de l'autorité locale (révocation, Contrats v27) atteignent le moteur par ce canal.
        *ENGINE_CMD.lock().unwrap_or_else(|e| e.into_inner()) = Some(cmd_tx);
        // Partage de fichiers (Contrats v28) : sur les adresses mesh de l'appareil seulement ; arrêté avec le moteur.
        if let Some(f) = files {
            let rx = status.subscribe();
            if let Err(e) = mesh_web::start_files(f.ip4, f.ip6, mesh_web::FILES_PORT, f.cfg, rx, shutdown.clone()).await {
                tracing::warn!("partage de fichiers indisponible : {e}");
            }
        }
        if let Err(e) = mesh_dataplane::Engine::run(cfg, tun, udp, routes, status, shutdown).await {
            tracing::error!("engine: {e:#}");
        }
        *ENGINE_CMD.lock().unwrap_or_else(|e| e.into_inner()) = None;
    });
}

/// `exit_route` : le VPN vient d'être construit avec la route par défaut vers la sortie.
fn op_start(dir: &Path, tun_fd: i32, udp_fd: i32, exit_route: bool, dns_on: bool, dns_shared: bool, dns_upstream: &str) -> bool {
    logcat::init();
    if tun_fd < 0 || udp_fd < 0 || tun_fd == udp_fd {
        return false;
    }
    // SAFETY : fds fournis par Kotlin avec transfert de propriété ; OwnedFd les ferme en cas d'échec.
    let (tun, udp) = unsafe { (OwnedFd::from_raw_fd(tun_fd), OwnedFd::from_raw_fd(udp_fd)) };
    let node = match mesh_node::load(dir) {
        Ok(n) => n,
        Err(e) => {
            tracing::error!("load: {e:#}");
            return false;
        }
    };
    let mut cfg = node.engine_config(None);
    cfg.exit_route_assumed = exit_route;
    apply_dns(&mut cfg.dns, dns_on, dns_shared, dns_upstream);
    let files = node.config.capabilities.files.then(|| {
        let c = &node.config.capabilities;
        FilesServe {
            ip4: node.cert_body.mesh_ip,
            ip6: node.mesh_ip6(),
            cfg: mesh_web::FilesConfig::new(node.share_dir(), c.files_allow.clone(), c.files_write, c.files_max_bytes),
        }
    });
    let dir_buf = dir.to_path_buf();
    CONTROLLER.start(move |sd, st, ready| run_engine(dir_buf, cfg, files, tun, udp, sd, st, ready))
}

// ---------------------------------------------------------------------------
// Glue JNI
// ---------------------------------------------------------------------------

mod jni_glue {
    use super::*;
    use jni::errors::{Result as JResult, ThrowRuntimeExAndDefault};
    use jni::objects::{Global, JClass, JObject, JString};
    use jni::{Env, EnvUnowned, JValue, JavaVM, jni_sig, jni_str};
    use std::path::PathBuf;

    /// `VpnService` courant et machine virtuelle : sert à appeler `protect(int)` depuis n'importe quel thread.
    static PROTECTOR: Mutex<Option<(JavaVM, Global<JObject<'static>>)>> = Mutex::new(None);

    /// `VpnService.protect(fd)` : le socket contourne le VPN (relais WSS, UDP). Faux si aucun service ou échec.
    fn protect(fd: std::os::fd::RawFd) -> bool {
        let guard = PROTECTOR.lock().unwrap_or_else(|e| e.into_inner());
        let Some((vm, svc)) = guard.as_ref() else { return false };
        vm.attach_current_thread(|env| -> JResult<bool> {
            env.call_method(svc, jni_str!("protect"), jni_sig!((fd: jint) -> jboolean), &[JValue::Int(fd)])?.z()
        })
        .unwrap_or(false)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeSetProtector<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        service: JObject<'l>,
    ) {
        env.with_env(|env| -> JResult<_> {
            let vm = env.get_java_vm()?;
            let g = env.new_global_ref(&service)?;
            *PROTECTOR.lock().unwrap_or_else(|e| e.into_inner()) = Some((vm, g));
            // Les sockets TCP du moteur (relais WSS) sont protégés par le service courant (installé une seule fois).
            mesh_dataplane::set_socket_protect(std::sync::Arc::new(protect));
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeExitSet<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        node: JString<'l>,
        kill_switch: i32,
        allow_lan: i32,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let node = arg(env, &node)?;
            JString::from_str(env, op_exit_set(&dir, &node, kill_switch, allow_lan))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeExitChoice<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        choice: JString<'l>,
        mode: JString<'l>,
        kill_switch: i32,
        allow_lan: i32,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let choice = arg(env, &choice)?;
            let mode = arg(env, &mode)?;
            JString::from_str(env, op_exit_choice(&dir, &choice, &mode, kill_switch, allow_lan))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeExitState<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            JString::from_str(env, op_exit_state(&dir))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    fn arg(env: &Env<'_>, s: &JString<'_>) -> JResult<String> {
        s.try_to_string(env)
    }

    fn dir_of(env: &Env<'_>, s: &JString<'_>) -> JResult<PathBuf> {
        Ok(PathBuf::from(arg(env, s)?))
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeRequest<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        name: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let name = arg(env, &name)?;
            JString::from_str(env, op_request(&dir, &name))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeJoin<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        token: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let token = arg(env, &token)?;
            JString::from_str(env, op_join(&dir, &token))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeJoinInvite<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        invite: JString<'l>,
        name: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let invite = arg(env, &invite)?;
            let name = arg(env, &name)?;
            JString::from_str(env, op_join_invite(&dir, &invite, &name))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeJoinUrl<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        url: JString<'l>,
        name: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let url = arg(env, &url)?;
            let name = arg(env, &name)?;
            JString::from_str(env, op_join_url(&dir, &url, &name))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeJoinPrompt<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> { JString::from_str(env, op_join_prompt()) })
            .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeJoinCancel<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
    ) {
        env.with_env(|_env| -> JResult<_> {
            op_join_cancel();
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeSetIpv6<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        on: bool,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            JString::from_str(env, op_set_ipv6(&dir, on))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeIdentity<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            JString::from_str(env, op_identity(&dir))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeInviteCreate<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        authority_ip: JString<'l>,
        ttl_secs: i64,
        uses: i32,
        note: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let ip = arg(env, &authority_ip)?;
            let note = arg(env, &note)?;
            JString::from_str(env, op_invite_create(&ip, ttl_secs.max(0) as u64, uses.max(1) as u32, &note))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeInviteRevoke<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        authority_ip: JString<'l>,
        id: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let ip = arg(env, &authority_ip)?;
            let id = arg(env, &id)?;
            JString::from_str(env, op_invite_revoke(&ip, &id))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeQr<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        text: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let t = arg(env, &text)?;
            JString::from_str(env, op_qr(&t))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeRelayStart<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        bind_ip: JString<'l>,
        port: i32,
        authority_ip: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let b = arg(env, &bind_ip)?;
            let a = arg(env, &authority_ip)?;
            JString::from_str(env, op_relay_start(&b, port.clamp(0, 65535) as u16, &a))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeMeshAdmin<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        op: JString<'l>,
        a: JString<'l>,
        b: JString<'l>,
        c: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let (op, a, b, c) = (arg(env, &op)?, arg(env, &a)?, arg(env, &b)?, arg(env, &c)?);
            JString::from_str(env, op_mesh_admin(&dir, &op, &a, &b, &c))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativePortalStart<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        bind_ip: JString<'l>,
        port: i32,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let b = arg(env, &bind_ip)?;
            JString::from_str(env, op_portal_start(&dir, &b, port.clamp(0, 65535) as u16))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeLocalInviteCreate<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        ttl_secs: i64,
        uses: i32,
        note: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let note = arg(env, &note)?;
            JString::from_str(env, op_local_invite(ttl_secs.max(0) as u64, uses.max(0) as u32, &note))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeLocalInviteRevoke<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        id: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let id = arg(env, &id)?;
            JString::from_str(env, op_local_invite_revoke(&id))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeRelayStop<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
    ) {
        env.with_env(|_env| -> JResult<_> {
            relay_stop();
            portal_stop();
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeConfig<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let out = match op_config(&dir) {
                Ok(j) => j,
                Err(e) => serde_json::json!({ "error": format!("{e:#}") }).to_string(),
            };
            JString::from_str(env, out)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeCreateSocket<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
    ) -> i32 {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            Ok(op_create_socket(&dir))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    /// Partage de fichiers (Contrats v28) : `on` = `1` activer, `0` couper, autre = lire l'état ; `share_dir` : dossier de l'app.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeFilesShare<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        on: JString<'l>,
        share_dir: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let (on, sd) = (arg(env, &on)?, arg(env, &share_dir)?);
            JString::from_str(env, op_files_share(&dir, &on, &sd))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    /// Client de fichiers : `op` = `list` | `get` | `put` | `delete` ; bloquant (à appeler hors du fil principal).
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeFiles<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        op: JString<'l>,
        ip: JString<'l>,
        path: JString<'l>,
        local: JString<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> {
            let (op, ip, path, local) = (arg(env, &op)?, arg(env, &ip)?, arg(env, &path)?, arg(env, &local)?);
            JString::from_str(env, op_files(&op, &ip, &path, &local))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    /// Progression du transfert en cours : `<octets faits>/<total>` (total 0 : inconnu).
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeFilesProgress<'l>(mut env: EnvUnowned<'l>, _c: JClass<'l>) -> JString<'l> {
        env.with_env(|env| -> JResult<_> { JString::from_str(env, files_progress()) }).resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeStart<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
        state_dir: JString<'l>,
        tun_fd: i32,
        udp_fd: i32,
        exit_route: bool,
        dns_on: bool,
        dns_shared: bool,
        dns_upstream: JString<'l>,
    ) -> bool {
        env.with_env(|env| -> JResult<_> {
            let dir = dir_of(env, &state_dir)?;
            let upstream = arg(env, &dns_upstream)?;
            Ok(op_start(&dir, tun_fd, udp_fd, exit_route, dns_on, dns_shared, &upstream))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeStop<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
    ) {
        env.with_env(|_env| -> JResult<_> {
            CONTROLLER.stop();
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_rustmesh_vpn_MeshBridge_nativeStatus<'l>(
        mut env: EnvUnowned<'l>,
        _c: JClass<'l>,
    ) -> JString<'l> {
        env.with_env(|env| -> JResult<_> { JString::from_str(env, CONTROLLER.status_json()) })
            .resolve::<ThrowRuntimeExAndDefault>()
    }
}

// ---------------------------------------------------------------------------
// Tests (hôte)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn config_json_shape() {
        let j = config_json(Ipv4Addr::new(10, 73, 0, 5), 16, 1280, &["10.73.0.0/16".to_string()], 51820);
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["address"], "10.73.0.5");
        assert_eq!(v["prefix"], 16);
        assert_eq!(v["mtu"], 1280);
        assert_eq!(v["routes"][0], "10.73.0.0/16");
        assert_eq!(v["listenPort"], 51820);
    }

    #[test]
    fn qr_matrice() {
        let m = op_qr("https://mesh.example.org/j/ABC#ak=00");
        let mut lines = m.lines();
        let w: usize = lines.next().unwrap().parse().unwrap();
        let rows: Vec<&str> = lines.collect();
        assert!(w >= 21 && rows.len() == w && rows.iter().all(|r| r.len() == w && r.bytes().all(|b| b == b'0' || b == b'1')));
        assert!(op_qr(&"x".repeat(10_000)).starts_with("ERROR"));
    }

    #[test]
    fn invitation_sans_autorite_connue() {
        let v: serde_json::Value = serde_json::from_str(&op_invite_create("", 900, 1, "")).unwrap();
        assert_eq!(v["ok"], false);
        let v: serde_json::Value = serde_json::from_str(&op_invite_revoke("10.73.0.1", "../x")).unwrap();
        assert_eq!(v["ok"], false);
    }

    #[test]
    fn discover_operations_rejettent_etat_absent() {
        let dir = std::env::temp_dir().join(format!("mesh-android-disc-{}", mesh_core::NodeId::random().unwrap().short()));
        let _ = std::fs::create_dir_all(&dir);
        let reg: serde_json::Value = serde_json::from_str(&op_mesh_admin(&dir, "discover_register", "", "", "")).unwrap();
        assert_eq!(reg["ok"], false);
        let poll: serde_json::Value = serde_json::from_str(&op_mesh_admin(&dir, "discover_poll", "", "", "")).unwrap();
        assert_eq!(poll["ok"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relais_demarre_et_s_arrete() {
        let v: serde_json::Value = serde_json::from_str(&op_relay_start("127.0.0.1", 0, "127.0.0.1")).unwrap();
        assert_eq!(v["ok"], true, "{v}");
        let addr = v["addr"].as_str().unwrap().to_string();
        assert!(std::net::TcpStream::connect(&addr).is_ok());
        relay_stop();
        assert!(std::net::TcpStream::connect(&addr).is_err(), "le relais est arrêté");
        let v: serde_json::Value = serde_json::from_str(&op_relay_start("pas-une-ip", 0, "127.0.0.1")).unwrap();
        assert_eq!(v["ok"], false);
    }

    fn body(
        sd: watch::Receiver<bool>,
        st: watch::Sender<Status>,
        ready: Ready,
    ) {
        let _ = st.send(Status { mesh_name: "m".into(), ..Default::default() });
        let _ = ready.send(Ok(()));
        let mut sd = sd;
        while !*sd.borrow() {
            if sd.has_changed().is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
            let _ = sd.borrow_and_update();
        }
    }

    #[test]
    fn start_stop_idempotent() {
        let c = Controller::new();
        assert_eq!(c.status_json(), "{}");
        assert!(c.start(body));
        assert!(c.start(body)); // déjà démarré
        let v: serde_json::Value = serde_json::from_str(&c.status_json()).unwrap();
        assert_eq!(v["mesh_name"], "m");
        c.stop();
        c.stop();
        assert_eq!(c.status_json(), "{}");
        assert!(c.start(body)); // redémarrage possible
        c.stop();
    }

    #[test]
    fn start_failure() {
        let c = Controller::new();
        assert!(!c.start(|_sd, _st, ready| {
            let _ = ready.send(Err("boom".into()));
        }));
        assert_eq!(c.status_json(), "{}");
    }

    #[test]
    fn config_sans_sortie_ni_bloc_exit() {
        let sel = mesh_dataplane::ExitSelection::default();
        assert!(exit_json(&sel, &[]).is_none());
    }

    #[test]
    fn config_de_la_sortie_pour_vpnservice() {
        let space: ipnet::Ipv4Net = "10.73.0.0/16".parse().unwrap();
        let sel = mesh_dataplane::ExitSelection::by_node(Some(mesh_core::NodeId([5; 16])), true, true);
        let v = exit_json(&sel, &[space]).unwrap();
        assert_eq!(v["include"][0], "0.0.0.0/0");
        assert_eq!(v["killSwitch"], true);
        assert_eq!(v["blockV6"], true);
        let ex: Vec<String> = v["exclude"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
        assert!(ex.contains(&"192.168.0.0/16".to_string()) && !ex.contains(&"10.0.0.0/8".to_string()), "10/8 scindé autour du mesh");
        assert!(!v["complement"].as_array().unwrap().is_empty());
        // sans allow_lan : tout dans le tunnel, rien à exclure ni à compléter
        let v = exit_json(&mesh_dataplane::ExitSelection { allow_lan: false, ..sel.clone() }, &[space]).unwrap();
        assert!(v["exclude"].as_array().unwrap().is_empty() && v["complement"].as_array().unwrap().is_empty());
        assert!(v["excludeV6"].as_array().unwrap().is_empty());
        assert_eq!(v["dns"][0], "1.1.1.1");
        // Contrats v36 : includeV6: ["::/0"] et excludeV6 exclut fe80::/10 et scinde fc00::/7 autour du /48 ULA du mesh
        let ula = mesh_core::ipv6::mesh_prefix(&mesh_core::MeshId([4; 16]));
        let v = exit_json_with_v6(&sel, &[space], &[ula]).unwrap();
        assert_eq!(v["includeV6"][0], "::/0");
        let ex6: Vec<ipnet::Ipv6Net> = v["excludeV6"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().parse().unwrap()).collect();
        assert!(ex6.contains(&"fe80::/10".parse().unwrap()));
        assert!(!ex6.contains(&"fc00::/7".parse().unwrap()) && !ex6.iter().any(|n| n.contains(&ula.addr())), "fc00::/7 scindé autour du /48 ULA");
    }

    #[test]
    fn choix_par_nom_pour_android() {
        let (a, b) = (std::env::temp_dir().join(format!("mesh-and-a-{}", mesh_core::NodeId::random().unwrap().short())), std::env::temp_dir().join(format!("mesh-and-b-{}", mesh_core::NodeId::random().unwrap().short())));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        mesh_node::init_mesh(&a, &mesh_node::InitOptions { mesh_name: "m".into(), cidr: "10.73.0.0/16".parse().unwrap(), node_name: "auth".into(), listen_port: 51820, routes: vec![] }).unwrap();
        let req = mesh_node::create_join_request(&b, "tel", 51820).unwrap();
        let (_c, tok) = mesh_node::admit(&a, &req, &mesh_node::AdmitOptions::default()).unwrap();
        mesh_node::join(&b, &tok).unwrap();
        let v: serde_json::Value = serde_json::from_str(&op_exit_choice(&b, "*", "auto", 1, -1)).unwrap();
        assert_eq!((v["ok"].as_bool(), v["all"].as_bool(), v["mode"].as_str(), v["killSwitch"].as_bool()), (Some(true), Some(true), Some("auto"), Some(true)));
        let v: serde_json::Value = serde_json::from_str(&op_exit_choice(&b, "rust-mesh-0, paris", "", -1, -1)).unwrap();
        assert_eq!(v["names"], serde_json::json!(["rust-mesh-0", "paris"]));
        let st: serde_json::Value = serde_json::from_str(&op_exit_state(&b)).unwrap();
        assert_eq!((st["mode"].as_str(), st["names"][1].as_str()), (Some("auto"), Some("paris")));
        let cfg: serde_json::Value = serde_json::from_str(&op_config(&b).unwrap()).unwrap();
        assert_eq!(cfg["exit"]["selected"], "rust-mesh-0,paris");
        let v: serde_json::Value = serde_json::from_str(&op_exit_choice(&b, "", "repartition", -1, -1)).unwrap();
        assert_eq!(v["ok"], true);
        let cfg: serde_json::Value = serde_json::from_str(&op_config(&b).unwrap()).unwrap();
        assert!(cfg.get("exit").is_none(), "aucune sortie : pas de bloc exit");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&op_exit_choice(&b, "x", "bof", -1, -1)).unwrap()["ok"], false);
    }

    #[test]
    fn config_ipv6() {
        let id = mesh_core::MeshId([4; 16]);
        let ip: std::net::Ipv4Addr = "10.73.0.5".parse().unwrap();
        let v = ipv6_json(true, &id, ip).unwrap();
        let addr: std::net::Ipv6Addr = v["address"].as_str().unwrap().parse().unwrap();
        let prefix = mesh_core::ipv6::mesh_prefix(&id);
        assert_eq!(addr, mesh_core::ipv6::node_ip6(&prefix, ip));
        assert_eq!((v["prefix"].as_u64(), v["routePrefix"].as_u64()), (Some(64), Some(48)));
        let net: std::net::Ipv6Addr = v["network"].as_str().unwrap().parse().unwrap();
        assert_eq!(net, prefix.network(), "adresse de réseau (bits d'hôte à zéro) : exigé par addRoute");
        assert!(ipv6_json(false, &id, ip).is_none(), "IPv6 coupé : IPv4 seul");
    }

    #[test]
    fn config_du_dns_du_mesh() {
        let mut c = mesh_dataplane::DnsConfig {
            enabled: true,
            ip: Some("10.73.255.254".parse().unwrap()),
            suffix: "homelab.mesh".into(),
            use_shared: true,
            ..Default::default()
        };
        let v = mesh_dns_json(&c);
        assert_eq!((v["enabled"].as_bool(), v["ip"].as_str(), v["suffix"].as_str()), (Some(true), Some("10.73.255.254"), Some("homelab.mesh")));
        // le moteur Android relaie le hors-suffixe vers les DNS du réseau (valeurs invalides ignorées)
        let mut d = c.clone();
        apply_dns(&mut d, true, true, "192.168.1.1, 8.8.8.8,,pas-une-ip");
        assert!(d.enabled && d.relay && d.use_shared);
        assert_eq!(d.upstream, vec!["192.168.1.1".parse::<std::net::IpAddr>().unwrap(), "8.8.8.8".parse().unwrap()]);
        // interrupteur de l'application coupé : rien n'est intercepté
        apply_dns(&mut c, false, true, "");
        assert!(!c.enabled);
        // interrupteur « DNS partagés » coupé : les domaines des pairs ne sont pas relayés
        let mut e = d.clone();
        apply_dns(&mut e, true, false, "");
        assert!(e.enabled && !e.use_shared);
    }

    fn tmp() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-android-test-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn j(s: String) -> serde_json::Value {
        serde_json::from_str(&s).unwrap()
    }

    /// Parcours complet du téléphone autorité : création, serveur d'invitation Wi-Fi, lien local, adhésion d'un second nœud,
    /// réglages (rôles par défaut, droits, révocation).
    #[test]
    fn telephone_autorite_cree_invite_et_administre() {
        let dir = tmp();
        let c = j(op_mesh_admin(&dir, "create", "maison", "Tablette", ""));
        assert_eq!(c["ok"], true, "{c}");
        let cidr: ipnet::Ipv4Net = c["cidr"].as_str().unwrap().parse().unwrap();
        assert!("10.64.0.0/10".parse::<ipnet::Ipv4Net>().unwrap().contains(&cidr));
        assert_eq!(j(op_mesh_admin(&dir, "create", "autre", "T", ""))["ok"], false, "déjà membre");
        let id = j(op_identity(&dir));
        assert_eq!((id["isAuthority"].clone(), id["isAdmin"].clone(), id["canInvite"].clone()), (true.into(), true.into(), true.into()));
        assert_eq!(id["roles"], serde_json::json!(["member", "authority", "invite"]));

        let p = j(op_portal_start(&dir, "127.0.0.1", 0));
        assert_eq!(p["ok"], true, "{p}");
        let inv = j(op_local_invite(900, 1, "OnePlus"));
        assert_eq!(inv["ok"], true, "{inv}");
        let url = inv["url"].as_str().unwrap().to_string();
        assert!(url.starts_with("http://127.0.0.1:") && url.contains("/j/") && url.contains("&lan=127.0.0.1:"), "{url}");
        assert!(inv.get("code").is_none(), "le code brut n'est pas exposé hors du lien");

        let second = tmp();
        let r = j(op_join_url(&second, &url, "oneplus"));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["meshName"], "maison");
        let id2 = j(op_identity(&second));
        assert_eq!((id2["isAuthority"].clone(), id2["isAdmin"].clone()), (false.into(), false.into()));

        // réglages
        let info = j(op_mesh_admin(&dir, "info", "", "", ""));
        assert_eq!(info["members"].as_array().unwrap().len(), 2);
        assert_eq!(info["defaultRoles"], serde_json::json!(["member"]));
        let g = j(op_mesh_admin(&dir, "grant", "oneplus", "invite", "1"));
        assert!(g["roles"].as_array().unwrap().iter().any(|r| r == "invite"), "{g}");
        let g = j(op_mesh_admin(&dir, "grant", "oneplus", "exit", "1"));
        assert!(g["roles"].as_array().unwrap().iter().any(|r| r == "exit"), "{g}");
        assert_eq!(j(op_mesh_admin(&dir, "default_roles", "member,invite,exit", "", ""))["defaultRoles"], serde_json::json!(["member", "invite"]));
        let r = j(op_mesh_admin(&dir, "revoke", "oneplus", "", ""));
        assert_eq!((r["ok"].clone(), r["broadcast"].clone()), (true.into(), false.into()), "moteur arrêté : écrit seulement");
        assert_eq!(j(op_mesh_admin(&dir, "revoke", "Tablette", "", ""))["ok"], false);
        let info = j(op_mesh_admin(&dir, "info", "", "", ""));
        assert!(info["members"].as_array().unwrap().iter().any(|m| m["name"] == "oneplus" && m["revoked"] == true));
        assert_eq!(j(op_local_invite_revoke(inv["id"].as_str().unwrap()))["ok"], true);
        portal_stop();
        assert_eq!(j(op_local_invite(900, 1, ""))["ok"], false, "serveur arrêté");
        // un appareil non autorité ne peut ni démarrer le serveur ni lire les réglages
        assert_eq!(j(op_portal_start(&second, "127.0.0.1", 0))["ok"], false);
        assert_eq!(j(op_mesh_admin(&second, "info", "", "", ""))["ok"], false);
    }

    /// Contrats v28 : l'interrupteur « Partager un dossier » écrit `node.toml` (capacité annoncée au démarrage du moteur),
    /// le client de fichiers refuse une adresse invalide, la progression est lisible.
    #[test]
    fn partage_de_fichiers_android() {
        let dir = tmp();
        assert_eq!(j(op_files_share(&dir, "", ""))["ok"], false, "pas encore membre");
        assert_eq!(j(op_mesh_admin(&dir, "create", "maison", "Tablette", ""))["ok"], true);
        let etat = j(op_files_share(&dir, "", ""));
        assert_eq!(etat["on"], false, "défaut : pas de partage");
        let partage = dir.join("fichiers-app").join("partage");
        let r = j(op_files_share(&dir, "1", &partage.to_string_lossy()));
        assert_eq!((r["ok"].clone(), r["on"].clone()), (true.into(), true.into()), "{r}");
        assert!(partage.is_dir(), "dossier créé");
        assert_eq!(mesh_node::load(&dir).unwrap().engine_config(None).capabilities, vec!["files".to_string()]);
        assert_eq!(j(op_files_share(&dir, "0", ""))["on"], false);
        assert!(mesh_node::load(&dir).unwrap().engine_config(None).capabilities.is_empty());
        assert_eq!(j(op_files("list", "pas-une-ip", "/", ""))["ok"], false);
        assert_eq!(files_progress(), "0/0");
    }

    #[test]
    fn prompt_oidc_et_annulation() {
        op_join_cancel();
        assert_eq!(j(op_join_prompt())["pending"], false);
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        *JOIN_CANCEL.lock().unwrap_or_else(|e| e.into_inner()) = Some(cancel.clone());
        *JOIN_PROMPT.lock().unwrap_or_else(|e| e.into_inner()) = Some(mesh_node::DevicePrompt {
            verification_uri: "https://auth.example.org/device".into(),
            verification_uri_complete: Some("https://auth.example.org/device?user_code=ABCD-EFGH".into()),
            user_code: "ABCD-EFGH".into(),
            expires_in: 600,
        });
        let p = j(op_join_prompt());
        assert_eq!(p["pending"], true);
        assert_eq!(p["userCode"], "ABCD-EFGH");
        assert_eq!(p["verificationUri"], "https://auth.example.org/device");
        assert_eq!(p["verificationUriComplete"], "https://auth.example.org/device?user_code=ABCD-EFGH");
        assert_eq!(p["expiresIn"], 600);
        op_join_cancel();
        assert!(cancel.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(j(op_join_prompt())["pending"], false);
    }

    #[test]
    fn interrupteur_ipv6_android() {
        let dir = tmp();
        assert_eq!(j(op_set_ipv6(&dir, false))["ok"], false, "nœud non configuré");
        assert_eq!(j(op_mesh_admin(&dir, "create", "maison", "Tablette", ""))["ok"], true);
        assert!(j(op_config(&dir).unwrap()).get("ipv6").is_some(), "IPv6 actif par défaut");
        let r = j(op_set_ipv6(&dir, false));
        assert_eq!((r["ok"].as_bool(), r["ipv6"].as_bool()), (Some(true), Some(false)));
        assert!(j(op_config(&dir).unwrap()).get("ipv6").is_none(), "IPv6 coupé dans node.toml");
        let r = j(op_set_ipv6(&dir, true));
        assert_eq!((r["ok"].as_bool(), r["ipv6"].as_bool()), (Some(true), Some(true)));
        assert!(j(op_config(&dir).unwrap()).get("ipv6").is_some(), "IPv6 réactivé");
    }

    #[test]
    fn routes_des_pairs_incluses_dans_config_et_gardees_avec_sortie() {
        use mesh_dataplane::RouteSink as _;
        let (a, b) = (tmp(), tmp());
        mesh_node::init_mesh(
            &a,
            &mesh_node::InitOptions {
                mesh_name: "homelab".into(),
                cidr: "10.73.0.0/16".parse().unwrap(),
                node_name: "rust-mesh-0".into(),
                listen_port: 51820,
                routes: vec!["192.168.100.0/24".parse().unwrap()],
            },
        )
        .unwrap();
        let req = mesh_node::create_join_request(&b, "LE2113", 51820).unwrap();
        let (_c, tok) = mesh_node::admit(&a, &req, &mesh_node::AdmitOptions::default()).unwrap();
        mesh_node::join(&b, &tok).unwrap();
        let sink = AndroidRoutes { dir: b.clone() };
        sink.set_routes(&["192.168.100.0/24".parse().unwrap()]);
        // State::shutdown appelle set_routes(&[]) lors de stopMesh() juste avant startMesh() : les routes apprises doivent survivre
        sink.set_routes(&[]);
        // Sans sortie : 192.168.100.0/24 est ajoutée aux routes du VpnService
        let cfg = j(op_config(&b).unwrap());
        let rts: Vec<String> = cfg["routes"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
        assert!(rts.contains(&"10.73.0.0/16".to_string()) && rts.contains(&"192.168.100.0/24".to_string()), "{rts:?}");
        // Avec sortie + allow_lan=true : 192.168.0.0/16 est scindé autour de 192.168.100.0/24 (gardé dans le tunnel)
        op_exit_choice(&b, "rust-mesh-0", "fixe", 0, 1);
        let cfg = j(op_config(&b).unwrap());
        let ex: Vec<ipnet::Ipv4Net> = cfg["exit"]["exclude"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().parse().unwrap()).collect();
        let lan60: std::net::Ipv4Addr = "192.168.100.200".parse().unwrap();
        assert!(!ex.iter().any(|n| n.contains(&lan60)), "192.168.100.0/24 ne doit pas être exclu du tunnel : {ex:?}");
        *LEARNED_ROUTES.lock().unwrap_or_else(|e| e.into_inner()) = Vec::new();
    }
}

