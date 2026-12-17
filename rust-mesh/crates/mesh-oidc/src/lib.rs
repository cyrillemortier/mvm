//! Authentification humaine OIDC à l'enrôlement (Contrats v4).
//!
//! * Côté nouveau nœud : OAuth 2.0 Device Authorization Grant (RFC 8628) -> ID token.
//! * Côté autorité : vérification de l'ID token (signature JWKS RS256/ES256, `iss`, `aud`/`azp`,
//!   `exp`/`iat`/`nbf`) et politique de groupes / e-mails.
//!
//! Keycloak n'intervient qu'à l'enrôlement : aucune fonction de ce crate n'est appelée par le
//! plan de données. Les appels HTTP sont bloquants (à lancer dans `spawn_blocking`).

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Tolérance d'horloge sur `exp` / `iat` / `nbf` (secondes).
pub const SKEW_SECS: u64 = 60;
/// Préfixe d'une erreur transitoire côté autorité : le joiner doit simplement réessayer.
pub const TRANSIENT_PREFIX: &str = "[réessayer] ";

// ---------------------------------------------------------------------------
// Configuration du mesh (authority/oidc.toml)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    /// Si non vide : l'utilisateur doit appartenir à l'un de ces groupes (claim `groups`).
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// Si non vide : e-mails également acceptés (sans appartenance à un groupe).
    #[serde(default)]
    pub allowed_emails: Vec<String>,
}

/// Identité humaine extraite d'un ID token valide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub sub: String,
    /// `preferred_username`, sinon `email`, sinon `sub`.
    pub owner: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into()
}

/// HTTPS obligatoire, sauf boucle locale (Keycloak de test) ou `MESH_OIDC_ALLOW_HTTP=1`.
pub fn check_url(url: &str) -> Result<()> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let host = rest.split(['/', '?']).next().unwrap_or("");
        let host = if let Some(h) = host.strip_prefix('[') {
            h.split(']').next().unwrap_or("")
        } else {
            host.rsplit_once(':').map_or(host, |(h, _)| h)
        };
        let loopback = host == "localhost" || host == "::1" || host.starts_with("127.");
        let allowed = std::env::var("MESH_OIDC_ALLOW_HTTP").is_ok_and(|v| v == "1");
        if loopback || allowed {
            return Ok(());
        }
    }
    bail!("URL OIDC refusée (HTTPS requis, sauf boucle locale) : {url}")
}

fn get_json(url: &str) -> Result<Value> {
    check_url(url)?;
    let mut r = agent().get(url).call().with_context(|| format!("GET {url}"))?;
    let status = r.status().as_u16();
    let body = r
        .body_mut()
        .with_config()
        .limit(256 * 1024)
        .read_to_string()
        .with_context(|| format!("lecture de {url}"))?;
    if status != 200 {
        bail!("GET {url} : HTTP {status}");
    }
    serde_json::from_str(&body).with_context(|| format!("JSON invalide depuis {url}"))
}

fn post_form(url: &str, form: &[(&str, &str)]) -> Result<(u16, Value)> {
    check_url(url)?;
    let mut r = agent().post(url).send_form(form.iter().copied()).with_context(|| format!("POST {url}"))?;
    let status = r.status().as_u16();
    let body = r
        .body_mut()
        .with_config()
        .limit(256 * 1024)
        .read_to_string()
        .with_context(|| format!("lecture de {url}"))?;
    let v = serde_json::from_str(&body).unwrap_or(Value::Null);
    Ok((status, v))
}

/// Document de découverte OIDC (`/.well-known/openid-configuration`).
#[derive(Clone, Debug)]
pub struct Discovery {
    pub issuer: String,
    pub token_endpoint: String,
    pub device_authorization_endpoint: String,
    pub jwks_uri: String,
}

pub fn discover(issuer: &str) -> Result<Discovery> {
    let issuer = issuer.trim_end_matches('/');
    let v = get_json(&format!("{issuer}/.well-known/openid-configuration"))
        .context("découverte OIDC (Keycloak injoignable ?)")?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    let doc_issuer = s("issuer").ok_or_else(|| anyhow!("découverte : champ issuer absent"))?;
    if doc_issuer.trim_end_matches('/') != issuer {
        bail!("découverte : issuer « {doc_issuer} » différent de celui attendu « {issuer} »");
    }
    Ok(Discovery {
        issuer: doc_issuer,
        token_endpoint: s("token_endpoint").ok_or_else(|| anyhow!("découverte : token_endpoint absent"))?,
        device_authorization_endpoint: s("device_authorization_endpoint")
            .ok_or_else(|| anyhow!("l'émetteur ne supporte pas le device flow (device_authorization_endpoint absent)"))?,
        jwks_uri: s("jwks_uri").ok_or_else(|| anyhow!("découverte : jwks_uri absent"))?,
    })
}

// ---------------------------------------------------------------------------
// Device Authorization Grant (côté nouveau nœud)
// ---------------------------------------------------------------------------

/// Ce que l'humain doit faire : ouvrir l'URL et (si besoin) saisir le code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePrompt {
    pub verification_uri: String,
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    pub user_code: String,
    pub expires_in: u64,
}

impl DevicePrompt {
    /// URL à ouvrir (la forme « complete » inclut déjà le code).
    pub fn best_url(&self) -> &str {
        self.verification_uri_complete.as_deref().unwrap_or(&self.verification_uri)
    }
}

/// Exécute le device flow ; `on_prompt` est appelé une fois, dès que le code est connu.
/// Bloque jusqu'à l'ID token (ou refus / expiration). `cancel` permet d'interrompre l'attente.
pub fn device_login(
    issuer: &str,
    client_id: &str,
    on_prompt: &mut dyn FnMut(&DevicePrompt),
    cancel: &dyn Fn() -> bool,
) -> Result<String> {
    let d = discover(issuer)?;
    let (status, v) = post_form(
        &d.device_authorization_endpoint,
        &[("client_id", client_id), ("scope", "openid profile email")],
    )?;
    if status != 200 {
        bail!("demande de code refusée (HTTP {status}) : {}", describe_oauth_error(&v));
    }
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    let device_code = s("device_code").ok_or_else(|| anyhow!("réponse sans device_code"))?;
    let prompt = DevicePrompt {
        verification_uri: s("verification_uri").ok_or_else(|| anyhow!("réponse sans verification_uri"))?,
        verification_uri_complete: s("verification_uri_complete"),
        user_code: s("user_code").ok_or_else(|| anyhow!("réponse sans user_code"))?,
        expires_in: v.get("expires_in").and_then(Value::as_u64).unwrap_or(600),
    };
    let mut interval = v.get("interval").and_then(Value::as_u64).unwrap_or(5).clamp(1, 30);
    on_prompt(&prompt);
    let deadline = Instant::now() + Duration::from_secs(prompt.expires_in);
    loop {
        // Attente par petits pas pour réagir à l'annulation.
        let until = Instant::now() + Duration::from_secs(interval);
        while Instant::now() < until {
            if cancel() {
                bail!("authentification annulée");
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if Instant::now() > deadline {
            bail!("code d'authentification expiré : relancez `mesh join`");
        }
        let (status, v) = post_form(
            &d.token_endpoint,
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", &device_code),
                ("client_id", client_id),
            ],
        )?;
        if status == 200 {
            return v
                .get("id_token")
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| anyhow!("réponse sans id_token (le scope « openid » est-il accordé au client ?)"));
        }
        match v.get("error").and_then(Value::as_str) {
            Some("authorization_pending") => {}
            Some("slow_down") => interval = (interval + 5).min(60),
            Some("access_denied") => bail!("authentification refusée par l'utilisateur ou l'émetteur"),
            Some("expired_token") => bail!("code d'authentification expiré : relancez `mesh join`"),
            _ => bail!("échec de l'authentification : {}", describe_oauth_error(&v)),
        }
    }
}

fn describe_oauth_error(v: &Value) -> String {
    let e = v.get("error").and_then(Value::as_str).unwrap_or("erreur inconnue");
    match v.get("error_description").and_then(Value::as_str) {
        Some(d) => format!("{e} ({d})"),
        None => e.to_string(),
    }
}

// ---------------------------------------------------------------------------
// JWKS
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Jwk {
    Rsa { kid: Option<String>, n: Vec<u8>, e: Vec<u8> },
    Ec { kid: Option<String>, point: Vec<u8> },
}

impl Jwk {
    fn kid(&self) -> Option<&str> {
        match self {
            Jwk::Rsa { kid, .. } | Jwk::Ec { kid, .. } => kid.as_deref(),
        }
    }
}

fn b64(v: &Value, k: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(v.get(k)?.as_str()?.trim_end_matches('=')).ok()
}

/// Analyse un document JWKS ; ignore les clés de chiffrement et les types non supportés.
pub fn parse_jwks(doc: &Value) -> Vec<Jwk> {
    let mut out = Vec::new();
    for k in doc.get("keys").and_then(Value::as_array).into_iter().flatten() {
        if k.get("use").and_then(Value::as_str) == Some("enc") {
            continue;
        }
        let kid = k.get("kid").and_then(Value::as_str).map(str::to_string);
        match k.get("kty").and_then(Value::as_str) {
            Some("RSA") => {
                if let (Some(n), Some(e)) = (b64(k, "n"), b64(k, "e")) {
                    out.push(Jwk::Rsa { kid, n, e });
                }
            }
            Some("EC") if k.get("crv").and_then(Value::as_str) == Some("P-256") => {
                if let (Some(x), Some(y)) = (b64(k, "x"), b64(k, "y"))
                    && x.len() == 32
                    && y.len() == 32
                {
                    let mut point = vec![4u8];
                    point.extend_from_slice(&x);
                    point.extend_from_slice(&y);
                    out.push(Jwk::Ec { kid, point });
                }
            }
            _ => {}
        }
    }
    out
}

struct CacheInner {
    issuer: String,
    keys: Vec<Jwk>,
    last_attempt: Option<Instant>,
    fetching: bool,
}

/// Cache de JWKS en mémoire, rafraîchi en arrière-plan (jamais dans le chemin du plan de données).
#[derive(Clone)]
pub struct JwksCache {
    inner: Arc<Mutex<CacheInner>>,
}

/// Délai minimal entre deux tentatives de rafraîchissement (anti-amplification).
const REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(10);

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

impl JwksCache {
    pub fn new() -> Self {
        Self { inner: Arc::new(Mutex::new(CacheInner { issuer: String::new(), keys: vec![], last_attempt: None, fetching: false })) }
    }

    /// Cache partagé du processus (l'autorité n'a qu'un émetteur à la fois).
    pub fn global() -> &'static JwksCache {
        static G: OnceLock<JwksCache> = OnceLock::new();
        G.get_or_init(JwksCache::new)
    }

    pub fn keys_for(&self, issuer: &str) -> Vec<Jwk> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.issuer == issuer { g.keys.clone() } else { vec![] }
    }

    /// Injecte des clés (tests, préchargement).
    pub fn set_keys(&self, issuer: &str, keys: Vec<Jwk>) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.issuer = issuer.to_string();
        g.keys = keys;
    }

    /// Récupère le JWKS de l'émetteur (bloquant).
    pub fn refresh_blocking(&self, issuer: &str) -> Result<usize> {
        let d = discover(issuer)?;
        let doc = get_json(&d.jwks_uri)?;
        let keys = parse_jwks(&doc);
        if keys.is_empty() {
            bail!("JWKS sans clé exploitable (RS256/ES256)");
        }
        let n = keys.len();
        self.set_keys(issuer, keys);
        Ok(n)
    }

    /// Lance un rafraîchissement en arrière-plan (limité en fréquence, un seul à la fois).
    pub fn refresh_in_background(&self, issuer: &str) {
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.fetching || g.last_attempt.is_some_and(|t| t.elapsed() < REFRESH_MIN_INTERVAL) {
                return;
            }
            g.fetching = true;
            g.last_attempt = Some(Instant::now());
        }
        let me = self.clone();
        let issuer = issuer.to_string();
        std::thread::spawn(move || {
            struct FetchGuard(JwksCache);
            impl Drop for FetchGuard {
                fn drop(&mut self) {
                    self.0.inner.lock().unwrap_or_else(|e| e.into_inner()).fetching = false;
                }
            }
            let _guard = FetchGuard(me.clone());
            let r = me.refresh_blocking(&issuer);
            if let Err(e) = &r {
                eprintln!("mesh-oidc : rafraîchissement du JWKS impossible : {e:#}");
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Vérification de l'ID token
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// Clé de signature pas (encore) connue : JWKS en cours de chargement.
    Transient(String),
    Invalid(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Transient(s) => write!(f, "{TRANSIENT_PREFIX}{s}"),
            VerifyError::Invalid(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for VerifyError {}

fn bad<T>(s: impl Into<String>) -> Result<T, VerifyError> {
    Err(VerifyError::Invalid(s.into()))
}

/// Vérifie un ID token avec le cache : kid inconnu -> rafraîchissement en arrière-plan + erreur transitoire.
pub fn verify_id_token(token: &str, cfg: &OidcConfig, cache: &JwksCache, now: u64) -> Result<Identity, VerifyError> {
    let keys = cache.keys_for(&cfg.issuer);
    let kid = header_kid(token);
    let known = match &kid {
        Some(k) => keys.iter().any(|j| j.kid() == Some(k)),
        None => !keys.is_empty(),
    };
    if !known {
        cache.refresh_in_background(&cfg.issuer);
        return Err(VerifyError::Transient("clés de l'émetteur OIDC en cours de chargement".into()));
    }
    verify_with_keys(token, cfg, &keys, now)
}

fn header_kid(token: &str) -> Option<String> {
    let h = token.split('.').next()?;
    let v: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).ok()?).ok()?;
    v.get("kid").and_then(Value::as_str).map(str::to_string)
}

/// Vérification complète d'un ID token avec des clés données (pas de réseau).
pub fn verify_with_keys(token: &str, cfg: &OidcConfig, keys: &[Jwk], now: u64) -> Result<Identity, VerifyError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return bad("ID token mal formé");
    };
    let dec = |x: &str| URL_SAFE_NO_PAD.decode(x).map_err(|_| VerifyError::Invalid("ID token : base64 invalide".into()));
    let header: Value = serde_json::from_slice(&dec(h)?).map_err(|_| VerifyError::Invalid("ID token : en-tête invalide".into()))?;
    let sig = dec(s)?;
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    let kid = header.get("kid").and_then(Value::as_str);
    let msg = format!("{h}.{p}");

    // Seules les clés dont le kid correspond sont essayées ; sans kid, uniquement s'il n'y en a qu'une.
    let cands: Vec<&Jwk> = match kid {
        Some(k) => keys.iter().filter(|j| j.kid() == Some(k)).collect(),
        None if keys.len() == 1 => keys.iter().collect(),
        None => return bad("ID token sans kid"),
    };
    if cands.is_empty() {
        return Err(VerifyError::Transient("clé de signature inconnue".into()));
    }
    let ok = cands.iter().any(|k| match (alg, k) {
        ("RS256", Jwk::Rsa { n, e, .. }) => ring::signature::RsaPublicKeyComponents { n: n.as_slice(), e: e.as_slice() }
            .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, msg.as_bytes(), &sig)
            .is_ok(),
        ("ES256", Jwk::Ec { point, .. }) => {
            ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(msg.as_bytes(), &sig)
                .is_ok()
        }
        _ => false,
    });
    if !ok {
        return match alg {
            "RS256" | "ES256" => bad("ID token : signature invalide"),
            other => bad(format!("ID token : algorithme « {other} » non accepté")),
        };
    }

    let c: Value = serde_json::from_slice(&dec(p)?).map_err(|_| VerifyError::Invalid("ID token : claims invalides".into()))?;
    if c.get("iss").and_then(Value::as_str).map(|i| i.trim_end_matches('/')) != Some(cfg.issuer.trim_end_matches('/')) {
        return bad("ID token : émetteur (iss) inattendu");
    }
    let (aud_ok, multi_aud) = match c.get("aud") {
        Some(Value::String(a)) => (a == &cfg.client_id, false),
        Some(Value::Array(a)) => (a.iter().any(|x| x.as_str() == Some(&cfg.client_id)), a.len() > 1),
        _ => (false, false),
    };
    if !aud_ok {
        return bad("ID token : audience (aud) inattendue");
    }
    match c.get("azp").and_then(Value::as_str) {
        Some(azp) if azp != cfg.client_id => return bad("ID token : azp inattendu"),
        None if multi_aud => return bad("ID token : azp requis pour audience multiple"),
        _ => {}
    }
    let num = |k: &str| c.get(k).and_then(Value::as_u64);
    match num("exp") {
        Some(exp) if now < exp.saturating_add(SKEW_SECS) => {}
        Some(_) => return bad("ID token expiré"),
        None => return bad("ID token sans exp"),
    }
    if num("iat").is_some_and(|iat| iat > now + SKEW_SECS) {
        return bad("ID token émis dans le futur (horloge ?)");
    }
    if num("nbf").is_some_and(|nbf| nbf > now + SKEW_SECS) {
        return bad("ID token pas encore valide (nbf)");
    }
    let Some(sub) = c.get("sub").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return bad("ID token sans sub");
    };
    let text = |k: &str| c.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let email = text("email").or_else(|| text("upn"));
    let mut groups: Vec<String> = c
        .get("groups")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(|g| g.trim_start_matches('/').to_string()).collect())
        .unwrap_or_default();
    // Microsoft Entra ID peut aussi exposer les groupes/rôles applicatifs dans le claim `roles`.
    if let Some(roles) = c.get("roles").and_then(Value::as_array) {
        for r in roles.iter().filter_map(Value::as_str) {
            let norm = r.trim_start_matches('/').to_string();
            if !groups.contains(&norm) {
                groups.push(norm);
            }
        }
    }
    let id = Identity {
        sub: sub.to_string(),
        owner: text("preferred_username").or_else(|| email.clone()).unwrap_or_else(|| sub.to_string()),
        email,
        groups,
    };
    check_policy(cfg, &id)?;
    Ok(id)
}

/// Politique : sans liste, tout utilisateur authentifié du realm est accepté.
pub fn check_policy(cfg: &OidcConfig, id: &Identity) -> Result<(), VerifyError> {
    if cfg.allowed_groups.is_empty() && cfg.allowed_emails.is_empty() {
        return Ok(());
    }
    let group_ok = cfg.allowed_groups.iter().any(|g| id.groups.iter().any(|x| x == g.trim_start_matches('/')));
    let email_ok = id
        .email
        .as_deref()
        .is_some_and(|e| cfg.allowed_emails.iter().any(|a| a.eq_ignore_ascii_case(e)));
    if group_ok || email_ok {
        Ok(())
    } else {
        bad(format!("utilisateur « {} » non autorisé (groupe ou e-mail non admis par la politique du mesh)", id.owner))
    }
}

// ---------------------------------------------------------------------------
// OAuth 2.1 + PKCE (S256) & élévation Admin / déblocage tableau de bord (Entra ID & Keycloak, v0.13.0)
// ---------------------------------------------------------------------------

/// Vrai si l'émetteur correspond à Microsoft Entra ID (`https://login.microsoftonline.com/<tenant>/v2.0`).
pub fn is_entra_issuer(issuer: &str) -> bool {
    let i = issuer.trim().to_ascii_lowercase();
    i.starts_with("https://login.microsoftonline.com/")
        || i.starts_with("https://sts.windows.net/")
}

/// Paire PKCE S256 (RFC 7636 / OAuth 2.1) pour les flux d'authentification interactifs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkceChallenge {
    pub verifier: String,
    pub challenge: String,
}

impl PkceChallenge {
    /// Génère un `code_verifier` (32 octets aléatoires base64url) et son `code_challenge` SHA-256.
    pub fn generate() -> Result<Self> {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut raw = [0u8; 32];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| anyhow!("générateur aléatoire indisponible pour PKCE"))?;
        let verifier = URL_SAFE_NO_PAD.encode(raw);
        let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest.as_ref());
        Ok(Self { verifier, challenge })
    }
}

fn sso_admin_oidc_config(sso: &mesh_core::SsoPolicy) -> Result<OidcConfig, VerifyError> {
    if sso.admin_groups.is_empty() {
        return bad("aucun groupe administrateur (admin_groups) configuré dans la politique SSO");
    }
    Ok(OidcConfig {
        issuer: sso.issuer.clone(),
        client_id: sso.client_id.clone(),
        allowed_groups: sso.admin_groups.clone(),
        allowed_emails: Vec::new(),
    })
}

/// Vérifie un ID token OIDC (Entra ID / Keycloak) pour une **élévation de rôle** `Endpoint → Admin`
/// avec un jeu de clés JWKS fourni (testable hors-ligne).
pub fn verify_admin_elevation_with_keys(
    token: &str,
    sso: &mesh_core::SsoPolicy,
    keys: &[Jwk],
    now: u64,
) -> Result<Identity, VerifyError> {
    if !sso.allow_role_elevation {
        return bad("élévation de rôle par SSO désactivée par la politique réseau");
    }
    let cfg = sso_admin_oidc_config(sso)?;
    verify_with_keys(token, &cfg, keys, now)
}

/// Vérifie un ID token OIDC (Entra ID / Keycloak) pour une **élévation de rôle** `Endpoint → Admin` via le cache JWKS.
pub fn verify_admin_elevation(
    token: &str,
    sso: &mesh_core::SsoPolicy,
    cache: &JwksCache,
    now: u64,
) -> Result<Identity, VerifyError> {
    if !sso.allow_role_elevation {
        return bad("élévation de rôle par SSO désactivée par la politique réseau");
    }
    let cfg = sso_admin_oidc_config(sso)?;
    verify_id_token(token, &cfg, cache, now)
}

/// Vérifie un ID token OIDC (Entra ID / Keycloak) pour le **déblocage du tableau de bord web**
/// avec un jeu de clés JWKS fourni.
pub fn verify_dashboard_unlock_with_keys(
    token: &str,
    sso: &mesh_core::SsoPolicy,
    keys: &[Jwk],
    now: u64,
) -> Result<Identity, VerifyError> {
    if !sso.allow_dashboard_unlock {
        return bad("déblocage du tableau de bord par SSO désactivé par la politique réseau");
    }
    let cfg = sso_admin_oidc_config(sso)?;
    verify_with_keys(token, &cfg, keys, now)
}

/// Vérifie un ID token OIDC (Entra ID / Keycloak) pour le **déblocage du tableau de bord web** via le cache JWKS.
pub fn verify_dashboard_unlock(
    token: &str,
    sso: &mesh_core::SsoPolicy,
    cache: &JwksCache,
    now: u64,
) -> Result<Identity, VerifyError> {
    if !sso.allow_dashboard_unlock {
        return bad("déblocage du tableau de bord par SSO désactivé par la politique réseau");
    }
    let cfg = sso_admin_oidc_config(sso)?;
    verify_id_token(token, &cfg, cache, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    const ISS: &str = "http://127.0.0.1:8080/realms/rust-mesh";

    fn cfg() -> OidcConfig {
        OidcConfig { issuer: ISS.into(), client_id: "rust-mesh".into(), allowed_groups: vec!["mesh-users".into()], allowed_emails: vec![] }
    }

    struct Signer {
        kp: EcdsaKeyPair,
    }
    impl Signer {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pk = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            Self { kp: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pk.as_ref(), &rng).unwrap() }
        }
        fn jwk(&self, kid: &str) -> Jwk {
            Jwk::Ec { kid: Some(kid.into()), point: self.kp.public_key().as_ref().to_vec() }
        }
        fn sign(&self, kid: &str, claims: Value) -> String {
            let h = URL_SAFE_NO_PAD.encode(serde_json::json!({"alg":"ES256","kid":kid}).to_string());
            let p = URL_SAFE_NO_PAD.encode(claims.to_string());
            let sig = self.kp.sign(&SystemRandom::new(), format!("{h}.{p}").as_bytes()).unwrap();
            format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }
    }

    fn claims(now: u64) -> Value {
        serde_json::json!({"iss":ISS,"aud":"rust-mesh","azp":"rust-mesh","sub":"u-1","exp":now+300,"iat":now,
            "preferred_username":"alice","email":"alice@example.org","groups":["/mesh-users"]})
    }

    #[test]
    fn valid_token_gives_identity() {
        let s = Signer::new();
        let now = 1_000_000;
        let id = verify_with_keys(&s.sign("k1", claims(now)), &cfg(), &[s.jwk("k1")], now).unwrap();
        assert_eq!(id.owner, "alice");
        assert_eq!(id.sub, "u-1");
    }

    #[test]
    fn forged_signature_refused() {
        let s = Signer::new();
        let other = Signer::new();
        let now = 1_000_000;
        let t = other.sign("k1", claims(now));
        let e = verify_with_keys(&t, &cfg(), &[s.jwk("k1")], now).unwrap_err();
        assert!(e.to_string().contains("signature"), "{e}");
        // payload altéré
        let ok = s.sign("k1", claims(now));
        let mut parts: Vec<&str> = ok.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(claims(now).to_string().replace("alice", "root"));
        parts[1] = &forged;
        assert!(verify_with_keys(&parts.join("."), &cfg(), &[s.jwk("k1")], now).is_err());
    }

    #[test]
    fn expired_wrong_iss_aud_refused() {
        let s = Signer::new();
        let k = [s.jwk("k1")];
        let now = 1_000_000;
        let mut c = claims(now);
        c["exp"] = (now - SKEW_SECS - 1).into();
        assert!(verify_with_keys(&s.sign("k1", c), &cfg(), &k, now).unwrap_err().to_string().contains("expiré"));
        // dans la tolérance : accepté
        let mut c = claims(now);
        c["exp"] = (now - 10).into();
        assert!(verify_with_keys(&s.sign("k1", c), &cfg(), &k, now).is_ok());
        let mut c = claims(now);
        c["iss"] = "http://evil".into();
        assert!(verify_with_keys(&s.sign("k1", c), &cfg(), &k, now).unwrap_err().to_string().contains("iss"));
        let mut c = claims(now);
        c["aud"] = "autre".into();
        assert!(verify_with_keys(&s.sign("k1", c), &cfg(), &k, now).unwrap_err().to_string().contains("aud"));
        let mut c = claims(now);
        c["azp"] = "autre".into();
        assert!(verify_with_keys(&s.sign("k1", c), &cfg(), &k, now).unwrap_err().to_string().contains("azp"));
        let mut c = claims(now);
        c["iat"] = (now + 3600).into();
        assert!(verify_with_keys(&s.sign("k1", c), &cfg(), &k, now).is_err());
    }

    #[test]
    fn alg_none_and_hs256_refused() {
        let s = Signer::new();
        let now = 1_000_000;
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","kid":"k1"}"#);
        let p = URL_SAFE_NO_PAD.encode(claims(now).to_string());
        let e = verify_with_keys(&format!("{h}.{p}."), &cfg(), &[s.jwk("k1")], now).unwrap_err();
        assert!(matches!(e, VerifyError::Invalid(_)), "{e}");
    }

    #[test]
    fn group_and_email_policy() {
        let s = Signer::new();
        let k = [s.jwk("k1")];
        let now = 1_000_000;
        let mut c = claims(now);
        c["groups"] = serde_json::json!([]);
        c["preferred_username"] = "bob".into();
        c["email"] = "bob@example.org".into();
        let t = s.sign("k1", c);
        let e = verify_with_keys(&t, &cfg(), &k, now).unwrap_err();
        assert!(e.to_string().contains("non autorisé"), "{e}");
        let mut cf = cfg();
        cf.allowed_emails = vec!["BOB@example.org".into()];
        assert!(verify_with_keys(&t, &cf, &k, now).is_ok());
        cf.allowed_groups.clear();
        cf.allowed_emails.clear();
        assert!(verify_with_keys(&t, &cf, &k, now).is_ok(), "sans liste : tout utilisateur authentifié");
    }

    #[test]
    fn unknown_kid_is_transient_via_cache() {
        let s = Signer::new();
        let cache = JwksCache::new();
        cache.set_keys(ISS, vec![s.jwk("k1")]);
        let now = 1_000_000;
        // kid inconnu : erreur transitoire (le rafraîchissement échoue en arrière-plan, sans réseau)
        let e = verify_id_token(&s.sign("k2", claims(now)), &OidcConfig { issuer: ISS.into(), ..cfg() }, &cache, now).unwrap_err();
        assert!(matches!(e, VerifyError::Transient(_)));
        assert!(e.to_string().starts_with(TRANSIENT_PREFIX));
        assert!(verify_id_token(&s.sign("k1", claims(now)), &cfg(), &cache, now).is_ok());
    }

    #[test]
    fn jwks_parsing_and_rsa() {
        // Clé RSA 2048 de test (jamais utilisée ailleurs) : PKCS#1 DER.
        const RSA_PKCS8_B64: &str = include_str!("test_rsa_pkcs1.b64");
        let der = base64::engine::general_purpose::STANDARD.decode(RSA_PKCS8_B64.trim()).unwrap();
        let kp = ring::signature::RsaKeyPair::from_der(&der).unwrap();
        let comps: ring::signature::RsaPublicKeyComponents<Vec<u8>> = kp.public().into();
        let jwks = serde_json::json!({"keys":[
            {"kty":"RSA","kid":"r1","use":"sig","alg":"RS256","n":URL_SAFE_NO_PAD.encode(&comps.n),"e":URL_SAFE_NO_PAD.encode(&comps.e)},
            {"kty":"RSA","kid":"enc","use":"enc","n":"AQAB","e":"AQAB"},
            {"kty":"OKP","kid":"x"}]});
        let keys = parse_jwks(&jwks);
        assert_eq!(keys.len(), 1);
        let now = 1_000_000;
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"r1"}"#);
        let p = URL_SAFE_NO_PAD.encode(claims(now).to_string());
        let mut sig = vec![0u8; kp.public().modulus_len()];
        kp.sign(&ring::signature::RSA_PKCS1_SHA256, &SystemRandom::new(), format!("{h}.{p}").as_bytes(), &mut sig).unwrap();
        let t = format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(&sig));
        assert_eq!(verify_with_keys(&t, &cfg(), &keys, now).unwrap().owner, "alice");
        sig[0] ^= 1;
        let t2 = format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(&sig));
        assert!(verify_with_keys(&t2, &cfg(), &keys, now).is_err());
    }

    #[test]
    fn url_policy() {
        assert!(check_url("https://sso.example.org/realms/x").is_ok());
        assert!(check_url("http://127.0.0.1:8080/realms/x").is_ok());
        assert!(check_url("http://localhost/x").is_ok());
        assert!(check_url("http://sso.example.org/x").is_err());
        assert!(check_url("ftp://x").is_err());
    }

    #[test]
    fn elevation_admin_entra_id_et_keycloak_et_pkce() {
        let pkce = PkceChallenge::generate().unwrap();
        assert!(pkce.verifier.len() >= 43);
        assert!(pkce.challenge.len() >= 43);
        assert_ne!(pkce.verifier, pkce.challenge);

        let entra_iss = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
        assert!(is_entra_issuer(entra_iss));
        assert!(!is_entra_issuer(ISS));

        let s = Signer::new();
        let k = [s.jwk("k1")];
        let now = 1_000_000;

        let sso = mesh_core::SsoPolicy {
            provider: mesh_core::SsoProvider::EntraId,
            issuer: entra_iss.into(),
            client_id: "rust-mesh-corp".into(),
            admin_groups: vec!["Mesh.Admin".into(), "grp-it-admins".into()],
            allow_role_elevation: true,
            allow_dashboard_unlock: true,
        };

        // Entra ID avec claim `roles` (App Role) et `upn`
        let entra_claims = serde_json::json!({
            "iss": entra_iss,
            "aud": "rust-mesh-corp",
            "sub": "oid-alice",
            "upn": "alice@acme.corp",
            "preferred_username": "alice@acme.corp",
            "roles": ["Mesh.Admin"],
            "exp": now + 300,
            "iat": now
        });
        let tok_ok = s.sign("k1", entra_claims);
        let id = verify_admin_elevation_with_keys(&tok_ok, &sso, &k, now).unwrap();
        assert_eq!(id.owner, "alice@acme.corp");
        assert!(verify_dashboard_unlock_with_keys(&tok_ok, &sso, &k, now).is_ok());

        // Utilisateur hors `admin_groups` → refusé
        let non_admin_claims = serde_json::json!({
            "iss": entra_iss,
            "aud": "rust-mesh-corp",
            "sub": "oid-bob",
            "preferred_username": "bob@acme.corp",
            "groups": ["grp-users"],
            "exp": now + 300,
            "iat": now
        });
        let tok_no = s.sign("k1", non_admin_claims);
        assert!(verify_admin_elevation_with_keys(&tok_no, &sso, &k, now).is_err());

        // Élévation désactivée dans la politique → refusée même pour un admin
        let mut sso_off = sso.clone();
        sso_off.allow_role_elevation = false;
        assert!(verify_admin_elevation_with_keys(&tok_ok, &sso_off, &k, now).is_err());
        assert!(verify_dashboard_unlock_with_keys(&tok_ok, &sso_off, &k, now).is_ok());
    }
}
