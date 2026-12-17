//! Codes d'enrôlement du portail (Contrats v5) : génération, TTL, usages, révocation, persistance.
//!
//! Un code = 130 bits aléatoires encodés en 26 caractères base32 Crockford (sans I, L, O, U).
//! Le magasin est un fichier JSON (`authority/portal-codes.json`, 0600) réécrit atomiquement à
//! chaque modification ; toutes les opérations passent par un seul `Mutex` (décrément atomique).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const CODE_LEN: usize = 26;
pub const MAX_ACTIVE_PER_OWNER: usize = 50;
pub const MAX_NOTE: usize = 80;
/// Durées autorisées pour les liens (15 min, 24 h, 7 j).
pub const ALLOWED_TTLS: [u64; 3] = [900, 86_400, 604_800];
pub const QR_TTL: u64 = 600;
const KEEP_AFTER_EXPIRY: u64 = 86_400;
/// Délai après expiration pendant lequel un appareil déjà admis peut réessayer avec le même code.
pub const RETRY_GRACE: u64 = 600;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeEntry {
    /// Identifiant public (révocation, affichage) — distinct du code.
    pub id: String,
    pub code: String,
    /// Identifiant stable du propriétaire (e-mail, sinon utilisateur Keycloak).
    pub owner: String,
    /// Nom affiché / inscrit dans le certificat (utilisateur, sinon e-mail).
    pub owner_name: String,
    pub note: String,
    /// `link` (créé à la main) ou `qr` (code court de la page d'accueil).
    pub kind: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub max_uses: u32,
    pub uses_left: u32,
    #[serde(default)]
    pub revoked: bool,
    /// Le nœud admis avec ce code reçoit le droit d'inviter (rôle `invite`, Contrats v7).
    #[serde(default)]
    pub grant_invite: bool,
    /// Nœuds (`node_id`) admis avec ce code : un réessai du même appareil ne consomme pas
    /// un second usage (réponse perdue, Contrats v18).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redeemed_by: Vec<String>,
    /// Données attachées au code : jeton de l'offre de fédération pour `kind = "federation"` (Contrats v32).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// L'enrôlement avec ce code exige une connexion OIDC du porteur ; son `sub` est inscrit dans le certificat (Contrats v34).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_login: bool,
}

/// Type des codes d'offre de fédération (usage unique, 15 minutes) : jamais listés avec les invitations.
pub const KIND_FEDERATION: &str = "federation";
/// Code d'une campagne d'accueil (Contrats v35) : un code multi-usage, borné en nombre et en durée, à usage unique PAR appareil.
pub const KIND_CAMPAIGN: &str = "campaign";
pub const MAX_CAMPAIGN_USES: u32 = 500;
pub const MAX_CAMPAIGN_TTL: u64 = 30 * 86_400;

/// Durée de vie d'un code d'offre de fédération.
pub const FEDERATION_CODE_TTL: u64 = 900;

impl CodeEntry {
    pub fn is_active(&self, now: u64) -> bool {
        !self.revoked && self.uses_left > 0 && self.expires_at > now
    }

    /// Un appareil déjà admis avec ce code peut le réutiliser jusqu'à `expires_at + RETRY_GRACE`.
    fn allows_retry(&self, node: &str, now: u64) -> bool {
        !self.revoked && self.expires_at.saturating_add(RETRY_GRACE) > now && self.redeemed_by.iter().any(|n| n == node)
    }
}

/// Propriétaire d'un code utilisé : copié dans le certificat du nœud admis.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redeemed {
    pub id: String,
    pub owner: String,
    pub owner_name: String,
    pub grant_invite: bool,
    /// Réessai d'un appareil déjà admis : aucun usage consommé (ne pas rembourser en cas d'échec).
    #[serde(default)]
    pub retry: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CodeError {
    /// Code absent, expiré, épuisé ou révoqué : volontairement indistinguable.
    Invalid,
    /// Le code est valide mais exige une connexion OIDC (`require_login`) qui n'a pas encore été vérifiée (`v0.16.4`).
    LoginRequired,
    Limit(&'static str),
    Param(&'static str),
    Io(String),
}

impl std::fmt::Display for CodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CodeError::Invalid => f.write_str("code invalide"),
            CodeError::LoginRequired => f.write_str("connexion OIDC requise"),
            CodeError::Limit(s) | CodeError::Param(s) => f.write_str(s),
            CodeError::Io(s) => f.write_str(s),
        }
    }
}

/// Normalise une saisie : majuscules, `O`->`0`, `I`/`L`->`1`. `None` si format invalide.
pub fn normalize_code(s: &str) -> Option<String> {
    let s: String = s
        .trim()
        .chars()
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    (s.len() == CODE_LEN && s.bytes().all(|b| ALPHABET.contains(&b))).then_some(s)
}

fn random_code() -> Result<String, CodeError> {
    let bytes = mesh_core::random_bytes::<17>().map_err(|e| CodeError::Io(e.to_string()))?;
    let mut out = String::with_capacity(CODE_LEN);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 && out.len() < CODE_LEN {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    Ok(out)
}

fn random_id() -> Result<String, CodeError> {
    let b = mesh_core::random_bytes::<6>().map_err(|e| CodeError::Io(e.to_string()))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Opération d'écriture sur les codes : déterministe, donc rejouable à l'identique sur chaque réplique d'autorité (Contrats v11).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CodeOp {
    Insert { entry: CodeEntry, now: u64 },
    Redeem {
        code: String,
        now: u64,
        /// `node_id` de l'appareil (absent avant Contrats v18) : réessai idempotent.
        #[serde(default)]
        node: Option<String>,
        /// Si `true` (`v0.16.4`), le suiveur n'a pas encore vérifié l'OIDC localement et demande au leader de renvoyer
        /// `CodeError::LoginRequired` (sans consommer d'usage) si `e.require_login` est actif.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        check_login_required: bool,
    },
    Refund {
        id: String,
        #[serde(default)]
        node: Option<String>,
    },
    Revoke { id: String, owner: Option<String> },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CodeReply {
    Entry(CodeEntry),
    Redeemed(Redeemed),
    Done(bool),
}

const LIMIT_MSG: &str = "trop de liens actifs : révoquez-en avant d'en créer";
const INVALID_TAG: &str = "code-invalide";
const LOGIN_REQUIRED_TAG: &str = "connexion-requise";
/// Type de commande `Ext` de l'autorité pour les codes.
pub const EXT_KIND: &str = "code";

pub struct CodeStore {
    path: Option<PathBuf>,
    /// Répertoire d'état : si l'autorité est répliquée (Raft), les écritures passent par le journal.
    state_dir: Option<PathBuf>,
    inner: Mutex<Vec<CodeEntry>>,
    mtime: Mutex<Option<std::time::SystemTime>>,
}

/// Applique les commandes `Ext` « code » d'une réplique au magasin local.
pub struct CodeApplier(pub std::sync::Arc<CodeStore>);

impl mesh_node::ExtApplier for CodeApplier {
    fn apply(&self, kind: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        if kind != EXT_KIND {
            return Err(format!("commande inconnue : {kind}"));
        }
        let op: CodeOp = serde_json::from_slice(payload).map_err(|e| e.to_string())?;
        match self.0.apply(&op) {
            Ok(r) => serde_json::to_vec(&r).map_err(|e| e.to_string()),
            Err(CodeError::Invalid) => Err(INVALID_TAG.into()),
            Err(CodeError::LoginRequired) => Err(LOGIN_REQUIRED_TAG.into()),
            Err(e) => Err(e.to_string()),
        }
    }
    fn reload(&self) {
        self.0.reload();
    }
}

impl CodeStore {
    /// Magasin en mémoire (tests).
    pub fn in_memory() -> Self {
        Self { path: None, state_dir: None, inner: Mutex::new(Vec::new()), mtime: Mutex::new(None) }
    }

    pub fn open(path: &Path) -> Self {
        let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        let entries = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<CodeEntry>>(&s).ok())
            .unwrap_or_default();
        Self { path: Some(path.to_path_buf()), state_dir: None, inner: Mutex::new(entries), mtime: Mutex::new(mtime) }
    }

    /// Magasin du portail : `state_dir` permet de router les écritures par le journal répliqué.
    pub fn open_in(state_dir: &Path) -> Self {
        let mut s = Self::open(&state_dir.join("authority/portal-codes.json"));
        s.state_dir = Some(state_dir.to_path_buf());
        s
    }

    /// Vrai si une autorité répliquée (Raft) est active pour ce répertoire d'état (`v0.16.4`).
    pub fn is_replicated(&self) -> bool {
        self.state_dir.as_deref().is_some_and(mesh_node::authority::has_backend)
    }

    /// Relit le fichier (après l'installation d'un instantané).
    pub fn reload(&self) {
        if let Some(p) = &self.path {
            let disk_mtime = std::fs::metadata(p).and_then(|m| m.modified()).ok();
            let entries = std::fs::read_to_string(p).ok().and_then(|s| serde_json::from_str::<Vec<CodeEntry>>(&s).ok()).unwrap_or_default();
            *self.lock() = entries;
            *self.mtime.lock().unwrap_or_else(|e| e.into_inner()) = disk_mtime;
        }
    }

    /// Relit le fichier sur disque s'il existe et que sa date de modification diffère de celle chargée en mémoire.
    fn reload_if_newer(&self) -> bool {
        let Some(p) = &self.path else { return false };
        let Ok(disk_mtime) = std::fs::metadata(p).and_then(|m| m.modified()) else { return false };
        let cur = *self.mtime.lock().unwrap_or_else(|e| e.into_inner());
        if cur != Some(disk_mtime) {
            self.reload();
            true
        } else {
            false
        }
    }

    /// Applique une écriture : localement, ou par le journal répliqué si cette autorité a plusieurs répliques.
    fn dispatch(&self, op: CodeOp) -> Result<CodeReply, CodeError> {
        match &self.state_dir {
            Some(dir) if mesh_node::authority::has_backend(dir) => {
                let payload = serde_json::to_vec(&op).map_err(|e| CodeError::Io(e.to_string()))?;
                let reply = mesh_node::authority::submit(dir, mesh_node::AuthCmd::Ext { kind: EXT_KIND.into(), payload }).map_err(CodeError::Io)?;
                match reply.error.as_deref() {
                    Some(INVALID_TAG) => Err(CodeError::Invalid),
                    Some(LOGIN_REQUIRED_TAG) => Err(CodeError::LoginRequired),
                    Some(LIMIT_MSG) => Err(CodeError::Limit(LIMIT_MSG)),
                    Some(e) => Err(CodeError::Io(e.to_string())),
                    None => serde_json::from_slice(&reply.ext).map_err(|e| CodeError::Io(e.to_string())),
                }
            }
            _ => self.apply(&op),
        }
    }

    /// Mutation déterministe (aucun aléa, aucune horloge : tout vient de `op`).
    pub fn apply(&self, op: &CodeOp) -> Result<CodeReply, CodeError> {
        let mut v = self.lock();
        match op {
            CodeOp::Insert { entry, now } => {
                v.retain(|e| e.expires_at.saturating_add(KEEP_AFTER_EXPIRY) > *now);
                if v.iter().filter(|e| e.owner == entry.owner && e.is_active(*now)).count() >= MAX_ACTIVE_PER_OWNER {
                    return Err(CodeError::Limit(LIMIT_MSG));
                }
                v.push(entry.clone());
                self.persist(&v)?;
                Ok(CodeReply::Entry(entry.clone()))
            }
            CodeOp::Redeem { code, now, node, check_login_required } => {
                let e = v.iter_mut().find(|e| e.code == *code).ok_or(CodeError::Invalid)?;
                let retry_ok = node.as_ref().is_some_and(|n| e.allows_retry(n, *now));
                if !retry_ok && !e.is_active(*now) {
                    return Err(CodeError::Invalid);
                }
                if *check_login_required && e.require_login {
                    return Err(CodeError::LoginRequired);
                }
                let r = Redeemed { id: e.id.clone(), owner: e.owner.clone(), owner_name: e.owner_name.clone(), grant_invite: e.grant_invite, retry: false };
                if retry_ok {
                    return Ok(CodeReply::Redeemed(Redeemed { retry: true, ..r }));
                }
                e.uses_left -= 1;
                if let Some(n) = node {
                    e.redeemed_by.push(n.clone());
                }
                self.persist(&v)?;
                Ok(CodeReply::Redeemed(r))
            }
            CodeOp::Refund { id, node } => {
                if let Some(e) = v.iter_mut().find(|e| e.id == *id) {
                    e.uses_left = (e.uses_left + 1).min(e.max_uses);
                    if let Some(n) = node {
                        e.redeemed_by.retain(|x| x != n);
                    }
                    let _ = self.persist(&v);
                }
                Ok(CodeReply::Done(true))
            }
            CodeOp::Revoke { id, owner } => {
                let Some(e) = v.iter_mut().find(|e| e.id == *id && owner.as_deref().is_none_or(|o| e.owner == o || e.owner_name == o)) else {
                    return Ok(CodeReply::Done(false));
                };
                if e.revoked {
                    return Ok(CodeReply::Done(false));
                }
                e.revoked = true;
                let _ = self.persist(&v);
                Ok(CodeReply::Done(true))
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<CodeEntry>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn persist(&self, v: &[CodeEntry]) -> Result<(), CodeError> {
        let Some(path) = &self.path else { return Ok(()) };
        let io = |e: std::io::Error| CodeError::Io(e.to_string());
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        let tmp = path.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp).map_err(io)?;
            f.write_all(serde_json::to_string_pretty(v).map_err(|e| CodeError::Io(e.to_string()))?.as_bytes()).map_err(io)?;
        }
        std::fs::rename(&tmp, path).map_err(io)?;
        *self.mtime.lock().unwrap_or_else(|e| e.into_inner()) = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        Ok(())
    }

    /// Crée un code. `ttl_secs` et `uses` sont bornés par l'appelant (portail) ; ici : > 0 et <= 10 usages.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        owner: &str,
        owner_name: &str,
        kind: &str,
        ttl_secs: u64,
        uses: u32,
        note: &str,
        now: u64,
    ) -> Result<CodeEntry, CodeError> {
        self.create_with(owner, owner_name, kind, ttl_secs, uses, note, false, now)
    }

    /// Comme `create`, avec `grant_invite` : le nœud admis reçoit le droit d'inviter.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with(
        &self,
        owner: &str,
        owner_name: &str,
        kind: &str,
        ttl_secs: u64,
        uses: u32,
        note: &str,
        grant_invite: bool,
        now: u64,
    ) -> Result<CodeEntry, CodeError> {
        self.create_ext(owner, owner_name, kind, ttl_secs, uses, note, grant_invite, false, now)
    }

    /// Comme `create_with`, avec `require_login` : l'enrôlement exige la connexion OIDC du porteur (Contrats v34).
    #[allow(clippy::too_many_arguments)]
    pub fn create_ext(
        &self,
        owner: &str,
        owner_name: &str,
        kind: &str,
        ttl_secs: u64,
        uses: u32,
        note: &str,
        grant_invite: bool,
        require_login: bool,
        now: u64,
    ) -> Result<CodeEntry, CodeError> {
        if ttl_secs == 0 || !(1..=10).contains(&uses) {
            return Err(CodeError::Param("durée ou nombre d'usages invalide"));
        }
        let note: String = note.trim().chars().filter(|c| !c.is_control()).take(MAX_NOTE).collect();
        let entry = CodeEntry {
            id: random_id()?,
            code: random_code()?,
            owner: owner.to_string(),
            owner_name: owner_name.to_string(),
            note,
            kind: kind.to_string(),
            created_at: now,
            expires_at: now.saturating_add(ttl_secs),
            max_uses: uses,
            uses_left: uses,
            revoked: false,
            grant_invite,
            redeemed_by: Vec::new(),
            payload: None,
            require_login,
        };
        match self.dispatch(CodeOp::Insert { entry, now })? {
            CodeReply::Entry(e) => Ok(e),
            _ => Err(CodeError::Io("réponse inattendue".into())),
        }
    }

    /// Campagne d'accueil (Contrats v35) : UN code, `uses` appareils au plus (1 à 500), valable `ttl_secs` (au plus 30 jours).
    /// Un appareil déjà admis qui réessaie (réponse perdue) ne consomme pas un second usage (v18, `redeemed_by`). Jamais listée
    /// avec les invitations ordinaires.
    pub fn create_campaign(&self, owner: &str, note: &str, ttl_secs: u64, uses: u32, grant_invite: bool, now: u64) -> Result<CodeEntry, CodeError> {
        if ttl_secs == 0 || ttl_secs > MAX_CAMPAIGN_TTL || !(1..=MAX_CAMPAIGN_USES).contains(&uses) {
            return Err(CodeError::Param("durée ou nombre d'appareils invalide"));
        }
        let entry = CodeEntry {
            id: random_id()?,
            code: random_code()?,
            owner: owner.to_string(),
            owner_name: owner.to_string(),
            note: note.trim().chars().filter(|c| !c.is_control()).take(MAX_NOTE).collect(),
            kind: KIND_CAMPAIGN.to_string(),
            created_at: now,
            expires_at: now.saturating_add(ttl_secs),
            max_uses: uses,
            uses_left: uses,
            revoked: false,
            grant_invite,
            redeemed_by: Vec::new(),
            payload: None,
            require_login: false,
        };
        match self.dispatch(CodeOp::Insert { entry, now })? {
            CodeReply::Entry(e) => Ok(e),
            _ => Err(CodeError::Io("réponse inattendue".into())),
        }
    }

    /// Campagnes d'accueil actives.
    pub fn list_campaigns(&self, now: u64) -> Vec<CodeEntry> {
        let mut out: Vec<CodeEntry> = self.lock().iter().filter(|e| e.kind == KIND_CAMPAIGN && e.is_active(now)).cloned().collect();
        out.sort_by_key(|e| std::cmp::Reverse(e.created_at));
        out
    }

    /// Code d'offre de fédération : usage unique, 15 minutes, `payload` = jeton de l'offre (Contrats v32).
    pub fn create_federation(&self, owner: &str, payload: String, now: u64) -> Result<CodeEntry, CodeError> {
        let entry = CodeEntry {
            id: random_id()?,
            code: random_code()?,
            owner: owner.to_string(),
            owner_name: owner.to_string(),
            note: String::new(),
            kind: KIND_FEDERATION.to_string(),
            created_at: now,
            expires_at: now.saturating_add(FEDERATION_CODE_TTL),
            max_uses: 1,
            uses_left: 1,
            revoked: false,
            grant_invite: false,
            redeemed_by: Vec::new(),
            payload: Some(payload),
            require_login: false,
        };
        match self.dispatch(CodeOp::Insert { entry, now })? {
            CodeReply::Entry(e) => Ok(e),
            _ => Err(CodeError::Io("réponse inattendue".into())),
        }
    }

    /// Lecture seule : l'offre de fédération attachée à ce code, tant que le code est actif (non consommé, non expiré).
    pub fn peek_federation(&self, code: &str, now: u64) -> Option<CodeEntry> {
        let code = normalize_code(code)?;
        self.lock().iter().find(|e| e.code == code && e.kind == KIND_FEDERATION && e.is_active(now)).cloned()
    }

    /// Offres de fédération en attente (codes actifs).
    pub fn list_federation(&self, now: u64) -> Vec<CodeEntry> {
        let mut out: Vec<CodeEntry> = self.lock().iter().filter(|e| e.kind == KIND_FEDERATION && e.is_active(now)).cloned().collect();
        out.sort_by_key(|e| std::cmp::Reverse(e.created_at));
        out
    }

    /// Code court de la page d'accueil : réutilise celui de l'utilisateur s'il reste > 2 min, sinon en crée un.
    pub fn current_qr(&self, owner: &str, owner_name: &str, now: u64) -> Result<CodeEntry, CodeError> {
        {
            let v = self.lock();
            if let Some(e) = v.iter().find(|e| e.kind == "qr" && e.owner == owner && e.is_active(now) && e.expires_at > now + 120) {
                return Ok(e.clone());
            }
        }
        self.create(owner, owner_name, "qr", QR_TTL, 1, "QR", now)
    }

    /// Lecture seule : le code existe-t-il et est-il actif ? (sans écriture ni décrément)
    pub fn is_valid_code(&self, code: &str, now: u64) -> bool {
        let Some(code) = normalize_code(code) else { return false };
        if self.lock().iter().any(|e| e.code == code && e.is_active(now)) {
            return true;
        }
        self.reload_if_newer() && self.lock().iter().any(|e| e.code == code && e.is_active(now))
    }

    /// Lecture seule : le code peut-il encore servir, soit actif, soit réessai possible d'un
    /// appareil déjà admis (le `node_id` n'est connu qu'après vérification de la demande).
    pub fn may_redeem(&self, code: &str, now: u64) -> bool {
        let Some(code) = normalize_code(code) else { return false };
        let check = |v: &[CodeEntry]| {
            v.iter().any(|e| {
                e.code == code && (e.is_active(now) || (!e.redeemed_by.is_empty() && !e.revoked && e.expires_at.saturating_add(RETRY_GRACE) > now))
            })
        };
        if check(&self.lock()) {
            return true;
        }
        self.reload_if_newer() && check(&self.lock())
    }

    /// Le code (actif) exige-t-il une connexion OIDC à l'enrôlement ? (Contrats v34)
    pub fn requires_login(&self, code: &str) -> bool {
        let Some(code) = normalize_code(code) else { return false };
        let has = |v: &[CodeEntry]| (v.iter().any(|e| e.code == code), v.iter().any(|e| e.code == code && e.require_login));
        let (found, req) = has(&self.lock());
        if found {
            return req;
        }
        if self.reload_if_newer() {
            return has(&self.lock()).1;
        }
        false
    }

    /// Consomme un usage (atomique). Toute raison de refus -> `Invalid`.
    pub fn redeem(&self, code: &str, now: u64) -> Result<Redeemed, CodeError> {
        self.redeem_for(code, None, now)
    }

    /// Comme `redeem`, en notant l'appareil : son réessai ne consomme pas un second usage.
    pub fn redeem_for(&self, code: &str, node: Option<&str>, now: u64) -> Result<Redeemed, CodeError> {
        self.redeem_for_checked(code, node, now, false)
    }

    /// Comme `redeem_for`, mais si `check_login_required` est vrai et que le code exige une connexion OIDC (`require_login`),
    /// renvoie [`CodeError::LoginRequired`] sans consommer d'usage (`v0.16.4`, suiveur Raft en retard de réplication).
    pub fn redeem_for_checked(&self, code: &str, node: Option<&str>, now: u64, check_login_required: bool) -> Result<Redeemed, CodeError> {
        let code = normalize_code(code).ok_or(CodeError::Invalid)?;
        match self.dispatch(CodeOp::Redeem { code, now, node: node.map(String::from), check_login_required })? {
            CodeReply::Redeemed(r) => Ok(r),
            _ => Err(CodeError::Io("réponse inattendue".into())),
        }
    }

    /// Rend un usage (admission échouée après décrément).
    pub fn refund(&self, id: &str) {
        self.refund_for(id, None);
    }

    /// Rend un usage et oublie l'appareil noté par `redeem_for`.
    pub fn refund_for(&self, id: &str, node: Option<&str>) {
        let _ = self.dispatch(CodeOp::Refund { id: id.to_string(), node: node.map(String::from) });
    }

    /// Codes actifs de type `link` (tous si `owner` est `None`).
    pub fn list(&self, owner: Option<&str>, now: u64) -> Vec<CodeEntry> {
        let mut out: Vec<CodeEntry> = self
            .lock()
            .iter()
            .filter(|e| e.kind == "link" && e.is_active(now) && owner.is_none_or(|o| e.owner == o || e.owner_name == o))
            .cloned()
            .collect();
        out.sort_by_key(|e| std::cmp::Reverse(e.created_at));
        out
    }

    /// Révoque ; seul le propriétaire ou un admin (`owner = None`). Vrai si un code actif a été révoqué.
    pub fn revoke(&self, id: &str, owner: Option<&str>) -> bool {
        matches!(self.dispatch(CodeOp::Revoke { id: id.to_string(), owner: owner.map(String::from) }), Ok(CodeReply::Done(true)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const T: u64 = 1_000_000;

    fn mk(s: &CodeStore, uses: u32, ttl: u64) -> CodeEntry {
        s.create("alice@x", "alice", "link", ttl, uses, "n", T).unwrap()
    }

    #[test]
    fn format_et_entropie() {
        let s = CodeStore::in_memory();
        let a = mk(&s, 1, 900);
        let b = mk(&s, 1, 900);
        assert_ne!(a.code, b.code);
        assert_eq!(a.code.len(), CODE_LEN);
        assert!(a.code.bytes().all(|c| ALPHABET.contains(&c)));
        assert!(!a.code.contains(['I', 'L', 'O', 'U']));
        assert_eq!(normalize_code(&a.code.to_lowercase()), Some(a.code.clone()));
        assert_eq!(normalize_code("short"), None);
        assert_eq!(normalize_code(&"U".repeat(26)), None);
    }

    #[test]
    fn ttl_et_usages() {
        let s = CodeStore::in_memory();
        let c = mk(&s, 2, 900);
        assert!(s.redeem(&c.code, T + 10).is_ok());
        assert!(s.redeem(&c.code, T + 11).is_ok());
        assert_eq!(s.redeem(&c.code, T + 12), Err(CodeError::Invalid)); // épuisé
        let d = mk(&s, 5, 900);
        assert_eq!(s.redeem(&d.code, T + 900), Err(CodeError::Invalid)); // expiré pile au TTL
        assert!(s.redeem(&d.code, T + 899).is_ok());
        assert_eq!(s.redeem("inconnu", T), Err(CodeError::Invalid));
        assert!(s.create("a", "a", "link", 900, 0, "", T).is_err());
        assert!(s.create("a", "a", "link", 900, 11, "", T).is_err());
        assert!(s.create("a", "a", "link", 0, 1, "", T).is_err());
    }

    #[test]
    fn revocation_et_remboursement() {
        let s = CodeStore::in_memory();
        let c = mk(&s, 1, 900);
        assert!(!s.revoke(&c.id, Some("bob@x")), "autre utilisateur");
        assert!(s.revoke(&c.id, Some("alice@x")));
        assert_eq!(s.redeem(&c.code, T), Err(CodeError::Invalid));
        assert!(s.list(None, T).is_empty());
        let d = mk(&s, 1, 900);
        let r = s.redeem(&d.code, T).unwrap();
        assert_eq!(r.owner, "alice@x");
        s.refund(&r.id);
        assert!(s.redeem(&d.code, T).is_ok());
        assert!(s.revoke(&d.id, None), "admin");
    }

    #[test]
    fn reessai_du_meme_appareil() {
        let s = CodeStore::in_memory();
        let c = mk(&s, 1, 900);
        let r = s.redeem_for(&c.code, Some("n1"), T).unwrap();
        assert!(!r.retry);
        assert!(!s.is_valid_code(&c.code, T + 1), "épuisé");
        assert!(s.may_redeem(&c.code, T + 1), "réessai encore possible");
        assert!(s.redeem_for(&c.code, Some("n1"), T + 1).unwrap().retry, "même appareil : sans usage");
        assert_eq!(s.redeem_for(&c.code, Some("n2"), T + 1), Err(CodeError::Invalid), "autre appareil");
        assert_eq!(s.redeem(&c.code, T + 1), Err(CodeError::Invalid), "sans appareil");
        assert!(s.redeem_for(&c.code, Some("n1"), T + 900 + RETRY_GRACE - 1).unwrap().retry);
        assert_eq!(s.redeem_for(&c.code, Some("n1"), T + 900 + RETRY_GRACE), Err(CodeError::Invalid), "délai dépassé");
        // remboursement : l'appareil est oublié
        let d = mk(&s, 1, 900);
        let r = s.redeem_for(&d.code, Some("n1"), T).unwrap();
        s.refund_for(&r.id, Some("n1"));
        assert!(s.redeem_for(&d.code, Some("n2"), T).is_ok());
        assert_eq!(s.redeem_for(&d.code, Some("n1"), T), Err(CodeError::Invalid));
        // code révoqué : plus de réessai
        let e = mk(&s, 1, 900);
        s.redeem_for(&e.code, Some("n1"), T).unwrap();
        s.revoke(&e.id, None);
        assert!(!s.may_redeem(&e.code, T));
        assert_eq!(s.redeem_for(&e.code, Some("n1"), T), Err(CodeError::Invalid));
    }

    #[test]
    fn concurrence_pas_de_sur_consommation() {
        let s = Arc::new(CodeStore::in_memory());
        let c = mk(&s, 3, 900);
        let ok = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let hs: Vec<_> = (0..64)
            .map(|_| {
                let (s, ok, code) = (s.clone(), ok.clone(), c.code.clone());
                std::thread::spawn(move || {
                    if s.redeem(&code, T).is_ok() {
                        ok.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(ok.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[test]
    fn qr_reutilise_puis_renouvele() {
        let s = CodeStore::in_memory();
        let a = s.current_qr("alice@x", "alice", T).unwrap();
        assert_eq!(s.current_qr("alice@x", "alice", T + 60).unwrap().code, a.code);
        assert_ne!(s.current_qr("bob@x", "bob", T).unwrap().code, a.code);
        // bientôt expiré (< 2 min) ou consommé -> nouveau code
        assert_ne!(s.current_qr("alice@x", "alice", T + 500).unwrap().code, a.code);
        let b = s.current_qr("alice@x", "alice", T + 1000).unwrap();
        s.redeem(&b.code, T + 1000).unwrap();
        assert_ne!(s.current_qr("alice@x", "alice", T + 1001).unwrap().code, b.code);
        // les codes QR ne sont pas listés
        assert!(s.list(None, T + 1001).is_empty());
    }

    #[test]
    fn persistance_et_plafond() {
        let p = std::env::temp_dir().join(format!("mesh-web-codes-{}.json", mesh_core::NodeId::random().unwrap().short()));
        let s = CodeStore::open(&p);
        let c = mk(&s, 1, 900);
        let s2 = CodeStore::open(&p);
        assert_eq!(s2.list(None, T).len(), 1);
        assert!(s2.redeem(&c.code, T).is_ok());
        assert_eq!(CodeStore::open(&p).redeem(&c.code, T), Err(CodeError::Invalid));
        let _ = std::fs::remove_file(&p);
        let s = CodeStore::in_memory();
        for _ in 0..MAX_ACTIVE_PER_OWNER {
            mk(&s, 1, 900);
        }
        assert!(matches!(s.create("alice@x", "alice", "link", 900, 1, "", T), Err(CodeError::Limit(_))));
    }

    #[test]
    fn campagne_un_usage_par_appareil_et_bornes() {
        let s = CodeStore::in_memory();
        assert!(s.create_campaign("console", "x", 3600, 0, false, T).is_err());
        assert!(s.create_campaign("console", "x", 3600, MAX_CAMPAIGN_USES + 1, false, T).is_err());
        assert!(s.create_campaign("console", "x", MAX_CAMPAIGN_TTL + 1, 5, false, T).is_err());
        let c = s.create_campaign("console", "atelier", 3600, 3, false, T).unwrap();
        assert_eq!((c.kind.as_str(), c.max_uses), (KIND_CAMPAIGN, 3));
        assert!(s.list(None, T).is_empty(), "pas dans les invitations ordinaires");
        assert_eq!(s.list_campaigns(T).len(), 1);
        // le même appareil qui réessaie (réponse perdue) ne consomme pas un second usage
        s.redeem_for(&c.code, Some("n1"), T).unwrap();
        assert!(s.redeem_for(&c.code, Some("n1"), T).unwrap().retry);
        s.redeem_for(&c.code, Some("n2"), T).unwrap();
        s.redeem_for(&c.code, Some("n3"), T).unwrap();
        assert_eq!(s.redeem_for(&c.code, Some("n4"), T), Err(CodeError::Invalid), "borné à 3 appareils");
        assert_eq!(s.list_campaigns(T).len(), 0, "épuisée");
    }
}
