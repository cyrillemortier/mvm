//! Connexion OIDC d'un administrateur du mesh pour les étapes sensibles de la console (Contrats v34, F6).
//!
//! Actif seulement si Keycloak est configuré (`authority/oidc.toml`, `mesh oidc set`) ET `MESH_FEDERATION_REQUIRE_LOGIN=true`.
//! Réutilise le flux OIDC déjà présent (`mesh-oidc` : device flow RFC 8628 et vérification d'ID token) : la console n'a pas
//! d'URI de redirection, l'administrateur ouvre l'adresse affichée, saisit le code, puis la console reçoit l'ID token.
//!
//! - `POST /api/console/login/start` démarre une connexion (tâche d'arrière-plan) et renvoie ce que l'humain doit faire ;
//! - `GET /api/console/login/{id}` en donne l'état (`pending`, `ok` avec l'identité, `failed` avec la raison) ;
//! - une connexion réussie est un **jeton à usage unique** (10 minutes) que l'étape sensible consomme (`login_id`).
//!
//! Jamais sur le chemin des données ni du renouvellement des certificats : une panne de Keycloak fait échouer ces seules étapes,
//! avec un message clair. Aucun secret : le client OIDC est public (device flow).

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use mesh_oidc::{DevicePrompt, OidcConfig};
use serde_json::{Value, json};

use crate::portal::{PortalState, now};

/// Durée de validité d'une connexion réussie (non consommée).
pub const LOGIN_TTL: u64 = 600;
/// Connexions en cours ou réussies conservées au plus.
const MAX_LOGINS: usize = 16;
/// Attente maximale du code d'appareil auprès de Keycloak.
const PROMPT_WAIT: Duration = Duration::from_secs(20);

/// Administrateur authentifié : `sub` stable et nom lisible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approver {
    pub sub: String,
    pub name: String,
}

impl Approver {
    /// Texte inscrit dans `signed_by_a` / `signed_by_b` : `nom (sub)`, sans caractère de contrôle, borné.
    pub fn label(&self) -> String {
        let clean = |s: &str, n: usize| s.chars().filter(|c| !c.is_control()).take(n).collect::<String>();
        format!("{} ({})", clean(&self.name, 64), clean(&self.sub, 100))
    }
}

/// Nettoie une identité reçue d'un autre mesh avant de l'afficher ou de la comparer.
pub fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 200 && !s.chars().any(|c| c.is_control())
}

enum State {
    Pending,
    Ok(Approver, u64),
    Failed(String),
}

struct Login {
    state: State,
    created: u64,
    cancel: Arc<AtomicBool>,
}

#[derive(Default)]
pub struct Logins {
    inner: Mutex<HashMap<String, Login>>,
}

impl Logins {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Login>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Le groupe administrateur figure-t-il dans les groupes de l'ID token (barre initiale ignorée) ?
pub fn in_admin_group(groups: &[String], admin_group: &str) -> bool {
    groups.iter().any(|g| g.trim_start_matches('/') == admin_group.trim_start_matches('/'))
}

impl PortalState {
    /// Configuration OIDC du mesh, seulement si la connexion est exigée (Keycloak configuré ET `MESH_FEDERATION_REQUIRE_LOGIN`).
    pub fn login_config(&self) -> Option<OidcConfig> {
        if !self.cfg.federation_require_login {
            return None;
        }
        mesh_node::load_oidc(&self.cfg.state_dir).ok().flatten()
    }

    pub fn login_required(&self) -> bool {
        self.login_config().is_some()
    }

    fn admin_group(&self) -> String {
        if self.cfg.oidc_admin_group.is_empty() { self.cfg.admin_group.clone() } else { self.cfg.oidc_admin_group.clone() }
    }

    /// Démarre une connexion ; renvoie `{login_id, verification_uri, verification_uri_complete, user_code, expires_in}`.
    /// Bloquant (appel de découverte à Keycloak) : à lancer dans `spawn_blocking`.
    pub fn login_start(&self) -> Result<Value, String> {
        let cfg = self.login_config().ok_or("connexion Keycloak non exigée sur ce mesh")?;
        let t = now();
        let id = {
            let mut m = self.logins.lock();
            m.retain(|_, l| {
                let keep = match &l.state {
                    State::Ok(_, exp) => *exp > t,
                    _ => t.saturating_sub(l.created) < 900,
                };
                if !keep {
                    l.cancel.store(true, Ordering::Relaxed);
                }
                keep
            });
            if m.len() >= MAX_LOGINS {
                return Err("trop de connexions en cours : réessayez dans quelques minutes".into());
            }
            let b = mesh_core::random_bytes::<12>().map_err(|e| e.to_string())?;
            let id: String = b.iter().map(|x| format!("{x:02x}")).collect();
            let cancel = Arc::new(AtomicBool::new(false));
            m.insert(id.clone(), Login { state: State::Pending, created: t, cancel });
            id
        };
        let cancel = self.logins.lock().get(&id).map(|l| l.cancel.clone()).unwrap_or_default();
        let (tx, rx) = mpsc::channel::<Result<DevicePrompt, String>>();
        let admin_group = self.admin_group();
        let me = self.logins_handle();
        let id2 = id.clone();
        std::thread::spawn(move || {
            let txp = tx.clone();
            let res = mesh_oidc::device_login(&cfg.issuer, &cfg.client_id, &mut |p| {
                let _ = txp.send(Ok(p.clone()));
                if let Some(l) = me.lock().get_mut(&id2) {
                    l.state = State::Pending;
                }
            }, &|| cancel.load(Ordering::Relaxed));
            let outcome = res.map_err(|e| format!("{e:#}")).and_then(|tok| verify_admin(&tok, &cfg, &admin_group));
            let mut m = me.lock();
            match outcome {
                Ok(a) => {
                    if let Some(l) = m.get_mut(&id2) {
                        l.state = State::Ok(a, now() + LOGIN_TTL);
                    }
                }
                Err(e) => {
                    // Si le code n'a jamais été remis, c'est l'appelant qui reçoit l'erreur.
                    let _ = tx.send(Err(e.clone()));
                    if let Some(l) = m.get_mut(&id2) {
                        l.state = State::Failed(e);
                    }
                }
            }
        });
        match rx.recv_timeout(PROMPT_WAIT) {
            Ok(Ok(p)) => Ok(json!({ "login_id": id, "verification_uri": p.verification_uri, "verification_uri_complete": p.verification_uri_complete,
                                    "user_code": p.user_code, "expires_in": p.expires_in })),
            Ok(Err(e)) => {
                self.logins.lock().remove(&id);
                Err(format!("Keycloak injoignable ou connexion impossible : {e} (les autres fonctions du mesh ne sont pas touchées)"))
            }
            Err(_) => {
                if let Some(l) = self.logins.lock().remove(&id) {
                    l.cancel.store(true, Ordering::Relaxed);
                }
                Err("Keycloak ne répond pas : connexion impossible pour le moment (les autres fonctions du mesh ne sont pas touchées)".into())
            }
        }
    }

    fn logins_handle(&self) -> Arc<Logins> {
        self.logins.clone()
    }

    /// État d'une connexion démarrée par la console.
    pub fn login_status(&self, id: &str) -> Value {
        let t = now();
        match self.logins.lock().get(id) {
            None => json!({ "state": "unknown" }),
            Some(Login { state: State::Pending, .. }) => json!({ "state": "pending" }),
            Some(Login { state: State::Ok(a, exp), .. }) if *exp > t => json!({ "state": "ok", "identity": a.label(), "name": a.name, "sub": a.sub }),
            Some(Login { state: State::Ok(..), .. }) => json!({ "state": "failed", "error": "connexion expirée : reconnectez-vous" }),
            Some(Login { state: State::Failed(e), .. }) => json!({ "state": "failed", "error": e }),
        }
    }

    /// Étape sensible : l'identité de l'administrateur à inscrire, ou une erreur claire.
    /// `Ok(None)` si la connexion n'est pas exigée (comportement inchangé). Consomme la connexion (usage unique).
    pub fn take_approval(&self, login_id: Option<&str>) -> Result<Option<Approver>, String> {
        if !self.login_required() {
            return Ok(None);
        }
        const MSG: &str = "connexion Keycloak d'un administrateur du mesh requise : cliquez sur « Se connecter »";
        let id = login_id.filter(|s| !s.is_empty()).ok_or(MSG)?;
        let t = now();
        let mut m = self.logins.lock();
        match m.get(id).map(|l| &l.state) {
            Some(State::Ok(a, exp)) if *exp > t => {
                let a = a.clone();
                m.remove(id);
                Ok(Some(a))
            }
            Some(State::Failed(e)) => Err(e.clone()),
            Some(State::Pending) => Err("connexion Keycloak en attente : terminez-la dans l'onglet ouvert".into()),
            _ => Err(MSG.into()),
        }
    }
}

/// Vérifie l'ID token (clés de l'émetteur, durée, audience) puis l'appartenance au groupe administrateur.
fn verify_admin(token: &str, cfg: &OidcConfig, admin_group: &str) -> Result<Approver, String> {
    // La politique `allowed_groups` de l'enrôlement ne s'applique pas ici : seul le groupe administrateur compte.
    let vcfg = OidcConfig { allowed_groups: vec![], allowed_emails: vec![], ..cfg.clone() };
    let cache = mesh_oidc::JwksCache::global();
    let mut tries = 0;
    let id = loop {
        match mesh_oidc::verify_id_token(token, &vcfg, cache, now()) {
            Ok(i) => break i,
            Err(mesh_oidc::VerifyError::Transient(_)) if tries == 0 => {
                tries += 1;
                let _ = cache.refresh_blocking(&cfg.issuer);
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    if !in_admin_group(&id.groups, admin_group) {
        return Err(format!("« {} » n'appartient pas au groupe administrateur « {} » du mesh", id.owner, admin_group));
    }
    Ok(Approver { sub: id.sub, name: id.owner })
}
