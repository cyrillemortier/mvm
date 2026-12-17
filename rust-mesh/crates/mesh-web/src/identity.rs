//! Identité transmise par oauth2-proxy (Contrats v5).
//!
//! Seuls `X-Forwarded-Email`, `X-Forwarded-User` et `X-Forwarded-Groups` sont lus (oauth2-proxy
//! lancé avec `--pass-user-headers` les écrase systématiquement). `X-Auth-Request-*` est ignoré.
//! SÉCURITÉ : ces en-têtes ne valent que si le port du portail n'est joignable que par oauth2-proxy.

use axum::http::HeaderMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub email: Option<String>,
    pub user: Option<String>,
    pub groups: Vec<String>,
}

impl Identity {
    /// Identifiant stable du propriétaire : e-mail, sinon utilisateur.
    pub fn owner_id(&self) -> &str {
        self.email.as_deref().or(self.user.as_deref()).unwrap_or_default()
    }
    /// Nom lisible inscrit dans le certificat : utilisateur, sinon e-mail.
    pub fn owner_name(&self) -> &str {
        self.user.as_deref().or(self.email.as_deref()).unwrap_or_default()
    }
    pub fn is_admin(&self, admin_group: &str) -> bool {
        self.groups.iter().any(|g| g.trim_start_matches('/') == admin_group)
    }
}

fn header(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().chars().filter(|c| !c.is_control()).take(256).collect::<String>())
        .filter(|s| !s.is_empty())
}

/// Comparaison en temps constant pour éviter les fuites temporelles sur le secret partagé.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// `None` sans en-tête d'identité exploitable (ou si `MESH_PORTAL_SECRET` est configuré et `X-Portal-Secret` ne correspond pas).
pub fn from_headers(h: &HeaderMap) -> Option<Identity> {
    if let Ok(expected) = std::env::var("MESH_PORTAL_SECRET") {
        let expected = expected.trim();
        if !expected.is_empty() {
            let got = h.get("x-portal-secret").and_then(|v| v.to_str().ok()).unwrap_or("");
            if !ct_eq(got.as_bytes(), expected.as_bytes()) {
                return None;
            }
        }
    }
    let email = header(h, "x-forwarded-email");
    let user = header(h, "x-forwarded-user");
    if email.is_none() && user.is_none() {
        return None;
    }
    let groups = header(h, "x-forwarded-groups")
        .map(|g| g.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    Some(Identity { email, user, groups })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
        }
        h
    }

    #[test]
    fn en_tetes_forwarded_seulement() {
        assert!(from_headers(&hm(&[])).is_none());
        // X-Auth-Request-* est ignoré
        assert!(from_headers(&hm(&[("x-auth-request-email", "a@x"), ("x-auth-request-user", "a")])).is_none());
        let i = from_headers(&hm(&[("x-forwarded-email", "a@x"), ("x-forwarded-user", "alice"), ("x-forwarded-groups", "/admins, famille")])).unwrap();
        assert_eq!(i.owner_id(), "a@x");
        assert_eq!(i.owner_name(), "alice");
        assert!(i.is_admin("admins"));
        let i = from_headers(&hm(&[("x-forwarded-user", "bob"), ("x-forwarded-groups", "famille")])).unwrap();
        assert_eq!(i.owner_id(), "bob");
        assert!(!i.is_admin("admins"));
    }
}
