//! Limiteur de débit à fenêtre glissante (par clé : IP ou code).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

pub struct RateLimiter {
    max: usize,
    window: u64,
    hits: Mutex<HashMap<String, VecDeque<u64>>>,
}

impl RateLimiter {
    pub fn new(max: usize, window_secs: u64) -> Self {
        Self { max, window: window_secs, hits: Mutex::new(HashMap::new()) }
    }

    /// Enregistre une tentative ; `false` si la clé dépasse `max` tentatives dans la fenêtre.
    pub fn check(&self, key: &str, now: u64) -> bool {
        const MAX_KEYS: usize = 10_000;
        let mut m = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= MAX_KEYS {
            m.retain(|_, q| q.back().is_some_and(|t| now.saturating_sub(*t) < self.window));
            // Plafond dur anti-DoS mémoire : si la table reste saturée par des clés actives, on refuse les nouvelles clés.
            if m.len() >= MAX_KEYS && !m.contains_key(key) {
                return false;
            }
        }
        let q = m.entry(key.to_string()).or_default();
        while q.front().is_some_and(|t| now.saturating_sub(*t) >= self.window) {
            q.pop_front();
        }
        if q.len() >= self.max {
            return false;
        }
        q.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fenetre_glissante() {
        let r = RateLimiter::new(3, 60);
        assert!(r.check("a", 0) && r.check("a", 1) && r.check("a", 2));
        assert!(!r.check("a", 3));
        assert!(r.check("b", 3), "clés indépendantes");
        assert!(r.check("a", 61), "la fenêtre a glissé");
    }
}
