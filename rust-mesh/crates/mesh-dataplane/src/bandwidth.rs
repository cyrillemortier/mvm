//! Limiteur de débit dynamique par seau à jetons (token bucket) pour le plan de données WireGuard.
//!
//! - `0` Kbit/s = illimité (chemin rapide : une seule lecture `AtomicU64::load(Relaxed)`, zéro coût).
//! - `512` Kbit/s = `64_000` octets/s (mode dégradé de continuité de service : maintient SSH/admin).
//! - Reconfigurable à chaud sans redémarrer les tunnels WireGuard (`set_limit_kbps`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub struct BandwidthLimiter {
    /// Débit en octets/seconde (`0` = illimité).
    bytes_per_sec: AtomicU64,
    bucket: Mutex<(Instant, u64)>,
}

impl Default for BandwidthLimiter {
    fn default() -> Self {
        Self::new(0)
    }
}

impl BandwidthLimiter {
    pub fn new(kbps: u32) -> Self {
        let bps = u64::from(kbps) * 125;
        Self {
            bytes_per_sec: AtomicU64::new(bps),
            bucket: Mutex::new((Instant::now(), bps)),
        }
    }

    /// Met à jour la limite de débit à chaud (`0` = illimité, `512` = 512 Kbit/s).
    pub fn set_limit_kbps(&self, kbps: u32) {
        let bps = u64::from(kbps) * 125;
        self.bytes_per_sec.store(bps, Ordering::Relaxed);
        let mut g = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        *g = (Instant::now(), bps);
    }

    pub fn limit_kbps(&self) -> u32 {
        (self.bytes_per_sec.load(Ordering::Relaxed) / 125) as u32
    }

    /// Retourne `true` si un paquet de `bytes` octets peut être émis maintenant.
    pub fn allow(&self, bytes: usize) -> bool {
        let rate = self.bytes_per_sec.load(Ordering::Relaxed);
        if rate == 0 {
            return true;
        }
        let need = bytes as u64;
        let mut g = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let elapsed_ms = now.saturating_duration_since(g.0).as_millis() as u64;
        if elapsed_ms > 0 {
            let add = rate.saturating_mul(elapsed_ms) / 1000;
            g.1 = g.1.saturating_add(add).min(rate);
            g.0 = now;
        }
        if g.1 >= need {
            g.1 -= need;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn illimite_puis_bridage_512_kbps_et_bascule_a_chaud() {
        let lim = BandwidthLimiter::new(0);
        assert_eq!(lim.limit_kbps(), 0);
        for _ in 0..1000 {
            assert!(lim.allow(1500));
        }

        // Passage à chaud à 512 Kbit/s (64 000 octets/s, rafale 64 000 octets)
        lim.set_limit_kbps(512);
        assert_eq!(lim.limit_kbps(), 512);
        let mut passed = 0usize;
        for _ in 0..100 {
            if lim.allow(1000) {
                passed += 1;
            }
        }
        assert!((60..=68).contains(&passed), "attendu ~64 paquets de 1000 o, obtenu {passed}");

        // Réactivation à chaud (illimité) : immédiate sans redémarrage
        lim.set_limit_kbps(0);
        assert_eq!(lim.limit_kbps(), 0);
        assert!(lim.allow(1500));
    }
}
