//! Détection d'exfiltration par suivi du volume d'upload sur fenêtre glissante d'1 heure.

use std::collections::HashMap;

/// Nombre de tranches d'1 minute dans la fenêtre glissante (1 heure).
const WINDOW_MINUTES: usize = 60;
/// Délai minimal entre deux alertes consécutives pour un même `Endpoint` (5 minutes).
const ALERT_COOLDOWN_SECS: u64 = 300;
/// 1 Mio en octets.
pub const MIB: u64 = 1024 * 1024;

/// Alerte émise lorsqu'un `Endpoint` dépasse le seuil d'upload configuré.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExfiltrationAlert {
    pub endpoint_id: String,
    pub bytes_in_last_hour: u64,
    pub threshold_mb_per_hour: u64,
    pub timestamp: u64,
}

#[derive(Clone, Debug)]
struct EndpointWindow {
    /// Tranches circulaires `(minute_epoch, octets)`.
    buckets: [(u64, u64); WINDOW_MINUTES],
    last_alert_at: Option<u64>,
}

impl Default for EndpointWindow {
    fn default() -> Self {
        Self {
            buckets: [(0, 0); WINDOW_MINUTES],
            last_alert_at: None,
        }
    }
}

impl EndpointWindow {
    fn add(&mut self, bytes: u64, now_secs: u64) -> u64 {
        let minute = now_secs / 60;
        let idx = (minute as usize) % WINDOW_MINUTES;
        if self.buckets[idx].0 == minute {
            self.buckets[idx].1 = self.buckets[idx].1.saturating_add(bytes);
        } else {
            self.buckets[idx] = (minute, bytes);
        }
        self.total_in_window(minute)
    }

    fn total_in_window(&self, current_minute: u64) -> u64 {
        let cutoff = current_minute.saturating_sub((WINDOW_MINUTES - 1) as u64);
        self.buckets
            .iter()
            .filter(|(m, _)| *m >= cutoff && *m <= current_minute)
            .map(|(_, b)| *b)
            .fold(0u64, u64::saturating_add)
    }
}

/// Compteur glissant d'upload par `Endpoint`.
#[derive(Clone, Debug, Default)]
pub struct ExfiltrationTracker {
    endpoints: HashMap<String, EndpointWindow>,
}

impl ExfiltrationTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enregistre `bytes` envoyés par `endpoint_id` à l'instant `now_secs`.
    /// Retourne `Some(ExfiltrationAlert)` si le cumul sur la dernière heure dépasse
    /// `threshold_mb_per_hour` (et si le cooldown est écoulé).
    pub fn record(
        &mut self,
        endpoint_id: &str,
        bytes: u64,
        now_secs: u64,
        threshold_mb_per_hour: u64,
    ) -> Option<ExfiltrationAlert> {
        let win = self.endpoints.entry(endpoint_id.to_string()).or_default();
        let total = win.add(bytes, now_secs);
        if threshold_mb_per_hour == 0 {
            return None;
        }
        let threshold_bytes = threshold_mb_per_hour.saturating_mul(MIB);
        if total >= threshold_bytes {
            let can_alert = win
                .last_alert_at
                .is_none_or(|prev| now_secs.saturating_sub(prev) >= ALERT_COOLDOWN_SECS);
            if can_alert {
                win.last_alert_at = Some(now_secs);
                return Some(ExfiltrationAlert {
                    endpoint_id: endpoint_id.to_string(),
                    bytes_in_last_hour: total,
                    threshold_mb_per_hour,
                    timestamp: now_secs,
                });
            }
        }
        None
    }

    /// Retourne le volume cumulé (octets) envoyé par `endpoint_id` sur la dernière heure.
    pub fn bytes_last_hour(&self, endpoint_id: &str, now_secs: u64) -> u64 {
        self.endpoints
            .get(endpoint_id)
            .map(|w| w.total_in_window(now_secs / 60))
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_pic_upload_fenetre_glissante_et_cooldown() {
        let mut tracker = ExfiltrationTracker::new();
        let t0 = 1_700_000_000;

        // 40 Mo envoyés : sous le seuil de 100 Mo/h
        assert!(tracker.record("ep-alice", 40 * MIB, t0, 100).is_none());
        // +50 Mo 10 min plus tard : 90 Mo/h, toujours sous le seuil
        assert!(tracker.record("ep-alice", 50 * MIB, t0 + 600, 100).is_none());
        // +15 Mo 1 min plus tard : 105 Mo/h → alerte !
        let alert = tracker
            .record("ep-alice", 15 * MIB, t0 + 660, 100)
            .expect("alerte attendue");
        assert_eq!(alert.endpoint_id, "ep-alice");
        assert_eq!(alert.bytes_in_last_hour, 105 * MIB);

        // Pas de spam pendant le cooldown (300 s)
        assert!(tracker.record("ep-alice", 5 * MIB, t0 + 700, 100).is_none());

        // Après expiration de la fenêtre d'1 heure (3660 s après t0+660), le compteur retombe
        assert_eq!(tracker.bytes_last_hour("ep-alice", t0 + 5000), 0);
    }
}
