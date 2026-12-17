//! Persistance asynchrone bornée des événements d'audit Egress (`egress-audit.jsonl`).
//!
//! - Ne persiste que les événements pertinents (blocages `Deny` et alertes d'exfiltration `Alert`)
//!   sans jamais bloquer le chemin de données TUN/UDP (`try_send` sur un canal borné).
//! - Effectue une rotation automatique (`egress-audit.jsonl` → `egress-audit.jsonl.1`) dès que la
//!   taille du fichier dépasse `max_bytes` (10 Mio par défaut), garantissant un espace disque borné.
//! - Permissions strictes `0600` sous Unix.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use mesh_core::EgressAuditEvent;
use tokio::sync::mpsc;

/// Nom du fichier d'audit Egress dans le répertoire d'état du nœud.
pub const EGRESS_AUDIT_LOG_FILE: &str = "egress-audit.jsonl";
/// Taille maximale par défaut du fichier d'audit avant rotation (10 Mio).
pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Capacité du canal asynchrone entre le dataplane/proxy DNS et le writer disque.
pub const DEFAULT_AUDIT_CHANNEL_CAPACITY: usize = 2048;

/// Écrit un événement dans `path` avec rotation automatique si la taille excède `max_bytes`.
pub fn append_audit_event_rotating(path: &Path, event: &EgressAuditEvent, max_bytes: u64) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let line = serde_json::to_string(event)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let line_len = (line.len() + 1) as u64;

    if max_bytes > 0
        && let Ok(meta) = fs::metadata(path)
        && meta.len().saturating_add(line_len) > max_bytes
    {
        let rotated = rotated_path(path);
        let _ = fs::remove_file(&rotated);
        let _ = fs::rename(path, &rotated);
    }

    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    writeln!(f, "{line}")?;
    Ok(())
}

fn rotated_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

/// Poignée d'une tâche asynchrone de persistance `egress-audit.jsonl`.
pub struct AuditWriterHandle {
    pub tx: mpsc::Sender<EgressAuditEvent>,
    done: tokio::task::JoinHandle<()>,
}

impl AuditWriterHandle {
    /// Ferme le canal et attend la vidange complète des événements en attente.
    pub async fn shutdown(self) {
        drop(self.tx);
        let _ = self.done.await;
    }
}

/// Lance une tâche asynchrone qui persiste les événements reçus dans `dir/egress-audit.jsonl`
/// avec rotation automatique dès que `max_bytes` est dépassé.
pub fn spawn_egress_audit_writer(dir: PathBuf, max_bytes: u64) -> AuditWriterHandle {
    let (tx, mut rx) = mpsc::channel::<EgressAuditEvent>(DEFAULT_AUDIT_CHANNEL_CAPACITY);
    let path = dir.join(EGRESS_AUDIT_LOG_FILE);
    let done = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            let p = path.clone();
            let res = tokio::task::spawn_blocking(move || append_audit_event_rotating(&p, &ev, max_bytes)).await;
            if let Ok(Err(e)) = res {
                tracing::warn!(error = %e, "persistance egress-audit.jsonl échouée");
            }
        }
    });
    AuditWriterHandle { tx, done }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::EgressAction;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("rustmesh-egress-audit-{tag}-{ns}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn sample_event(i: u64, action: EgressAction) -> EgressAuditEvent {
        EgressAuditEvent {
            timestamp: 1_700_000_000 + i,
            endpoint_id: format!("ep-{i}"),
            endpoint_name: None,
            action,
            reason: "blacklist-sni".into(),
            domain_or_sni: Some("wetransfer.com".into()),
            dst_ip: Some("198.51.100.20".parse().unwrap()),
            dst_port: 443,
            protocol: "tls-sni".into(),
            bytes: 1200,
        }
    }

    #[tokio::test]
    async fn persistance_asynchrone_et_rotation_bornee() {
        let dir = temp_dir("rot");
        let handle = spawn_egress_audit_writer(dir.clone(), 450);

        for i in 0..5 {
            let action = if i == 4 { EgressAction::Alert } else { EgressAction::Deny };
            handle.tx.send(sample_event(i, action)).await.unwrap();
        }
        handle.shutdown().await;

        let active = dir.join(EGRESS_AUDIT_LOG_FILE);
        let rotated = rotated_path(&active);
        assert!(active.exists(), "egress-audit.jsonl doit exister");
        assert!(rotated.exists(), "rotation .1 attendue au dépassement de max_bytes");

        let active_content = fs::read_to_string(&active).unwrap();
        let rotated_content = fs::read_to_string(&rotated).unwrap();
        let active_lines: Vec<EgressAuditEvent> = active_content
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let rotated_lines: Vec<EgressAuditEvent> = rotated_content
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(!active_lines.is_empty());
        assert!(!rotated_lines.is_empty());
        assert_eq!(active_lines.last().unwrap().action, EgressAction::Alert);

        let _ = fs::remove_dir_all(&dir);
    }
}
