//! Cycle de vie runtime de la Ceinture Egress dans `mesh-daemon` (`v0.15.0` — partie 2).
//!
//! Gère de façon atomique et testable sans privilèges root :
//! - le moteur partagé [`mesh_egress::EgressFilterEngine`] (dataplane + proxy DNS),
//! - le démarrage automatique, le rechargement à chaud et l'arrêt propre de [`mesh_egress::EgressDnsProxy`],
//! - l'application et le rollback OS du [`mesh_egress::KillSwitchPlan`] (avec persistance MDM si verrouillé),
//! - la persistance asynchrone bornée des blocages et alertes dans `egress-audit.jsonl`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use mesh_core::{EgressMode, EgressPolicy};
use mesh_egress::{
    AuditWriterHandle, DEFAULT_AUDIT_MAX_BYTES, EgressDnsProxy, EgressFilterEngine,
    KillSwitchApplier, KillSwitchConfig, KillSwitchPlan, TargetOs, spawn_egress_audit_writer,
};
use tokio::sync::{Mutex, watch};
use tracing::{info, warn};

/// Paramètres de réconciliation du runtime Egress à un instant donné.
#[derive(Clone, Debug)]
pub struct EgressReconcileContext {
    pub policy: EgressPolicy,
    pub is_egress_gateway: bool,
    pub mesh_ip: Ipv4Addr,
    pub tunnel_interface: String,
    pub wg_port: u16,
    pub mdm_kill_switch_locked: bool,
    pub strict_lan_lock: bool,
    pub os: TargetOs,
}

struct RunningDnsProxy {
    bind_addr: SocketAddr,
    local_addr: SocketAddr,
    stop: watch::Sender<bool>,
    done: tokio::task::JoinHandle<()>,
}

/// État runtime Egress attaché à un [`crate::Daemon`].
pub struct EgressRuntime {
    engine: Arc<EgressFilterEngine>,
    dns_proxy: Mutex<Option<RunningDnsProxy>>,
    dns_proxy_running: Arc<AtomicBool>,
    kill_switch: Arc<KillSwitchApplier>,
    strict_lan_firewall: Arc<KillSwitchApplier>,
    audit_writer: Mutex<Option<AuditWriterHandle>>,
}

impl EgressRuntime {
    /// Initialise le runtime Egress depuis la politique persistée dans `dir`.
    pub fn new(dir: &Path, kill_switch: Arc<KillSwitchApplier>) -> Self {
        let strict_lan_firewall = if kill_switch.is_dry_run() {
            Arc::new(KillSwitchApplier::dry_run())
        } else {
            Arc::new(KillSwitchApplier::system())
        };
        Self::with_strict_lan_applier(dir, kill_switch, strict_lan_firewall)
    }

    /// Initialise le runtime Egress avec un applier dédié pour le pare-feu strict LAN (`StrictLanFirewallPlan`).
    pub fn with_strict_lan_applier(
        dir: &Path,
        kill_switch: Arc<KillSwitchApplier>,
        strict_lan_firewall: Arc<KillSwitchApplier>,
    ) -> Self {
        let pol = mesh_node::policy::load_egress_policy(dir).unwrap_or_default();
        Self {
            engine: Arc::new(EgressFilterEngine::new(pol.filter)),
            dns_proxy: Mutex::new(None),
            dns_proxy_running: Arc::new(AtomicBool::new(false)),
            kill_switch,
            strict_lan_firewall,
            audit_writer: Mutex::new(None),
        }
    }

    /// Retourne le moteur de filtrage partagé (dataplane + proxy DNS + statut IPC).
    pub fn engine(&self) -> Arc<EgressFilterEngine> {
        self.engine.clone()
    }

    /// Vrai si le proxy DNS Egress est actuellement en écoute.
    pub fn dns_proxy_running(&self) -> bool {
        self.dns_proxy_running.load(Ordering::Relaxed)
    }

    /// Vrai si un plan Kill-Switch OS est actuellement appliqué.
    pub fn kill_switch_applied(&self) -> bool {
        self.kill_switch.is_applied()
    }

    /// Vrai si le pare-feu strict LAN (`StrictLanFirewallPlan`) est actuellement appliqué.
    pub fn strict_lan_applied(&self) -> bool {
        self.strict_lan_firewall.is_applied()
    }

    /// Retourne l'adresse d'écoute effective du proxy DNS s'il tourne (utile en tests avec port `:0`).
    pub async fn dns_proxy_local_addr(&self) -> Option<SocketAddr> {
        self.dns_proxy.lock().await.as_ref().map(|p| p.local_addr)
    }

    /// Démarre le writer asynchrone `egress-audit.jsonl` (taille bornée + rotation) et le branche au moteur.
    pub async fn start_audit_writer(&self, dir: PathBuf) {
        let mut g = self.audit_writer.lock().await;
        if g.is_some() {
            return;
        }
        let handle = spawn_egress_audit_writer(dir, DEFAULT_AUDIT_MAX_BYTES);
        self.engine.set_audit_sink(Some(handle.tx.clone()));
        *g = Some(handle);
    }

    /// Réconcilie l'état runtime (moteur, `EgressDnsProxy`, `KillSwitchPlan`) avec `ctx`.
    pub async fn reconcile(&self, ctx: &EgressReconcileContext) {
        // 1. Rechargement à chaud de la politique dans le moteur partagé (dataplane + proxy DNS).
        self.engine.update_policy(ctx.policy.filter.clone());

        // 2. Cycle de vie de EgressDnsProxy (uniquement sur les nœuds portant `egress-gateway`).
        let want_dns = ctx.is_egress_gateway && ctx.policy.filter.enabled;
        let target_addr = ctx
            .policy
            .filter
            .dns_listen_addr
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(ctx.mesh_ip), 53));
        self.reconcile_dns_proxy(want_dns, target_addr).await;

        // 3. Cycle de vie du Kill-Switch OS.
        let want_ks = ctx.policy.mode == EgressMode::ForcedExit
            || ctx.policy.kill_switch_locked
            || ctx.mdm_kill_switch_locked;
        if want_ks {
            let ks_cfg = KillSwitchConfig {
                tunnel_interface: ctx.tunnel_interface.clone(),
                wg_port: ctx.wg_port,
                gateway_dns: if ctx.is_egress_gateway {
                    Some(IpAddr::V4(ctx.mesh_ip))
                } else {
                    None
                },
                allow_lan: ctx.policy.allow_lan,
                block_direct_dns: ctx.policy.filter.block_direct_dns,
                block_dot: ctx.policy.filter.block_dot,
                locked: ctx.policy.kill_switch_locked || ctx.mdm_kill_switch_locked,
                ..Default::default()
            };
            let plan = KillSwitchPlan::build(ctx.os, &ks_cfg);
            if let Err(e) = self.kill_switch.apply(&plan) {
                warn!(error = %e, backend = %plan.backend, "application du Kill-Switch Egress échouée");
            } else {
                info!(backend = %plan.backend, iface = %ctx.tunnel_interface, "Kill-Switch Egress actif");
            }
        } else if self.kill_switch.is_applied() && !ctx.mdm_kill_switch_locked {
            if let Err(e) = self.kill_switch.remove() {
                warn!(error = %e, "suppression du Kill-Switch Egress échouée");
            } else {
                info!("Kill-Switch Egress retiré (mode Direct non verrouillé)");
            }
        }

        // 4. Cycle de vie du Strict Mesh Firewall (verrouillage LAN physique hors tunnel).
        if ctx.strict_lan_lock {
            let plan = KillSwitchPlan::build_strict_lan_lock(ctx.os, &ctx.tunnel_interface, ctx.wg_port, true);
            if let Err(e) = self.strict_lan_firewall.apply(&plan) {
                warn!(error = %e, backend = %plan.backend, "application du Strict Mesh Firewall échouée");
            } else {
                info!(backend = %plan.backend, iface = %ctx.tunnel_interface, "Strict Mesh Firewall actif");
            }
        } else if self.strict_lan_firewall.is_applied() && !ctx.mdm_kill_switch_locked {
            if let Err(e) = self.strict_lan_firewall.remove() {
                warn!(error = %e, "suppression du Strict Mesh Firewall échouée");
            } else {
                info!("Strict Mesh Firewall retiré");
            }
        }
    }

    async fn reconcile_dns_proxy(&self, want_dns: bool, target_addr: SocketAddr) {
        let mut guard = self.dns_proxy.lock().await;
        if !want_dns {
            if let Some(prev) = guard.take() {
                let _ = prev.stop.send(true);
                let _ = prev.done.await;
                self.dns_proxy_running.store(false, Ordering::Relaxed);
                info!("proxy DNS Egress arrêté");
            }
            return;
        }

        if let Some(cur) = guard.as_ref()
            && cur.bind_addr == target_addr
            && !cur.done.is_finished()
        {
            return;
        }

        // Arrêter une instance précédente (ex. changement d'adresse d'écoute)
        if let Some(prev) = guard.take() {
            let _ = prev.stop.send(true);
            let _ = prev.done.await;
            self.dns_proxy_running.store(false, Ordering::Relaxed);
        }

        match EgressDnsProxy::bind(target_addr, self.engine.clone()).await {
            Ok(proxy) => {
                let local_addr = proxy.local_addr().unwrap_or(target_addr);
                let (stop_tx, stop_rx) = watch::channel(false);
                let flag = self.dns_proxy_running.clone();
                flag.store(true, Ordering::Relaxed);
                let done = tokio::spawn(async move {
                    if let Err(e) = proxy.run(stop_rx).await {
                        warn!(error = %e, "boucle proxy DNS Egress interrompue");
                    }
                    flag.store(false, Ordering::Relaxed);
                });
                info!(addr = %local_addr, "proxy DNS Egress démarré");
                *guard = Some(RunningDnsProxy {
                    bind_addr: target_addr,
                    local_addr,
                    stop: stop_tx,
                    done,
                });
            }
            Err(e) => {
                warn!(addr = %target_addr, error = %e, "démarrage du proxy DNS Egress impossible");
                self.dns_proxy_running.store(false, Ordering::Relaxed);
            }
        }
    }

    /// Arrête proprement le proxy DNS, vide la file d'audit et effectue le rollback du Kill-Switch
    /// (sauf si `mdm_kill_switch_locked` impose sa persistance).
    pub async fn shutdown(&self, mdm_kill_switch_locked: bool) {
        if let Some(prev) = self.dns_proxy.lock().await.take() {
            let _ = prev.stop.send(true);
            let _ = prev.done.await;
            self.dns_proxy_running.store(false, Ordering::Relaxed);
        }

        self.engine.set_audit_sink(None);
        if let Some(writer) = self.audit_writer.lock().await.take() {
            writer.shutdown().await;
        }

        if self.kill_switch.is_applied() {
            if mdm_kill_switch_locked {
                info!("Kill-Switch conservé à l'arrêt du démon (verrouillage MDM actif)");
            } else if let Err(e) = self.kill_switch.remove() {
                warn!(error = %e, "rollback du Kill-Switch à l'arrêt échoué");
            } else {
                info!("Kill-Switch Egress nettoyé proprement à l'arrêt");
            }
        }
        if self.strict_lan_firewall.is_applied() {
            if mdm_kill_switch_locked {
                info!("Strict Mesh Firewall conservé à l'arrêt du démon (verrouillage MDM actif)");
            } else if let Err(e) = self.strict_lan_firewall.remove() {
                warn!(error = %e, "rollback du Strict Mesh Firewall à l'arrêt échoué");
            } else {
                info!("Strict Mesh Firewall nettoyé proprement à l'arrêt");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::{EgressAction, EgressFilterPolicy};
    use mesh_egress::DryRunCommandRunner;
    use tokio::net::UdpSocket;

    fn temp_dir(tag: &str) -> PathBuf {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("rustmesh-daemon-egress-{tag}-{ns}"));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_dns_query(id: u16, domain: &str) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&0x0100u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&[0; 6]);
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[tokio::test]
    async fn lifecycle_dns_proxy_hot_reload_audit_et_killswitch() {
        let dir = temp_dir("lifecycle");
        let runner = Arc::new(DryRunCommandRunner::new());
        let applier = Arc::new(KillSwitchApplier::with_runner(runner.clone(), true));
        let rt = EgressRuntime::new(&dir, applier);
        rt.start_audit_writer(dir.clone()).await;

        // Faux résolveur Unbound amont
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = upstream.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                reply[3] = 0x80;
                let _ = upstream.send_to(&reply, from).await;
            }
        });

        let mut filter = EgressFilterPolicy::health_preset();
        filter.upstream_dns = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        filter.upstream_port = up_addr.port();
        filter.dns_listen_addr = Some("127.0.0.1:0".parse().unwrap());

        let mut ctx = EgressReconcileContext {
            policy: EgressPolicy {
                mode: EgressMode::ForcedExit,
                kill_switch_locked: true,
                filter,
                ..Default::default()
            },
            is_egress_gateway: true,
            mesh_ip: Ipv4Addr::new(10, 73, 0, 1),
            tunnel_interface: "mesh0".into(),
            wg_port: 51820,
            mdm_kill_switch_locked: false,
            strict_lan_lock: false,
            os: TargetOs::Linux,
        };

        // 1. Démarrage auto du proxy DNS + application du Kill-Switch
        rt.reconcile(&ctx).await;
        assert!(rt.dns_proxy_running(), "proxy DNS doit démarrer automatiquement");
        assert!(rt.kill_switch_applied(), "Kill-Switch doit être appliqué en ForcedExit");
        let proxy_addr = rt.dns_proxy_local_addr().await.expect("adresse proxy");

        // Requête vers wetransfer.com bloquée (NXDOMAIN = 3)
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];
        client.send_to(&make_dns_query(0x1234, "wetransfer.com"), proxy_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, 3, "wetransfer.com doit être bloqué");

        // 2. Reload à chaud : on ajoute wetransfer.com en whitelist
        ctx.policy.filter.whitelist_domains.push("wetransfer.com".into());
        rt.reconcile(&ctx).await;
        client.send_to(&make_dns_query(0x1235, "wetransfer.com"), proxy_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, 0, "wetransfer.com doit être autorisé après reload à chaud");

        // 3. Arrêt propre sans verrouillage MDM : proxy arrêté + audit vidé + Kill-Switch retiré
        rt.shutdown(false).await;
        assert!(!rt.dns_proxy_running());
        assert!(!rt.kill_switch_applied());
        let events = mesh_node::policy::read_egress_events(&dir, 50);
        assert!(
            events.iter().any(|e| e.action == EgressAction::Deny && e.domain_or_sni.as_deref() == Some("wetransfer.com")),
            "le blocage DNS doit être persisté dans egress-audit.jsonl"
        );
        assert_eq!(runner.recorded().len(), 2, "apply + rollback attendus");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn killswitch_persiste_au_shutdown_si_verrouille_mdm() {
        let dir = temp_dir("mdm");
        let runner = Arc::new(DryRunCommandRunner::new());
        let applier = Arc::new(KillSwitchApplier::with_runner(runner.clone(), true));
        let rt = EgressRuntime::new(&dir, applier);

        let ctx = EgressReconcileContext {
            policy: EgressPolicy {
                mode: EgressMode::ForcedExit,
                kill_switch_locked: true,
                ..Default::default()
            },
            is_egress_gateway: false,
            mesh_ip: Ipv4Addr::new(10, 73, 0, 10),
            tunnel_interface: "mesh0".into(),
            wg_port: 51820,
            mdm_kill_switch_locked: true,
            strict_lan_lock: false,
            os: TargetOs::Linux,
        };
        rt.reconcile(&ctx).await;
        assert!(rt.kill_switch_applied());

        rt.shutdown(true).await;
        assert!(rt.kill_switch_applied(), "Kill-Switch doit persister si verrouillé MDM");
        assert_eq!(runner.recorded().len(), 1, "aucun rollback quand MDM verrouille le Kill-Switch");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn strict_lan_firewall_plan_applique_et_nettoye() {
        let dir = temp_dir("strict-lan");
        let runner = Arc::new(DryRunCommandRunner::new());
        let strict_runner = Arc::new(DryRunCommandRunner::new());
        let applier = Arc::new(KillSwitchApplier::with_runner(runner, true));
        let strict_applier = Arc::new(KillSwitchApplier::with_runner(strict_runner.clone(), true));
        let rt = EgressRuntime::with_strict_lan_applier(&dir, applier, strict_applier);

        let mut ctx = EgressReconcileContext {
            policy: EgressPolicy::default(),
            is_egress_gateway: false,
            mesh_ip: Ipv4Addr::new(10, 73, 0, 12),
            tunnel_interface: "mesh0".into(),
            wg_port: 51820,
            mdm_kill_switch_locked: false,
            strict_lan_lock: true,
            os: TargetOs::Linux,
        };
        rt.reconcile(&ctx).await;
        assert!(rt.strict_lan_applied());
        assert!(!rt.kill_switch_applied());

        ctx.strict_lan_lock = false;
        rt.reconcile(&ctx).await;
        assert!(!rt.strict_lan_applied());
        assert_eq!(strict_runner.recorded().len(), 2, "apply + remove attendus");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
