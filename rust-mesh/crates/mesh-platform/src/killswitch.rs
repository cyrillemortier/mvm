//! Exécution OS et garde RAII du Kill-Switch Egress (`nftables` Linux, `pf` macOS, `netsh`/WFP Windows).

use std::sync::Arc;

use mesh_egress::{CommandRunner, KillSwitchApplier, KillSwitchConfig, KillSwitchPlan, TargetOs};

/// Applique un [`KillSwitchPlan`] sur l'OS courant (via [`mesh_egress::SystemCommandRunner`]).
pub fn apply_kill_switch(plan: &KillSwitchPlan) -> anyhow::Result<()> {
    mesh_egress::apply_kill_switch(plan, &mesh_egress::SystemCommandRunner)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Retire proprement un [`KillSwitchPlan`] sur l'OS courant (idempotent).
pub fn remove_kill_switch(plan: &KillSwitchPlan) -> anyhow::Result<()> {
    mesh_egress::remove_kill_switch(plan, &mesh_egress::SystemCommandRunner)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Garde RAII d'un Kill-Switch actif sur la plateforme.
///
/// Au `Drop`, les règles sont automatiquement retirées **sauf** si `persist_on_drop` est `true`
/// (cas d'un verrouillage MDM `kill_switch_locked` imposant la persistance même après arrêt du démon).
pub struct KillSwitchGuard {
    applier: Arc<KillSwitchApplier>,
    persist_on_drop: bool,
}

impl KillSwitchGuard {
    /// Construit le plan pour l'OS courant, l'applique via `applier` et retourne le garde.
    pub fn activate(
        applier: Arc<KillSwitchApplier>,
        cfg: &KillSwitchConfig,
        persist_on_drop: bool,
    ) -> anyhow::Result<Self> {
        let plan = KillSwitchPlan::build(TargetOs::current(), cfg);
        applier.apply(&plan).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Self {
            applier,
            persist_on_drop,
        })
    }

    /// Crée un garde testable avec un [`CommandRunner`] injectable (ex. [`mesh_egress::DryRunCommandRunner`]).
    pub fn activate_with_runner(
        os: TargetOs,
        cfg: &KillSwitchConfig,
        runner: Arc<dyn CommandRunner>,
        dry_run: bool,
        persist_on_drop: bool,
    ) -> anyhow::Result<Self> {
        let applier = Arc::new(KillSwitchApplier::with_runner(runner, dry_run));
        let plan = KillSwitchPlan::build(os, cfg);
        applier.apply(&plan).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Self {
            applier,
            persist_on_drop,
        })
    }

    /// Applique un [`KillSwitchPlan`] arbitraire (ex. [`StrictLanFirewallPlan`]) sous garde RAII.
    pub fn activate_plan(
        applier: Arc<KillSwitchApplier>,
        plan: &KillSwitchPlan,
        persist_on_drop: bool,
    ) -> anyhow::Result<Self> {
        applier.apply(plan).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Self {
            applier,
            persist_on_drop,
        })
    }

    /// Active le verrouillage LAN physique (`Strict Mesh Firewall`) sur l'OS courant,
    /// indépendamment de `ForcedExit`.
    pub fn activate_strict_lan_lock(
        applier: Arc<KillSwitchApplier>,
        tun_iface: &str,
        underlay_wg_port: u16,
        allow_dhcp_ndp: bool,
        persist_on_drop: bool,
    ) -> anyhow::Result<Self> {
        let plan = KillSwitchPlan::build_strict_lan_lock(
            TargetOs::current(),
            tun_iface,
            underlay_wg_port,
            allow_dhcp_ndp,
        );
        Self::activate_plan(applier, &plan, persist_on_drop)
    }

    /// Active le verrouillage LAN physique avec un [`CommandRunner`] injectable (tests / `dry_run`).
    pub fn activate_strict_lan_lock_with_runner(
        os: TargetOs,
        tun_iface: &str,
        underlay_wg_port: u16,
        allow_dhcp_ndp: bool,
        runner: Arc<dyn CommandRunner>,
        dry_run: bool,
        persist_on_drop: bool,
    ) -> anyhow::Result<Self> {
        let applier = Arc::new(KillSwitchApplier::with_runner(runner, dry_run));
        let plan = KillSwitchPlan::build_strict_lan_lock(
            os,
            tun_iface,
            underlay_wg_port,
            allow_dhcp_ndp,
        );
        Self::activate_plan(applier, &plan, persist_on_drop)
    }

    pub fn is_applied(&self) -> bool {
        self.applier.is_applied()
    }

    pub fn set_persist_on_drop(&mut self, persist: bool) {
        self.persist_on_drop = persist;
    }

    pub fn applier(&self) -> &Arc<KillSwitchApplier> {
        &self.applier
    }
}

impl Drop for KillSwitchGuard {
    fn drop(&mut self) {
        if self.persist_on_drop {
            tracing::info!("Kill-Switch conservé à l'arrêt (verrouillage MDM actif)");
            return;
        }
        if let Err(e) = self.applier.remove() {
            tracing::warn!(error = %e, "nettoyage du Kill-Switch à l'arrêt échoué");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_egress::DryRunCommandRunner;

    #[test]
    fn garde_rollback_au_drop_sauf_si_mdm_persistant() {
        let cfg = KillSwitchConfig::default();

        // 1. Sans verrouillage MDM : Drop nettoie la table nftables
        let runner = Arc::new(DryRunCommandRunner::new());
        {
            let g = KillSwitchGuard::activate_with_runner(TargetOs::Linux, &cfg, runner.clone(), true, false).unwrap();
            assert!(g.is_applied());
            assert_eq!(runner.recorded().len(), 1);
        }
        assert_eq!(runner.recorded().len(), 2);
        assert_eq!(runner.recorded()[1].args, vec!["delete", "table", "inet", "rustmesh_killswitch"]);

        // 2. Avec verrouillage MDM : Drop conserve le Kill-Switch en place
        let runner_mdm = Arc::new(DryRunCommandRunner::new());
        {
            let g = KillSwitchGuard::activate_with_runner(TargetOs::Linux, &cfg, runner_mdm.clone(), true, true).unwrap();
            assert!(g.is_applied());
            assert_eq!(runner_mdm.recorded().len(), 1);
        }
        assert_eq!(runner_mdm.recorded().len(), 1, "aucun rollback quand persist_on_drop=true");
    }

    #[test]
    fn garde_strict_lan_lock_rollback_au_drop() {
        let runner = Arc::new(DryRunCommandRunner::new());
        {
            let g = KillSwitchGuard::activate_strict_lan_lock_with_runner(
                TargetOs::Linux,
                "mesh0",
                51820,
                true,
                runner.clone(),
                true,
                false,
            )
            .unwrap();
            assert!(g.is_applied());
            assert_eq!(runner.recorded().len(), 1);
            assert!(runner.recorded()[0]
                .stdin
                .as_deref()
                .unwrap()
                .contains("table inet rust_mesh_strict_lan"));
        }
        assert_eq!(runner.recorded().len(), 2);
        assert_eq!(
            runner.recorded()[1].args,
            vec!["delete", "table", "inet", "rust_mesh_strict_lan"]
        );
    }
}
