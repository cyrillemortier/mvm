//! Plusieurs meshes dans un même démon (Contrats v31, fédération F1) : un `Daemon` (un moteur, une TUN, un socket UDP) par mesh,
//! chacun avec son répertoire `meshes/<uuid>/`. Le `Fleet` les range, aiguille les requêtes IPC (`--mesh`), traite `join` (ajout,
//! refus des chevauchements) et `leave`, et garantit une seule sortie Internet sur l'appareil.

use std::collections::BTreeMap;

use super::*;
use mesh_node::meshes::{self, MeshEntry};

/// Le démon reste mono-mesh (état à la racine) pour les déploiements serveur : autorité, Raft, Kubernetes, portail, relais,
/// console ou fondation par variables d'environnement. Ils ont un seul mesh et un état piloté par l'orchestrateur.
pub(crate) fn single_mesh_mode(env: &EnvConfig) -> bool {
    env.k8s.is_some()
        || env.raft.is_some()
        || env.init_mesh_name.is_some()
        || env.portal.is_some()
        || env.relay_addr.is_some()
        || env.console_addr.is_some()
        || env.k8s_leader_lease.is_some()
        || mesh_web::PortalConfig::from_env(PathBuf::new()).is_some()
}

/// Attente maximale d'une connexion au mesh rejoint avant de quitter l'ancien.
const MIGRATE_WAIT_SECS: u64 = 120;
/// Période de lecture des ordres de migration dans les contextes.
const MIGRATE_TICK_SECS: u64 = 30;

#[derive(Default)]
struct FleetInner {
    meshes: BTreeMap<String, Arc<Daemon>>,
    /// Adhésions en cours (démons à répertoire temporaire `meshes/.join-…`).
    joining: Vec<Arc<Daemon>>,
    /// Dernière adhésion échouée, affichée une fois par `Status` (la CLI la lit pendant l'attente de l'authentification).
    join_error: Option<String>,
}

pub(crate) struct Fleet {
    state: PathBuf,
    env: EnvConfig,
    me: std::sync::Weak<Fleet>,
    inner: std::sync::Mutex<FleetInner>,
    /// Sérialise adhésion, adoption et départ.
    cmd: Mutex<()>,
    /// Démon sans mesh : état « needs-join » quand l'appareil n'a encore rien rejoint.
    idle: Arc<Daemon>,
    /// Une campagne de migration est en cours d'exécution sur cet appareil (Contrats v35).
    migrating: std::sync::atomic::AtomicBool,
    /// Attente (secondes) d'un pair connecté dans le mesh rejoint avant de quitter l'ancien ; 0 : pas d'attente (tests).
    migrate_wait: std::sync::atomic::AtomicU64,
}

impl Fleet {
    pub(crate) fn new(state: PathBuf, env: EnvConfig) -> Arc<Self> {
        let idle = Daemon::spawn_new(
            meshes::meshes_dir(&state).join(".idle"),
            env.clone(),
            None,
            None,
        );
        Arc::new_cyclic(|me| Fleet {
            state,
            env,
            me: me.clone(),
            inner: Default::default(),
            cmd: Mutex::new(()),
            idle,
            migrating: Default::default(),
            migrate_wait: std::sync::atomic::AtomicU64::new(MIGRATE_WAIT_SECS),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FleetInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn exit_guard(&self) -> ExitGuard {
        let w = self.me.clone();
        Arc::new(move |dir, running_only| w.upgrade().and_then(|f| f.other_exit(dir, running_only)))
    }

    /// Nom d'un autre mesh de l'appareil (que `dir`) qui a une sortie Internet choisie (et, avec `running_only`, démarré).
    fn other_exit(&self, dir: &Path, running_only: bool) -> Option<String> {
        let g = self.lock();
        g.meshes
            .values()
            .filter(|d| {
                d.dir != dir && (!running_only || d.up.load(std::sync::atomic::Ordering::Relaxed))
            })
            .find(|d| meshes::exit_active(&d.dir))
            .map(|d| {
                MeshEntry::read(&d.dir)
                    .map(|e| e.params.name)
                    .unwrap_or_else(|_| d.dir.display().to_string())
            })
    }

    fn new_daemon(&self, dir: PathBuf) -> Arc<Daemon> {
        Daemon::spawn_new(dir, self.env.clone(), None, Some(self.exit_guard()))
    }

    fn staging_daemon(&self, dir: PathBuf) -> Arc<Daemon> {
        let w = self.me.clone();
        let hook: OnJoined = Arc::new(move |sd| {
            let w = w.clone();
            Box::pin(async move {
                w.upgrade()
                    .ok_or_else(|| anyhow::anyhow!("démon en arrêt"))?
                    .adopt(sd)
                    .await
            })
        });
        Daemon::spawn_new(dir, self.env.clone(), Some(hook), Some(self.exit_guard()))
    }

    /// Démons des meshes déjà présents dans `meshes/` (après migration).
    pub(crate) fn load_existing(&self) -> Vec<Arc<Daemon>> {
        let mut out = Vec::new();
        for e in meshes::list_meshes(&self.state) {
            let d = self.new_daemon(e.dir.clone());
            self.lock().meshes.insert(e.uuid, d.clone());
            out.push(d);
        }
        out
    }

    fn daemons(&self) -> Vec<Arc<Daemon>> {
        self.lock().meshes.values().cloned().collect()
    }

    fn entries(&self) -> Vec<(MeshEntry, Arc<Daemon>)> {
        let mut v: Vec<_> = self
            .daemons()
            .into_iter()
            .filter_map(|d| MeshEntry::read(&d.dir).ok().map(|e| (e, d)))
            .collect();
        v.sort_by(|a, b| a.0.uuid.cmp(&b.0.uuid));
        v
    }

    /// Le mesh visé : `sel` (nom, uuid, préfixe) ou, sans sélection, le seul mesh (erreur claire s'il y en a plusieurs).
    pub(crate) fn pick(&self, sel: Option<&str>) -> Result<Arc<Daemon>> {
        let es = self.entries();
        let list: Vec<MeshEntry> = es.iter().map(|(e, _)| e.clone()).collect();
        let e = match sel {
            Some(s) => meshes::resolve(&list, s)?,
            None => meshes::default_mesh(&list)?,
        };
        Ok(es
            .iter()
            .find(|(x, _)| x.uuid == e.uuid)
            .map(|(_, d)| d.clone())
            .expect("mesh trouvé"))
    }

    pub(crate) async fn infos(&self) -> Vec<mesh_ipc::MeshInfo> {
        let mut v = Vec::new();
        for (entry, d) in self.entries() {
            if let Some(mut i) = d.mesh_info().await {
                if i.migration.is_none() {
                    i.migration = mesh_node::migration_summary(&entry.dir);
                }
                v.push(i);
            }
        }
        v
    }

    pub(crate) async fn handle(self: Arc<Self>, req: Request) -> Response {
        self.dispatch(req)
            .await
            .unwrap_or_else(|e| Response::err(format!("{e:#}")))
    }

    async fn dispatch(self: &Arc<Self>, req: Request) -> Result<Response> {
        match req {
            Request::Meshes => Ok(Response {
                ok: true,
                meshes: Some(self.infos().await),
                ..Default::default()
            }),
            Request::Status => self.status_all().await,
            Request::Join {
                invite,
                name,
                replace,
            } => self.join(invite, name, replace).await,
            Request::Leave => {
                if self.entries().is_empty() {
                    // Aucun mesh : `leave` annule l'adhésion en cours.
                    let js = self.lock().joining.clone();
                    for j in js {
                        if let Some(t) = j.inner.lock().await.joining.clone() {
                            t.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    return Ok(Response::ok());
                }
                let d = self.pick(None)?;
                self.leave(d).await
            }
            Request::OnMesh { mesh, req } => {
                let d = self.pick(Some(&mesh))?;
                match *req {
                    Request::Leave => self.leave(d).await,
                    Request::Join { .. } | Request::OnMesh { .. } | Request::Meshes => {
                        bail!("cette commande ne vise pas un mesh précis")
                    }
                    Request::Status => {
                        let st = d.status().await;
                        Ok(Response {
                            ok: true,
                            status: Some(st),
                            meshes: d.mesh_info().await.map(|m| vec![m]),
                            ..Default::default()
                        })
                    }
                    other => Ok(d.handle(other).await),
                }
            }
            // Sans sélection, ces commandes s'appliquent à tous les meshes.
            Request::Up | Request::Down | Request::Renew => {
                let ds = self.daemons();
                if ds.is_empty() {
                    bail!("aucun mesh : rejoignez-en un avec `mesh join <lien>`");
                }
                let mut first_err = None;
                for d in ds {
                    let r = d.handle(req.clone()).await;
                    if !r.ok && first_err.is_none() {
                        first_err = r.error;
                    }
                }
                match first_err {
                    Some(e) => bail!("{e}"),
                    None => Ok(Response::ok()),
                }
            }
            other => {
                let d = self.pick(None)?;
                Ok(d.handle(other).await)
            }
        }
    }

    async fn status_all(&self) -> Result<Response> {
        let infos = self.infos().await;
        let joining = self.lock().joining.clone();
        let mut status = None;
        for j in joining {
            let st = j.status().await;
            if st.state == "joining" {
                status = Some(st);
                break;
            }
        }
        if status.is_none() {
            let err = self.lock().join_error.take();
            status = match (err, infos.first()) {
                (Some(e), _) => Some(mesh_ipc::DaemonStatus {
                    state: "needs-join".into(),
                    error: Some(e),
                    ..Default::default()
                }),
                (None, Some(i)) => i.status.clone(),
                (None, None) => Some(self.idle.status().await),
            };
        }
        Ok(Response {
            ok: true,
            status,
            meshes: Some(infos),
            ..Default::default()
        })
    }

    /// Ajoute un mesh (ou, avec `replace`, remplace le mesh unique de l'appareil).
    async fn join(
        self: &Arc<Self>,
        invite: String,
        name: Option<String>,
        replace: bool,
    ) -> Result<Response> {
        if let Some(mdm) = mesh_node::mdm::load_mdm_policy()? {
            mdm.validate_join_invite(&invite)?;
        }
        let (sd, task) = {
            let _g = self.cmd.lock().await;
            if replace {
                match self.entries().len() {
                    0 => {}
                    1 => {
                        let d = self.pick(None)?;
                        self.leave_locked(d).await?;
                    }
                    _ => bail!(
                        "--replace est ambigu : plusieurs meshes sont rejoints ; `mesh leave <nom|uuid>` pour celui à remplacer"
                    ),
                }
            }
            let staging = meshes::new_staging(&self.state)?;
            let sd = self.staging_daemon(staging.clone());
            {
                let mut g = self.lock();
                g.joining.push(sd.clone());
                g.join_error = None;
            }
            let task = match sd.begin_join(invite, name).await {
                Ok(t) => t,
                Err(e) => {
                    self.lock().joining.retain(|j| !Arc::ptr_eq(j, &sd));
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(e);
                }
            };
            // Nettoyage à la fin de l'adhésion : retire le démon temporaire ; en cas d'échec, son répertoire et l'erreur.
            let (me, sd2, t2) = (self.clone(), sd.clone(), task.clone());
            tokio::spawn(async move {
                let mut rx = t2.done.subscribe();
                let res = loop {
                    let r = rx.borrow().clone();
                    if let Some(r) = r {
                        break r;
                    }
                    if rx.changed().await.is_err() {
                        break Err("adhésion interrompue".into());
                    }
                };
                let mut g = me.lock();
                g.joining.retain(|j| !Arc::ptr_eq(j, &sd2));
                if let Err(e) = res {
                    g.join_error = Some(e);
                    drop(g);
                    let _ = std::fs::remove_dir_all(&sd2.dir);
                }
            });
            (sd, task)
        };
        match sd.wait_join(&task).await {
            Ok(mut r) => {
                if r.prompt.is_none() {
                    r = self.status_all().await?;
                }
                Ok(r)
            }
            Err(e) => {
                // L'erreur est rendue ici : inutile de la répéter au prochain `Status`.
                self.lock().join_error = None;
                Err(e)
            }
        }
    }

    /// Adhésion réussie dans un répertoire temporaire : refuse un chevauchement ou une violation MDM, déplace dans `meshes/<uuid>/`, démarre.
    async fn adopt(self: &Arc<Self>, sd: Arc<Daemon>) -> Result<()> {
        if let Some(mdm) = mesh_node::mdm::load_mdm_policy()?
            && let Ok(loaded) = mesh_node::load(&sd.dir)
        {
            mdm.validate_mesh_params(&loaded.mesh)?;
        }
        let d = {
            let _g = self.cmd.lock().await;
            let entry = meshes::adopt(&self.state, &sd.dir)
                .context("mesh non ajouté (le certificat obtenu auprès de l'autorité reste inutilisé : révoquez ce nœud côté autorité si besoin)")?;
            info!(mesh = %entry.params.name, uuid = %entry.uuid, dir = %entry.dir.display(), "mesh ajouté");
            let d = self.new_daemon(entry.dir.clone());
            self.lock().meshes.insert(entry.uuid, d.clone());
            write_want_up(&d.dir, true);
            d
        };
        let _g = d.cmd.lock().await;
        d.start().await
    }

    async fn leave(&self, d: Arc<Daemon>) -> Result<Response> {
        let _g = self.cmd.lock().await;
        self.leave_locked(d).await?;
        Ok(Response::ok())
    }

    async fn leave_locked(&self, d: Arc<Daemon>) -> Result<()> {
        let uuid = MeshEntry::read(&d.dir).ok().map(|e| e.uuid);
        {
            let _dg = d.cmd.lock().await;
            d.leave().await?;
        }
        if let Some(u) = &uuid {
            self.lock().meshes.remove(u);
            meshes::forget_legacy(&self.state, u);
        }
        // Un répertoire d'autorité (clé du mesh) n'est jamais effacé ; sinon l'identité de ce mesh disparaît avec le mesh.
        if !d.dir.join("authority").exists() {
            let _ = std::fs::remove_dir_all(&d.dir);
        }
        Ok(())
    }

    /// Un passage de la campagne de migration (Contrats v35) : pour chaque mesh de l'appareil dont le contexte signé porte un
    /// ordre non traité, le revérifie puis l'exécute (ou le refuse et le rapporte). Un seul passage à la fois.
    pub(crate) async fn migrate_tick(self: &Arc<Self>) {
        use std::sync::atomic::Ordering::SeqCst;
        if self.migrating.swap(true, SeqCst) {
            return;
        }
        for (_, d) in self.entries() {
            let me = self.clone();
            let join_me = me.clone();
            let order_dir = d.dir.clone();
            me.migrate_one(
                d,
                move |link, name, uuid| async move {
                    join_me.join_for_migration(link, name, uuid).await
                },
                order_dir,
            )
            .await;
        }
        self.migrating.store(false, SeqCst);
    }

    /// Rejoint le mesh cible par le lien de l'ordre et rend son démon.
    async fn join_for_migration(
        self: &Arc<Self>,
        link: String,
        name: Option<String>,
        uuid: String,
    ) -> Result<Arc<Daemon>> {
        let r = self.join(link, name, false).await?;
        if r.prompt.is_some() {
            bail!(
                "le lien d'accueil exige une connexion interactive (non prise en charge pour une migration)"
            );
        }
        self.entries()
            .into_iter()
            .find(|(e, _)| e.uuid == uuid)
            .map(|(_, d)| d)
            .context("mesh rejoint introuvable")
    }

    async fn migrate_one<F, Fut>(self: &Arc<Self>, d: Arc<Daemon>, join: F, dir: PathBuf)
    where
        F: FnOnce(String, Option<String>, String) -> Fut,
        Fut: std::future::Future<Output = Result<Arc<Daemon>>>,
    {
        use mesh_node::migration as mig;
        let now = mesh_core::now_secs();
        let order = match mig::check(&dir, now) {
            mig::Decision::Idle => return,
            mig::Decision::Refuse(o, why) => {
                warn!(serial = o.serial, why = %why, "migration refusée");
                self.note(&dir, &o, "failed", &why).await;
                return;
            }
            mig::Decision::Run(o) => *o,
        };
        info!(to = %order.to_mesh.name, serial = order.serial, "migration : ordre vérifié, adhésion au mesh cible");
        self.note(
            &dir,
            &order,
            "pending",
            &format!("adhésion à « {} » en cours", order.to_mesh.name),
        )
        .await;
        let name = mesh_node::load(&dir).ok().map(|n| n.config.name.clone());
        let target = match join(
            order.join_link.clone(),
            name,
            order.to_mesh.mesh_id.uuid().to_string(),
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                warn!(error = %format!("{e:#}"), "migration : adhésion échouée");
                self.note(&dir, &order, "failed", &format!("adhésion refusée : {e:#}"))
                    .await;
                return;
            }
        };
        // « joint et connecté » : au moins un pair connecté dans le mesh cible (sinon on garde l'ancien mesh).
        let wait = self.migrate_wait.load(std::sync::atomic::Ordering::SeqCst);
        if wait > 0 && !wait_connected(&target, wait).await {
            self.note(
                &dir,
                &order,
                "failed",
                "mesh cible joint mais aucun pair connecté : ce mesh est conservé",
            )
            .await;
            return;
        }
        self.note(
            &dir,
            &order,
            "joined",
            &format!("mesh « {} » joint", order.to_mesh.name),
        )
        .await;
        if !order.leave_after_join {
            return;
        }
        // Le rapport « left » est signé AVANT de quitter (l'identité de ce mesh disparaît avec lui), envoyé après.
        let left =
            mig::build_report(&dir, order.serial, "left", "mesh quitté après migration").ok();
        match self.leave(d).await {
            Ok(_) => {
                info!(serial = order.serial, "migration : ancien mesh quitté");
                if let Some(r) = left.filter(|_| !order.report_url.is_empty()) {
                    let url = order.report_url.clone();
                    let _ = tokio::task::spawn_blocking(move || mig::send_report(&url, &r)).await;
                }
            }
            Err(e) => {
                warn!(error = %format!("{e:#}"), "migration : départ de l'ancien mesh impossible");
                self.note(
                    &dir,
                    &order,
                    "failed",
                    &format!("mesh cible joint, mais départ impossible : {e:#}"),
                )
                .await;
            }
        }
    }

    /// Enregistre l'état local et le rapporte à l'autorité d'origine (au mieux).
    async fn note(
        &self,
        dir: &Path,
        order: &mesh_core::federation::MigrationOrder,
        state: &str,
        detail: &str,
    ) {
        use mesh_node::migration as mig;
        let (dir, o, st, de) = (
            dir.to_path_buf(),
            order.clone(),
            state.to_string(),
            detail.to_string(),
        );
        let _ = tokio::task::spawn_blocking(move || {
            let _ = mig::set_local_state(&dir, &o, &st, &de);
            if o.report_url.is_empty() {
                return;
            }
            match mig::build_report(&dir, o.serial, &st, &de)
                .and_then(|r| mig::send_report(&o.report_url, &r))
            {
                Ok(()) => {}
                Err(e) => warn!(error = %format!("{e:#}"), "migration : rapport non envoyé"),
            }
        })
        .await;
    }

    pub(crate) async fn stop_all(&self) {
        for d in self.daemons() {
            d.stop().await;
        }
    }
}

/// Attend qu'un pair soit connecté dans ce mesh (`secs` secondes au plus).
async fn wait_connected(d: &Arc<Daemon>, secs: u64) -> bool {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        let connected = d
            .mesh_info()
            .await
            .and_then(|i| i.status)
            .and_then(|s| s.mesh)
            .is_some_and(|m| m.peers.iter().any(|p| p.state == "connected"));
        if connected {
            return true;
        }
        if std::time::Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// Exécute le démon multi-mesh jusqu'à ce que `shutdown` passe à `true`.
pub(crate) async fn run_multi(
    opts: DaemonOptions,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    #[cfg(unix)]
    mesh_dataplane::set_socket_protect(Arc::new(mesh_platform::protect_socket));
    let state = opts.state_dir;
    let env = opts.env;
    std::fs::create_dir_all(&state).with_context(|| format!("création de {}", state.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700));
    }
    if let Some(u) = meshes::migrate_legacy(&state)
        .context("migration de l'état mono-mesh vers meshes/<uuid>/")?
    {
        info!(uuid = %u, "état mono-mesh migré vers {}", meshes::mesh_dir(&state, &u).display());
    }
    // Répertoires d'adhésion laissés par un arrêt brutal.
    if let Ok(rd) = std::fs::read_dir(meshes::meshes_dir(&state)) {
        for e in rd.flatten().filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(meshes::STAGING_PREFIX)
        }) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
    let fleet = Fleet::new(state, env.clone());
    let existing = fleet.load_existing();

    let (ipc_stop_tx, ipc_stop_rx) = watch::channel(false);
    let f2 = fleet.clone();
    let endpoint = opts.endpoint.clone();
    let mut ipc = tokio::spawn(async move {
        mesh_ipc::serve(
            &endpoint,
            move |req| {
                let f = f2.clone();
                Box::pin(f.handle(req))
            },
            ipc_stop_rx,
        )
        .await
    });

    for d in &existing {
        if read_want_up(&d.dir) || env.auto_up == Some(true) {
            let _g = d.cmd.lock().await;
            write_want_up(&d.dir, true);
            if let Err(e) = d.start().await {
                error!(error = %e, dir = %d.dir.display(), "démarrage du mesh");
            }
        }
    }
    if existing.is_empty()
        && let Some(inv) = env.invite.clone()
    {
        let f = fleet.clone();
        tokio::spawn(async move {
            if let Err(e) = f.join(inv, None, false).await {
                error!(error = %e, "adhésion par invitation");
            }
        });
    }

    let fm = fleet.clone();
    let mut mig_stop = shutdown.clone();
    let mig_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(MIGRATE_TICK_SECS)) => fm.migrate_tick().await,
                _ = async { while !*mig_stop.borrow() { if mig_stop.changed().await.is_err() { break; } } } => break,
            }
        }
    });

    let res = tokio::select! {
        r = &mut ipc => match r {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(anyhow::anyhow!("tâche IPC : {e}")),
        },
        _ = async { while !*shutdown.borrow() { if shutdown.changed().await.is_err() { break; } } } => Ok(()),
    };
    info!("arrêt du démon");
    mig_task.abort();
    let _ = ipc_stop_tx.send(true);
    fleet.stop_all().await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), ipc).await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_node::{InitOptions, init_mesh};

    fn tmp(tag: &str) -> PathBuf {
        let id = mesh_core::MeshId::random().unwrap();
        let p =
            std::env::temp_dir().join(format!("mesh-fleet-{tag}-{}-{}", std::process::id(), id));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// Un appareil membre de deux meshes (« maison » 10.70/16 et « bureau » 10.71/16), état déjà migré.
    async fn two_meshes() -> (PathBuf, Arc<Fleet>) {
        let st = tmp("two");
        let init = |d: &Path, n: &str, c: &str| {
            init_mesh(
                d,
                &InitOptions {
                    mesh_name: n.into(),
                    cidr: c.parse().unwrap(),
                    node_name: "pc".into(),
                    listen_port: 51820,
                    routes: vec![],
                },
            )
            .unwrap();
        };
        init(&st, "maison", "10.70.0.0/16");
        meshes::migrate_legacy(&st).unwrap();
        let s2 = meshes::new_staging(&st).unwrap();
        init(&s2, "bureau", "10.71.0.0/16");
        meshes::adopt(&st, &s2).unwrap();
        let f = Fleet::new(st.clone(), EnvConfig::default());
        assert_eq!(f.load_existing().len(), 2);
        (st, f)
    }

    #[tokio::test]
    async fn liste_des_meshes_et_selection() {
        let (st, f) = two_meshes().await;
        let r = f.clone().handle(Request::Meshes).await;
        let l = r.meshes.unwrap();
        assert_eq!(l.len(), 2);
        let names: Vec<_> = l.iter().map(|m| m.name.as_str()).collect();
        assert!(names.contains(&"maison") && names.contains(&"bureau"));
        assert!(l.iter().all(|m| m.mesh_ip.is_some() && !m.range.is_empty()));
        // `mesh status` sans option : tous les meshes
        let s = f.clone().handle(Request::Status).await;
        assert_eq!(s.meshes.unwrap().len(), 2);
        // --mesh : un seul
        let s = f
            .clone()
            .handle(Request::OnMesh {
                mesh: "bureau".into(),
                req: Box::new(Request::Status),
            })
            .await;
        assert_eq!(s.meshes.unwrap()[0].name, "bureau");
        // inconnu
        let e = f
            .clone()
            .handle(Request::OnMesh {
                mesh: "nope".into(),
                req: Box::new(Request::Nodes),
            })
            .await;
        assert!(!e.ok && e.error.unwrap().contains("aucun mesh « nope »"));
        // ambigu : plusieurs meshes et aucune sélection
        let e = f.clone().handle(Request::Nodes).await;
        assert!(!e.ok);
        let m = e.error.unwrap();
        assert!(
            m.contains("--mesh") && m.contains("maison") && m.contains("bureau"),
            "{m}"
        );
        // avec sélection : la commande aboutit (registre de l'autorité locale)
        let ok = f
            .clone()
            .handle(Request::OnMesh {
                mesh: "maison".into(),
                req: Box::new(Request::Nodes),
            })
            .await;
        assert!(ok.ok, "{:?}", ok.error);
        let _ = std::fs::remove_dir_all(st);
    }

    #[tokio::test]
    async fn une_seule_sortie_sur_l_appareil() {
        let (st, f) = two_meshes().await;
        let dir_of = |n: &str| {
            meshes::list_meshes(&st)
                .into_iter()
                .find(|m| m.params.name == n)
                .unwrap()
                .dir
        };
        mesh_node::set_exit_choice(&dir_of("maison"), vec!["paris".into()], false, None).unwrap();
        // une sortie est déjà choisie sur « maison » : « bureau » est refusé, avec le nom du mesh
        let r = f
            .clone()
            .handle(Request::OnMesh {
                mesh: "bureau".into(),
                req: Box::new(Request::ExitUse {
                    target: "tokyo".into(),
                }),
            })
            .await;
        let e = r.error.unwrap_or_default();
        if mesh_platform::exit_client_supported() {
            assert!(
                !r.ok && e.contains("déjà active") && e.contains("maison"),
                "{e}"
            );
        }
        // retirer la sortie reste permis, et le garde ne bloque pas le mesh qui la porte
        let r = f
            .clone()
            .handle(Request::OnMesh {
                mesh: "maison".into(),
                req: Box::new(Request::ExitOff),
            })
            .await;
        assert!(r.ok, "{:?}", r.error);
        assert!(f.other_exit(&dir_of("bureau"), false).is_none());
        mesh_node::set_exit_choice(&dir_of("bureau"), vec![], true, None).unwrap();
        assert_eq!(
            f.other_exit(&dir_of("maison"), false).as_deref(),
            Some("bureau")
        );
        // « running_only » : un mesh arrêté ne bloque pas le démarrage de l'autre
        assert!(f.other_exit(&dir_of("maison"), true).is_none());
        let _ = std::fs::remove_dir_all(st);
    }

    #[tokio::test]
    async fn leave_cible_un_mesh_et_garde_l_autre() {
        let (st, f) = two_meshes().await;
        let e = f.clone().handle(Request::Leave).await;
        assert!(!e.ok, "quitter sans préciser est ambigu");
        let r = f
            .clone()
            .handle(Request::OnMesh {
                mesh: "maison".into(),
                req: Box::new(Request::Leave),
            })
            .await;
        assert!(r.ok, "{:?}", r.error);
        let l = f.clone().handle(Request::Meshes).await.meshes.unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].name, "bureau");
        // plus ambigu : le seul mesh est visé par défaut
        assert!(f.clone().handle(Request::Nodes).await.ok);
        // le mesh quitté (autorité locale) garde sa clé d'autorité sur disque, sans réapparaître dans la liste
        assert_eq!(meshes::list_meshes(&st).len(), 1);
        let _ = std::fs::remove_dir_all(st);
    }

    #[tokio::test]
    async fn adoption_refuse_un_chevauchement_et_nettoie() {
        let (st, f) = two_meshes().await;
        let s3 = meshes::new_staging(&st).unwrap();
        init_mesh(
            &s3,
            &InitOptions {
                mesh_name: "doublon".into(),
                cidr: "10.70.9.0/24".parse().unwrap(),
                node_name: "pc".into(),
                listen_port: 51820,
                routes: vec![],
            },
        )
        .unwrap();
        let sd = f.staging_daemon(s3.clone());
        let e = f.adopt(sd).await.unwrap_err();
        let m = format!("{e:#}");
        assert!(m.contains("chevauche") && m.contains("maison"), "{m}");
        assert_eq!(f.infos().await.len(), 2);
        let _ = std::fs::remove_dir_all(st);
    }

    #[test]
    fn mode_serveur_reste_mono_mesh() {
        assert!(!single_mesh_mode(&EnvConfig::default()));
        assert!(single_mesh_mode(&EnvConfig {
            init_mesh_name: Some("x".into()),
            ..Default::default()
        }));
        assert!(single_mesh_mode(&EnvConfig {
            relay_addr: Some("0.0.0.0:1".into()),
            ..Default::default()
        }));
    }

    /// Appareil membre de « atelier » (B), accord actif avec « maison » (A) dont le répertoire est prêt à être adopté ;
    /// l'ordre de migration est lancé et diffusé à l'appareil.
    async fn migration_setup(
        leave: bool,
        cfg: Option<bool>,
    ) -> (PathBuf, Arc<Fleet>, PathBuf, PathBuf, String) {
        use mesh_core::federation::{Exports, FederationAgreement, SignedAgreement};
        let st = tmp("mig");
        let mk = |d: &Path, n: &str, c: &str| {
            init_mesh(
                d,
                &InitOptions {
                    mesh_name: n.into(),
                    cidr: c.parse().unwrap(),
                    node_name: format!("{n}-auth"),
                    listen_port: 51820,
                    routes: vec![],
                },
            )
            .unwrap();
        };
        let b = tmp("mig-b");
        mk(&b, "atelier", "10.74.0.0/16");
        let a = meshes::new_staging(&st).unwrap();
        mk(&a, "maison", "10.73.0.0/16");
        let now = mesh_core::now_secs();
        let ag = FederationAgreement {
            serial: 1,
            a: mesh_node::federation::local_ref(&a).unwrap(),
            b: mesh_node::federation::local_ref(&b).unwrap(),
            exports_a: Exports::default(),
            exports_b: Exports::default(),
            not_before: now - 10,
            not_after: now + 86_400,
            signed_by_a: None,
            signed_by_b: None,
        };
        let s = SignedAgreement::from_parts(
            ag.clone(),
            Some(mesh_node::federation::sign(&a, &ag).unwrap()),
            Some(mesh_node::federation::sign(&b, &ag).unwrap()),
        )
        .unwrap();
        mesh_node::federation::submit_agreement(&a, s.clone(), vec![]).unwrap();
        mesh_node::federation::submit_agreement(&b, s, vec![]).unwrap();
        // l'appareil, membre de B, dans l'état du démon
        let dev = meshes::new_staging(&st).unwrap();
        let req = mesh_node::create_join_request(&dev, "portable", 51820).unwrap();
        let (_, bundle) = mesh_node::admit(&b, &req, &mesh_node::AdmitOptions::default()).unwrap();
        mesh_node::join(&dev, &bundle).unwrap();
        let entry = meshes::adopt(&st, &dev).unwrap();
        let link = format!(
            "http://127.0.0.1:1/j/ABCDEFGH#ak={}",
            mesh_core::authority_fingerprint(&ag.a.authority_key)
        );
        mesh_node::migration::start(&b, &link, now + 3600, leave, "http://127.0.0.1:1").unwrap();
        let (_, signed) = mesh_node::load_context(&b).unwrap();
        mesh_node::save_context(&entry.dir, &signed).unwrap();
        if let Some(c) = cfg {
            let mut n: mesh_node::NodeConfig =
                toml::from_str(&std::fs::read_to_string(entry.dir.join("node.toml")).unwrap())
                    .unwrap();
            n.allow_migration = Some(c);
            std::fs::write(
                entry.dir.join("node.toml"),
                toml::to_string_pretty(&n).unwrap(),
            )
            .unwrap();
        }
        let f = Fleet::new(st.clone(), EnvConfig::default());
        f.migrate_wait.store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(f.load_existing().len(), 1);
        (st, f, entry.dir, a, entry.uuid)
    }

    type BoxJoin = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Arc<Daemon>>> + Send>>;

    /// Le « join » simulé adopte le répertoire de A (comme le ferait l'adhésion réelle) sans démarrer de moteur.
    fn fake_join(
        f: &Arc<Fleet>,
        a: PathBuf,
    ) -> impl FnOnce(String, Option<String>, String) -> BoxJoin {
        let f = f.clone();
        move |_link, _name, _uuid| {
            Box::pin(async move {
                let entry = meshes::adopt(&f.state, &a)?;
                let d = f.new_daemon(entry.dir.clone());
                f.lock().meshes.insert(entry.uuid, d.clone());
                Ok(d)
            })
        }
    }

    #[tokio::test]
    async fn migration_rejoint_puis_quitte_l_ancien_mesh() {
        let (_st, f, dir, a, old) = migration_setup(true, None).await;
        let d = f.pick(None).unwrap();
        f.migrate_one(d, fake_join(&f, a), dir.clone()).await;
        let es = f.entries();
        assert_eq!(es.len(), 1, "A rejoint, B quitté");
        assert_eq!(es[0].0.params.name, "maison");
        assert_ne!(es[0].0.uuid, old);
        assert!(!dir.exists(), "l'état de l'ancien mesh est effacé");
    }

    #[tokio::test]
    async fn migration_sans_quitter_garde_les_deux_et_note_l_etat() {
        let (_st, f, dir, a, _) = migration_setup(false, None).await;
        assert_eq!(
            f.infos().await[0].migration.as_deref(),
            Some("vers maison (pending)")
        );
        let d = f.pick(None).unwrap();
        f.migrate_one(d, fake_join(&f, a), dir.clone()).await;
        assert_eq!(f.entries().len(), 2);
        let infos = f.infos().await;
        let atelier = infos.iter().find(|m| m.name == "atelier").unwrap();
        assert_eq!(atelier.migration.as_deref(), Some("vers maison (joined)"));
        let l = mesh_node::migration::local_state(&dir).unwrap();
        assert_eq!((l.state.as_str(), l.serial), ("joined", 1));
        // l'ordre n'est plus rejoué
        assert_eq!(
            mesh_node::migration::check(&dir, mesh_core::now_secs()),
            mesh_node::migration::Decision::Idle
        );
    }

    #[tokio::test]
    async fn migration_refusee_par_configuration_ne_rejoint_rien() {
        let (_st, f, dir, a, _) = migration_setup(true, Some(false)).await;
        let d = f.pick(None).unwrap();
        f.migrate_one(d, fake_join(&f, a), dir.clone()).await;
        assert_eq!(f.entries().len(), 1);
        let l = mesh_node::migration::local_state(&dir).unwrap();
        assert_eq!(l.state, "failed");
        assert!(l.detail.contains("allow_migration"));
    }

    #[tokio::test]
    async fn migration_adhesion_echouee_garde_l_ancien_mesh() {
        let (_st, f, dir, _a, _) = migration_setup(true, None).await;
        let d = f.pick(None).unwrap();
        f.migrate_one(
            d,
            |_, _, _| async { Err::<Arc<Daemon>, _>(anyhow::anyhow!("code invalide")) },
            dir.clone(),
        )
        .await;
        assert_eq!(
            f.entries().len(),
            1,
            "on ne quitte jamais l'ancien mesh sans avoir rejoint le nouveau"
        );
        let l = mesh_node::migration::local_state(&dir).unwrap();
        assert_eq!(l.state, "failed");
        assert!(l.detail.contains("code invalide"));
    }

    #[tokio::test]
    async fn mdm_policy_verrouille_fleet_join_fail_closed() {
        let st = tmp("fleet-mdm");
        let rogue_dir = tmp("fleet-mdm-rogue");
        init_mesh(
            &rogue_dir,
            &InitOptions {
                mesh_name: "reseau-externe".into(),
                cidr: "10.75.0.0/16".parse().unwrap(),
                node_name: "rogue-auth".into(),
                listen_port: 51820,
                routes: vec![],
            },
        )
        .unwrap();
        let rogue_invite = mesh_node::create_invite(
            &rogue_dir,
            &mesh_node::InviteOptions {
                ttl_secs: 600,
                max_uses: 1,
                roles: vec![],
                routes: vec![],
                seeds: vec!["127.0.0.1:51820".into()],
                cert_ttl_secs: None,
                require_oidc: Some(false),
            },
        )
        .unwrap();

        let mdm_file = st.join("mdm-policy.toml");
        std::fs::write(
            &mdm_file,
            r#"
locked_network = "clinique-officielle"
locked_anchor = "https://vpn.clinique.internal"
forced_role = "endpoint"
"#,
        )
        .unwrap();
        unsafe {
            std::env::set_var("MESH_MDM_POLICY_FILE", &mdm_file);
        }

        let f = Fleet::new(st.clone(), EnvConfig::default());
        // 1. Invitation vers un réseau non autorisé -> refusé fail-closed en mode Fleet
        let r_inv = f
            .clone()
            .handle(Request::Join {
                invite: rogue_invite,
                name: Some("poste-mdm".into()),
                replace: false,
            })
            .await;
        assert!(!r_inv.ok, "Fleet::join doit refuser un réseau hors MDM");
        assert!(
            r_inv
                .error
                .unwrap_or_default()
                .contains("verrouillé par politique MDM")
        );

        // 2. Lien d'accroche non autorisé -> refusé fail-closed en mode Fleet
        let r_url = f
            .clone()
            .handle(Request::Join {
                invite: "https://evil.example/j/ABCDEFGH#ak=0000000000000000000000000000000000000000000000000000000000000000".into(),
                name: Some("poste-mdm".into()),
                replace: false,
            })
            .await;
        assert!(
            !r_url.ok,
            "Fleet::join doit refuser un point d'accroche hors MDM"
        );
        assert!(r_url.error.unwrap_or_default().contains("point d'accroche"));

        unsafe {
            std::env::remove_var("MESH_MDM_POLICY_FILE");
        }
        let _ = std::fs::remove_dir_all(st);
        let _ = std::fs::remove_dir_all(rogue_dir);
    }
}
