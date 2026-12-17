//! `mesh-service.exe` : service Windows « RustMesh » qui héberge `mesh_daemon::run`.
//!
//! Sous-commandes : `install`, `uninstall`, `run` (appelé par le SCM), `console` (debug).

#[cfg(not(windows))]
fn main() {
    eprintln!("mesh-service ne fonctionne que sous Windows.");
}

#[cfg(windows)]
fn main() {
    if let Err(e) = win::main() {
        eprintln!("erreur : {e:#}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
mod win {
    use anyhow::{Context, Result, bail};
    use std::ffi::OsString;
    use std::time::Duration;
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
        ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    const NAME: &str = "RustMesh";
    const DISPLAY: &str = "Rust Mesh VPN";
    const DESCRIPTION: &str = "VPN mesh WireGuard en espace utilisateur (démon rust-mesh).";
    const TYPE: ServiceType = ServiceType::OWN_PROCESS;

    pub fn main() -> Result<()> {
        let cmd = std::env::args().nth(1).unwrap_or_default();
        match cmd.as_str() {
            "install" => install(),
            "uninstall" => uninstall(),
            "run" => {
                init_logging();
                service_dispatcher::start(NAME, ffi_service_main)
                    .context("démarrage du dispatcher de service (lancer via le SCM)")
            }
            "console" => {
                init_logging_console();
                console()
            }
            _ => {
                eprintln!("usage : mesh-service <install|uninstall|run|console>");
                std::process::exit(2);
            }
        }
    }

    fn init_logging() {
        let dir = std::path::PathBuf::from(
            std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into()),
        )
        .join("rust-mesh");
        let _ = std::fs::create_dir_all(&dir);
        let log_path = dir.join("service.log");
        // Rotation simple à 10 Mio pour éviter toute saturation disque.
        const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
        if std::fs::metadata(&log_path).is_ok_and(|m| m.len() >= MAX_LOG_BYTES) {
            let _ = std::fs::rename(&log_path, dir.join("service.log.1"));
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path);
        if let Ok(f) = file {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(env_filter())
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(f))
                .try_init();
        }
    }

    fn init_logging_console() {
        let _ = tracing_subscriber::fmt().with_env_filter(env_filter()).try_init();
    }

    fn env_filter() -> tracing_subscriber::EnvFilter {
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"))
    }

    fn options() -> mesh_daemon::DaemonOptions {
        mesh_daemon::DaemonOptions {
            state_dir: mesh_platform::default_state_dir(),
            endpoint: mesh_ipc::default_endpoint(),
            env: mesh_daemon::EnvConfig::from_env(),
        }
    }

    fn install() -> Result<()> {
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .context("ouverture du gestionnaire de services (droits administrateur requis)")?;
        let exe = std::env::current_exe()?;
        let info = ServiceInfo {
            name: OsString::from(NAME),
            display_name: OsString::from(DISPLAY),
            service_type: TYPE,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe,
            launch_arguments: vec![OsString::from("run")],
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        };
        let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
        let service = manager.create_service(&info, access).context("création du service")?;
        service.set_description(DESCRIPTION)?;
        let restart = || ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(5),
        };
        service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(), restart(), restart()]),
        })?;
        println!("Service {NAME} installé (démarrage automatique). Démarrer : sc start {NAME}");
        Ok(())
    }

    fn uninstall() -> Result<()> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .context("ouverture du gestionnaire de services (droits administrateur requis)")?;
        let service = manager.open_service(
            NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        )?;
        if service.query_status()?.current_state != ServiceState::Stopped {
            let _ = service.stop();
            for _ in 0..50 {
                std::thread::sleep(Duration::from_millis(200));
                if service.query_status()?.current_state == ServiceState::Stopped {
                    break;
                }
            }
        }
        service.delete()?;
        println!("Service {NAME} supprimé.");
        Ok(())
    }

    fn console() -> Result<()> {
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(async {
            let (tx, rx) = tokio::sync::watch::channel(false);
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = tx.send(true);
            });
            mesh_daemon::run(options(), rx).await
        })
    }

    define_windows_service!(ffi_service_main, service_main);

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            tracing::error!("service : {e:#}");
        }
    }

    fn status(state: ServiceState, accept: ServiceControlAccept, code: u32, wait: Duration) -> ServiceStatus {
        ServiceStatus {
            service_type: TYPE,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        }
    }

    fn run_service() -> Result<()> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handler = move |ev| match ev {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let handle = service_control_handler::register(NAME, handler)?;
        handle.set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            0,
            Duration::default(),
        ))?;
        tracing::info!("service {NAME} démarré");
        let result = tokio::runtime::Runtime::new()
            .map_err(anyhow::Error::from)
            .and_then(|rt| rt.block_on(mesh_daemon::run(options(), rx)));
        let code = match &result {
            Ok(()) => 0,
            Err(e) => {
                tracing::error!("démon arrêté sur erreur : {e:#}");
                1
            }
        };
        handle.set_service_status(status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            code,
            Duration::default(),
        ))?;
        if code != 0 {
            bail!("le démon a échoué");
        }
        Ok(())
    }
}
