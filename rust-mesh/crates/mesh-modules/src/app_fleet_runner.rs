//! Exécuteur local idempotent de l'**App & Fleet Manager** (`rust-mesh`).
//!
//! - Vérification Ed25519 obligatoire (`fail-closed`) contre `trusted_admin_pubkeys` ;
//! - Collecte d'inventaire matériel, système et applicatif sans dépendance lourde ;
//! - Planification (`build_execution_plan`) et exécution idempotente (`AppFleetRunner`) avec
//!   vérification SHA-256 des artefacts locaux, persistance `fleet-state.json` et mode `dry_run`.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mesh_core::{
    AppFleetPolicy, FLEET_STATE_FILENAME, InstalledAppEntry, Key32, LocalFleetState, MeshId,
    NodeId, NodeInventoryReport, PackageManagerKind, Sig64, SignedAdminScript, SignedPackageSpec,
    now_secs,
};
use mesh_crypto::{DeviceIdentity, verify};
use sha2::{Digest, Sha256};
use tracing::warn;

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_fixed<const N: usize>(raw: &str) -> Result<[u8; N]> {
    let s = raw.trim();
    if s.len() != N * 2 {
        bail!(
            "hexadécimal invalide : {} caractères attendus, {} reçus",
            N * 2,
            s.len()
        );
    }
    let mut out = [0u8; N];
    let (chunks, _) = s.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).context("hexadécimal non UTF-8")?;
        out[idx] = u8::from_str_radix(pair, 16).context("caractère hexadécimal invalide")?;
    }
    Ok(out)
}

/// Signe une spécification de paquet [`SignedPackageSpec`] avec la clé Ed25519 d'un administrateur.
pub fn sign_package_spec(identity: &DeviceIdentity, spec: &mut SignedPackageSpec) {
    spec.signer_pubkey_hex = encode_hex(identity.public().as_bytes());
    let msg = spec.canonical_signing_bytes();
    let sig = identity.sign(b"", &msg);
    spec.signature_hex = encode_hex(sig.as_bytes());
}

/// Signe un script d'administration [`SignedAdminScript`] avec la clé Ed25519 d'un administrateur.
pub fn sign_admin_script(identity: &DeviceIdentity, script: &mut SignedAdminScript) {
    script.signer_pubkey_hex = encode_hex(identity.public().as_bytes());
    let msg = script.canonical_signing_bytes();
    let sig = identity.sign(b"", &msg);
    script.signature_hex = encode_hex(sig.as_bytes());
}

fn verify_trusted_ed25519(
    signer_pubkey_hex: &str,
    signature_hex: &str,
    canonical_bytes: &[u8],
    trusted_admin_pubkeys: &[Key32],
) -> Result<Key32> {
    if signer_pubkey_hex.trim().is_empty() || signature_hex.trim().is_empty() {
        bail!("signature ou clé publique absente (fail-closed)");
    }
    let pubkey = Key32(
        decode_hex_fixed::<32>(signer_pubkey_hex)
            .context("clé publique signataire Ed25519 invalide")?,
    );
    if !trusted_admin_pubkeys.contains(&pubkey) {
        bail!("clé publique signataire non approuvée dans trusted_admin_pubkeys (fail-closed)");
    }
    let sig = Sig64(decode_hex_fixed::<64>(signature_hex).context("signature Ed25519 invalide")?);
    verify(&pubkey, b"", canonical_bytes, &sig)
        .map_err(|e| anyhow::anyhow!("vérification Ed25519 échouée (fail-closed) : {e}"))?;
    Ok(pubkey)
}

/// Vérifie la signature Ed25519 et la confiance administrateur d'un [`SignedPackageSpec`].
pub fn verify_package_spec(
    spec: &SignedPackageSpec,
    trusted_admin_pubkeys: &[Key32],
) -> Result<()> {
    if spec.package_id.trim().is_empty() || spec.source_locator.trim().is_empty() {
        bail!("spécification de paquet incomplète (package_id ou source_locator vide)");
    }
    verify_trusted_ed25519(
        &spec.signer_pubkey_hex,
        &spec.signature_hex,
        &spec.canonical_signing_bytes(),
        trusted_admin_pubkeys,
    )?;
    Ok(())
}

/// Vérifie la signature Ed25519 et la confiance administrateur d'un [`SignedAdminScript`].
pub fn verify_admin_script(
    script: &SignedAdminScript,
    trusted_admin_pubkeys: &[Key32],
) -> Result<()> {
    if script.script_id.trim().is_empty() || script.body.trim().is_empty() {
        bail!("script d'administration incomplet (script_id ou body vide)");
    }
    if !matches!(script.interpreter.as_str(), "sh" | "powershell") {
        bail!("interpréteur non supporté : « {} »", script.interpreter);
    }
    verify_trusted_ed25519(
        &script.signer_pubkey_hex,
        &script.signature_hex,
        &script.canonical_signing_bytes(),
        trusted_admin_pubkeys,
    )?;
    Ok(())
}

/// Vérifie l'empreinte SHA-256 d'un artefact local avant exécution.
pub fn verify_local_artifact_sha256(path: &Path, expected_sha256_hex: &str) -> Result<()> {
    let expected = decode_hex_fixed::<32>(expected_sha256_hex)
        .context("empreinte SHA-256 attendue invalide")?;
    let mut file = fs::File::open(path)
        .with_context(|| format!("ouverture artefact local impossible : {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if actual != expected {
        bail!(
            "empreinte SHA-256 invalide pour {} (attendu {}, obtenu {})",
            path.display(),
            encode_hex(&expected),
            encode_hex(&actual)
        );
    }
    Ok(())
}

/// Type d'action planifiée par [`AppFleetRunner`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FleetActionKind {
    InstallPackage,
    UpgradePackage,
    RemovePackage,
    RunScript,
}

/// Action élémentaire issue de [`AppFleetRunner::build_execution_plan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedFleetAction {
    pub kind: FleetActionKind,
    pub target_id: String,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub manager: Option<PackageManagerKind>,
    pub program: String,
    pub args: Vec<String>,
    pub timeout_secs: Option<u32>,
}

/// Plan d'exécution calculé pour un nœud avant application.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FleetExecutionPlan {
    pub actions: Vec<PlannedFleetAction>,
    pub skipped_idempotent: usize,
    pub rejected_untrusted: usize,
    pub rejected_reasons: Vec<String>,
}

/// Compte-rendu d'exécution retourné par [`AppFleetRunner::apply_policy`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FleetExecutionSummary {
    pub planned_actions: Vec<PlannedFleetAction>,
    pub executed_actions: usize,
    pub skipped_idempotent: usize,
    pub rejected_untrusted: usize,
    pub rejected_reasons: Vec<String>,
    pub dry_run: bool,
}

/// Construit la ligne de commande native correspondant au gestionnaire de paquets.
pub fn command_for_package(spec: &SignedPackageSpec) -> (String, Vec<String>) {
    let mut args = Vec::new();
    let program = if spec.ensure_present {
        match spec.manager {
            PackageManagerKind::Msi => {
                args.extend(["/i".into(), spec.source_locator.clone(), "/qn".into()]);
                "msiexec"
            }
            PackageManagerKind::ExeSilent => {
                if spec.silent_args.is_empty() {
                    args.push("/S".into());
                }
                spec.source_locator.as_str()
            }
            PackageManagerKind::Winget => {
                args.extend([
                    "install".into(),
                    "--exact".into(),
                    "--silent".into(),
                    "--id".into(),
                    spec.source_locator.clone(),
                ]);
                "winget"
            }
            PackageManagerKind::Apt => {
                args.extend(["install".into(), "-y".into(), spec.source_locator.clone()]);
                "apt-get"
            }
            PackageManagerKind::Deb => {
                args.extend(["-i".into(), spec.source_locator.clone()]);
                "dpkg"
            }
            PackageManagerKind::Pkg => {
                args.extend([
                    "-pkg".into(),
                    spec.source_locator.clone(),
                    "-target".into(),
                    "/".into(),
                ]);
                "installer"
            }
            PackageManagerKind::Brew => {
                args.extend(["install".into(), spec.source_locator.clone()]);
                "brew"
            }
        }
    } else {
        match spec.manager {
            PackageManagerKind::Msi => {
                args.extend(["/x".into(), spec.source_locator.clone(), "/qn".into()]);
                "msiexec"
            }
            PackageManagerKind::ExeSilent => spec.source_locator.as_str(),
            PackageManagerKind::Winget => {
                args.extend([
                    "uninstall".into(),
                    "--exact".into(),
                    "--silent".into(),
                    "--id".into(),
                    spec.source_locator.clone(),
                ]);
                "winget"
            }
            PackageManagerKind::Apt => {
                args.extend(["remove".into(), "-y".into(), spec.source_locator.clone()]);
                "apt-get"
            }
            PackageManagerKind::Deb => {
                args.extend(["-r".into(), spec.source_locator.clone()]);
                "dpkg"
            }
            PackageManagerKind::Pkg => {
                args.extend(["--forget".into(), spec.source_locator.clone()]);
                "pkgutil"
            }
            PackageManagerKind::Brew => {
                args.extend(["uninstall".into(), spec.source_locator.clone()]);
                "brew"
            }
        }
    };
    args.extend(spec.silent_args.iter().cloned());
    (program.to_string(), args)
}

/// Construit la ligne de commande native d'un script d'administration.
pub fn command_for_script(script: &SignedAdminScript) -> Result<(String, Vec<String>)> {
    match script.interpreter.as_str() {
        "sh" => Ok(("sh".into(), vec!["-c".into(), script.body.clone()])),
        "powershell" => Ok((
            "powershell".into(),
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-ExecutionPolicy".into(),
                "Bypass".into(),
                "-Command".into(),
                script.body.clone(),
            ],
        )),
        other => bail!("interpréteur de script non supporté : « {other} »"),
    }
}

/// Charge `fleet-state.json` depuis `state_dir` (retourne l'état vide s'il n'existe pas encore).
pub fn load_fleet_state(state_dir: &Path) -> Result<LocalFleetState> {
    let path = state_dir.join(FLEET_STATE_FILENAME);
    if !path.exists() {
        return Ok(LocalFleetState::default());
    }
    let bytes =
        fs::read(&path).with_context(|| format!("lecture de {} impossible", path.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("décodage JSON invalide dans {}", path.display()))
}

/// Persiste atomiquement `fleet-state.json` dans `state_dir`.
pub fn save_fleet_state(state_dir: &Path, state: &LocalFleetState) -> Result<()> {
    fs::create_dir_all(state_dir)
        .with_context(|| format!("création de {} impossible", state_dir.display()))?;
    let path = state_dir.join(FLEET_STATE_FILENAME);
    let tmp = state_dir.join(format!("{FLEET_STATE_FILENAME}.tmp"));
    let bytes = serde_json::to_vec_pretty(state)?;
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// Collecte l'inventaire matériel, OS et applicatif local sans dépendance externe lourde.
pub fn collect_node_inventory(
    node_id: NodeId,
    agent_version: &str,
    state_dir: &Path,
) -> NodeInventoryReport {
    let state = load_fleet_state(state_dir).unwrap_or_default();
    NodeInventoryReport {
        node_id,
        hostname: read_hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel: read_kernel_and_distro(),
        cpu_cores: std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1),
        total_ram_mb: read_total_ram_mb(),
        disk_free_gb: read_disk_free_gb(state_dir),
        agent_version: agent_version.to_string(),
        installed_packages: state.installed_packages,
        applied_script_ids: state.applied_script_ids,
        collected_at_unix: now_secs(),
    }
}

fn read_hostname() -> String {
    if let Ok(h) = fs::read_to_string("/etc/hostname") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Ok(out) = Command::new("hostname").output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    "unknown".to_string()
}

fn read_os_release_pretty_name() -> Option<String> {
    let content = fs::read_to_string("/etc/os-release").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            let unquoted = rest.trim().trim_matches('"').trim();
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

fn read_kernel_and_distro() -> String {
    let kernel_rel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let pretty = read_os_release_pretty_name();
    match (pretty, kernel_rel) {
        (Some(p), Some(k)) => format!("{p} ({k})"),
        (Some(p), None) => p,
        (None, Some(k)) => k,
        (None, None) => std::env::consts::OS.to_string(),
    }
}

fn read_total_ram_mb() -> u64 {
    let Ok(meminfo) = fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb_str = rest.split_whitespace().next().unwrap_or("0");
            if let Ok(kb) = kb_str.parse::<u64>() {
                return kb / 1024;
            }
        }
    }
    0
}

fn read_disk_free_gb(state_dir: &Path) -> u64 {
    let target = if state_dir.exists() {
        state_dir
    } else {
        Path::new("/")
    };
    let Ok(out) = Command::new("df").arg("-Pk").arg(target).output() else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Some(data_line) = text.lines().nth(1) else {
        return 0;
    };
    let Some(avail_kb_str) = data_line.split_whitespace().nth(3) else {
        return 0;
    };
    avail_kb_str
        .parse::<u64>()
        .map(|kb| kb / (1024 * 1024))
        .unwrap_or(0)
}

/// Superviseur local idempotent exécutant la politique applicative et les scripts signés.
pub struct AppFleetRunner {
    pub mesh_id: MeshId,
    pub node_id: NodeId,
    pub subnet_tags: Vec<String>,
    pub trusted_admin_pubkeys: Vec<Key32>,
    pub state_dir: PathBuf,
    pub dry_run: bool,
}

impl AppFleetRunner {
    pub fn new(
        mesh_id: MeshId,
        node_id: NodeId,
        subnet_tags: Vec<String>,
        trusted_admin_pubkeys: Vec<Key32>,
        state_dir: PathBuf,
        dry_run: bool,
    ) -> Self {
        Self {
            mesh_id,
            node_id,
            subnet_tags,
            trusted_admin_pubkeys,
            state_dir,
            dry_run,
        }
    }

    pub fn load_state(&self) -> Result<LocalFleetState> {
        load_fleet_state(&self.state_dir)
    }

    pub fn save_state(&self, state: &LocalFleetState) -> Result<()> {
        save_fleet_state(&self.state_dir, state)
    }

    /// Calcule le plan d'actions pour ce nœud : vérifie Ed25519 (`fail-closed`), SHA-256 local
    /// si présent et idempotence par rapport à `state`.
    pub fn build_execution_plan(
        &self,
        policy: &AppFleetPolicy,
        state: &LocalFleetState,
        os: &str,
    ) -> FleetExecutionPlan {
        let mut plan = FleetExecutionPlan::default();

        for spec in policy.packages_for_node(&self.mesh_id, &self.node_id, &self.subnet_tags) {
            if let Err(err) = verify_package_spec(spec, &self.trusted_admin_pubkeys) {
                warn!(package_id = %spec.package_id, error = %err, "paquet refusé (fail-closed)");
                plan.rejected_untrusted += 1;
                plan.rejected_reasons
                    .push(format!("{}: {err}", spec.package_id));
                continue;
            }

            let current = state
                .installed_packages
                .iter()
                .find(|p| p.package_id == spec.package_id);

            let kind = if spec.ensure_present {
                match current {
                    Some(inst) if inst.version == spec.version => {
                        plan.skipped_idempotent += 1;
                        continue;
                    }
                    Some(_) => FleetActionKind::UpgradePackage,
                    None => FleetActionKind::InstallPackage,
                }
            } else if current.is_some() {
                FleetActionKind::RemovePackage
            } else {
                plan.skipped_idempotent += 1;
                continue;
            };

            if spec.ensure_present
                && let Some(expected_sha) = spec.sha256_hex.as_deref()
                && !expected_sha.trim().is_empty()
            {
                let candidate_path = Path::new(&spec.source_locator);
                if !candidate_path.is_file() {
                    let msg = format!(
                        "artefact local introuvable pour vérification SHA-256 obligatoire : {}",
                        candidate_path.display()
                    );
                    warn!(package_id = %spec.package_id, error = %msg, "artefact SHA-256 introuvable (fail-closed)");
                    plan.rejected_untrusted += 1;
                    plan.rejected_reasons
                        .push(format!("{}: {msg}", spec.package_id));
                    continue;
                }
                if let Err(err) = verify_local_artifact_sha256(candidate_path, expected_sha) {
                    warn!(package_id = %spec.package_id, error = %err, "artefact SHA-256 invalide (fail-closed)");
                    plan.rejected_untrusted += 1;
                    plan.rejected_reasons
                        .push(format!("{}: {err}", spec.package_id));
                    continue;
                }
            }

            let (program, args) = command_for_package(spec);
            plan.actions.push(PlannedFleetAction {
                kind,
                target_id: spec.package_id.clone(),
                package_name: Some(spec.name.clone()),
                package_version: Some(spec.version.clone()),
                manager: Some(spec.manager),
                program,
                args,
                timeout_secs: None,
            });
        }

        for script in
            policy.scripts_for_node_os(&self.mesh_id, &self.node_id, &self.subnet_tags, os)
        {
            if let Err(err) = verify_admin_script(script, &self.trusted_admin_pubkeys) {
                warn!(script_id = %script.script_id, error = %err, "script refusé (fail-closed)");
                plan.rejected_untrusted += 1;
                plan.rejected_reasons
                    .push(format!("{}: {err}", script.script_id));
                continue;
            }

            if state
                .applied_script_ids
                .iter()
                .any(|id| id == &script.script_id)
            {
                plan.skipped_idempotent += 1;
                continue;
            }

            match command_for_script(script) {
                Ok((program, args)) => {
                    plan.actions.push(PlannedFleetAction {
                        kind: FleetActionKind::RunScript,
                        target_id: script.script_id.clone(),
                        package_name: None,
                        package_version: None,
                        manager: None,
                        program,
                        args,
                        timeout_secs: Some(script.timeout_secs.max(1)),
                    });
                }
                Err(err) => {
                    plan.rejected_untrusted += 1;
                    plan.rejected_reasons
                        .push(format!("{}: {err}", script.script_id));
                }
            }
        }

        plan
    }

    /// Applique une politique flotte sur le nœud (ou simule sans effet de bord si `dry_run == true`).
    pub fn apply_policy(&self, policy: &AppFleetPolicy) -> Result<FleetExecutionSummary> {
        let mut state = self.load_state()?;
        let plan = self.build_execution_plan(policy, &state, std::env::consts::OS);

        let mut executed = 0usize;
        if !self.dry_run {
            for action in &plan.actions {
                run_action_command(action)?;
                executed += 1;
                update_state_after_action(&mut state, action);
            }
            state.last_policy_revision = policy.revision;
            state.updated_at_unix = now_secs();
            self.save_state(&state)?;
        }

        Ok(FleetExecutionSummary {
            planned_actions: plan.actions,
            executed_actions: executed,
            skipped_idempotent: plan.skipped_idempotent,
            rejected_untrusted: plan.rejected_untrusted,
            rejected_reasons: plan.rejected_reasons,
            dry_run: self.dry_run,
        })
    }
}

fn update_state_after_action(state: &mut LocalFleetState, action: &PlannedFleetAction) {
    match action.kind {
        FleetActionKind::InstallPackage | FleetActionKind::UpgradePackage => {
            let entry = InstalledAppEntry {
                package_id: action.target_id.clone(),
                name: action.package_name.clone().unwrap_or_default(),
                version: action.package_version.clone().unwrap_or_default(),
                manager: action.manager.unwrap_or_default(),
                installed_at_unix: now_secs(),
            };
            if let Some(existing) = state
                .installed_packages
                .iter_mut()
                .find(|p| p.package_id == action.target_id)
            {
                *existing = entry;
            } else {
                state.installed_packages.push(entry);
            }
        }
        FleetActionKind::RemovePackage => {
            state
                .installed_packages
                .retain(|p| p.package_id != action.target_id);
        }
        FleetActionKind::RunScript => {
            if !state.applied_script_ids.contains(&action.target_id) {
                state.applied_script_ids.push(action.target_id.clone());
            }
        }
    }
}

fn run_action_command(action: &PlannedFleetAction) -> Result<()> {
    let mut cmd = Command::new(&action.program);
    cmd.args(&action.args);
    let mut child = cmd.spawn().with_context(|| {
        format!(
            "échec lancement commande flotte {} ({})",
            action.target_id, action.program
        )
    })?;

    let status = if let Some(secs) = action.timeout_secs {
        let deadline = Instant::now() + Duration::from_secs(u64::from(secs));
        loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!(
                    "timeout ({secs}s) atteint pour l'action {}",
                    action.target_id
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    } else {
        child.wait()?
    };

    if !status.success() {
        bail!(
            "commande flotte {} terminée en échec (code {:?})",
            action.target_id,
            status.code()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::FleetTargetScope;

    fn sample_pkg(
        id: &str,
        manager: PackageManagerKind,
        locator: &str,
        target: FleetTargetScope,
    ) -> SignedPackageSpec {
        SignedPackageSpec {
            package_id: id.into(),
            name: id.into(),
            version: "1.2.3".into(),
            manager,
            source_locator: locator.into(),
            sha256_hex: None,
            silent_args: vec![],
            target,
            ensure_present: true,
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        }
    }

    fn sample_script(id: &str, body: &str, target: FleetTargetScope) -> SignedAdminScript {
        SignedAdminScript {
            script_id: id.into(),
            name: id.into(),
            os_filter: Some(std::env::consts::OS.to_string()),
            interpreter: "sh".into(),
            body: body.into(),
            timeout_secs: 10,
            target,
            created_at_unix: 1_760_000_000,
            signer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        }
    }

    #[test]
    fn signature_valide_et_rejet_fail_closed() {
        let admin = DeviceIdentity::generate().unwrap();
        let rogue = DeviceIdentity::generate().unwrap();
        let trusted = [admin.public()];

        let mut pkg = sample_pkg(
            "curl",
            PackageManagerKind::Apt,
            "curl",
            FleetTargetScope::Group,
        );
        assert!(verify_package_spec(&pkg, &trusted).is_err());

        sign_package_spec(&admin, &mut pkg);
        assert!(verify_package_spec(&pkg, &trusted).is_ok());

        // Altération d'un champ -> rejet Ed25519
        let mut tampered = pkg.clone();
        tampered.source_locator = "malware".into();
        assert!(verify_package_spec(&tampered, &trusted).is_err());

        // Signataire non approuvé -> rejet fail-closed
        let mut untrusted_pkg = sample_pkg(
            "evil",
            PackageManagerKind::Apt,
            "evil",
            FleetTargetScope::Group,
        );
        sign_package_spec(&rogue, &mut untrusted_pkg);
        assert!(verify_package_spec(&untrusted_pkg, &trusted).is_err());

        // Script signé / altéré / non approuvé
        let mut script = sample_script("s-1", "true", FleetTargetScope::Group);
        assert!(verify_admin_script(&script, &trusted).is_err());
        sign_admin_script(&admin, &mut script);
        assert!(verify_admin_script(&script, &trusted).is_ok());

        let mut tampered_script = script.clone();
        tampered_script.body = "rm -rf /".into();
        assert!(verify_admin_script(&tampered_script, &trusted).is_err());

        let mut rogue_script = sample_script("s-rogue", "true", FleetTargetScope::Group);
        sign_admin_script(&rogue, &mut rogue_script);
        assert!(verify_admin_script(&rogue_script, &trusted).is_err());
    }

    #[test]
    fn planification_commandes_multi_os_et_filtrage_portee() {
        let admin = DeviceIdentity::generate().unwrap();
        let rogue = DeviceIdentity::generate().unwrap();
        let mesh_a = MeshId([1; 16]);
        let mesh_b = MeshId([2; 16]);
        let node_a = NodeId([10; 16]);
        let node_other = NodeId([99; 16]);

        let mut policy = AppFleetPolicy::default();
        for (id, mgr, loc, target) in [
            (
                "msi-app",
                PackageManagerKind::Msi,
                "C:\\app.msi",
                FleetTargetScope::Group,
            ),
            (
                "winget-app",
                PackageManagerKind::Winget,
                "Mozilla.Firefox",
                FleetTargetScope::Building(mesh_a),
            ),
            (
                "apt-app",
                PackageManagerKind::Apt,
                "htop",
                FleetTargetScope::Machine(node_a),
            ),
            (
                "deb-app",
                PackageManagerKind::Deb,
                "/tmp/app.deb",
                FleetTargetScope::Tag("poste-soins".into()),
            ),
            (
                "pkg-app",
                PackageManagerKind::Pkg,
                "/tmp/app.pkg",
                FleetTargetScope::Group,
            ),
            (
                "brew-app",
                PackageManagerKind::Brew,
                "jq",
                FleetTargetScope::Group,
            ),
            (
                "hors-bat",
                PackageManagerKind::Apt,
                "vim",
                FleetTargetScope::Building(mesh_b),
            ),
            (
                "hors-machine",
                PackageManagerKind::Apt,
                "nano",
                FleetTargetScope::Machine(node_other),
            ),
        ] {
            let mut p = sample_pkg(id, mgr, loc, target);
            sign_package_spec(&admin, &mut p);
            policy.upsert_package(p);
        }

        // Paquet non approuvé sur ce nœud : doit être refusé fail-closed
        let mut bad_pkg = sample_pkg(
            "rogue-pkg",
            PackageManagerKind::Apt,
            "nc",
            FleetTargetScope::Group,
        );
        sign_package_spec(&rogue, &mut bad_pkg);
        policy.upsert_package(bad_pkg);

        let dir = tempfile::tempdir().unwrap();
        let runner = AppFleetRunner::new(
            mesh_a,
            node_a,
            vec!["tag:poste-soins".into()],
            vec![admin.public()],
            dir.path().to_path_buf(),
            true,
        );

        let summary = runner.apply_policy(&policy).unwrap();
        assert!(summary.dry_run);
        assert_eq!(summary.executed_actions, 0);
        assert_eq!(summary.rejected_untrusted, 1);
        assert_eq!(summary.planned_actions.len(), 6);
        assert!(!dir.path().join(FLEET_STATE_FILENAME).exists());

        let msi = summary
            .planned_actions
            .iter()
            .find(|a| a.target_id == "msi-app")
            .unwrap();
        assert_eq!(msi.program, "msiexec");
        assert_eq!(msi.args, vec!["/i", "C:\\app.msi", "/qn"]);

        let winget = summary
            .planned_actions
            .iter()
            .find(|a| a.target_id == "winget-app")
            .unwrap();
        assert_eq!(winget.program, "winget");
        assert_eq!(
            winget.args,
            vec!["install", "--exact", "--silent", "--id", "Mozilla.Firefox"]
        );

        let apt = summary
            .planned_actions
            .iter()
            .find(|a| a.target_id == "apt-app")
            .unwrap();
        assert_eq!(apt.program, "apt-get");
        assert_eq!(apt.args, vec!["install", "-y", "htop"]);

        let deb = summary
            .planned_actions
            .iter()
            .find(|a| a.target_id == "deb-app")
            .unwrap();
        assert_eq!(deb.program, "dpkg");
        assert_eq!(deb.args, vec!["-i", "/tmp/app.deb"]);

        let pkg = summary
            .planned_actions
            .iter()
            .find(|a| a.target_id == "pkg-app")
            .unwrap();
        assert_eq!(pkg.program, "installer");
        assert_eq!(pkg.args, vec!["-pkg", "/tmp/app.pkg", "-target", "/"]);

        let brew = summary
            .planned_actions
            .iter()
            .find(|a| a.target_id == "brew-app")
            .unwrap();
        assert_eq!(brew.program, "brew");
        assert_eq!(brew.args, vec!["install", "jq"]);
    }

    #[test]
    fn verification_sha256_artefact_local() {
        let admin = DeviceIdentity::generate().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let artifact = dir.path().join("payload.deb");
        let content = b"fake-deb-payload-rust-mesh";
        fs::write(&artifact, content).unwrap();
        let digest: [u8; 32] = Sha256::digest(content).into();

        let mut pkg_ok = sample_pkg(
            "local-deb",
            PackageManagerKind::Deb,
            &artifact.display().to_string(),
            FleetTargetScope::Group,
        );
        pkg_ok.sha256_hex = Some(encode_hex(&digest));
        sign_package_spec(&admin, &mut pkg_ok);

        let mut pkg_bad = pkg_ok.clone();
        pkg_bad.package_id = "local-deb-bad".into();
        pkg_bad.sha256_hex = Some("00".repeat(32));
        sign_package_spec(&admin, &mut pkg_bad);

        let mut pkg_missing = pkg_ok.clone();
        pkg_missing.package_id = "local-deb-missing".into();
        pkg_missing.source_locator = dir.path().join("absent.deb").display().to_string();
        sign_package_spec(&admin, &mut pkg_missing);

        let mut policy = AppFleetPolicy::default();
        policy.upsert_package(pkg_ok);
        policy.upsert_package(pkg_bad);
        policy.upsert_package(pkg_missing);

        let runner = AppFleetRunner::new(
            MeshId([1; 16]),
            NodeId([2; 16]),
            vec![],
            vec![admin.public()],
            dir.path().to_path_buf(),
            true,
        );
        let summary = runner.apply_policy(&policy).unwrap();
        assert_eq!(summary.planned_actions.len(), 1);
        assert_eq!(summary.planned_actions[0].target_id, "local-deb");
        assert_eq!(
            summary.rejected_untrusted, 2,
            "SHA-256 erroné ET fichier absent avec SHA-256 déclaré doivent tous deux échouer en fail-closed"
        );
    }

    #[test]
    fn idempotence_scripts_et_collecte_inventaire() {
        let admin = DeviceIdentity::generate().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran.txt");

        let mut script = sample_script(
            "init-marker",
            &format!("printf 'ok\\n' >> '{}'", marker.display()),
            FleetTargetScope::Group,
        );
        sign_admin_script(&admin, &mut script);

        let mut policy = AppFleetPolicy::default();
        policy.add_script(script);

        let node_id = NodeId([42; 16]);
        let runner = AppFleetRunner::new(
            MeshId([7; 16]),
            node_id,
            vec![],
            vec![admin.public()],
            dir.path().to_path_buf(),
            false,
        );

        let first = runner.apply_policy(&policy).unwrap();
        assert_eq!(first.executed_actions, 1);
        assert_eq!(first.skipped_idempotent, 0);

        let second = runner.apply_policy(&policy).unwrap();
        assert_eq!(second.executed_actions, 0);
        assert_eq!(second.skipped_idempotent, 1);
        assert_eq!(fs::read_to_string(&marker).unwrap(), "ok\n");

        let inv = collect_node_inventory(node_id, "0.14.0-test", dir.path());
        assert_eq!(inv.node_id, node_id);
        assert_eq!(inv.os, std::env::consts::OS);
        assert_eq!(inv.arch, std::env::consts::ARCH);
        assert!(inv.cpu_cores >= 1);
        assert!(!inv.hostname.is_empty());
        assert_eq!(inv.applied_script_ids, vec!["init-marker".to_string()]);
    }
}
