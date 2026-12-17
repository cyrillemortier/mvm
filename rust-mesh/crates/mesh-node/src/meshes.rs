//! Plusieurs meshes sur un même appareil (Contrats v31, fédération F1) : un répertoire d'état par mesh,
//! `<état>/meshes/<mesh_uuid>/`, contenant exactement ce que contenait l'ancien répertoire mono-mesh
//! (`mesh.toml`, `cert.toml`, `node.toml`, clés, `daemon.toml`, …). Chaque mesh a sa propre identité et son propre certificat.
//!
//! Ce module est de la logique de fichiers pure (aucun réseau) : migration de l'état mono-mesh, énumération, sélection par
//! nom/uuid, refus des chevauchements de plages, attribution du port UDP et du nom d'interface de chaque mesh.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use ipnet::Ipv4Net;
use mesh_core::MeshParams;

use super::{CERT_FILE, MESH_FILE, NODE_FILE, read_toml};

/// Sous-répertoire de l'état qui contient un répertoire par mesh.
pub const MESHES_DIR: &str = "meshes";
/// Marqueur de migration (dans `meshes/`) : un uuid par ligne, les meshes déjà migrés depuis la racine. Un mesh de la racine
/// qui y figure n'est jamais re-migré (un mesh quitté ne ressuscite pas).
pub const MIGRATED_MARKER: &str = ".migrated";
/// Préfixe des répertoires temporaires d'adhésion (ignorés par l'énumération).
pub const STAGING_PREFIX: &str = ".join-";

pub fn meshes_dir(state: &Path) -> PathBuf {
    state.join(MESHES_DIR)
}

pub fn mesh_dir(state: &Path, uuid: &str) -> PathBuf {
    meshes_dir(state).join(uuid)
}

/// Un mesh rejoint par cet appareil, d'après les fichiers de son répertoire (sans vérification de signature).
#[derive(Clone, Debug)]
pub struct MeshEntry {
    pub uuid: String,
    pub dir: PathBuf,
    pub params: MeshParams,
    pub node_name: String,
    pub mesh_ip: std::net::Ipv4Addr,
    pub listen_port: u16,
    pub interface: Option<String>,
}

impl MeshEntry {
    /// Lit `mesh.toml`, `cert.toml` et `node.toml` d'un répertoire de mesh.
    pub fn read(dir: &Path) -> Result<Self> {
        let params: MeshParams = read_toml(&dir.join(MESH_FILE))?;
        let cert: mesh_core::SignedCert = read_toml(&dir.join(CERT_FILE))?;
        let cfg: super::NodeConfig = read_toml(&dir.join(NODE_FILE))?;
        let body: mesh_core::MemberCert =
            cert.decode_unverified().map_err(|e| anyhow!("{} : certificat illisible ({e})", dir.display()))?;
        Ok(Self {
            uuid: params.mesh_id.uuid(),
            dir: dir.to_path_buf(),
            node_name: cfg.name.clone(),
            mesh_ip: body.mesh_ip,
            listen_port: cfg.listen_port,
            interface: cfg.interface.clone(),
            params,
        })
    }
}

/// Meshes déjà rejoints (répertoires `meshes/<uuid>/` complets), triés par uuid. Les répertoires temporaires (`.join-…`)
/// et ceux qui n'ont pas de `mesh.toml` + `cert.toml` sont ignorés.
pub fn list_meshes(state: &Path) -> Vec<MeshEntry> {
    let Ok(rd) = std::fs::read_dir(meshes_dir(state)) else { return Vec::new() };
    let mut v: Vec<MeshEntry> = rd
        .flatten()
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.') && e.path().is_dir())
        .filter(|e| e.path().join(MESH_FILE).exists() && e.path().join(CERT_FILE).exists())
        .filter_map(|e| MeshEntry::read(&e.path()).ok())
        .collect();
    v.sort_by(|a, b| a.uuid.cmp(&b.uuid));
    v
}

/// Copie récursive d'un répertoire (permissions des fichiers conservées : les clés restent en 0600).
fn copy_tree(src: &Path, dst: &Path, skip: &dyn Fn(&Path) -> bool) -> Result<()> {
    std::fs::create_dir_all(dst).with_context(|| format!("création de {}", dst.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o700));
    }
    for e in std::fs::read_dir(src).with_context(|| format!("lecture de {}", src.display()))? {
        let e = e?;
        let p = e.path();
        if skip(&p) {
            continue;
        }
        let t = dst.join(e.file_name());
        let ft = e.file_type()?;
        if ft.is_dir() {
            copy_tree(&p, &t, skip)?;
        } else if ft.is_file() {
            std::fs::copy(&p, &t).with_context(|| format!("copie de {}", p.display()))?;
        }
    }
    Ok(())
}

/// Migration transparente et idempotente de l'état mono-mesh (racine de l'état) vers `meshes/<uuid>/`.
///
/// - Rien à migrer (pas de `mesh.toml` + `cert.toml` à la racine) ou mesh déjà migré (listé dans le marqueur) : sans effet.
/// - Sinon l'état est COPIÉ (clés comprises) dans `meshes/<uuid>.tmp`, renommé en `meshes/<uuid>`, puis le marqueur est écrit.
///   Un arrêt en cours de route laisse au pire un `.tmp` repris au démarrage suivant.
/// - Les fichiers d'origine sont conservés à la racine : un démon plus ancien (retour arrière) retrouve son identité et son
///   mesh tels qu'ils étaient à la migration. Voir CONTRACTS v31 pour les limites du retour arrière.
///
/// Rend l'uuid migré, ou `None` si rien n'a été fait.
pub fn migrate_legacy(state: &Path) -> Result<Option<String>> {
    let root_has_mesh = state.join(MESH_FILE).exists() && state.join(CERT_FILE).exists();
    if !root_has_mesh {
        return Ok(None);
    }
    let params: MeshParams = read_toml(&state.join(MESH_FILE))?;
    let uuid = params.mesh_id.uuid();
    let marker = meshes_dir(state).join(MIGRATED_MARKER);
    let done = std::fs::read_to_string(&marker).unwrap_or_default();
    if done.lines().any(|l| l.trim() == uuid) {
        return Ok(None);
    }
    let dest = mesh_dir(state, &uuid);
    if !dest.exists() {
        let tmp = meshes_dir(state).join(format!("{uuid}.tmp"));
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp).with_context(|| format!("nettoyage de {}", tmp.display()))?;
        }
        let meshes = meshes_dir(state);
        let skip = move |p: &Path| p == meshes || p.file_name().is_some_and(|n| n == "status.json" || n == "status.json.tmp");
        copy_tree(state, &tmp, &skip)?;
        std::fs::rename(&tmp, &dest).with_context(|| format!("renommage vers {}", dest.display()))?;
    }
    std::fs::write(&marker, format!("{done}{uuid}\n")).with_context(|| format!("écriture de {}", marker.display()))?;
    Ok(Some(uuid))
}

/// Après `mesh leave` du mesh migré : retire à la racine les fichiers du mesh (`mesh.toml`, `cert.toml`) pour qu'un démon ancien
/// ne ressuscite pas un mesh quitté. Les clés restent (comme `mesh leave` les garde).
pub fn forget_legacy(state: &Path, uuid: &str) {
    let marker = meshes_dir(state).join(MIGRATED_MARKER);
    if std::fs::read_to_string(&marker).is_ok_and(|s| s.lines().any(|l| l.trim() == uuid)) {
        for f in [MESH_FILE, CERT_FILE, "revocations.toml"] {
            let _ = std::fs::remove_file(state.join(f));
        }
    }
}

/// Plage IPv4 ou préfixe ULA qui chevauche un mesh déjà rejoint : erreur claire (Contrats v31).
pub fn check_overlap(existing: &[MeshParams], new: &MeshParams) -> Result<()> {
    for m in existing {
        if m.mesh_id == new.mesh_id {
            bail!("cet appareil est déjà membre du mesh « {} » ({}) ; `mesh join --replace` pour le remplacer", m.name, m.mesh_id.uuid());
        }
        if ranges_overlap(&m.address_space, &new.address_space) {
            bail!(
                "la plage {} du mesh « {} » chevauche la plage {} du mesh « {} » déjà rejoint : deux meshes d'un même appareil doivent avoir des plages distinctes",
                new.address_space,
                new.name,
                m.address_space,
                m.name
            );
        }
        let (a, b) = (mesh_core::ipv6::mesh_prefix(&m.mesh_id), mesh_core::ipv6::mesh_prefix(&new.mesh_id));
        if a.contains(&b.network()) || b.contains(&a.network()) {
            bail!("le préfixe IPv6 {b} du mesh « {} » chevauche le préfixe {a} du mesh « {} » déjà rejoint", new.name, m.name);
        }
    }
    Ok(())
}

pub fn ranges_overlap(a: &Ipv4Net, b: &Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// Nom d'interface TUN du mesh d'indice `i` (0 = celui par défaut de l'OS). `None` : l'OS attribue (macOS).
pub fn interface_name_for(i: usize) -> Option<String> {
    if cfg!(target_os = "linux") {
        Some(format!("mesh{i}"))
    } else if cfg!(target_os = "windows") {
        Some(if i == 0 { "rust-mesh".to_string() } else { format!("rust-mesh-{i}") })
    } else {
        None
    }
}

/// Prend un port UDP et un nom d'interface libres parmi `others` (meshes déjà rejoints), les écrit dans le `node.toml` de
/// `dir` si ceux de l'adhésion sont déjà pris. Chaque mesh a ainsi son socket UDP et sa TUN (`mesh0`, `mesh1`…).
pub fn assign_port_and_interface(dir: &Path, others: &[MeshEntry]) -> Result<()> {
    let mut cfg: super::NodeConfig = read_toml(&dir.join(NODE_FILE))?;
    let used_ports: Vec<u16> = others.iter().map(|m| m.listen_port).collect();
    let default_if = |m: &MeshEntry| m.interface.clone().or_else(|| interface_name_for(0));
    let used_ifs: Vec<Option<String>> = others.iter().map(default_if).collect();
    let mut changed = false;
    if cfg.listen_port != 0 && used_ports.contains(&cfg.listen_port) {
        let mut p = cfg.listen_port;
        while used_ports.contains(&p) {
            p = p.checked_add(1).ok_or_else(|| anyhow!("aucun port UDP libre"))?;
        }
        cfg.listen_port = p;
        changed = true;
    }
    let mine = cfg.interface.clone().or_else(|| interface_name_for(0));
    if mine.is_some() && used_ifs.contains(&mine) {
        let mut i = 1;
        let name = loop {
            let n = interface_name_for(i);
            if !used_ifs.contains(&n) {
                break n;
            }
            i += 1;
        };
        cfg.interface = name;
        changed = true;
    }
    if changed {
        super::write_toml(&dir.join(NODE_FILE), &cfg)?;
    }
    Ok(())
}

/// Sortie Internet active (choisie) dans ce mesh ? (`node.toml` : nom(s), « toutes » ou ancien `node_id`.)
pub fn exit_active(dir: &Path) -> bool {
    read_toml::<super::NodeConfig>(&dir.join(NODE_FILE)).is_ok_and(|c| c.exit_all || !c.exit_names.is_empty() || c.exit_node.is_some())
}

/// Cherche un mesh par nom exact, uuid complet ou préfixe d'uuid (4 caractères ou plus). Erreur claire si absent ou ambigu.
pub fn resolve<'a>(meshes: &'a [MeshEntry], sel: &str) -> Result<&'a MeshEntry> {
    let s = sel.trim();
    let lower = s.to_ascii_lowercase();
    let by_name: Vec<&MeshEntry> = meshes.iter().filter(|m| m.params.name == s).collect();
    let hits: Vec<&MeshEntry> = if !by_name.is_empty() {
        by_name
    } else {
        meshes.iter().filter(|m| m.uuid == lower || (lower.len() >= 4 && m.uuid.starts_with(&lower))).collect()
    };
    match hits.as_slice() {
        [m] => Ok(m),
        [] => bail!("aucun mesh « {s} » sur cet appareil (`mesh meshes` : {})", names(meshes)),
        _ => bail!("« {s} » désigne plusieurs meshes : utilisez l'uuid complet (`mesh meshes`)"),
    }
}

/// Mesh visé quand aucun n'est précisé : le seul mesh, sinon erreur claire qui liste les choix.
pub fn default_mesh(meshes: &[MeshEntry]) -> Result<&MeshEntry> {
    match meshes {
        [m] => Ok(m),
        [] => bail!("aucun mesh : rejoignez-en un avec `mesh join <lien>`"),
        _ => bail!("plusieurs meshes sur cet appareil ({}) : précisez --mesh <nom|uuid>", names(meshes)),
    }
}

fn names(meshes: &[MeshEntry]) -> String {
    meshes.iter().map(|m| m.params.name.clone()).collect::<Vec<_>>().join(", ")
}

/// Adopte un répertoire d'adhésion terminée (`staging`, mesh + certificat déjà écrits) : refuse un chevauchement avec les
/// meshes déjà rejoints, attribue port et interface, puis le renomme en `meshes/<uuid>/`. Rend l'entrée du nouveau mesh.
pub fn adopt(state: &Path, staging: &Path) -> Result<MeshEntry> {
    let new = MeshEntry::read(staging)?;
    let others = list_meshes(state);
    let params: Vec<MeshParams> = others.iter().map(|m| m.params.clone()).collect();
    check_overlap(&params, &new.params)?;
    assign_port_and_interface(staging, &others)?;
    let dest = mesh_dir(state, &new.uuid);
    if dest.exists() {
        bail!("le répertoire {} existe déjà", dest.display());
    }
    std::fs::rename(staging, &dest).with_context(|| format!("renommage vers {}", dest.display()))?;
    MeshEntry::read(&dest)
}

/// Nouveau répertoire temporaire d'adhésion `meshes/.join-<n>/`.
pub fn new_staging(state: &Path) -> Result<PathBuf> {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let p = meshes_dir(state).join(format!("{STAGING_PREFIX}{n:x}"));
    std::fs::create_dir_all(&p).with_context(|| format!("création de {}", p.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(meshes_dir(state), std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700));
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InitOptions, init_mesh};

    fn init(dir: &Path, name: &str, cidr: &str, port: u16) -> mesh_core::MemberCert {
        init_mesh(dir, &InitOptions { mesh_name: name.into(), cidr: cidr.parse().unwrap(), node_name: "n".into(), listen_port: port, routes: vec![] }).unwrap()
    }

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-meshes-{tag}-{}-{:x}", std::process::id(), mesh_core::now_secs() ^ rand_u64()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    fn rand_u64() -> u64 {
        let id = mesh_core::MeshId::random().unwrap();
        u64::from_le_bytes(id.0[..8].try_into().unwrap())
    }

    #[test]
    fn migration_mono_mesh_vers_meshes_uuid_idempotente() {
        let st = tmp("mig");
        let cert = init(&st, "maison", "10.70.0.0/16", 51820);
        let uuid = read_toml::<MeshParams>(&st.join("mesh.toml")).unwrap().mesh_id.uuid();
        assert!(list_meshes(&st).is_empty(), "rien dans meshes/ avant migration");
        let id_before = std::fs::read(st.join("identity.key")).unwrap();

        assert_eq!(migrate_legacy(&st).unwrap().as_deref(), Some(uuid.as_str()));
        let l = list_meshes(&st);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].uuid, uuid);
        assert_eq!(l[0].mesh_ip, cert.mesh_ip);
        // même identité (copiée), le nœud se charge depuis le nouveau répertoire
        assert_eq!(std::fs::read(mesh_dir(&st, &uuid).join("identity.key")).unwrap(), id_before);
        let n = crate::load(&mesh_dir(&st, &uuid)).unwrap();
        assert_eq!(n.cert_body.node_id, cert.node_id);
        // retour arrière : l'ancien état reste lisible à la racine, même identité
        assert_eq!(crate::load(&st).unwrap().cert_body.node_id, cert.node_id);
        assert_eq!(std::fs::read(st.join("identity.key")).unwrap(), id_before);

        // idempotence : second appel sans effet, même si un fichier a changé dans le nouveau répertoire
        std::fs::write(mesh_dir(&st, &uuid).join("daemon.toml"), "want_up = true\n").unwrap();
        assert_eq!(migrate_legacy(&st).unwrap(), None);
        assert_eq!(std::fs::read_to_string(mesh_dir(&st, &uuid).join("daemon.toml")).unwrap(), "want_up = true\n");
        // un mesh quitté (supprimé de meshes/) n'est pas ressuscité par la racine
        std::fs::remove_dir_all(mesh_dir(&st, &uuid)).unwrap();
        assert_eq!(migrate_legacy(&st).unwrap(), None);
        assert!(list_meshes(&st).is_empty());
        let _ = std::fs::remove_dir_all(&st);
    }

    #[test]
    fn migration_sans_etat_ne_fait_rien() {
        let st = tmp("vide");
        assert_eq!(migrate_legacy(&st).unwrap(), None);
        assert!(!meshes_dir(&st).exists());
        let _ = std::fs::remove_dir_all(&st);
    }

    #[test]
    fn migration_reprend_apres_un_tmp_orphelin() {
        let st = tmp("tmp");
        init(&st, "m", "10.71.0.0/16", 51820);
        let uuid = read_toml::<MeshParams>(&st.join("mesh.toml")).unwrap().mesh_id.uuid();
        std::fs::create_dir_all(meshes_dir(&st).join(format!("{uuid}.tmp"))).unwrap();
        std::fs::write(meshes_dir(&st).join(format!("{uuid}.tmp")).join("junk"), "x").unwrap();
        assert!(migrate_legacy(&st).unwrap().is_some());
        assert!(!mesh_dir(&st, &uuid).join("junk").exists());
        let _ = std::fs::remove_dir_all(&st);
    }

    #[test]
    fn forget_legacy_retire_le_mesh_de_la_racine() {
        let st = tmp("forget");
        init(&st, "m", "10.71.0.0/16", 51820);
        let uuid = migrate_legacy(&st).unwrap().unwrap();
        forget_legacy(&st, &uuid);
        assert!(!st.join("mesh.toml").exists());
        assert!(st.join("identity.key").exists(), "les clés restent");
        let _ = std::fs::remove_dir_all(&st);
    }

    #[test]
    fn chevauchement_de_plage_refuse_et_distincts_acceptes() {
        let (a, b, c) = (tmp("a"), tmp("b"), tmp("c"));
        init(&a, "maison", "10.70.0.0/16", 51820);
        init(&b, "bureau", "10.70.128.0/17", 51820);
        init(&c, "asso", "10.71.0.0/16", 51820);
        let p = |d: &Path| read_toml::<MeshParams>(&d.join("mesh.toml")).unwrap();
        let e = check_overlap(&[p(&a)], &p(&b)).unwrap_err().to_string();
        assert!(e.contains("chevauche") && e.contains("maison") && e.contains("bureau"), "{e}");
        check_overlap(&[p(&a)], &p(&c)).unwrap();
        // même mesh deux fois
        assert!(check_overlap(&[p(&a)], &p(&a)).unwrap_err().to_string().contains("déjà membre"));
        for d in [a, b, c] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn adoption_attribue_port_et_interface_distincts() {
        let st = tmp("adopt");
        init(&st, "maison", "10.70.0.0/16", 51820);
        migrate_legacy(&st).unwrap();
        let s2 = new_staging(&st).unwrap();
        init(&s2, "bureau", "10.71.0.0/16", 51820);
        let e = adopt(&st, &s2).unwrap();
        assert_eq!(e.dir, mesh_dir(&st, &e.uuid));
        assert_eq!(e.listen_port, 51821);
        if cfg!(target_os = "linux") {
            assert_eq!(e.interface.as_deref(), Some("mesh1"));
        }
        assert_eq!(list_meshes(&st).len(), 2);
        // un troisième chevauchant le premier est refusé et reste en préparation
        let s3 = new_staging(&st).unwrap();
        init(&s3, "doublon", "10.70.4.0/24", 51820);
        let err = adopt(&st, &s3).unwrap_err().to_string();
        assert!(err.contains("chevauche"), "{err}");
        assert!(s3.exists());
        assert_eq!(list_meshes(&st).len(), 2);
        let _ = std::fs::remove_dir_all(&st);
    }

    #[test]
    fn selection_par_nom_uuid_et_ambiguite() {
        let st = tmp("sel");
        init(&st, "maison", "10.70.0.0/16", 51820);
        migrate_legacy(&st).unwrap();
        let s2 = new_staging(&st).unwrap();
        init(&s2, "bureau", "10.71.0.0/16", 51820);
        adopt(&st, &s2).unwrap();
        let l = list_meshes(&st);
        assert_eq!(resolve(&l, "bureau").unwrap().params.name, "bureau");
        let maison = l.iter().find(|m| m.params.name == "maison").unwrap();
        assert_eq!(resolve(&l, &maison.uuid).unwrap().uuid, maison.uuid);
        assert_eq!(resolve(&l, &maison.uuid[..8]).unwrap().uuid, maison.uuid);
        assert!(resolve(&l, "inconnu").is_err());
        let e = default_mesh(&l).unwrap_err().to_string();
        assert!(e.contains("--mesh") && e.contains("maison") && e.contains("bureau"), "{e}");
        assert_eq!(default_mesh(&l[..1]).unwrap().uuid, l[0].uuid);
        assert!(default_mesh(&[]).is_err());
        let _ = std::fs::remove_dir_all(&st);
    }

    #[test]
    fn une_seule_sortie_detectee() {
        let st = tmp("exit");
        init(&st, "m", "10.70.0.0/16", 51820);
        assert!(!exit_active(&st));
        crate::set_exit_choice(&st, vec!["paris".into()], false, None).unwrap();
        assert!(exit_active(&st));
        let _ = std::fs::remove_dir_all(&st);
    }
}
