//! Signature à seuil FROST 2-sur-3 branchée à l'autorité, parts de secours (RTS) et récupération après perte du quorum (Contrats v13/v37).
//!
//! - En fonctionnement normal par seuil, aucune réplique ne détient `authority/authority.key` : chaque votant ne détient que sa
//!   part locale (`authority/frost-share.toml`, mode 0600, jamais incluse dans `STATE_FILES`), tandis que le paquet public du
//!   groupe (`authority/frost-public.toml`) est répliqué.
//! - Avant de proposer une commande au journal Raft, le leader pré-calcule les signatures d'autorité (certificat, liste de
//!   révocation, contexte) par seuil 2-sur-3 et les embarque dans [`super::authority::AuthCmd::PreSigned`]. Chaque réplique
//!   vérifie et applique ces signatures de façon 100 % déterministe sans détenir la clé complète.
//! - Deux détenteurs de parts peuvent émettre une part de secours (`id >= 4`) par partage réparable (RTS, [`issue_backup_share`])
//!   sans jamais reconstituer la clé privée.
//! - Après une perte totale du quorum en mémoire, deux parts de secours permettent de reconstruire l'état de l'autorité
//!   (`authority/ipam.toml`, `revocations.toml`, `authority/federation.toml`, `authority/ctxinfo.toml`) à partir du dernier
//!   `context.toml` signé et de signer un nouveau contexte de version supérieure ([`recover_with_shares`]).

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, anyhow, bail};
use mesh_core::{
    ByteBuf, Invite, InviteBody, Key32, MemberCert, MeshContext, MeshParams, RevocationList, Sig64, SignedCert,
    SignedContext, SignedRevocationList, sig_context, to_cbor,
};
use mesh_crypto::threshold::{
    self,
    frost::{
        Identifier,
        keys::{KeyPackage, PublicKeyPackage, dkg},
    },
};
use serde::{Deserialize, Serialize};

use super::{
    AUTHORITY_CERT_FILE, AUTHORITY_KEY_FILE, AUTHORITY_KEY_SEALED, CERT_FILE, IDENTITY_FILE, INVITES_FILE, IPAM_FILE,
    InitOptions, Ipam, IssuedNode, MESH_FILE, NODE_FILE, OIDC_FILE, REVOCATIONS_FILE, default_port, ensure_dir,
    ensure_node_config, init_mesh, load_authority_key, load_context, load_revocations, read_toml,
    write_bytes_secret, write_toml,
};

mod hex {
    use anyhow::{Result, anyhow, bail};

    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        let b = bytes.as_ref();
        let mut s = String::with_capacity(b.len() * 2);
        for &x in b {
            use std::fmt::Write;
            let _ = write!(s, "{x:02x}");
        }
        s
    }

    pub fn decode(s: &str) -> Result<Vec<u8>> {
        if !s.len().is_multiple_of(2) {
            bail!("longueur hexadécimale impaire");
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow!("{e}")))
            .collect()
    }
}

/// Part locale d'un votant (mode 0600). JAMAIS incluse dans `STATE_FILES` de l'instantané Raft.
pub const FROST_SHARE_FILE: &str = "authority/frost-share.toml";
/// Paquet public du groupe FROST (répliqué dans `STATE_FILES`).
pub const FROST_PUBLIC_FILE: &str = "authority/frost-public.toml";

/// Part de clé FROST (votant `1..=3` ou part de secours `>= 4`) sérialisée en TOML (mode 0600).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostShareBundle {
    pub mesh_id: String,
    pub share_id: u16,
    pub key_package_hex: String,
    pub public_package_hex: String,
}

impl FrostShareBundle {
    /// Décode la part privée (`KeyPackage`) et le paquet public du groupe (`PublicKeyPackage`).
    pub fn decode(&self) -> Result<(KeyPackage, PublicKeyPackage)> {
        let kb = hex::decode(self.key_package_hex.trim()).context("key_package_hex invalide")?;
        let pb = hex::decode(self.public_package_hex.trim()).context("public_package_hex invalide")?;
        let kp = threshold::decode_key_package(&kb).map_err(|e| anyhow!("{e}"))?;
        let pp = threshold::decode_public_package(&pb).map_err(|e| anyhow!("{e}"))?;
        if *kp.identifier() != threshold::id(self.share_id).map_err(|e| anyhow!("{e}"))? {
            bail!("identifiant de la part ({}) incohérent avec le paquet de clé", self.share_id);
        }
        Ok((kp, pp))
    }

    /// Clé publique Ed25519 du groupe FROST (`authority_key`).
    pub fn group_key(&self) -> Result<Key32> {
        let (_, pp) = self.decode()?;
        threshold::group_key(&pp).map_err(|e| anyhow!("{e}"))
    }

    /// Écrit la part en TOML avec les permissions 0600.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_dir(parent)?;
        }
        let text = toml::to_string_pretty(self).context("sérialisation TOML de la part FROST")?;
        write_bytes_secret(path, text.as_bytes())
    }

    /// Lit une part depuis un fichier TOML.
    pub fn load(path: &Path) -> Result<Self> {
        read_toml(path)
    }
}

/// Paquet public du groupe FROST stocké dans `authority/frost-public.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostPublicBundle {
    pub mesh_id: String,
    pub group_key: Key32,
    pub min_signers: u16,
    pub max_signers: u16,
    pub public_package_hex: String,
}

impl FrostPublicBundle {
    pub fn from_package(mesh_id: &str, min_signers: u16, max_signers: u16, public: &PublicKeyPackage) -> Result<Self> {
        let group_key = threshold::group_key(public).map_err(|e| anyhow!("{e}"))?;
        let bytes = threshold::encode_public_package(public).map_err(|e| anyhow!("{e}"))?;
        Ok(Self {
            mesh_id: mesh_id.to_string(),
            group_key,
            min_signers,
            max_signers,
            public_package_hex: hex::encode(bytes),
        })
    }

    pub fn decode(&self) -> Result<PublicKeyPackage> {
        let bytes = hex::decode(self.public_package_hex.trim()).context("public_package_hex invalide")?;
        threshold::decode_public_package(&bytes).map_err(|e| anyhow!("{e}"))
    }

    pub fn load(dir: &Path) -> Option<Self> {
        read_toml(&dir.join(FROST_PUBLIC_FILE)).ok()
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        write_toml(&dir.join(FROST_PUBLIC_FILE), self)
    }
}

/// Fonction de signature d'autorité à seuil : `(ctx, msg) -> Result<Sig64, String>`.
pub type ThresholdSignFn = Arc<dyn Fn(&[u8], &[u8]) -> std::result::Result<Sig64, String> + Send + Sync>;

type SignerMap = HashMap<PathBuf, (Key32, ThresholdSignFn)>;
type PresignedList = Vec<(Vec<u8>, Sig64)>;

static FROST_SIGNERS: RwLock<Option<SignerMap>> = RwLock::new(None);

thread_local! {
    /// Signatures pré-calculées installées pendant `apply_cmd(dir, AuthCmd::PreSigned { .. })`.
    static PRESIGNED: RefCell<Option<PresignedList>> = const { RefCell::new(None) };
    /// Enregistrement des signatures produites pendant le pré-calcul sur le leader avant soumission Raft.
    static RECORDING: RefCell<Option<(PathBuf, PresignedList)>> = const { RefCell::new(None) };
}

fn canon(dir: &Path) -> PathBuf {
    dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf())
}

/// Enregistre (ou retire avec `None`) le signataire FROST à seuil pour un répertoire d'état.
pub fn set_frost_signer(dir: &Path, group_key: Key32, f: Option<ThresholdSignFn>) {
    let mut g = FROST_SIGNERS.write().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    match f {
        Some(f) => m.insert(canon(dir), (group_key, f)),
        None => m.remove(&canon(dir)),
    };
}

/// Vrai si un signataire FROST à seuil est enregistré pour `dir`.
pub fn has_frost_signer(dir: &Path) -> bool {
    let c = canon(dir);
    FROST_SIGNERS.read().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|m| m.contains_key(&c))
}

fn get_frost_signer(dir: &Path) -> Option<(Key32, ThresholdSignFn)> {
    let c = canon(dir);
    FROST_SIGNERS.read().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(&c).cloned())
}

/// Crée un `(Key32, ThresholdSignFn)` qui signe par seuil (2 parts sur 3) avec `mesh_crypto::threshold::sign_with`.
pub fn frost_signer_from_shares(shares: Vec<KeyPackage>, public: PublicKeyPackage) -> Result<(Key32, ThresholdSignFn)> {
    if shares.len() < 2 {
        bail!("au moins 2 parts FROST sont requises pour signer");
    }
    let mut pub_pkg = public;
    for k in &shares {
        pub_pkg = threshold::with_backup(&pub_pkg, k);
    }
    let group = threshold::group_key(&pub_pkg).map_err(|e| anyhow!("{e}"))?;
    let shares = Arc::new(shares);
    let pub_pkg = Arc::new(pub_pkg);
    let f: ThresholdSignFn = Arc::new(move |ctx: &[u8], msg: &[u8]| {
        let refs: Vec<&KeyPackage> = shares.iter().take(2).collect();
        threshold::sign_with(&refs, &pub_pkg, ctx, msg).map_err(|e| e.to_string())
    });
    Ok((group, f))
}

/// Crée un `(Key32, ThresholdSignFn)` à partir de deux (ou plus) [`FrostShareBundle`].
pub fn frost_signer_from_bundles(bundles: &[FrostShareBundle]) -> Result<(Key32, ThresholdSignFn)> {
    if bundles.len() < 2 {
        bail!("au moins 2 parts FROST sont requises");
    }
    let mut keys = Vec::with_capacity(bundles.len());
    let mut public: Option<PublicKeyPackage> = None;
    for b in bundles {
        let (k, p) = b.decode()?;
        public = Some(match public {
            None => threshold::with_backup(&p, &k),
            Some(cur) => {
                if threshold::group_key(&cur).map_err(|e| anyhow!("{e}"))? != threshold::group_key(&p).map_err(|e| anyhow!("{e}"))? {
                    bail!("les parts FROST n'ont pas la même clé de groupe");
                }
                threshold::with_backup(&cur, &k)
            }
        });
        keys.push(k);
    }
    frost_signer_from_shares(keys, public.expect("au moins 2 parts"))
}

/// Vrai si ce répertoire peut agir comme autorité pour `mesh` :
/// signature pré-calculée active (`PRESIGNED`), signataire à seuil enregistré (`FROST_SIGNERS`), ou clé d'autorité classique.
pub fn has_authority_capability(dir: &Path, mesh: &MeshParams) -> bool {
    if PRESIGNED.with(|p| p.borrow().is_some()) {
        return true;
    }
    let eff_dir = RECORDING.with(|r| r.borrow().as_ref().map(|(d, _)| d.clone())).unwrap_or_else(|| canon(dir));
    if get_frost_signer(&eff_dir).is_some_and(|(gk, _)| gk == mesh.authority_key) {
        return true;
    }
    if get_frost_signer(dir).is_some_and(|(gk, _)| gk == mesh.authority_key) {
        return true;
    }
    load_authority_key(&eff_dir, mesh).is_ok() || load_authority_key(dir, mesh).is_ok()
}

/// Signe `(ctx, msg)` au nom de l'autorité du mesh :
/// 1. Si une signature pré-calculée (`PRESIGNED`) correspond à `[ctx, msg]`, la vérifie avec `mesh.authority_key` et la renvoie.
/// 2. Sinon, si un signataire à seuil (`FROST_SIGNERS`) est enregistré pour `dir` (avec `group_key == mesh.authority_key`), l'appelle.
/// 3. Sinon, repli sur `load_authority_key(dir, mesh)?.sign(ctx, msg)`.
pub fn sign_authority(dir: &Path, mesh: &MeshParams, ctx: &[u8], msg: &[u8]) -> Result<Sig64> {
    let mut payload = Vec::with_capacity(ctx.len() + msg.len());
    payload.extend_from_slice(ctx);
    payload.extend_from_slice(msg);

    if let Some(sig) = PRESIGNED.with(|p| {
        p.borrow()
            .as_ref()
            .and_then(|list| list.iter().find(|(bytes, _)| bytes == &payload).map(|(_, s)| *s))
    }) {
        mesh_crypto::verify(&mesh.authority_key, ctx, msg, &sig)
            .map_err(|e| anyhow!("signature pré-calculée invalide pour la clé d'autorité : {e}"))?;
        return Ok(sig);
    }

    let eff_dir = RECORDING.with(|r| r.borrow().as_ref().map(|(d, _)| d.clone())).unwrap_or_else(|| canon(dir));
    let signer = get_frost_signer(&eff_dir).or_else(|| get_frost_signer(dir));
    let sig = match signer {
        Some((gk, sign_fn)) if gk == mesh.authority_key => {
            let s = sign_fn(ctx, msg).map_err(|e| anyhow!("signature à seuil FROST : {e}"))?;
            mesh_crypto::verify(&mesh.authority_key, ctx, msg, &s)
                .map_err(|e| anyhow!("signature FROST invalide : {e}"))?;
            s
        }
        _ => {
            let id = load_authority_key(&eff_dir, mesh).or_else(|_| load_authority_key(dir, mesh))?;
            id.sign(ctx, msg)
        }
    };

    RECORDING.with(|r| {
        if let Some((_, list)) = r.borrow_mut().as_mut() {
            list.push((payload, sig));
        }
    });
    Ok(sig)
}

/// Signe un certificat de membre via [`sign_authority`].
pub fn sign_cert_with(dir: &Path, mesh: &MeshParams, cert: &MemberCert) -> Result<SignedCert> {
    let body = to_cbor(cert)?;
    let signature = sign_authority(dir, mesh, sig_context::MEMBER_CERT, &body)?;
    Ok(SignedCert { body: ByteBuf(body), signature })
}

/// Signe une liste de révocation via [`sign_authority`].
pub fn sign_revocations_with(dir: &Path, mesh: &MeshParams, list: &RevocationList) -> Result<SignedRevocationList> {
    let body = to_cbor(list)?;
    let signature = sign_authority(dir, mesh, sig_context::REVOCATION_LIST, &body)?;
    Ok(SignedRevocationList { body: ByteBuf(body), signature })
}

/// Signe un contexte du mesh via [`sign_authority`].
pub fn sign_context_with(dir: &Path, mesh: &MeshParams, ctx: &MeshContext) -> Result<SignedContext> {
    let body = to_cbor(ctx)?;
    if body.len() > mesh_core::MAX_CONTEXT_BYTES {
        bail!("contexte de plus de {} octets", mesh_core::MAX_CONTEXT_BYTES);
    }
    let signature = sign_authority(dir, mesh, sig_context::MESH_CONTEXT, &body)?;
    Ok(SignedContext { body: ByteBuf(body), signature })
}

/// Signe une invitation via [`sign_authority`].
pub fn sign_invite_with(dir: &Path, mesh: &MeshParams, body: &InviteBody) -> Result<Invite> {
    let bytes = to_cbor(body)?;
    let signature = sign_authority(dir, mesh, sig_context::INVITE, &bytes)?;
    Ok(Invite { body: ByteBuf(bytes), signature })
}

pub(crate) struct PresignedGuard;

impl Drop for PresignedGuard {
    fn drop(&mut self) {
        PRESIGNED.with(|p| *p.borrow_mut() = None);
    }
}

pub(crate) fn install_presigned(sigs: Vec<(Vec<u8>, Sig64)>) -> PresignedGuard {
    PRESIGNED.with(|p| *p.borrow_mut() = Some(sigs));
    PresignedGuard
}

struct RecordingGuard;

impl RecordingGuard {
    fn start(origin: PathBuf) -> Self {
        RECORDING.with(|r| *r.borrow_mut() = Some((origin, Vec::new())));
        Self
    }
    fn finish(self) -> Vec<(Vec<u8>, Sig64)> {
        RECORDING.with(|r| r.borrow_mut().take().map(|(_, v)| v).unwrap_or_default())
    }
}

impl Drop for RecordingGuard {
    fn drop(&mut self) {
        RECORDING.with(|r| *r.borrow_mut() = None);
    }
}

/// Pré-calcule toutes les signatures d'autorité (certificat, liste de révocation, contexte) d'une commande [`super::authority::AuthCmd`]
/// sur une copie éphémère de `dir` (sans muter `dir`), et renvoie [`super::authority::AuthCmd::PreSigned`].
pub fn presign_cmd(dir: &Path, cmd: super::authority::AuthCmd) -> Result<super::authority::AuthCmd> {
    use super::authority::AuthCmd;
    if matches!(cmd, AuthCmd::PreSigned { .. } | AuthCmd::Files { .. } | AuthCmd::Ext { .. }) {
        return Ok(cmd);
    }
    // Créer le dossier éphémère à l'intérieur de `dir` (déjà en 0o700) plutôt que dans `/tmp`,
    // avec un guard RAII garantissant sa suppression même en cas d'erreur ou de panique.
    struct CleanupDir(std::path::PathBuf);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let scratch = dir.join(format!(
        ".presign-{}-{}",
        std::process::id(),
        mesh_core::NodeId::random()?.short()
    ));
    ensure_dir(&scratch)?;
    let _cleanup = CleanupDir(scratch.clone());
    ensure_dir(&scratch.join("authority"))?;
    const COPY_FILES: [&str; 17] = [
        MESH_FILE,
        NODE_FILE,
        CERT_FILE,
        AUTHORITY_CERT_FILE,
        IDENTITY_FILE,
        REVOCATIONS_FILE,
        IPAM_FILE,
        INVITES_FILE,
        OIDC_FILE,
        "authority/portal-codes.json",
        super::context::CONTEXT_FILE,
        super::context::CONTEXT_INFO_FILE,
        super::federation::FEDERATION_FILE,
        FROST_PUBLIC_FILE,
        FROST_SHARE_FILE,
        AUTHORITY_KEY_FILE,
        AUTHORITY_KEY_SEALED,
    ];
    for f in COPY_FILES {
        let src = dir.join(f);
        if src.exists() {
            let dst = scratch.join(f);
            if let Some(p) = dst.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            let _ = std::fs::copy(&src, &dst);
        }
    }
    let rec = RecordingGuard::start(canon(dir));
    let reply = super::authority::apply_cmd(&scratch, cmd.clone());
    let sigs = rec.finish();
    let _ = std::fs::remove_dir_all(&scratch);
    if let Some(e) = reply.error {
        bail!("{e}");
    }
    Ok(AuthCmd::PreSigned { cmd: Box::new(cmd), sigs })
}

pub(crate) fn presign_if_needed(dir: &Path, cmd: super::authority::AuthCmd) -> std::result::Result<super::authority::AuthCmd, String> {
    if !has_frost_signer(dir) {
        return Ok(cmd);
    }
    presign_cmd(dir, cmd).map_err(|e| format!("{e:#}"))
}

// ---------------------------------------------------------------------------
// DKG 2-sur-3, parts de secours (RTS) et récupération après perte du quorum
// ---------------------------------------------------------------------------

/// Exécute un DKG 2-sur-3 complet (`dkg_part1`, `dkg_part2`, `dkg_part3`).
fn run_dkg_2_of_3() -> Result<(BTreeMap<u16, KeyPackage>, PublicKeyPackage)> {
    let ids = [1u16, 2, 3];
    let mut r1 = BTreeMap::new();
    for i in ids {
        r1.insert(i, threshold::dkg_part1(i, 3, 2).map_err(|e| anyhow!("{e}"))?);
    }
    let mut r2s = BTreeMap::new();
    let mut inbox: BTreeMap<u16, BTreeMap<Identifier, dkg::round2::Package>> = BTreeMap::new();
    for i in ids {
        let mut others = BTreeMap::new();
        for j in ids.iter().copied().filter(|j| *j != i) {
            others.insert(threshold::id(j).map_err(|e| anyhow!("{e}"))?, r1[&j].package.clone());
        }
        let (sec, out) = threshold::dkg_part2(r1[&i].secret.clone(), &others).map_err(|e| anyhow!("{e}"))?;
        r2s.insert(i, sec);
        for (to, pkg) in out {
            let to_n = ids
                .iter()
                .copied()
                .find(|n| threshold::id(*n).ok() == Some(to))
                .ok_or_else(|| anyhow!("destinataire DKG inconnu"))?;
            inbox.entry(to_n).or_default().insert(threshold::id(i).map_err(|e| anyhow!("{e}"))?, pkg);
        }
    }
    let mut keys = BTreeMap::new();
    let mut public = None;
    for i in ids {
        let mut others = BTreeMap::new();
        for j in ids.iter().copied().filter(|j| *j != i) {
            others.insert(threshold::id(j).map_err(|e| anyhow!("{e}"))?, r1[&j].package.clone());
        }
        let (k, p) = threshold::dkg_part3(&r2s[&i], &others, &inbox[&i]).map_err(|e| anyhow!("{e}"))?;
        keys.insert(i, k);
        public = Some(p);
    }
    Ok((keys, public.expect("3 participants")))
}

/// Initialise un quorum FROST 2-sur-3 pour `dir` :
/// - exécute le DKG 2-sur-3 (3 tours) ;
/// - met à jour `mesh.authority_key` avec la clé publique du groupe FROST (ou initialise un mesh s'il n'existait pas) ;
/// - écrit `authority/frost-public.toml` et `authority/frost-share.toml` (part 1, mode 0600) ;
/// - supprime `authority/authority.key` et `authority/authority.key.sealed` s'ils existent ;
/// - enregistre le signataire à seuil 2-sur-3 pour `dir`, re-signe le certificat local et le contexte, et renvoie les 3 [`FrostShareBundle`].
pub fn init_frost_quorum(dir: &Path) -> Result<Vec<FrostShareBundle>> {
    ensure_dir(dir)?;
    if !dir.join(MESH_FILE).exists() {
        init_mesh(
            dir,
            &InitOptions {
                mesh_name: "frost-mesh".into(),
                cidr: "10.73.0.0/16".parse().expect("cidr"),
                node_name: "voter-1".into(),
                listen_port: default_port(),
                routes: Vec::new(),
            },
        )?;
    }
    let (keys, public) = run_dkg_2_of_3()?;
    let group_key = threshold::group_key(&public).map_err(|e| anyhow!("{e}"))?;

    let mut mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    mesh.authority_key = group_key;
    write_toml(&dir.join(MESH_FILE), &mesh)?;

    // Aucune clé d'autorité complète ne subsiste sur disque.
    let _ = std::fs::remove_file(dir.join(AUTHORITY_KEY_FILE));
    let _ = std::fs::remove_file(dir.join(AUTHORITY_KEY_SEALED));

    let pub_hex = hex::encode(threshold::encode_public_package(&public).map_err(|e| anyhow!("{e}"))?);
    let mut bundles = Vec::with_capacity(3);
    for i in [1u16, 2, 3] {
        let key_hex = hex::encode(threshold::encode_key_package(&keys[&i]).map_err(|e| anyhow!("{e}"))?);
        bundles.push(FrostShareBundle {
            mesh_id: mesh.mesh_id.to_string(),
            share_id: i,
            key_package_hex: key_hex,
            public_package_hex: pub_hex.clone(),
        });
    }

    let pub_bundle = FrostPublicBundle::from_package(&mesh.mesh_id.to_string(), 2, 3, &public)?;
    pub_bundle.save(dir)?;
    bundles[0].save(&dir.join(FROST_SHARE_FILE))?;

    let (gk, signer) = frost_signer_from_shares(vec![keys[&1].clone(), keys[&2].clone()], public)?;
    set_frost_signer(dir, gk, Some(signer));

    // Re-signe le certificat local et la liste de révocation éventuelle avec la clé de groupe FROST, puis reconstruit le contexte.
    if let Ok(signed) = read_toml::<SignedCert>(&dir.join(CERT_FILE))
        && let Ok(cert) = signed.decode_unverified()
    {
        let resigned = sign_cert_with(dir, &mesh, &cert)?;
        write_toml(&dir.join(CERT_FILE), &resigned)?;
    }
    if let Ok(signed_crl) = read_toml::<SignedRevocationList>(&dir.join(REVOCATIONS_FILE))
        && let Ok(list) = signed_crl.decode_unverified()
    {
        let resigned_crl = sign_revocations_with(dir, &mesh, &list)?;
        write_toml(&dir.join(REVOCATIONS_FILE), &resigned_crl)?;
    }
    let _ = super::context::rebuild_context(dir, mesh_core::now_secs());

    Ok(bundles)
}

/// Émet une part de secours (`backup_id >= 4`) par partage réparable (RTS) à partir de deux parts existantes,
/// sans jamais reconstituer la clé privée d'autorité.
pub fn issue_backup_share(share1: &FrostShareBundle, share2: &FrostShareBundle, backup_id: u16) -> Result<FrostShareBundle> {
    if backup_id < 4 {
        bail!("l'identifiant d'une part de secours doit être >= 4 (1..=3 sont réservés aux votants)");
    }
    if share1.mesh_id != share2.mesh_id {
        bail!("les deux parts n'appartiennent pas au même mesh ({} != {})", share1.mesh_id, share2.mesh_id);
    }
    if share1.share_id == share2.share_id {
        bail!("deux parts d'identifiants distincts sont requises pour émettre une part de secours");
    }
    let (k1, p1) = share1.decode()?;
    let (k2, p2) = share2.decode()?;
    let g1 = threshold::group_key(&p1).map_err(|e| anyhow!("{e}"))?;
    let g2 = threshold::group_key(&p2).map_err(|e| anyhow!("{e}"))?;
    if g1 != g2 {
        bail!("les deux parts n'ont pas la même clé de groupe FROST");
    }
    let pub_merged = threshold::with_backup(&threshold::with_backup(&p1, &k1), &k2);
    let helpers = [*k1.identifier(), *k2.identifier()];
    let target = threshold::id(backup_id).map_err(|e| anyhow!("{e}"))?;

    let d1 = threshold::backup_deltas(&helpers, &k1, target).map_err(|e| anyhow!("{e}"))?;
    let d2 = threshold::backup_deltas(&helpers, &k2, target).map_err(|e| anyhow!("{e}"))?;
    let sigmas: Vec<_> = helpers.iter().map(|h| threshold::backup_sigma(&[d1[h], d2[h]])).collect();
    let backup_kp = threshold::backup_share(&sigmas, target, &pub_merged).map_err(|e| anyhow!("{e}"))?;
    let updated_pub = threshold::with_backup(&pub_merged, &backup_kp);

    Ok(FrostShareBundle {
        mesh_id: share1.mesh_id.clone(),
        share_id: backup_id,
        key_package_hex: hex::encode(threshold::encode_key_package(&backup_kp).map_err(|e| anyhow!("{e}"))?),
        public_package_hex: hex::encode(threshold::encode_public_package(&updated_pub).map_err(|e| anyhow!("{e}"))?),
    })
}

/// Récupération après perte totale du quorum en mémoire (Contrats v13 §4) :
/// 1. Lit `mesh.toml` et le dernier contexte signé `context.toml` (`load_context(dir)`), vérifie que la clé de groupe des deux
///    parts correspond à `mesh.authority_key`.
/// 2. Reconstruit `authority/ipam.toml` à partir des membres de `ctx.members`, restaure `revocations.toml` depuis `ctx.crl`
///    (ou signe une liste vide si absente), restaure `authority/federation.toml` depuis `ctx.federation` et
///    `authority/ctxinfo.toml` depuis `ctx.voters` / `ctx.entry_points`.
/// 3. Enregistre le signataire à seuil 2-sur-3 à partir de `(share1, share2)` via [`set_frost_signer`], écrit
///    `authority/frost-public.toml`, reconstruit et signe un nouveau `SignedContext` de version `ctx.version + 1` vérifié par
///    [`mesh_crypto::verify_context`].
pub fn recover_with_shares(dir: &Path, share1: &FrostShareBundle, share2: &FrostShareBundle) -> Result<SignedContext> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE)).context("mesh.toml absent pour la récupération")?;
    let (ctx, _) = load_context(dir).ok_or_else(|| anyhow!("context.toml absent ou invalide pour la récupération"))?;

    if share1.share_id == share2.share_id {
        bail!("deux parts distinctes sont nécessaires pour la récupération");
    }
    if share1.mesh_id != mesh.mesh_id.to_string() || share2.mesh_id != mesh.mesh_id.to_string() {
        bail!("les parts ne correspondent pas au mesh_id de ce mesh");
    }
    let (k1, p1) = share1.decode()?;
    let (k2, p2) = share2.decode()?;
    let g1 = threshold::group_key(&p1).map_err(|e| anyhow!("{e}"))?;
    let g2 = threshold::group_key(&p2).map_err(|e| anyhow!("{e}"))?;
    if g1 != mesh.authority_key || g2 != mesh.authority_key {
        bail!("la clé de groupe des parts ne correspond pas à mesh.authority_key");
    }
    let public = threshold::with_backup(&threshold::with_backup(&p1, &k1), &k2);
    let (gk, signer) = frost_signer_from_shares(vec![k1, k2], public.clone())?;
    set_frost_signer(dir, gk, Some(signer));

    ensure_dir(&dir.join("authority"))?;
    if !dir.join(NODE_FILE).exists() {
        ensure_node_config(dir, "recovered-authority", default_port())?;
    }

    let pub_bundle = FrostPublicBundle::from_package(&mesh.mesh_id.to_string(), 2, 3, &public)?;
    pub_bundle.save(dir)?;

    // 1. Reconstruit authority/ipam.toml depuis ctx.members.
    let mut ipam = Ipam::default();
    let mut max_serial = 0u64;
    for m in &ctx.members {
        let key = m.node_id.to_string();
        ipam.assigned.insert(key.clone(), m.mesh_ip);
        ipam.nodes.insert(
            key,
            IssuedNode {
                name: m.name.clone(),
                mesh_ip: m.mesh_ip,
                identity_key: m.identity_key,
                wg_key: Key32([0u8; 32]),
                routes: Vec::new(),
                roles: m.roles.clone(),
                serial: m.serial,
                issued_at: ctx.issued_at,
                expires_at: None,
                ttl_secs: None,
                owner: None,
                owner_sub: None,
            },
        );
        max_serial = max_serial.max(m.serial);
    }
    ipam.next_serial = max_serial + 1;
    write_toml(&dir.join(IPAM_FILE), &ipam)?;

    // 2. Restaure revocations.toml depuis ctx.crl (ou signe une liste vide si absente).
    let now = mesh_core::now_secs().max(ctx.issued_at);
    let crl_signed = match &ctx.crl {
        Some(crl) => {
            mesh_crypto::verify_revocations(&mesh.authority_key, &mesh.mesh_id, crl)
                .map_err(|e| anyhow!("CRL du contexte invalide : {e}"))?;
            write_toml(&dir.join(REVOCATIONS_FILE), crl)?;
            crl.clone()
        }
        None => {
            let empty = RevocationList {
                mesh_id: mesh.mesh_id,
                version: ctx.crl_version,
                entries: Vec::new(),
                issued_at: now,
            };
            let signed = sign_revocations_with(dir, &mesh, &empty)?;
            write_toml(&dir.join(REVOCATIONS_FILE), &signed)?;
            signed
        }
    };

    // 3. Restaure authority/federation.toml et authority/ctxinfo.toml.
    let mut fed_store = super::federation::load_store(dir);
    if let Some(o) = &ctx.federation.migration {
        fed_store.last_migration_serial = fed_store.last_migration_serial.max(o.serial);
    }
    fed_store.state = ctx.federation.clone();
    write_toml(&dir.join(super::federation::FEDERATION_FILE), &fed_store)?;

    let info = super::context::ContextInfo {
        voters: ctx.voters.clone(),
        entry_points: ctx.entry_points.clone(),
        dns: Some(ctx.dns.clone()),
    };
    write_toml(&dir.join(super::context::CONTEXT_INFO_FILE), &info)?;

    // 4. Reconstruit et signe un nouveau SignedContext de version ctx.version + 1.
    let mut members = ctx.members.clone();
    members.sort_by_key(|m| m.node_id);
    let (crl_list, _) = load_revocations(dir, &mesh);
    let new_ctx = MeshContext {
        mesh: mesh.clone(),
        version: ctx.version + 1,
        issued_at: now,
        members,
        crl_version: crl_list.version,
        crl: Some(crl_signed),
        voters: info.voters,
        entry_points: info.entry_points,
        dns: ctx.dns,
        federation: fed_store.state,
        policy: ctx.policy,
    };
    let signed_ctx = sign_context_with(dir, &mesh, &new_ctx)?;
    mesh_crypto::verify_context(&mesh, &signed_ctx)
        .map_err(|e| anyhow!("vérification du contexte récupéré : {e}"))?;
    write_toml(&dir.join(super::context::CONTEXT_FILE), &signed_ctx)?;
    Ok(signed_ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AdmitOptions, admit, authority, create_join_request, join, list_nodes, load, mesh_params, renew_cert, revoke,
        save_context,
    };
    use mesh_core::NodeId;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "mesh-frost-test-{tag}-{}-{}",
            std::process::id(),
            NodeId::random().unwrap().short()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// Simule un backend Raft à 3 répliques : la commande proposée au leader (déjà enveloppée dans `AuthCmd::PreSigned`)
    /// est appliquée de façon déterministe sur les 3 répliques.
    struct ReplicatedCluster {
        replicas: Vec<PathBuf>,
    }

    impl authority::AuthorityBackend for ReplicatedCluster {
        fn submit(&self, cmd: authority::AuthCmd) -> std::result::Result<authority::AuthReply, String> {
            assert!(
                matches!(cmd, authority::AuthCmd::PreSigned { .. }),
                "la commande soumise à Raft doit être pré-signée (AuthCmd::PreSigned)"
            );
            let mut leader_reply = None;
            for (idx, r) in self.replicas.iter().enumerate() {
                let rep = authority::apply_cmd(r, cmd.clone());
                if let Some(e) = &rep.error {
                    return Err(e.clone());
                }
                if idx == 0 {
                    leader_reply = Some(rep);
                }
            }
            Ok(leader_reply.unwrap())
        }
    }

    #[test]
    fn signature_a_seuil_avant_proposition_raft_sans_cle_complete() {
        let (r1, r2, r3) = (tmp("r1"), tmp("r2"), tmp("r3"));
        init_mesh(
            &r1,
            &InitOptions {
                mesh_name: "quorum-frost".into(),
                cidr: "10.73.0.0/16".parse().unwrap(),
                node_name: "rust-mesh-0".into(),
                listen_port: 51820,
                routes: vec![],
            },
        )
        .unwrap();
        let shares = init_frost_quorum(&r1).unwrap();
        assert_eq!(shares.len(), 3);
        assert!(!r1.join(AUTHORITY_KEY_FILE).exists(), "aucune authority.key sur le leader");
        assert!(!r1.join(AUTHORITY_KEY_SEALED).exists());

        // Instantané initial vers les suiveurs r2 et r3 : ni authority.key ni frost-share.toml ne sont dans snapshot_files !
        let snap = authority::snapshot_files(&r1).unwrap();
        assert!(!snap.contains_key(AUTHORITY_KEY_FILE), "snapshot_files ne doit jamais contenir authority.key");
        assert!(!snap.contains_key(FROST_SHARE_FILE), "snapshot_files ne doit jamais contenir la part privée FROST");
        assert!(snap.contains_key(FROST_PUBLIC_FILE), "snapshot_files contient le paquet public FROST");

        let mesh = mesh_params(&r1).unwrap();
        for follower in [&r2, &r3] {
            write_toml(&follower.join(MESH_FILE), &mesh).unwrap();
            ensure_node_config(follower, "follower", 51820).unwrap();
            authority::restore_files(follower, &snap).unwrap();
            assert!(!follower.join(AUTHORITY_KEY_FILE).exists(), "aucune authority.key sur le suiveur");
            assert!(!follower.join(FROST_SHARE_FILE).exists(), "aucune part sur ce suiveur");
        }
        // Chaque suiveur détient sa propre part locale (votants 2 et 3), jamais la clé complète.
        shares[1].save(&r2.join(FROST_SHARE_FILE)).unwrap();
        shares[2].save(&r3.join(FROST_SHARE_FILE)).unwrap();

        // Le leader (r1) coordonne les signatures 2-sur-3 avec les parts 1 et 3, et réplique via PreSigned vers r1, r2, r3.
        let (gk, signer_1_3) = frost_signer_from_bundles(&[shares[0].clone(), shares[2].clone()]).unwrap();
        assert_eq!(gk, mesh.authority_key);
        set_frost_signer(&r1, gk, Some(signer_1_3));
        authority::set_backend(
            &r1,
            Some(Arc::new(ReplicatedCluster {
                replicas: vec![r1.clone(), r2.clone(), r3.clone()],
            })),
        );

        // 1. Admission (Admit) d'un appareil via PreSigned.
        let dev = tmp("portable");
        let req = create_join_request(&dev, "portable", 51820).unwrap();
        let (cert, bundle_tok) = admit(&r1, &req, &AdmitOptions { ttl_secs: Some(3600), ..Default::default() }).unwrap();
        join(&dev, &bundle_tok).unwrap();
        assert_eq!(load(&dev).unwrap().cert_body.node_id, cert.node_id);

        // Les 3 répliques ont exactement le même contexte signé et le même IPAM au bit près.
        let (_, ctx1) = load_context(&r1).unwrap();
        let (_, ctx2) = load_context(&r2).unwrap();
        let (_, ctx3) = load_context(&r3).unwrap();
        assert_eq!(ctx1, ctx2);
        assert_eq!(ctx2, ctx3);

        // 2. Renouvellement (Renew) via PreSigned.
        let renewed = renew_cert(&r1, &cert).unwrap();
        let renewed_body = mesh_crypto::verify_cert(&mesh.authority_key, &mesh.mesh_id, &renewed, mesh_core::now_secs()).unwrap();
        assert_eq!(renewed_body.serial, cert.serial + 1);
        assert_eq!(load_context(&r1).unwrap().1, load_context(&r2).unwrap().1);
        assert_eq!(load_context(&r2).unwrap().1, load_context(&r3).unwrap().1);

        // 3. Révocation (Revoke) via PreSigned.
        let (rev_entry, crl) = revoke(&r1, "portable", "test-seuil").unwrap();
        assert_eq!(rev_entry.node_id, cert.node_id);
        let crl2: SignedRevocationList = read_toml(&r2.join(REVOCATIONS_FILE)).unwrap();
        let crl3: SignedRevocationList = read_toml(&r3.join(REVOCATIONS_FILE)).unwrap();
        assert_eq!(crl, crl2);
        assert_eq!(crl, crl3);
        assert_eq!(load_context(&r1).unwrap().1, load_context(&r3).unwrap().1);

        // Et toujours aucune clé complète dans snapshot_files ni sur disque.
        assert!(!authority::snapshot_files(&r1).unwrap().contains_key(AUTHORITY_KEY_FILE));
        for d in [&r1, &r2, &r3] {
            assert!(!d.join(AUTHORITY_KEY_FILE).exists());
        }
        authority::set_backend(&r1, None);
    }

    #[test]
    fn parts_de_secours_et_recuperation_complete_apres_perte_du_quorum() {
        let auth = tmp("auth");
        init_mesh(
            &auth,
            &InitOptions {
                mesh_name: "homelab".into(),
                cidr: "10.73.0.0/16".parse().unwrap(),
                node_name: "rust-mesh-0".into(),
                listen_port: 51820,
                routes: vec![],
            },
        )
        .unwrap();
        let voter_shares = init_frost_quorum(&auth).unwrap();

        // Deux votants (1 et 2) émettent 2 parts de secours (id = 4 et id = 5) par RTS sans reconstituer la clé.
        let backup4 = issue_backup_share(&voter_shares[0], &voter_shares[1], 4).unwrap();
        let backup5 = issue_backup_share(&voter_shares[0], &voter_shares[1], 5).unwrap();
        assert_eq!((backup4.share_id, backup5.share_id), (4, 5));
        assert!(issue_backup_share(&voter_shares[0], &voter_shares[1], 3).is_err(), "id < 4 réservé aux votants");

        // Enrôlement de 2 membres (« pc » et « telephone »).
        let (dev1, dev2) = (tmp("pc"), tmp("telephone"));
        let req1 = create_join_request(&dev1, "pc", 51820).unwrap();
        let (cert1, tok1) = admit(&auth, &req1, &AdmitOptions::default()).unwrap();
        join(&dev1, &tok1).unwrap();

        let req2 = create_join_request(&dev2, "telephone", 51820).unwrap();
        let (cert2, tok2) = admit(&auth, &req2, &AdmitOptions::default()).unwrap();
        join(&dev2, &tok2).unwrap();

        // Le membre 1 (« pc ») reçoit le dernier contexte signé avant la panne.
        let (ctx_before, signed_before) = load_context(&auth).unwrap();
        save_context(&dev1, &signed_before).unwrap();
        assert!(ctx_before.member(&cert1.node_id).is_some());
        assert!(ctx_before.member(&cert2.node_id).is_some());

        // PERTE TOTALE DU QUORUM EN MÉMOIRE : le dossier d'autorité et les 3 pods votants disparaissent complètement.
        set_frost_signer(&auth, ctx_before.mesh.authority_key, None);
        std::fs::remove_dir_all(&auth).unwrap();
        assert!(!dev1.join("authority").exists(), "dev1 n'est qu'un membre ordinaire avec mesh.toml et context.toml");

        // Récupération sur dev1 à l'aide des seules 2 parts de secours (id = 4 et id = 5).
        let recovered_signed = recover_with_shares(&dev1, &backup4, &backup5).unwrap();
        let recovered_ctx = mesh_crypto::verify_context(&ctx_before.mesh, &recovered_signed).unwrap();
        assert_eq!(recovered_ctx.version, ctx_before.version + 1);
        assert!(dev1.join(IPAM_FILE).exists());
        assert!(dev1.join(REVOCATIONS_FILE).exists());
        assert!(dev1.join(FROST_PUBLIC_FILE).exists());

        // Les 2 premiers membres sont toujours présents avec leurs node_id, IP et séries d'origine.
        let nodes = list_nodes(&dev1).unwrap();
        let n1 = nodes.iter().find(|n| n.node_id == cert1.node_id).expect("membre 1 restauré");
        let n2 = nodes.iter().find(|n| n.node_id == cert2.node_id).expect("membre 2 restauré");
        assert_eq!((n1.name.as_str(), n1.mesh_ip, n1.serial), ("pc", cert1.mesh_ip, cert1.serial));
        assert_eq!((n2.name.as_str(), n2.mesh_ip, n2.serial), ("telephone", cert2.mesh_ip, cert2.serial));

        // Admission d'un 3e membre (« tablette ») sans que les 2 premiers aient besoin de se réenrôler.
        let dev3 = tmp("tablette");
        let req3 = create_join_request(&dev3, "tablette", 51820).unwrap();
        let (cert3, tok3) = admit(&dev1, &req3, &AdmitOptions::default()).unwrap();
        join(&dev3, &tok3).unwrap();
        assert_ne!(cert3.mesh_ip, cert1.mesh_ip);
        assert_ne!(cert3.mesh_ip, cert2.mesh_ip);
        assert!(cert3.serial > cert2.serial);

        let (ctx_after, _) = load_context(&dev1).unwrap();
        assert!(ctx_after.version > recovered_ctx.version);
        assert!(ctx_after.member(&cert1.node_id).is_some());
        assert!(ctx_after.member(&cert2.node_id).is_some());
        assert!(ctx_after.member(&cert3.node_id).is_some());
    }
}
