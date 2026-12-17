//! Client du partage de fichiers (Contrats v28) : liste, téléchargement, dépôt vers un pair du mesh.
//! Bloquant (ureq) ; sert à la CLI `mesh files` et à l'application Android (JNI).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use crate::files::{CSRF_HEADER, FILES_PORT};

/// Entrée d'un dossier distant.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub modified: u64,
    #[serde(default)]
    pub dir: bool,
}

/// Contenu d'un dossier distant.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Listing {
    pub path: String,
    pub entries: Vec<Entry>,
}

/// Cible `<nœud>[:/chemin]` : nom du nœud et chemin distant (`/` par défaut). Le chemin peut être relatif (`a/b`) ou absolu (`/a/b`).
pub fn parse_target(s: &str) -> Result<(String, String), String> {
    let (node, path) = match s.split_once(':') {
        Some((n, p)) => (n, p),
        None => (s, ""),
    };
    let node = node.trim();
    if node.is_empty() {
        return Err(format!("nœud manquant dans « {s} » (attendu : <nœud>[:/chemin])"));
    }
    if path.contains('\0') || path.contains('\\') {
        return Err("chemin invalide".into());
    }
    let path = path.trim_start_matches('/');
    Ok((node.to_string(), format!("/{path}")))
}

/// Encode un chemin distant (`/a b/é.txt`) pour l'URL : segments codés, `/` conservés.
pub fn encode_path(path: &str) -> String {
    let mut out = String::from("/files");
    let p = path.trim_start_matches('/');
    out.push('/');
    for (i, seg) in p.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        for b in seg.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// Adresse du serveur de fichiers d'un pair (port par défaut).
pub fn addr(ip: IpAddr) -> SocketAddr {
    SocketAddr::new(ip, FILES_PORT)
}

fn base(a: SocketAddr) -> String {
    format!("http://{a}")
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        .build()
        .into()
}

fn status_msg(code: u16, body: &str) -> String {
    let b = body.trim();
    match code {
        403 => format!("accès refusé par le pair{}", if b.is_empty() { String::new() } else { format!(" : {b}") }),
        404 => "introuvable sur le pair".into(),
        413 => "fichier trop gros pour ce pair".into(),
        416 => "plage invalide".into(),
        429 => "pair occupé : trop de requêtes ou de transferts, réessayez".into(),
        507 => "disque plein sur le pair".into(),
        c => format!("le pair a répondu HTTP {c}{}", if b.is_empty() { String::new() } else { format!(" : {b}") }),
    }
}

/// Liste un dossier du pair.
pub fn list(ip: SocketAddr, path: &str) -> Result<Listing, String> {
    let url = format!("{}{}", base(ip), encode_path(path));
    let mut resp = agent().get(&url).call().map_err(|e| format!("pair injoignable ({ip}) : {e}"))?;
    let code = resp.status().as_u16();
    let body = resp.body_mut().read_to_string().map_err(|e| format!("lecture : {e}"))?;
    if code != 200 {
        return Err(status_msg(code, &body));
    }
    serde_json::from_str(&body).map_err(|_| "ce chemin est un fichier, pas un dossier".to_string())
}

/// Télécharge `path` vers `dest` (écrit `dest.part` puis renomme, avec reprise automatique si `dest.part` existe).
/// `progress(octets reçus, total)`. Renvoie la taille totale du fichier.
pub fn get(ip: SocketAddr, path: &str, dest: &Path, progress: &mut dyn FnMut(u64, Option<u64>)) -> Result<u64, String> {
    get_with_resume(ip, path, dest, true, progress)
}

/// Télécharge `path` vers `dest` avec reprise optionnelle (`Range: bytes=<offset>-`) si `dest.part` existe déjà.
pub fn get_with_resume(
    ip: SocketAddr,
    path: &str,
    dest: &Path,
    resume: bool,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u64, String> {
    let mut tmp = dest.as_os_str().to_owned();
    tmp.push(".part");
    let tmp = std::path::PathBuf::from(tmp);
    let mut offset = if resume {
        std::fs::metadata(&tmp).ok().filter(|m| m.is_file()).map(|m| m.len()).unwrap_or(0)
    } else {
        0
    };
    let url = format!("{}{}", base(ip), encode_path(path));
    let ag = agent();
    let mut req = ag.get(&url);
    if offset > 0 {
        req = req.header("Range", format!("bytes={offset}-"));
    }
    let mut resp = req.call().map_err(|e| format!("pair injoignable ({ip}) : {e}"))?;
    let mut code = resp.status().as_u16();
    if code == 416 && offset > 0 {
        let _ = std::fs::remove_file(&tmp);
        offset = 0;
        resp = ag.get(&url).call().map_err(|e| format!("pair injoignable ({ip}) : {e}"))?;
        code = resp.status().as_u16();
    }
    if code != 200 && code != 206 {
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        return Err(status_msg(code, &body));
    }
    if resp.headers().get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|t| t.starts_with("application/json")) {
        return Err("ce chemin est un dossier (`mesh files ls`)".into());
    }
    let content_len = resp.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    let total = if code == 206 && offset > 0 {
        let cr_total = resp
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit_once('/'))
            .and_then(|(_, t)| t.trim().parse::<u64>().ok());
        cr_total.or_else(|| content_len.map(|cl| offset + cl))
    } else {
        content_len
    };
    let mut done = if code == 206 && offset > 0 { offset } else { 0 };
    let res = (|| -> Result<u64, String> {
        let mut out = if code == 206 && offset > 0 {
            std::fs::OpenOptions::new().append(true).open(&tmp)
        } else {
            std::fs::File::create(&tmp)
        }
        .map_err(|e| {
            done = 0;
            format!("{} : {e}", tmp.display())
        })?;
        let mut r = resp.body_mut().as_reader();
        let mut buf = vec![0u8; 64 * 1024];
        progress(done, total);
        loop {
            let n = r.read(&mut buf).map_err(|e| format!("transfert interrompu : {e}"))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).map_err(|e| format!("écriture : {e}"))?;
            done += n as u64;
            progress(done, total);
        }
        out.sync_all().map_err(|e| format!("écriture : {e}"))?;
        if total.is_some_and(|t| t != done) {
            return Err("transfert incomplet".into());
        }
        Ok(done)
    })();
    match res {
        Ok(n) => {
            std::fs::rename(&tmp, dest).map_err(|e| format!("{} : {e}", dest.display()))?;
            Ok(n)
        }
        Err(e) => {
            if done == 0 {
                let _ = std::fs::remove_file(&tmp);
            }
            Err(e)
        }
    }
}

/// Lecteur qui signale la progression.
struct Counting<'a> {
    inner: std::fs::File,
    done: u64,
    total: u64,
    cb: &'a mut dyn FnMut(u64, Option<u64>),
}

impl Read for Counting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.done += n as u64;
        (self.cb)(self.done, Some(self.total));
        Ok(n)
    }
}

/// Dépose le fichier local `src` sous `path` sur le pair. Renvoie la taille.
pub fn put(ip: SocketAddr, path: &str, src: &Path, progress: &mut dyn FnMut(u64, Option<u64>)) -> Result<u64, String> {
    let file = std::fs::File::open(src).map_err(|e| format!("{} : {e}", src.display()))?;
    let meta = file.metadata().map_err(|e| format!("{} : {e}", src.display()))?;
    if !meta.is_file() {
        return Err(format!("{} n'est pas un fichier", src.display()));
    }
    let total = meta.len();
    let url = format!("{}{}", base(ip), encode_path(path));
    let mut reader = Counting { inner: file, done: 0, total, cb: progress };
    let mut resp = agent()
        .put(&url)
        .header("X-Requested-With", CSRF_HEADER)
        .header("Content-Length", total.to_string())
        .content_type("application/octet-stream")
        .send(ureq::SendBody::from_reader(&mut reader))
        .map_err(|e| format!("pair injoignable ({ip}) : {e}"))?;
    let code = resp.status().as_u16();
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    if code != 201 && code != 200 {
        return Err(status_msg(code, &body));
    }
    Ok(total)
}

/// Supprime `path` sur le pair (si `files_write` y est activé).
pub fn delete(ip: SocketAddr, path: &str) -> Result<(), String> {
    let url = format!("{}{}", base(ip), encode_path(path));
    let mut resp = agent().delete(&url).header("X-Requested-With", CSRF_HEADER).call().map_err(|e| format!("pair injoignable ({ip}) : {e}"))?;
    let code = resp.status().as_u16();
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    if code == 204 || code == 200 { Ok(()) } else { Err(status_msg(code, &body)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyse_noeud_et_chemin() {
        assert_eq!(parse_target("portable").unwrap(), ("portable".into(), "/".into()));
        assert_eq!(parse_target("portable:/").unwrap(), ("portable".into(), "/".into()));
        assert_eq!(parse_target("portable:/docs/a b.txt").unwrap(), ("portable".into(), "/docs/a b.txt".into()));
        assert_eq!(parse_target("tel:docs/x").unwrap(), ("tel".into(), "/docs/x".into()));
        assert_eq!(parse_target("tel:a:b").unwrap(), ("tel".into(), "/a:b".into()));
        assert!(parse_target(":/x").is_err());
        assert!(parse_target("").is_err());
        assert!(parse_target("tel:a\\b").is_err());
    }

    #[test]
    fn chemin_encode_pour_l_url() {
        assert_eq!(encode_path("/"), "/files/");
        assert_eq!(encode_path("/docs/a b.txt"), "/files/docs/a%20b.txt");
        assert_eq!(encode_path("é/#?.bin"), "/files/%C3%A9/%23%3F.bin");
    }

    #[test]
    fn reprise_sur_fichier_part_et_conservation_si_interrompu() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            // 1er appel : répond 200 avec Content-Length: 10 mais coupe après 5 octets
            let (mut s1, _) = listener.accept().unwrap();
            let mut req1 = [0u8; 512];
            let _ = s1.read(&mut req1);
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 10\r\nConnection: close\r\n\r\n01234").unwrap();
            drop(s1);
            // 2e appel : doit envoyer Range: bytes=5- et recevoir 206 avec la seconde moitié
            let (mut s2, _) = listener.accept().unwrap();
            let mut req2 = [0u8; 512];
            let n = s2.read(&mut req2).unwrap();
            let head = String::from_utf8_lossy(&req2[..n]).to_ascii_lowercase();
            assert!(head.contains("range: bytes=5-"), "en-tête Range attendu : {head}");
            s2.write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\nConnection: close\r\n\r\n56789").unwrap();
        });
        let dir = std::env::temp_dir().join(format!("mesh-fc-reprise-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("test.bin");
        let part = dir.join("test.bin.part");
        // 1er essai interrompu : échoue mais conserve `.part` avec les 5 premiers octets
        assert!(get(addr, "/test.bin", &dest, &mut |_, _| {}).is_err());
        assert_eq!(std::fs::read(&part).unwrap(), b"01234");
        // 2e essai : reprend à 5 et renomme en `test.bin`
        let n = get(addr, "/test.bin", &dest, &mut |_, _| {}).unwrap();
        assert_eq!(n, 10);
        assert_eq!(std::fs::read(&dest).unwrap(), b"0123456789");
        assert!(!part.exists());
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
