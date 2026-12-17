//! `mesh-tray.exe` : icône de notification Windows pour piloter le démon via IPC.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("mesh-tray ne fonctionne que sous Windows.");
}

#[cfg(windows)]
fn main() {
    win::run();
}

#[cfg(windows)]
mod win {
    use mesh_ipc::{Request, Response};
    use std::sync::mpsc;
    use std::time::Duration;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, TrayIconBuilder};
    use windows_sys::Win32::Foundation::{GlobalFree, HANDLE};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK,
        MB_YESNO, MSG, MessageBoxW, PM_REMOVE, PeekMessageW, TranslateMessage,
    };

    const CF_UNICODETEXT: u32 = 13;

    #[derive(Clone, Copy, PartialEq)]
    enum Color {
        Green,
        Grey,
        Orange,
        Red,
    }

    #[derive(Clone)]
    struct Snapshot {
        color: Color,
        /// "running" | "stopped" | "starting" | "needs-join" | "error" | "unreachable"
        state: String,
        text: String,
        ip: Option<String>,
        /// Demandes de consentement de prise de contrôle en attente (`id, admin, kind, ttl_secs`).
        pending_consents: Vec<(String, String, String, u64)>,
        /// Nombre de sessions de prise de contrôle actives.
        active_consents: usize,
    }

    /// Dessine l'icône bouclier + triangle mesh (cohérente avec `assets/icon.svg`) en 32×32 RGBA
    /// avec une pastille d'état en bas à droite.
    fn icon(color: Color) -> Icon {
        let (sr, sg, sb) = match color {
            Color::Green => (52u8, 211, 153),
            Color::Grey => (148, 163, 184),
            Color::Orange => (245, 158, 11),
            Color::Red => (239, 68, 68),
        };
        const N: u32 = 32;
        let mut px = vec![0u8; (N * N * 4) as usize];

        let blend = |px: &mut [u8], x: u32, y: u32, r: u8, g: u8, b: u8, a: f32| {
            if x >= N || y >= N || a <= 0.0 {
                return;
            }
            let a = a.clamp(0.0, 1.0);
            let idx = ((y * N + x) * 4) as usize;
            let da = px[idx + 3] as f32 / 255.0;
            let out_a = a + da * (1.0 - a);
            if out_a > 0.0 {
                let mix = |src: u8, dst: u8| -> u8 {
                    ((src as f32 * a + dst as f32 * da * (1.0 - a)) / out_a)
                        .round()
                        .clamp(0.0, 255.0) as u8
                };
                px[idx] = mix(r, px[idx]);
                px[idx + 1] = mix(g, px[idx + 1]);
                px[idx + 2] = mix(b, px[idx + 2]);
                px[idx + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        };

        let seg_dist = |px0: f32, py0: f32, ax: f32, ay: f32, bx: f32, by: f32| -> f32 {
            let (vx, vy) = (bx - ax, by - ay);
            let len2 = vx * vx + vy * vy;
            let t = if len2 > 0.0 {
                (((px0 - ax) * vx + (py0 - ay) * vy) / len2).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let (cx, cy) = (ax + t * vx, ay + t * vy);
            ((px0 - cx).powi(2) + (py0 - cy).powi(2)).sqrt()
        };

        // 1. Bouclier bleu (#1e3a8a → #2563eb)
        for y in 0..N {
            let fy = y as f32 + 0.5;
            for x in 0..N {
                let fx = x as f32 + 0.5;
                let dx = (fx - 16.0).abs();
                let top_y = 2.0 + (dx / 12.0) * 4.5;
                let max_x = if fy <= 15.5 {
                    12.0
                } else {
                    let t = ((fy - 15.5) / 14.5).clamp(0.0, 1.0);
                    12.0 * (1.0 - t * t).max(0.0)
                };
                let inside = fy >= top_y && fy <= 30.0 && dx <= max_x;
                if inside {
                    let t = ((fx + fy) / 64.0).clamp(0.0, 1.0);
                    let r = (30.0 + t * 7.0) as u8;
                    let g = (58.0 + t * 41.0) as u8;
                    let b = (138.0 + t * 97.0) as u8;
                    blend(&mut px, x, y, r, g, b, 1.0);
                }
            }
        }

        // 2. Liens mesh (blanc bleuté)
        let nodes = [(16.0f32, 9.5f32), (10.0, 19.5), (22.0, 19.5), (16.0, 16.0)];
        let edges = [(0, 1), (0, 2), (1, 2), (0, 3), (1, 3), (2, 3)];
        for y in 0..N {
            let fy = y as f32 + 0.5;
            for x in 0..N {
                let fx = x as f32 + 0.5;
                for &(i, j) in &edges {
                    let d = seg_dist(fx, fy, nodes[i].0, nodes[i].1, nodes[j].0, nodes[j].1);
                    let a = (1.1 - d).clamp(0.0, 1.0);
                    if a > 0.0 {
                        blend(&mut px, x, y, 224, 242, 254, a);
                    }
                }
            }
        }

        // 3. Nœuds périphériques blancs + nœud central coloré selon l'état
        for (idx, &(nx, ny)) in nodes.iter().enumerate() {
            let rad = if idx == 3 { 2.4 } else { 2.1 };
            let (nr, ng, nb) = if idx == 3 { (sr, sg, sb) } else { (255, 255, 255) };
            for y in 0..N {
                let fy = y as f32 + 0.5;
                for x in 0..N {
                    let fx = x as f32 + 0.5;
                    let d = ((fx - nx).powi(2) + (fy - ny).powi(2)).sqrt();
                    let a = (rad + 0.5 - d).clamp(0.0, 1.0);
                    if a > 0.0 {
                        blend(&mut px, x, y, nr, ng, nb, a);
                    }
                }
            }
        }

        // 4. Pastille d'état en bas à droite (bordure blanche + couleur d'état)
        let (bx, by) = (25.5f32, 25.5f32);
        for y in 18..N {
            let fy = y as f32 + 0.5;
            for x in 18..N {
                let fx = x as f32 + 0.5;
                let d = ((fx - bx).powi(2) + (fy - by).powi(2)).sqrt();
                let ring = (5.6 - d).clamp(0.0, 1.0);
                if ring > 0.0 {
                    blend(&mut px, x, y, 255, 255, 255, ring);
                }
                let dot = (4.3 - d).clamp(0.0, 1.0);
                if dot > 0.0 {
                    blend(&mut px, x, y, sr, sg, sb, dot);
                }
            }
        }

        Icon::from_rgba(px, N, N).expect("icône RGBA valide")
    }

    fn poll() -> Snapshot {
        let unreachable = |why: String| Snapshot {
            color: Color::Grey,
            state: "unreachable".into(),
            text: format!("Service arrêté{why}"),
            ip: None,
            pending_consents: Vec::new(),
            active_consents: 0,
        };
        let resp = match mesh_ipc::call_blocking(&mesh_ipc::default_endpoint(), &Request::Status) {
            Ok(r) => r,
            Err(_) => return unreachable(String::new()),
        };
        let Some(st) = resp.status else {
            return unreachable(String::new());
        };
        let ip = st.mesh.as_ref().and_then(|m| m.mesh_ip).map(|i| i.to_string());
        let peers = st.mesh.as_ref().map(|m| m.peers.len()).unwrap_or(0);
        let err = st.error.clone().unwrap_or_default();
        let (color, text) = match st.state.as_str() {
            "running" => (
                Color::Green,
                format!("Connecté — {} — {} pair(s)", ip.as_deref().unwrap_or("?"), peers),
            ),
            "stopped" => (Color::Grey, "Déconnecté".to_string()),
            "starting" => (Color::Orange, "Connexion en cours…".to_string()),
            "needs-join" => (Color::Orange, "Aucun réseau — rejoindre une invitation".to_string()),
            "joining" => (Color::Orange, "Adhésion en cours (authentification ?) — voir `mesh status`".to_string()),
            "error" => (Color::Red, format!("Erreur : {err}")),
            other => (Color::Grey, other.to_string()),
        };
        let pending_consents = st
            .mesh
            .as_ref()
            .map(|m| {
                m.consents
                    .pending
                    .iter()
                    .map(|p| (p.request_id.clone(), p.admin_name.clone(), p.kind.to_string(), p.requested_ttl_secs))
                    .collect()
            })
            .unwrap_or_default();
        let active_consents = st.mesh.as_ref().map(|m| m.consents.active.len()).unwrap_or(0);
        Snapshot { color, state: st.state, text, ip, pending_consents, active_consents }
    }

    fn ask_yes_no(title: &str, text: &str) -> bool {
        let (t, m) = (wide(title), wide(text));
        // SAFETY: chaînes UTF-16 terminées par NUL valides pendant l'appel.
        unsafe { MessageBoxW(std::ptr::null_mut(), m.as_ptr(), t.as_ptr(), MB_YESNO | MB_ICONQUESTION) == IDYES }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn message_box(title: &str, text: &str, error: bool) {
        let (t, m) = (wide(title), wide(text));
        let flags = MB_OK | if error { MB_ICONERROR } else { MB_ICONINFORMATION };
        // SAFETY: chaînes UTF-16 terminées par NUL valides pendant l'appel.
        unsafe { MessageBoxW(std::ptr::null_mut(), m.as_ptr(), t.as_ptr(), flags) };
    }

    fn clipboard_get() -> Option<String> {
        // SAFETY: séquence Open/Get/Lock/Unlock/Close standard ; pointeurs vérifiés non nuls.
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return None;
            }
            let mut out = None;
            let h: HANDLE = GetClipboardData(CF_UNICODETEXT);
            if !h.is_null() {
                let max_u16 = (GlobalSize(h) / 2).min(65536);
                let p = GlobalLock(h) as *const u16;
                if !p.is_null() {
                    let mut len = 0;
                    while len < max_u16 && *p.add(len) != 0 {
                        len += 1;
                    }
                    out = Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)));
                    GlobalUnlock(h);
                }
            }
            CloseClipboard();
            out
        }
    }

    fn clipboard_set(text: &str) {
        let w = wide(text);
        let bytes = w.len() * 2;
        // SAFETY: le bloc alloué fait `bytes` octets ; la propriété passe au presse-papiers
        // si SetClipboardData réussit, sinon on libère explicitement `h`.
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return;
            }
            EmptyClipboard();
            let h = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if !h.is_null() {
                let p = GlobalLock(h) as *mut u16;
                if !p.is_null() {
                    std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
                    GlobalUnlock(h);
                    if SetClipboardData(CF_UNICODETEXT, h).is_null() {
                        GlobalFree(h);
                    }
                } else {
                    GlobalFree(h);
                }
            }
            CloseClipboard();
        }
    }

    /// Exécute une requête IPC hors du fil UI, signale les erreurs, puis rafraîchit l'état.
    fn spawn_action(tx: mpsc::Sender<Snapshot>, req: Request, ok_msg: Option<&'static str>) {
        std::thread::spawn(move || {
            let res: Result<Response, _> = mesh_ipc::call_blocking(&mesh_ipc::default_endpoint(), &req);
            match res {
                Ok(r) if r.ok => {
                    if let Some(m) = ok_msg {
                        message_box("Rust Mesh", m, false);
                    }
                }
                Ok(r) => message_box(
                    "Rust Mesh",
                    &format!("Échec : {}", r.error.unwrap_or_else(|| "erreur inconnue".into())),
                    true,
                ),
                Err(e) => message_box(
                    "Rust Mesh",
                    &format!("Service injoignable : {e:#}"),
                    true,
                ),
            }
            let _ = tx.send(poll());
        });
    }

    pub fn run() {
        let (tx, rx) = mpsc::channel::<Snapshot>();

        let m_status = MenuItem::new("Démarrage…", false, None);
        let m_up = MenuItem::new("Connecter", false, None);
        let m_down = MenuItem::new("Déconnecter", false, None);
        let m_admin_gui = MenuItem::new("Console Admin (GUI)…", true, None);
        let m_join = MenuItem::new("Rejoindre un réseau…", true, None);
        let m_copy = MenuItem::new("Copier mon IP", false, None);
        let m_revoke_consent = MenuItem::new("Révoquer prise de contrôle", false, None);
        let m_quit = MenuItem::new("Quitter", true, None);
        let menu = Menu::new();
        let _ = menu.append_items(&[
            &m_status,
            &PredefinedMenuItem::separator(),
            &m_up,
            &m_down,
            &m_admin_gui,
            &m_join,
            &m_copy,
            &m_revoke_consent,
            &PredefinedMenuItem::separator(),
            &m_quit,
        ]);

        let tray = match TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("Rust Mesh")
            .with_icon(icon(Color::Grey))
            .build()
        {
            Ok(t) => t,
            Err(e) => {
                message_box("Rust Mesh", &format!("Impossible de créer l'icône : {e}"), true);
                return;
            }
        };

        // Fil de sondage : état toutes les 3 s.
        {
            let tx = tx.clone();
            std::thread::spawn(move || {
                loop {
                    if tx.send(poll()).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(3));
                }
            });
        }

        let mut current = Snapshot {
            color: Color::Grey,
            state: String::new(),
            text: String::new(),
            ip: None,
            pending_consents: Vec::new(),
            active_consents: 0,
        };
        let mut shown_color: Option<Color> = None;
        let mut seen_consents: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut quit = false;

        while !quit {
            // Messages Win32 (nécessaires au fonctionnement de l'icône et du menu).
            // SAFETY: boucle de messages standard sur le fil qui a créé la fenêtre cachée.
            unsafe {
                let mut msg: MSG = std::mem::zeroed();
                while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }

            while let Ok(ev) = MenuEvent::receiver().try_recv() {
                if ev.id == *m_quit.id() {
                    quit = true;
                } else if ev.id == *m_up.id() {
                    spawn_action(tx.clone(), Request::Up, None);
                } else if ev.id == *m_down.id() {
                    spawn_action(tx.clone(), Request::Down, None);
                } else if ev.id == *m_admin_gui.id() {
                    std::thread::spawn(|| {
                        let candidate = std::env::current_exe()
                            .ok()
                            .and_then(|p| p.parent().map(|d| d.join("mesh-admin-gui.exe")))
                            .filter(|p| p.exists())
                            .unwrap_or_else(|| std::path::PathBuf::from("mesh-admin-gui.exe"));
                        if let Err(e) = std::process::Command::new(&candidate).arg("--open").spawn() {
                            message_box(
                                "MVM Admin GUI",
                                &format!(
                                    "Impossible de lancer le sidecar admin-gui ({}) : {e}",
                                    candidate.display()
                                ),
                                true,
                            );
                        }
                    });
                } else if ev.id == *m_copy.id() {
                    if let Some(ip) = &current.ip {
                        clipboard_set(ip);
                    }
                } else if ev.id == *m_revoke_consent.id() {
                    spawn_action(
                        tx.clone(),
                        Request::ConsentRevoke { id: None },
                        Some("Accès distant révoqué immédiatement."),
                    );
                } else if ev.id == *m_join.id() {
                    let token = clipboard_get().map(|s| s.trim().to_string()).unwrap_or_default();
                    if token.starts_with("rminv1.") {
                        spawn_action(
                            tx.clone(),
                            Request::Join { invite: token, name: None, replace: false },
                            Some("Réseau rejoint."),
                        );
                    } else {
                        message_box(
                            "Rust Mesh",
                            "Le presse-papiers ne contient pas d'invitation (rminv1.…).\nCopiez le jeton d'invitation puis réessayez.",
                            true,
                        );
                    }
                }
            }

            while let Ok(s) = rx.try_recv() {
                m_status.set_text(&s.text);
                m_up.set_enabled(s.state == "stopped");
                m_down.set_enabled(s.state == "running" || s.state == "starting");
                m_copy.set_enabled(s.ip.is_some());
                m_revoke_consent.set_enabled(s.active_consents > 0);
                m_join.set_enabled(s.state == "needs-join" || s.state == "stopped" || s.state == "running");
                for (id, admin, kind, ttl_secs) in &s.pending_consents {
                    if seen_consents.insert(id.clone()) {
                        let (id, admin, kind, ttl_min, tx_c) = (id.clone(), admin.clone(), kind.clone(), (*ttl_secs).div_ceil(60), tx.clone());
                        std::thread::spawn(move || {
                            let accepted = ask_yes_no(
                                "Rust Mesh — Demande de prise de contrôle",
                                &format!(
                                    "L'administrateur « {admin} » demande un accès distant ({kind}) pour {ttl_min} min.\n\nAutoriser cette session ?"
                                ),
                            );
                            let req = if accepted {
                                Request::ConsentAccept { id, ttl_secs: None }
                            } else {
                                Request::ConsentDeny { id }
                            };
                            let _ = mesh_ipc::call_blocking(&mesh_ipc::default_endpoint(), &req);
                            let _ = tx_c.send(poll());
                        });
                    }
                }
                let _ = tray.set_tooltip(Some(format!("Rust Mesh — {}", s.text)));
                if shown_color != Some(s.color) {
                    let _ = tray.set_icon(Some(icon(s.color)));
                    shown_color = Some(s.color);
                }
                current = s;
            }

            std::thread::sleep(Duration::from_millis(40));
        }
    }
}
