//! Boucle principale : une tâche, tout l'état local, aucun verrou.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};
use tun_rs::AsyncDevice;

use crate::pump::Event;
use crate::relay::{RelayOut, Shims, WssClient, WssParams};
use crate::state::{PacketIo, State};
use crate::status::{Status, write_status_file};
use crate::{EngineCmd, EngineConfig, RouteSink};

struct NetIo<'a> {
    udp: &'a UdpSocket,
    /// Socket double pile (`[::]`) : les destinations IPv4 sont envoyées IPv4-mappées.
    udp_v6: bool,
    tun: &'a AsyncDevice,
    /// TUN en mode offload (virtio-net hdr) : l'écriture passe par `send_multiple`.
    offload: bool,
    shims: &'a Arc<Shims>,
    hub: Option<&'a Arc<dyn RelayOut>>,
    wss: Option<&'a WssClient>,
    /// Connexions aux relais des meshes voisins (Contrats v35 E), par mesh.
    fwss: &'a HashMap<mesh_core::MeshId, FedWss>,
}

/// Connexion au relais d'un mesh voisin et ce qui l'a motivée (remplacée quand l'accord, l'URL ou notre certificat change).
struct FedWss {
    key: (String, u64, u64),
    client: WssClient,
}

impl PacketIo for NetIo<'_> {
    fn relay_inject(&mut self, src: mesh_core::NodeId, payload: &[u8]) {
        self.shims.inject(src, payload);
    }
    fn relay_hub_deliver(
        &mut self,
        dest: mesh_core::NodeId,
        src: mesh_core::NodeId,
        payload: &[u8],
    ) -> bool {
        self.hub.is_some_and(|h| h.deliver(dest, src, payload))
    }
    fn relay_wss(&mut self, dest: mesh_core::NodeId, payload: &[u8]) -> bool {
        self.wss
            .is_some_and(|w| *w.up.borrow() && w.tx.try_send((dest, payload.to_vec())).is_ok())
    }
    fn relay_wss_foreign(
        &mut self,
        mesh: mesh_core::MeshId,
        dest: mesh_core::NodeId,
        payload: &[u8],
    ) -> bool {
        self.fwss.get(&mesh).is_some_and(|f| {
            *f.client.up.borrow() && f.client.tx.try_send((dest, payload.to_vec())).is_ok()
        })
    }
    fn udp(&mut self, dst: SocketAddr, data: &[u8]) {
        let dst = crate::to_wire(dst, self.udp_v6);
        if let Err(e) = self.udp.try_send_to(data, dst) {
            debug!(%dst, error = %e, "envoi UDP");
        }
    }
    fn tun(&mut self, data: &[u8]) {
        #[cfg(target_os = "linux")]
        if self.offload {
            // Chemin lent (rare) : un seul paquet, avec l'en-tête virtio nul devant.
            let mut b = vec![0u8; tun_rs::VIRTIO_NET_HDR_LEN];
            b.extend_from_slice(data);
            let mut gro = tun_rs::GROTable::default();
            if let Err(e) = std::ops::Deref::deref(self.tun).send_multiple(
                &mut gro,
                &mut [b],
                tun_rs::VIRTIO_NET_HDR_LEN,
            ) {
                debug!(error = %e, "envoi TUN");
            }
            return;
        }
        let _ = self.offload;
        if let Err(e) = self.tun.try_send(data) {
            debug!(error = %e, "envoi TUN");
        }
    }
}

pub struct Engine;

async fn resolve_seeds(seeds: &[String], ipv4_only: bool) -> Vec<SocketAddr> {
    let mut v = Vec::new();
    for s in seeds {
        match tokio::net::lookup_host(s.as_str()).await {
            Ok(it) => {
                for a in it {
                    if (!ipv4_only || a.is_ipv4()) && !v.contains(&a) {
                        v.push(a);
                    }
                }
            }
            Err(e) => debug!(seed = %s, error = %e, "résolution de seed"),
        }
    }
    v
}

/// Aligne les connexions aux relais voisins sur les accords actifs : démarre, remplace (URL, accord ou certificat changés) ou arrête.
fn sync_fed_wss(
    cur: &mut HashMap<mesh_core::MeshId, FedWss>,
    wants: Vec<crate::state::FedRelayWant>,
    identity: &Arc<mesh_crypto::DeviceIdentity>,
    incoming: &mpsc::Sender<(mesh_core::NodeId, Vec<u8>)>,
) {
    cur.retain(|m, _| wants.iter().any(|w| w.mesh_id == *m));
    for w in wants {
        let key = (w.url.clone(), w.agreement.agreement.serial, w.cert_serial);
        if cur.get(&w.mesh_id).is_some_and(|f| f.key == key) {
            continue;
        }
        info!(url = %w.url, mesh = %w.mesh_id.uuid(), "client relais WSS du mesh voisin démarré");
        let params = WssParams {
            url: w.url,
            identity: identity.clone(),
            cert: w.cert,
            mesh_id: w.mesh_id,
            proof: Some(w.agreement),
        };
        cur.insert(
            w.mesh_id,
            FedWss {
                key,
                client: WssClient::start(params, incoming.clone()),
            },
        );
    }
}

async fn next_cmd(rx: &mut Option<mpsc::UnboundedReceiver<EngineCmd>>) -> EngineCmd {
    match rx {
        Some(r) => match r.recv().await {
            Some(c) => c,
            None => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

async fn watch_changed(
    rx: &mut Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<(), tokio::sync::watch::error::RecvError> {
    match rx {
        Some(r) => r.changed().await,
        None => std::future::pending().await,
    }
}

async fn watch_u64_changed(
    rx: &mut Option<tokio::sync::watch::Receiver<u64>>,
) -> Result<(), tokio::sync::watch::error::RecvError> {
    match rx {
        Some(r) => r.changed().await,
        None => std::future::pending().await,
    }
}

/// Suivi d'état du relais local/WSS entre deux tours de `Engine::run` (`v0.16.4`).
/// Détecte aussi une reconnexion rapide `up: true -> false -> true` survenue entre deux observations grâce au compteur
/// monotone `wss_gen > 0` de `WssClient`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RelaySyncTracker {
    pub prev_up: bool,
    pub prev_wss_gen: u64,
}

impl RelaySyncTracker {
    pub(crate) fn new(relay_hub_present: bool) -> Self {
        Self {
            prev_up: relay_hub_present,
            prev_wss_gen: 0,
        }
    }

    pub(crate) fn reset_wss(&mut self) {
        self.prev_wss_gen = 0;
    }

    /// Met à jour le tracker et retourne `(now_relay_up, became_up)`.
    pub(crate) fn update(
        &mut self,
        relay_hub_present: bool,
        wss_up: bool,
        wss_gen: u64,
    ) -> (bool, bool) {
        let now_relay_up = relay_hub_present || wss_up;
        let wss_reconnected = wss_up && wss_gen > 0 && wss_gen != self.prev_wss_gen;
        if wss_gen > 0 {
            self.prev_wss_gen = wss_gen;
        }
        let became_up = (now_relay_up && !self.prev_up) || wss_reconnected;
        self.prev_up = now_relay_up;
        (now_relay_up, became_up)
    }
}

#[allow(clippy::too_many_arguments)]
fn sync_relay_up(
    state: &mut State,
    shims: &Arc<Shims>,
    relay_hub: Option<&Arc<dyn RelayOut>>,
    wss: Option<&WssClient>,
    tracker: &mut RelaySyncTracker,
    udp: &UdpSocket,
    udp_v6: bool,
    tun: &AsyncDevice,
    fast: bool,
    fed_wss: &HashMap<mesh_core::MeshId, FedWss>,
) {
    if relay_hub.is_some() || wss.is_some() {
        for id in state.peer_ids() {
            let _ = shims.get_or_create(id);
        }
        for (id, addr) in shims.take_created() {
            state.register_relay_shim(id, addr);
        }
    }
    let wss_up = wss.is_some_and(|w| *w.up.borrow());
    let wss_gen = wss.map_or(0, |w| *w.generation.borrow());
    let (now_relay_up, became_up) = tracker.update(relay_hub.is_some(), wss_up, wss_gen);
    state.set_relay_up(now_relay_up);
    if became_up {
        let now = Instant::now();
        state.on_relay_connected(now);
        let mut io = NetIo {
            udp,
            udp_v6,
            tun,
            offload: fast,
            shims,
            hub: relay_hub,
            wss,
            fwss: fed_wss,
        };
        state.flush_handover_hellos(now, &mut io);
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Engine {
    pub async fn run(
        mut cfg: EngineConfig,
        tun: AsyncDevice,
        udp: UdpSocket,
        routes: Arc<dyn RouteSink>,
        status: watch::Sender<Status>,
        mut shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let tun = Arc::new(tun);
        let udp = Arc::new(udp);
        let local = udp.local_addr()?;
        let port = local.port();
        let udp_v6 = local.is_ipv6();
        let ipv4_only = local.is_ipv4();
        let seeds = cfg.seeds.clone();
        let status_file = cfg.status_file.clone();
        let mut cmd_rx = cfg.commands.take();
        let relay_hub = cfg.relay_out.clone();
        let cfg_identity = cfg.identity.clone();
        let wss_mk = {
            let (identity, cert, mesh_id) =
                (cfg.identity.clone(), cfg.cert.clone(), cfg.mesh.mesh_id);
            move |url: String| WssParams {
                url,
                identity: identity.clone(),
                cert: cert.clone(),
                mesh_id,
                proof: None,
            }
        };
        let wss_params = cfg.relay_url.clone().map(&wss_mk);
        let mut state = State::new(cfg, routes, port, crate::local_endpoints_for(port, udp_v6))?;
        let (dns_back_tx, mut dns_back_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        state.set_dns_back(dns_back_tx);
        #[cfg(target_os = "linux")]
        let dns_targets = state.dns_targets();

        // Relais (Contrats v8) : sockets virtuels par nœud, client WSS éventuel.
        let (shim_out_tx, mut shim_out_rx) = mpsc::channel::<(mesh_core::NodeId, Vec<u8>)>(2048);
        let shims = Shims::new(port, shim_out_tx);
        let (wss_in_tx, mut wss_in_rx) = mpsc::channel::<(mesh_core::NodeId, Vec<u8>)>(2048);
        match &wss_params {
            Some(p) => info!(url = %p.url, "client relais WSS démarré"),
            None => info!("pas d'URL de relais (relay_url) : relais WSS client désactivé"),
        }
        let mut wss = wss_params.map(|p| WssClient::start(p, wss_in_tx.clone()));
        let mut wss_up_rx = wss.as_ref().map(|w| w.up.clone());
        let mut wss_gen_rx = wss.as_ref().map(|w| w.generation.clone());
        let mut relay_tracker = RelaySyncTracker::new(relay_hub.is_some());
        // Relais des meshes voisins (Contrats v35 E) : un client par accord qui annonce un relais, en repli seulement (le moteur
        // n'y envoie qu'à défaut de chemin direct ; voir `State::fed_relay_bootstrap`).
        let mut fed_wss: HashMap<mesh_core::MeshId, FedWss> = HashMap::new();
        let identity_fed = cfg_identity.clone();

        // Points d'entrée des meshes voisins (accords de fédération, Contrats v33) : résolus à part, dès qu'ils changent.
        let fed_seeds = state.fed_seeds_handle();
        let (fseed_tx, mut fseed_rx) = mpsc::channel::<Vec<(mesh_core::MeshId, SocketAddr)>>(2);
        let _fseed_task = AbortOnDrop(tokio::spawn(async move {
            loop {
                let list: Vec<(mesh_core::MeshId, String)> = fed_seeds
                    .list
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let mut out = Vec::new();
                for (m, s) in &list {
                    for a in resolve_seeds(std::slice::from_ref(s), ipv4_only).await {
                        out.push((*m, a));
                    }
                }
                if fseed_tx.send(out).await.is_err() {
                    break;
                }
                tokio::select! {
                    _ = fed_seeds.changed.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                }
            }
        }));
        let (seed_tx, mut seed_rx) = mpsc::channel::<Vec<SocketAddr>>(2);
        let _seed_task = AbortOnDrop(tokio::spawn(async move {
            loop {
                let a = resolve_seeds(&seeds, ipv4_only).await;
                if seed_tx.send(a).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }));

        // Chemin rapide Linux si le TUN a été créé en mode offload ; sinon boucle portable.
        let (ev_tx, mut ev_rx) = mpsc::channel::<Event>(4096);
        #[cfg(target_os = "linux")]
        let mut pump = if tun.tcp_gso() && !*shutdown.borrow() {
            match crate::pump::linux::Pump::start(
                tun.clone(),
                udp.clone(),
                state.publish(),
                ev_tx.clone(),
                dns_targets,
            ) {
                Ok(p) => Some(p),
                Err(e) => return Err(anyhow::anyhow!("démarrage des threads de données : {e}")),
            }
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let fast = pump.is_some();
        #[cfg(not(target_os = "linux"))]
        let fast = false;
        drop(ev_tx);

        let mut wss_rx_logged = false;
        let mut tun_buf = vec![0u8; 65536];
        let mut udp_buf = vec![0u8; 65536];
        let mut out_buf = vec![0u8; 65536];

        let mut tick = tokio::time::interval(Duration::from_millis(250));
        let mut hello_tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        hello_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_hello = Instant::now() - Duration::from_secs(60);
        let mut last_status = Instant::now() - Duration::from_secs(60);
        let mut last_local = Instant::now();

        info!(port, "moteur démarré");
        let mut io_err: Option<anyhow::Error> = None;
        let mut revoked: Option<String> = state.self_revoked().map(str::to_string);

        if !*shutdown.borrow() && revoked.is_none() {
            loop {
                tokio::select! {
                    r = tun.recv(&mut tun_buf), if !fast => match r {
                        Ok(n) => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            state.on_tun(&tun_buf[..n], &mut out_buf, &mut io);
                        }
                        Err(e) => { io_err = Some(anyhow::anyhow!("lecture TUN : {e}")); break; }
                    },
                    r = udp.recv_from(&mut udp_buf), if !fast => match r {
                        Ok((n, src)) => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            state.on_udp(crate::from_wire(src), &udp_buf[..n], &mut out_buf, &mut io);
                        }
                        Err(e) => debug!(error = %e, "lecture UDP"),
                    },
                    Some(e) = ev_rx.recv() => match e {
                        Event::Udp { src, data } => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            state.on_udp(src, &data, &mut out_buf, &mut io);
                        }
                        Event::Roam { id, src } => state.on_roam(id, src),
                        Event::Dns(pkt) => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            state.on_dns(&pkt, &mut io);
                        }
                        Event::Fatal(m) => { io_err = Some(anyhow::anyhow!(m)); break; }
                    },
                    _ = tick.tick() => {
                        let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                        state.on_timer(&mut out_buf, &mut io);
                        // Contrats v9 : URL de relais apprise de l'autorité -> démarrage à chaud du client WSS.
                        // Contrats v24 : nouvelle URL alors qu'un client tourne -> on le remplace (l'ancien est arrêté en sortant de portée).
                        if let Some(u) = state.take_learned_relay_url() {
                            info!(url = %u, remplace = wss.is_some(), "client relais WSS démarré (URL apprise)");
                            let client = WssClient::start(wss_mk(u), wss_in_tx.clone());
                            wss_up_rx = Some(client.up.clone());
                            wss_gen_rx = Some(client.generation.clone());
                            relay_tracker.reset_wss();
                            wss = Some(client);
                        }
                        sync_relay_up(
                            &mut state,
                            &shims,
                            relay_hub.as_ref(),
                            wss.as_ref(),
                            &mut relay_tracker,
                            &udp,
                            udp_v6,
                            &tun,
                            fast,
                            &fed_wss,
                        );
                        if last_local.elapsed() >= Duration::from_millis(500) {
                            last_local = Instant::now();
                            state.set_local_endpoints(crate::local_endpoints_for(port, udp_v6));
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            if state.flush_handover_hellos(Instant::now(), &mut io)
                                && let Some(w) = &wss
                            {
                                w.nudge();
                            }
                        }
                        // Relais entre meshes : connexions voulues par les accords actifs, vue publiée au relais de ce nœud.
                        sync_fed_wss(&mut fed_wss, state.fed_relay_wants(), &identity_fed, &wss_in_tx);
                        state.set_fed_relay_up(fed_wss.iter().filter(|(_, f)| *f.client.up.borrow()).map(|(m, _)| *m).collect());
                        if let Some(h) = &relay_hub && let Some(v) = state.fed_view() { h.set_federation(v); }
                        if let Some(h) = &relay_hub { state.set_my_relay_clients(h.attached()); }
                        for id in state.fed_relay_peer_ids() {
                            let _ = shims.get_or_create(id);
                        }
                        for (id, addr) in shims.take_created() {
                            state.register_relay_shim(id, addr);
                        }
                        if last_status.elapsed() >= Duration::from_secs(2) {
                            last_status = Instant::now();
                            let s = state.status();
                            if let Some(p) = &status_file
                                && let Err(e) = write_status_file(p, &s) {
                                    warn!(error = %e, "écriture du statut");
                                }
                            status.send_replace(s);
                        }
                    },
                    Ok(()) = watch_changed(&mut wss_up_rx) => {
                        sync_relay_up(
                            &mut state,
                            &shims,
                            relay_hub.as_ref(),
                            wss.as_ref(),
                            &mut relay_tracker,
                            &udp,
                            udp_v6,
                            &tun,
                            fast,
                            &fed_wss,
                        );
                    },
                    Ok(()) = watch_u64_changed(&mut wss_gen_rx) => {
                        sync_relay_up(
                            &mut state,
                            &shims,
                            relay_hub.as_ref(),
                            wss.as_ref(),
                            &mut relay_tracker,
                            &udp,
                            udp_v6,
                            &tun,
                            fast,
                            &fed_wss,
                        );
                    },
                    _ = hello_tick.tick() => {
                        let iv = if state.any_connected() && !state.any_relayed() { 5 } else { 2 };
                        if last_hello.elapsed() >= Duration::from_secs(iv) {
                            last_hello = Instant::now();
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            state.on_hello_tick(&mut io);
                        }
                    },
                    Some(a) = seed_rx.recv() => state.set_seed_addrs(a),
                    Some(a) = fseed_rx.recv() => state.set_fed_seed_addrs(a),
                    Some((dest, data)) = shim_out_rx.recv() => {
                        let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                        state.route_out(dest, &data, &mut io);
                    },
                    Some(pkt) = dns_back_rx.recv() => {
                        let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                        io.tun(&pkt);
                    },
                    Some((src, data)) = wss_in_rx.recv() => {
                        if !wss_rx_logged {
                            wss_rx_logged = true;
                            info!(src = %src.short(), len = data.len(), "première trame reçue du relais WSS");
                        }
                        shims.inject(src, &data);
                        for (id, addr) in shims.take_created() { state.register_relay_shim(id, addr); }
                    },
                    cmd = next_cmd(&mut cmd_rx) => match cmd {
                        EngineCmd::RelayFromClient { src, dest, payload } => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            state.forward_from_client(src, dest, &payload, &mut io);
                        }
                        EngineCmd::SetExit(sel) => state.set_exit(sel),
                        EngineCmd::RenewNow => state.renew_now(),
                        EngineCmd::ReloadCert(c) => { if !state.reload_cert(c) { tracing::warn!("rechargement du certificat refusé"); } }
                        EngineCmd::SetBandwidthLimit(kbps) => state.set_bandwidth_limit_kbps(kbps),
                        EngineCmd::SetUnattended(u) => state.set_unattended(u),
                        EngineCmd::SetIngressPolicy(p) => state.set_ingress_policy(p),
                        EngineCmd::SetEgressPolicy(p) => state.set_egress_policy(p),
                        EngineCmd::ConsentRequest { target, kind, ttl_secs, reply } => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            let _ = reply.send(state.request_remote_control(&target, kind, ttl_secs, &mut io));
                        }
                        EngineCmd::ConsentAccept { id, ttl_secs, reply } => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            let _ = reply.send(state.accept_consent(&id, ttl_secs, &mut io));
                        }
                        EngineCmd::ConsentDeny { id, reply } => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            let _ = reply.send(state.deny_consent(&id, &mut io));
                        }
                        EngineCmd::ConsentRevoke { id, reply } => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            let _ = reply.send(Ok(state.revoke_consent(id.as_deref(), &mut io)));
                        }
                        EngineCmd::RemoteSupportPingCheck { peer, reply } => {
                            let _ = reply.send(state.verify_remote_support_consent(peer));
                        }
                        EngineCmd::SetContext(signed) => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            state.set_context(signed, &mut io);
                        }
                        EngineCmd::SetChatSink(sink) => {
                            state.set_chat_sink(sink);
                        }
                        EngineCmd::SendChatWire { target, payload } => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            state.send_chat_wire(target, &payload, &mut io);
                        }
                        EngineCmd::Revocations(crl) => {
                            let mut io = NetIo { udp: &udp, udp_v6, tun: &tun, offload: fast, shims: &shims, hub: relay_hub.as_ref(), wss: wss.as_ref(), fwss: &fed_wss };
                            state.apply_crl(crl, None, &mut io);
                        }
                    },
                    r = shutdown.changed() => {
                        if r.is_err() || *shutdown.borrow() { break; }
                    },
                }
                for (id, addr) in shims.take_created() {
                    state.register_relay_shim(id, addr);
                }
                if let Some(r) = state.self_revoked() {
                    revoked = Some(r.to_string());
                    break;
                }
            }
        }

        #[cfg(target_os = "linux")]
        if let Some(p) = pump.take() {
            let _ = tokio::task::spawn_blocking(move || p.stop()).await;
        }
        state.shutdown();
        let s = state.status();
        if let Some(p) = &status_file {
            let _ = write_status_file(p, &s);
        }
        status.send_replace(s);
        info!("moteur arrêté");
        match (io_err, revoked) {
            (Some(e), _) => Err(e),
            (None, Some(reason)) => Err(anyhow::Error::new(crate::Revoked { reason })),
            (None, None) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[derive(Default)]
    struct CaptureIo {
        udp: Vec<(SocketAddr, Vec<u8>)>,
        wss: Vec<(mesh_core::NodeId, Vec<u8>)>,
        tun: Vec<Vec<u8>>,
    }

    impl PacketIo for CaptureIo {
        fn udp(&mut self, dst: SocketAddr, data: &[u8]) {
            self.udp.push((dst, data.to_vec()));
        }
        fn tun(&mut self, data: &[u8]) {
            self.tun.push(data.to_vec());
        }
        fn relay_wss(&mut self, dest: mesh_core::NodeId, payload: &[u8]) -> bool {
            self.wss.push((dest, payload.to_vec()));
            true
        }
    }

    struct NoopRoutes;
    impl RouteSink for NoopRoutes {
        fn set_routes(&self, _: &[ipnet::Ipv4Net]) {}
    }

    fn mk_engine_state(
        authority: &mesh_crypto::DeviceIdentity,
        mesh: &mesh_core::MeshParams,
        n: u8,
        mesh_ip: Ipv4Addr,
        underlay: SocketAddr,
    ) -> State {
        let id = mesh_crypto::DeviceIdentity::generate().unwrap();
        let wg = mesh_crypto::WgKeys::generate().unwrap();
        let node_id = mesh_core::NodeId([n; 16]);
        let cert = mesh_crypto::sign_cert(
            authority,
            &mesh_core::MemberCert {
                version: 1,
                mesh_id: mesh.mesh_id,
                node_id,
                name: format!("m{n}"),
                identity_key: id.public(),
                wg_key: wg.public(),
                mesh_ip,
                routes: vec![],
                roles: vec![],
                serial: 1,
                issued_at: 0,
                expires_at: None,
                owner: None,
                owner_sub: None,
            },
        )
        .unwrap();
        let cfg = EngineConfig {
            mesh: mesh.clone(),
            node_id,
            identity: Arc::new(id),
            wg,
            cert,
            seeds: vec![],
            persistent_keepalive: 25,
            status_file: None,
            admission: None,
            revocations: None,
            persist: None,
            commands: None,
            relay_url: None,
            announce_relay_url: None,
            authority_cert: None,
            internal_cidrs: vec![],
            relay_out: None,
            exit_offer: None,
            exit: Default::default(),
            exit_route_assumed: false,
            dns: Default::default(),
            ipv6: true,
            capabilities: Vec::new(),
            ssh: None,
            screen: None,
            egress_filter: None,
            authority_signer: None,
        };
        State::new(cfg, Arc::new(NoopRoutes), underlay.port(), vec![underlay]).unwrap()
    }

    /// `v0.16.4` (Correctifs 3A + 3B dans `engine` + `state`) :
    /// Simule `M1 (LAN IPv4 direct + WSS up gen=1) -> Mobile bascule en 4G IPv6 (le premier Hello de handover est perdu
    /// dans le socket WSS Wi-Fi mort) + WSS fait true -> false -> true entre deux ticks avec gen=2 -> RelaySyncTracker
    /// déclenche immédiatement on_relay_connected + flush_handover_hellos -> Pair LAN IPv4-only M2 bascule sur le relais
    /// en < 1 RTT et échange des paquets IPv4 sans trou de 12 s`.
    #[test]
    fn handover_engine_wss_gen1_vers_gen2_bascule_pair_lan_en_moins_d_un_rtt() {
        let authority = mesh_crypto::DeviceIdentity::generate().unwrap();
        let mesh = mesh_core::MeshParams {
            version: 1,
            mesh_id: mesh_core::MeshId([0x42; 16]),
            name: "homelab".into(),
            address_space: "10.73.0.0/16".parse().unwrap(),
            authority_key: authority.public(),
            created_at: 0,
            epoch: 1,
        };
        let m1_lan: SocketAddr = "192.168.10.101:51820".parse().unwrap();
        let m2_lan: SocketAddr = "192.168.10.102:51820".parse().unwrap();
        let mut m1 = mk_engine_state(&authority, &mesh, 1, Ipv4Addr::new(10, 73, 0, 11), m1_lan);
        let mut m2 = mk_engine_state(&authority, &mesh, 2, Ipv4Addr::new(10, 73, 0, 12), m2_lan);
        let mut io1 = CaptureIo::default();
        let mut io2 = CaptureIo::default();
        let mut out = vec![0u8; 65536];

        // 1) Connexion WSS initiale sur M1 (gen=1) et M2, puis liaison Direct LAN établie entre M1 et M2 :
        let mut tracker = RelaySyncTracker::new(false);
        let (now_up, became_up) = tracker.update(false, true, 1);
        assert!(now_up && became_up);
        let rep_m1: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let rep_m2: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        m1.register_relay_shim(mesh_core::NodeId([2; 16]), rep_m1);
        m2.register_relay_shim(mesh_core::NodeId([1; 16]), rep_m2);
        m1.set_relay_up(true);
        m2.set_relay_up(true);

        // Handshake WireGuard + ML-KEM-768 direct sur le LAN :
        let h1 = m1.build_hello(false, None).unwrap();
        io1.udp.push((m2_lan, h1));
        for _ in 0..30 {
            let a = std::mem::take(&mut io1.udp);
            let b = std::mem::take(&mut io2.udp);
            if a.is_empty() && b.is_empty() {
                break;
            }
            for (dst, d) in a {
                if dst == m2_lan {
                    m2.on_udp(m1_lan, &d, &mut out, &mut io2);
                }
            }
            for (dst, d) in b {
                if dst == m1_lan {
                    m1.on_udp(m2_lan, &d, &mut out, &mut io1);
                }
            }
        }

        // Trafic IPv4 direct LAN avant la bascule :
        let ipv4_pkt = |src: Ipv4Addr, dst: Ipv4Addr| -> Vec<u8> {
            let mut p = vec![0u8; 40];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&40u16.to_be_bytes());
            p[8] = 64;
            p[9] = 17;
            p[12..16].copy_from_slice(&src.octets());
            p[16..20].copy_from_slice(&dst.octets());
            p
        };
        let p_pre = ipv4_pkt(Ipv4Addr::new(10, 73, 0, 11), Ipv4Addr::new(10, 73, 0, 12));
        m1.on_tun(&p_pre, &mut out, &mut io1);
        for (dst, d) in std::mem::take(&mut io1.udp) {
            assert_eq!(dst, m2_lan, "trafic initial en Direct LAN");
            m2.on_udp(m1_lan, &d, &mut out, &mut io2);
        }
        assert_eq!(io2.tun.pop().as_deref(), Some(p_pre.as_slice()));

        // Un tick normal sans reconnexion (gen=1 inchangé) ne redéclenche PAS `became_up` :
        assert_eq!(tracker.update(false, true, 1), (true, false));

        // 2) Mobile M1 coupe le Wi-Fi -> 4G IPv6 : `set_local_endpoints` flush dans le WSS gen=1 mourant (perdu).
        let m1_4g_v6: SocketAddr = "[2606:4700:99::7]:51820".parse().unwrap();
        m1.set_local_endpoints(vec![m1_4g_v6]);
        assert!(m1.flush_handover_hellos(Instant::now(), &mut io1));
        io1.udp.clear(); // perdu dans l'ancien socket TCP Wi-Fi !

        // 3) Le WSS fait `true -> false -> true` entre deux observations et passe à `gen = 2` :
        let (now_up, became_up) = tracker.update(false, true, 2);
        assert!(
            now_up && became_up,
            "la transition gen=1 -> gen=2 doit déclencher became_up même si up==true aux deux instants !"
        );
        let now = Instant::now();
        m1.on_relay_connected(now);
        assert!(
            m1.flush_handover_hellos(now, &mut io1),
            "Hello réémis immédiatement sur le WSS 4G gen=2"
        );

        // 4) Livraison sur le relais en < 1 RTT vers M2 (resté en LAN IPv4-only) :
        let relay_hello = io1
            .udp
            .drain(..)
            .find(|(dst, _)| *dst == rep_m1)
            .map(|(_, d)| d)
            .expect("Hello émis sur le shim relais");
        m2.on_udp(rep_m2, &relay_hello, &mut out, &mut io2);
        for (dst, d) in std::mem::take(&mut io2.udp) {
            if dst == rep_m2 {
                m1.on_udp(rep_m1, &d, &mut out, &mut io1);
            }
        }
        io1.udp.clear();

        // 5) Paquets IPv4 M2 (LAN IPv4-only) <-> M1 (4G IPv6) livrés immédiatement via le relais sans trou de 12 s :
        let p_m2_to_m1 = ipv4_pkt(Ipv4Addr::new(10, 73, 0, 12), Ipv4Addr::new(10, 73, 0, 11));
        m2.on_tun(&p_m2_to_m1, &mut out, &mut io2);
        let (_, wg_to_m1) = io2
            .udp
            .drain(..)
            .find(|(dst, _)| *dst == rep_m2)
            .expect("M2 encapsule immédiatement via le shim relais rep_m2");
        m1.on_udp(rep_m1, &wg_to_m1, &mut out, &mut io1);
        assert_eq!(io1.tun.pop().as_deref(), Some(p_m2_to_m1.as_slice()));

        let p_m1_to_m2 = ipv4_pkt(Ipv4Addr::new(10, 73, 0, 11), Ipv4Addr::new(10, 73, 0, 12));
        m1.on_tun(&p_m1_to_m2, &mut out, &mut io1);
        let (_, wg_to_m2) = io1
            .udp
            .drain(..)
            .find(|(dst, _)| *dst == rep_m1)
            .expect("M1 encapsule immédiatement via le shim relais rep_m1");
        m2.on_udp(rep_m2, &wg_to_m2, &mut out, &mut io2);
        assert_eq!(io2.tun.pop().as_deref(), Some(p_m1_to_m2.as_slice()));
    }
}
