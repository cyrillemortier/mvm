# Spike : performance du data plane userspace (boringtun + tun-rs)

> **Historique (23/11/2026).** Ce qui a été retenu (lots `sendmmsg`/`recvmmsg`, offload GSO/GRO, 2 threads) est dans le produit : résultats à jour dans [benchmark-debit.md](benchmark-debit.md). Le multi-cœurs (v4) reste à reprendre : tâche L9 de [SUIVI-AVANCEMENT.md](../../SUIVI-AVANCEMENT.md).

> **⚠️ Contre-vérification (même jour, 3 runs) :** le 5,11 Gbit/s de v4 **ne se reproduit pas**. v4 varie de 0,5 à 3,8 Gbit/s, avec un CPU récepteur ~2 cœurs. v3 est stable entre 3,4 et 3,8 Gbit/s. **On porte v3 dans le produit.** Voir [benchmark-debit.md](benchmark-debit.md#contre-vérification-3-runs-indépendants-même-machine-mtu-1280).

Code : [`spikes/perf-dataplane/`](../spikes/perf-dataplane) (projet cargo autonome, hors workspace). Banc : `unshare -rn bash spikes/perf-dataplane/bench.sh [variante...]` (sans root). Les chiffres de référence du produit sont dans [benchmark-debit.md](benchmark-debit.md).

## Méthode

- Machine : i7-1265U (12 threads), noyau 7.2, `iperf3 -t 8`, 2 netns reliés par veth (MTU veth 1500), TUN MTU 1280 (et 1420 pour le meilleur).
- `perf-node` : paire point-à-point de `Tunn` boringtun 0.7.1 avec clés statiques dérivées de graines, sans protocole de contrôle. Une variante = un module qui implémente la pompe TUN↔UDP.
- Pour chaque variante : P=1 et P=4, dans les deux sens (A→B et B→A, B→A = `iperf3 -R`). CPU% = (utime+stime de **tous les threads** du processus, `/proc/PID/stat`) / durée ; 100 % = un cœur. « CPU A » = nœud côté client iperf, « CPU B » = côté serveur.
- Retransmissions = `sum_sent.retransmits` du client iperf (en sens inverse elles sont rapportées par le client et restent indicatives).
- Variance : ±15-20 % d'un run à l'autre (portable, turbo, cœurs P/E non épinglés). Le WireGuard kernel donne ici 3,5 Gbit/s alors que benchmark-debit.md notait 2,8 : comparer les variantes entre elles dans un même run, pas d'un jour à l'autre. v4 a été mesuré dans un run séparé.
- Correctness : à chaque variante, ping de démarrage (handshake) puis iperf3 complet, sans panic ; aucune corruption (TCP termine, checksums TUN recalculés par tun-rs).

## Variantes

| Variante | Principe |
|---|---|
| `v0-baseline` | Miroir du moteur produit : une tâche tokio, `select!` TUN/UDP/timer, un paquet à la fois (`try_send_to`, `try_send`). |
| `v1-threads` | 3 threads OS en E/S bloquantes (TUN→UDP, UDP→TUN, timers 100 ms). `Mutex<Tunn>` pris par paquet. |
| `v2-batch` | v1 + `recvmmsg`/`sendmmsg` (libc direct, `quinn-udp` indisponible hors-ligne), TUN non-bloquant drainé jusqu'à EAGAIN après un `poll`, verrou pris par lot. |
| `v3-offload` | v2 + `offload(true)` tun-rs (`recv_multiple` découpe les super-paquets TCP, `send_multiple` + `GROTable` re-coalesce), UDP GSO (`UDP_SEGMENT`, runs de segments égaux, jusqu'à 64 segments / 65 000 octets par message) et UDP GRO (`UDP_GRO`, redécoupage par `gso_size`). |
| `v4-multicore` | v3 découpé en pipelines : TX = [lecture TUN+découpe] → [chiffrement+sendmmsg], RX = [recvmmsg+déchiffrement] → [écriture TUN+GRO]. Lots recyclés via canaux bornés. 5 threads de données. |
| `crypto-bench` | Plafond du chiffrement seul (sans E/S), 1 cœur. |

## Résultats (MTU 1280)

Gbit/s reçus (retransmissions TCP) ; CPU% « A / B » en P=1, sens A→B.

| Variante | 1 flux A→B | 1 flux B→A | 4 flux A→B | 4 flux B→A | CPU% A / B (1 flux) |
|---|---:|---:|---:|---:|---|
| veth (réf., sans tunnel) | 87,9 (48) | — | 129,9 (0) | — | — |
| wireguard-kernel | 3,53 (0) | 2,65 (0) | 3,53 (0) | 2,61 (0) | noyau |
| v0-baseline | 1,46 (366) | 1,28 (135) | 1,34 (1227) | 1,38 (1862) | 115 / 125 |
| v1-threads | 2,40 (75) | 2,31 (2059) | 1,98 (1023) | 2,38 (852) | 155 / 149 |
| v2-batch | 2,90 (112) | 2,57 (107) | 2,70 (1477) | 2,66 (2479) | 124 / 123 |
| v3-offload | 3,83 (0) | 3,76 (0) | 3,62 (1203) | 3,62 (1057) | 106 / 124 |
| **v4-multicore** | **5,11 (0)** | 3,68 (0) | 4,05 (711) | 3,93 (8220) | 120 / 204 |

MTU 1420 (veth 1500, paquet chiffré 1480) :

| Variante | 1 flux A→B | 1 flux B→A | 4 flux A→B | 4 flux B→A |
|---|---:|---:|---:|---:|
| v3-offload | 0,83 (0) * | 4,11 (0) | 4,03 (1506) | 3,94 (1104) |
| v4-multicore | 4,25 (0) | 4,08 (0) | 4,04 (1079) | 3,94 (834) |
| wireguard-kernel | 0,86 / 0,43 ** | | | |

\* démarrage anormal d'un seul run (non reproduit : 4 flux A→B à 4,03). \** le WireGuard kernel à MTU 1420 sur ce banc donne des valeurs aberrantes (0,4-0,9), non investigué : à ne pas utiliser comme référence.

Plafond crypto (`perf-node --variant crypto-bench`) : **~16-17 Gbit/s par cœur** en encapsulate comme en decapsulate (paquets de 1280 ou 1420 octets).

## Analyse : où va le temps

- **v0 → 1,3-1,5 Gbit/s** (le produit réel est à 0,62 : son moteur ajoute recherche de pair, routage, démultiplexage Hello, tracing par paquet, soit ~2,3× plus lent que le squelette E/S pur). La tâche unique fait tout : 1 appel noyau par paquet dans chaque sens + wakeups tokio (epoll, réarmement de l'interêt de readiness) ; le CPU > 100 % vient des workers tokio qui se relaient.
- **v1 (threads bloquants) → ×1,6** : suppression de la machinerie async (epoll + `select!`) et vrai parallélisme TX/RX. La contention sur le `Mutex<Tunn>` est négligeable (verrou tenu ~1 µs pour ~1 % de duty-cycle) ; coût dominant = 1 appel noyau par paquet.
- **v2 (batching UDP + drain TUN) → +20 %** seulement : sans offload TUN, chaque paquet reste un `read()`/`write()` TUN individuel (le TUN dominait déjà) ; seul l'UDP est amorti.
- **v3 (offload) → +30-40 % supplémentaires, 0 retransmission en 1 flux** : le noyau livre des super-paquets TCP (1 `read()` = ~50 paquets), tun-rs découpe (copie + checksums en userspace) et re-coalesce à l'écriture ; l'UDP part en GSO (1 `sendmsg` = ~45 datagrammes) et arrive en GRO. Atteint le niveau du WireGuard kernel (3,5 Gbit/s) mais le thread RX est saturé (~100 %) : il fait GRO UDP, déchiffrement, coalescence TCP et surtout l'écriture TUN, qui exécute le traitement TCP récepteur dans le contexte du thread.
- **Le chiffrement n'est pas le goulot** : 16 Gbit/s/cœur ⇒ ~25 % d'un cœur à 4 Gbit/s. Le temps part dans les appels noyau et les copies. Paralléliser le **chiffrement** apporterait peu ; il faut paralléliser **les étages d'E/S**.
- **v4 (pipelines) → 5,1 Gbit/s en 1 flux** (+33 % vs v3, +45 % vs kernel) : on sépare lecture TUN/découpe de chiffrement/envoi, et déchiffrement/réception de écriture TUN. Le CPU total double côté récepteur (~200 %) : on achète du débit avec des cœurs. Le gain est moins net en B→A et à 4 flux (3,7-4,0), probablement parce que le nœud d'émission héberge à la fois le TX de données et le RX des ACK et que les cœurs E (efficaces) de ce CPU hybride limitent ; non épinglé, pas de mesure plus fine.
- Retransmissions : 0 en 1 flux pour v3/v4 ; à 4 flux ~1 000 (perte de bursts GSO sur le veth / files TUN pleines). Pas d'erreur `RcvbufErrors` après correction du drain TUN (voir ci-dessous).
- Piège trouvé : sans drain par lots côté TUN→UDP, la file TX du TUN (txqueuelen 500) débordait sous le flot d'ACK (138 k ACK perdus sur 214 k en test), chaque `recv_multiple` ne ramenant qu'un ACK. Solution : TUN non-bloquant, `poll()` puis enchaîner les `recv_multiple` jusqu'à EAGAIN.

### Pourquoi pas plus loin (contrainte boringtun)

`Tunn::encapsulate/decapsulate` prennent `&mut self` et `noise::session::Session` (qui, lui, est `&self`/atomique/`Mutex` interne : compteurs atomiques + fenêtre anti-rejeu) est **privé**. Le chiffrement multi-cœurs d'un même pair exige donc de forker boringtun (exposer `Arc<Session>` clonable : `format_packet_data(&self)` / `receive_packet_data(&self)`), avec le `Tunn` gardé pour handshakes/timers. Plusieurs `Tunn` pour un même pair = plusieurs sessions WireGuard distinctes (clés distinctes) : invalide pour interopérer. Vu que le chiffrement ne pèse que ~25 % d'un cœur à 4 Gbit/s, ce fork ne se justifie qu'au-delà de ~8-10 Gbit/s ; au-delà il faut aussi du multi-queue TUN + plusieurs sockets UDP (même 5-tuple impossible : un seul port ⇒ un seul RX queue côté NIC pour un pair ; le hash RSS d'un unique flux UDP tombe sur un seul cœur).

## Design gagnant : v4-multicore (repli v3)

Pipelines par direction, lots de ≤128 paquets recyclés, E/S bloquantes sur threads dédiés, offload TUN + UDP GSO/GRO, `Mutex<Tunn>` pris par lot. 5,1 Gbit/s sur 1 flux, ≥ 4 Gbit/s sur 4 flux, 0 retransmission en 1 flux : cible P1.3 (≥ 5 Gbit/s) atteinte en un flux. **v3 reste un très bon compromis** (1 thread par direction, ~3,8 Gbit/s, au niveau du kernel, moins de CPU) : à retenir si le nombre de cœurs est limité (Android, petits routeurs).

## Plan de portage dans `crates/mesh-dataplane`

1. **Nouveau module `io/linux.rs` (cfg linux)** reprenant `batch.rs` du spike (`RecvBatch`, `SendBatch`, `enable_gro`) ; remplacer l'`unsafe` libc par `quinn-udp` 0.6 s'il est acceptable comme dépendance (il apporte aussi GSO/GRO et un repli propre) ; pour un pair IPv6 prévoir `sockaddr_in6` (le spike est IPv4 seul).
2. **`engine.rs`** : scinder `Engine::run` en (a) un **thread de contrôle/timers** qui garde `State` (tick 250 ms, Hello, seeds, statut, shutdown) et (b) un **data plane** à threads/pipelines. Le tokio actuel garde les tâches non critiques (seeds, IPC) ; le data plane sort du runtime (E/S bloquantes). Un `State` partagé : `Arc<Mutex<State>>`, ou plus fin : table de pairs `Arc<RwLock<..>>` avec un `Mutex<Tunn>` **par pair** (pas un verrou global), pris par lot.
3. **`state.rs`** : séparer `on_tun`/`on_udp` en fonctions « lot » : `encap_batch(&mut self, pkts, sink)` et `decap_batch(src, dgrams, sink)` (lookup du pair par IP destination / endpoint source **une fois par lot**, pas par paquet). Les sorties se font par un trait `Sink` (tampon de lot) au lieu de `PacketIo` à un paquet.
4. **Hello / contrôle sur le même socket UDP** : le démultiplexage reste par datagramme (`peek_kind` des premiers octets, comme `on_control`). Avec GRO, seuls des datagrammes **de même taille et de même 4-tuple** sont fusionnés par le noyau, puis `RecvBatch::datagrams()` les redécoupe : chaque Hello/JoinRequest ressort donc comme un datagramme distinct, traité par le chemin lent (envoyé au thread de contrôle par un canal ; le thread RX ne bloque jamais dessus). Il faut exposer l'adresse source par message (`msg_name`, déjà lue par `recvmmsg`) : un lot GRO a une seule source. Côté émission, Hello et paquets WG partagent la même `SendBatch`/socket : les messages de contrôle passent par un `sendto` ordinaire, sans cmsg GSO (les runs GSO ne contiennent que des datagrammes de données de même destination ; changer de destination = changer de message `sendmmsg`, supporté par `sendmmsg`).
5. **`mesh-platform`** : `create_tun` → `build_sync()` + `.offload(true)` sous `cfg(linux)` (sinon actuel). `bind_udp` : activer `UDP_GRO` (et prévoir le repli si le `setsockopt` échoue ou si les tests de GSO échouent à l'exécution avec `EIO`/`EINVAL` : désactiver GSO dynamiquement). Vérifier que l'offload TUN ne casse pas les routes/MTU configurées (le MTU TUN reste 1280/1420 ; seuls les échanges avec le noyau portent des super-paquets).
6. **Tests** : les tests e2e actuels (pair loopback) doivent passer avec les deux chemins (offload activé / repli) ; ajouter un test de démultiplexage Hello au milieu d'un flot de données ; relancer `scripts/bench-throughput.sh` et viser ≥ 4 Gbit/s.

### Portabilité et repli

| Fonction | Linux | Windows / macOS / Android | Repli |
|---|---|---|---|
| Offload TUN (`IFF_VNET_HDR`, `recv_multiple`/`send_multiple`) | oui | non (`tun-rs` ne l'expose qu'en Linux) | Boucle paquet à paquet via `AsyncDevice`/`SyncDevice` (v1/v2). |
| UDP GSO/GRO | oui (noyau ≥ 4.18/5.0) | non | `sendmmsg`/`recvmmsg` seuls sur Linux/Android (Android = noyau Linux mais SELinux/VpnService : fd TUN fourni par l'OS, offload non disponible ⇒ v2) ; sinon `quinn-udp` (batching natif macOS 14+/Windows RIO/USO sous conditions) ou `send_to`/`recv_from` simples. |
| Threads bloquants | oui | oui | Identique ; sur Windows le TUN (wintun) a sa propre sémantique de lecture : garder une boucle par thread. |

Une abstraction `trait Pump` (`run(tun, udp, state)`) avec deux implémentations — `linux_offload` (v4/v3) et `portable` (v1/v2, ou v0 tokio actuel) — suffit ; le choix se fait à la compilation puis à l'exécution (échec du setsockopt GRO ou du build `offload(true)` ⇒ repli).

### Risques

- **Latence et bufferbloat** : lots de 128 + pipeline avec 6 lots en vol ⇒ mettre un plafond de profondeur et ne jamais attendre pour remplir un lot (le spike ne fait aucune attente : un lot = ce qui est déjà disponible).
- **Mémoire** : ~128 × 2 Ko × 6 lots par pipeline + 16 × 64 Ko de RX GRO : < 3 Mio, négligeable.
- **Corruption / PMTU** : segments GSO ≤ MTU ; `tun-rs` recalcule les checksums ; à valider sur MTU variés (1280/1420) et avec IPv6 dans le tunnel (décapsulation `WriteToTunnelV6` traitée par le spike ; non testée en charge).
- **Équité/ordre** : le GRO TCP côté TUN ne réordonne pas ; le déchiffrement peut recevoir des paquets réordonnés (fenêtre anti-rejeu boringtun : 8192, OK).
- **Verrou** : un `Mutex<Tunn>` par pair pris par lot est suffisant (mesuré négligeable) ; ne pas tenir le verrou pendant les appels noyau (le spike le relâche avant `send_multiple`/`sendmmsg`).
- **Mode multi-pairs** : le spike est point-à-point ; en maillage, un lot GRO contient une seule source mais un lot TUN contient des destinations mixtes : regrouper par pair avant `encap_batch` (ou accepter un lot par pair).
- **Dépendance au noyau** : l'UDP GSO a eu des bugs sur anciens noyaux/pilotes (veth/virtio) ; garder un interrupteur (variable d'environnement / config) pour désactiver GSO/GRO.
- **Multi-cœurs au-delà de v4** : nécessite un fork boringtun (voir ci-dessus) ; à ne faire que si ≥ 8-10 Gbit/s devient un objectif.

## Non exploré

- `quinn-udp` (non disponible hors-ligne ; le module `batch.rs` en reproduit les syscalls), IPv6 sous charge, multi-pairs, `multi_queue(true)` du TUN, épinglage des threads sur les cœurs P, ajustement `txqueuelen`/`rmem`, test sur un vrai NIC (le veth peut passer des super-paquets GSO UDP intacts, ce qui favorise GSO/GRO ; sur NIC physique le GRO UDP dépend du driver), WireGuard kernel à MTU 1420 (valeurs aberrantes).
