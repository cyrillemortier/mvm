# Intégrations Communautaires MVM (`contrib/`)

*Licence : **`Apache-2.0`** (voir [`../LICENSE-APACHE`](../LICENSE-APACHE))*

Ce répertoire regroupe les connecteurs, paquets systèmes et intégrations domotiques/réseaux communautaires construits autour de **MVM (Mortier VPN Mesh)**.

---

## Architecture d'extension découplée & sécurité IPC

Afin de préserver l'intégrité cryptographique et la légèreté du démon `mvm-core` (~8,2 Mio RAM), les intégrations tierces ne chargent aucun code dans l'espace mémoire du démon et **n'accèdent jamais aux clés privées WireGuard (`X25519`), `ML-KEM-768` ou `Ed25519`** stockées sous `/var/lib/rust-mesh/`.

La communication s'effectue exclusivement par le **canal IPC local découplé** (`rust-mesh/crates/mesh-ipc`, sous licence `Apache-2.0`) :

- **Point d'accès Unix** : `/run/rust-mesh/meshd.sock` (macOS : `/var/run/rust-mesh/meshd.sock`, Windows : `\\.\pipe\rust-mesh`, surchargeable via `MESH_SOCKET`).
- **Protocole** : requêtes/réponses JSON délimitées par saut de ligne (`\n`), une requête par connexion locale.
- **Moindre privilège (`status:read`)** : un connecteur de supervision ou d'intégration domotique interroge uniquement l'état de connectivité (`{"cmd":"status"}` / `{"cmd":"meshes"}`) via un socket ou compte de service appartenant au groupe `rust-mesh` limité à la lecture d'état (`status:read`). Aucune clé privée ni jeton d'autorité n'est jamais sérialisé sur le socket IPC.
- **Actions explicites** : lorsqu'une intégration pilote le routage de sortie (ex. bascule d'un *Exit Node* depuis Home Assistant), elle émet uniquement la commande bornée correspondante (`mesh exit use <node|auto|off>`) sous contrôle des ACL du réseau.

Exemple de requête minimale en lecture seule sur `/run/rust-mesh/meshd.sock` :

```sh
printf '{"cmd":"status"}\n' | socat - UNIX-CONNECT:/run/rust-mesh/meshd.sock
```

---

## Intégrations communautaires livrées & qualifiées (`v0.16.7`)

| Répertoire | Plateforme cible | Livrables inclus | Suite de tests | Licence |
| :--- | :--- | :--- | :--- | :--- |
| [`home-assistant/`](home-assistant/README.md) | **Home Assistant OS / Supervised (`amd64`, `aarch64`)** | `repository.yaml`, Add-on `mvm-mesh/` (`config.yaml`, `Dockerfile`, `run-mvm.sh`, pont REST/IPC `mvm_ha_bridge.py`, icônes MVM officielles, traductions FR/EN) | `python3 -m unittest discover -s contrib/home-assistant/tests` (**10/10**) | `Apache-2.0` |
| [`mikrotik-routeros/`](mikrotik-routeros/README.md) | **MikroTik RouterOS v7.6+ (`container.npk`, `arm64` / `amd64`)** | `Dockerfile` Alpine `< 12 Mo`, `entrypoint-routeros.sh` (`mknod /dev/net/tun`, routage pur ou NAT sélectif `nftables`), sonde Netwatch `mvm-healthcheck.sh`, `mvm-setup.rsc` & `mvm-teardown.rsc`, builder `.tar` | `bash contrib/mikrotik-routeros/tests/test_routeros_scripts.sh` (**38/38**) | `Apache-2.0` |
| [`jeedom/`](jeedom/README.md) | **Jeedom v4.4+ (Debian 11/12/13, Box Luna / Smart / Atlas / Pi)** | `plugin_info/` (`info.json`, `install.php`, `mvm_icon.png`), wrapper durci `jeedom-mvm-ctl` + `sudoers.d`, démon PHP/IPC `mvm.class.php` & interface `desktop/` | `python3 contrib/jeedom/tests/test_jeedom_plugin.py` (**8/8**) | `Apache-2.0` |
| [`openwrt/`](openwrt/README.md) | **OpenWrt 23.05 / 24.10+ (`procd`, `UCI`, `fw4` & `LuCI` JS)** | Feed `mvm/` (`Makefile`, `mvm.init`, `mvm.config`, hotplug WAN/4G `95-mvm`, zone Zero-Trust `99-mvm-fw4`), `luci-app-mvm/` (100 % JS client-side + ACL `rpcd` + logo MVM) & installateur SSH direct | `bash contrib/openwrt/tests/test_openwrt_pkg.sh` (**47/47**) | `Apache-2.0` |

---

## Proposer une nouvelle intégration

Consultez [`../CONTRIBUTING.md`](../CONTRIBUTING.md) et [`../TRADEMARK.md`](../TRADEMARK.md). Tout connecteur ajouté sous `contrib/` est distribué sous licence `Apache-2.0`.
