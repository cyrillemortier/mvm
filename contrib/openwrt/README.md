# Paquet communautaire OpenWrt 23.05 / 24.10+ (`procd`, `UCI`, `fw4` & `LuCI`) — MVM (`rust-mesh` v0.16.7)

*Licence : **`Apache-2.0`** ([`../../LICENSE-APACHE`](../../LICENSE-APACHE)) — Site : <https://vpn.mortier.live> — Dépôt : <https://github.com/cyrillemortier/mvm>*

Feed OpenWrt complet permettant d'exécuter **MVM (`rust-mesh` v0.16.7)** nativement sur routeurs **OpenWrt 23.05 (`opkg` / `.ipk`)** et **OpenWrt 24.10+ (`opkg` ou `apk`, pare-feu `fw4` `nftables`)**, avec supervision Web **LuCI client-side JavaScript** (sans Lua déprécié) en moindre privilège.

---

## Arborescence du feed

```text
contrib/openwrt/
├── mvm/
│   ├── Makefile                              # Paquet démon OpenWrt (Cargo croisé musl ou binaire pré-compilé)
│   └── files/
│       ├── mvm.config                        # /etc/config/mvm (configuration UCI documentée)
│       ├── mvm.init                          # /etc/init.d/mvm (service procd + synchronisation IPC à chaud)
│       ├── 95-mvm.hotplug                    # /etc/hotplug.d/iface/95-mvm (bascule rapide Fibre <-> 4G LTE)
│       └── 99-mvm-fw4.uci-defaults           # /etc/uci-defaults/99-mvm-fw4 (interface mvm0 & zone fw4 Zero-Trust)
├── luci-app-mvm/
│   ├── Makefile                              # Application LuCI moderne client-side JS (PKGARCH:=all)
│   ├── htdocs/luci-static/resources/view/mvm/
│   │   └── config.js                         # Bannière temps réel + formulaire UCI complet
│   └── root/
│       ├── usr/libexec/rpcd/luci.mvm         # Pont rpcd en lecture seule (mesh status --json)
│       └── usr/share/
│           ├── luci/menu.d/luci-app-mvm.json # Entrée de menu LuCI (VPN -> MVM Mesh)
│           └── rpcd/acl.d/luci-app-mvm.json  # ACL rpcd stricte (UCI mvm + ubus status, zéro accès /etc/mvm)
├── scripts/
│   └── install-openwrt-direct.sh             # Déploiement direct SSH (aarch64 / x86_64) vérifié par SHA-256
└── tests/
    └── test_openwrt_pkg.sh                   # Suite de validation POSIX sh, JS, JSON, procd, fw4 et rpcd
```

---

## Mode 1 — Installation directe légère en SSH (`aarch64` / `x86_64`)

Pour déployer MVM immédiatement sur un routeur OpenWrt (`192.168.1.1`) sans recompiler tout le SDK OpenWrt, utilisez `scripts/install-openwrt-direct.sh`. Le script installe `kmod-tun`, `ca-bundle` et `ip-full`, télécharge le binaire officiel depuis GitHub Releases, **vérifie son empreinte SHA-256**, pose les fichiers `UCI` / `procd` / `fw4` / `LuCI` et inscrit `/etc/mvm/` dans `/etc/sysupgrade.conf`.

### Depuis un poste d'administration (déploiement distant SSH sans `sftp-server` requis)

```sh
sh contrib/openwrt/scripts/install-openwrt-direct.sh \
    --target root@192.168.1.1 \
    --version 0.16.7 \
    --with-luci
```

### Directement depuis une session SSH ouverte sur le routeur OpenWrt

```sh
sh install-openwrt-direct.sh --version 0.16.7 --with-luci
```

---

## Mode 2 — Construction d'un paquet `.ipk` / `.apk` via l'OpenWrt SDK

Ajoutez ce répertoire comme feed local dans votre SDK OpenWrt 23.05 ou 24.10+ (`aarch64_generic`, `x86_64`, `arm_cortex-a7_neon-vfpv4`, `riscv64`) :

```sh
# 1. Déclarer le feed local dans le SDK OpenWrt
echo "src-link mvm /chemin/absolu/vers/mvm/contrib/openwrt" >> feeds.conf
./scripts/feeds update packages luci mvm
./scripts/feeds install -a -p mvm

# 2a. Compilation croisée complète depuis les sources Rust
make defconfig
make package/mvm/compile V=s
make package/luci-app-mvm/compile V=s

# 2b. Alternative rapide avec un binaire statique musl pré-compilé
make package/mvm/compile CONFIG_MVM_PREBUILT_BINARY=/chemin/vers/mesh-musl V=s
```

Installation des paquets générés sur le routeur :

```sh
# OpenWrt 23.05 / 24.10 (opkg)
opkg update
opkg install /tmp/mvm_0.16.7-1_*.ipk /tmp/luci-app-mvm_0.16.7-1_all.ipk

# OpenWrt 24.10+ (apk)
apk add --allow-untrusted /tmp/mvm-0.16.7-r1.apk /tmp/luci-app-mvm-0.16.7-r1.apk
```

---

## Configuration UCI (`/etc/config/mvm`)

Le service `procd` (`/etc/init.d/mvm`) lit la section `config mvm 'main'`, traduit la configuration vers les variables d'environnement officielles de `mesh daemon` et applique à chaud via IPC les options `mesh_dns`, `use_shared_dns` et `exit_node`.

```uci
config mvm 'main'
	option enabled '1'
	option state_dir '/etc/mvm'
	option socket '/run/rust-mesh/meshd.sock'
	option node_name 'openwrt-edge'
	option listen_port '51820'
	option invite 'rminv1....'
	option auto_up '1'
	option mesh_dns '1'
	option use_shared_dns '1'
	option exit_node 'off'
	option log_level 'info'
	list seed '203.0.113.10:51820'
	list dns_share 'lan.example.internal=192.168.1.1'
```

| Option UCI | Variable / commande `mesh` associée | Description |
| :--- | :--- | :--- |
| `enabled` | Service `procd` (`0` / `1`) | Active le lancement automatique de `/usr/bin/mesh daemon`. |
| `state_dir` | `MESH_STATE_DIR` | Dossier `0700` contenant `node.toml`, `identity.key`, `wireguard.key` et `cert.toml` (préservé au `sysupgrade`). |
| `socket` | `MESH_SOCKET` | Chemin du socket Unix IPC (`/run/rust-mesh/meshd.sock`). |
| `node_name` | `MESH_NODE_NAME` | Nom du routeur dans le mesh (vide = `hostname` OpenWrt). |
| `listen_port` | `MESH_LISTEN_PORT` | Port d'écoute UDP WireGuard (défaut `51820`). |
| `invite` | `MESH_INVITE` | Jeton `rminv1.…` ou lien `https://vpn.mortier.live/j/…` transmis **uniquement** tant qu'aucun `node.toml` / certificat n'existe dans `state_dir`. |
| `auto_up` | `MESH_AUTO_UP` | Monte automatiquement le tunnel `mesh0` au lancement (`1` -> `true`, `0` -> `false`). |
| `mesh_dns` | `mesh dns on\|off` | Active ou coupe à chaud la résolution interne `<noeud>.<mesh>.mesh`. |
| `use_shared_dns` | `mesh dns shared on\|off` | Active ou coupe à chaud la résolution des zones split-DNS partagées par les pairs. |
| `exit_node` | `mesh exit use <cible>` / `mesh exit off` | Routage de sortie Internet : `off` (WAN direct), `auto` (meilleur RTT), `all`, ou nom d'un pair `exit`. |
| `log_level` | `RUST_LOG` | Niveau de trace (`error`, `warn`, `info`, `debug`, `trace`), capturé dans `logread -e mvm`. |
| `list seed` | `MESH_SEEDS` | Liste d'endpoints UDP `hôte:port` concaténée par virgules (`,`). |
| `list dns_share` | `MESH_DNS_SHARE` | Domaines DNS annoncés par ce routeur (`domaine=ip[,ip]`), concaténés par points-virgules (`;`). Nécessite le rôle `dns`. |

Exemple d'enrôlement rapide en ligne de commande UCI :

```sh
uci set mvm.main.enabled='1'
uci set mvm.main.node_name='openwrt-branch-01'
uci set mvm.main.invite='rminv1....'
uci commit mvm
/etc/init.d/mvm restart
logread -f -e mvm
```

---

## Pare-feu `fw4` (`nftables`) Zero-Trust & Bascule Fibre / 4G LTE

### Zone dédiée `mvm` en refus par défaut (`/etc/uci-defaults/99-mvm-fw4`)

À l'installation, le script idempotent `99-mvm-fw4` déclare :

1. **L'interface logique `mvm0`** rattachée au périphérique TUN `mesh0` (`proto 'none'`, géré directement en espace utilisateur par `mesh daemon`).
2. **La zone pare-feu `mvm`** sous `fw4` avec une posture Zero-Trust stricte :
   - `input = 'REJECT'` : aucun pair du mesh n'accède à SSH ou à LuCI sur le routeur sans règle explicite.
   - `output = 'ACCEPT'` : le routeur peut initier des flux sortants vers le mesh.
   - `forward = 'REJECT'` et `mtu_fix = '1'` : isolation par défaut des sous-réseaux locaux (`192.168.1.0/24`) avec ajustement MSS TCP.
   - **Aucun port WAN entrant ouvert** : MVM établit ses sessions P2P chiffrées par traversée de NAT sortante.
3. **Une règle de transit `firewall.mvm_lan_fwd` (`lan -> mvm`) pré-créée à `enabled='0'`** : l'administrateur peut autoriser les postes du LAN (`192.168.1.0/24`) à joindre le mesh en une commande :

```sh
uci set firewall.mvm_lan_fwd.enabled='1'
uci commit firewall
/etc/init.d/firewall reload
```

### Continuité multi-WAN Fibre <-> 4G/5G LTE (`/etc/hotplug.d/iface/95-mvm`)

Lors d'une bascule `ifup` sur `wan`, `wan6` ou `wwan` (ex. bascule `mwan3` d'une ligne Fibre vers un modem 4G LTE), le script hotplug `95-mvm` (doté d'un anti-rebond dual-stack) rafraîchit immédiatement les sockets UDP du plan de données (`mesh down` / `mesh up`) en tâche de fond sans redémarrer le démon `procd` ni toucher aux clés d'identité `/etc/mvm/`.

---

## Interface Web `luci-app-mvm` & Isolation des secrets

L'application **LuCI -> VPN -> MVM Mesh** repose exclusivement sur le framework client-side JavaScript d'OpenWrt 23.05 / 24.10+ (`view/mvm/config.js`) :

- **Bannière temps réel rafraîchie toutes les 5 s** : état du démon (`running`, `joining`, code de vérification OIDC éventuel, `stopped`, `error`), identité du nœud, IPv4/IPv6 mesh, état DNS/Exit Node et table des pairs actifs (IP mesh, chemin `lan`/`internet`/`relay`, RTT en ms, volumes RX/TX).
- **Moindre privilège `rpcd` (`acl.d/luci-app-mvm.json`)** :
  - Lecture/écriture UCI limitée au seul fichier `/etc/config/mvm`.
  - Appel `ubus` limité en lecture seule à `luci.mvm -> status` (qui exécute `/usr/bin/mesh status --json` sur `/run/rust-mesh/meshd.sock`).
  - **Zéro permission `file` sur `/etc/mvm/`** : les clés privées `Ed25519`, `X25519` et `ML-KEM-768` ne sont jamais accessibles ni lisibles depuis l'interface Web.

---

## Validation automatisée

Exécutez la suite de tests locale (vérification `sh -n`, `bash --posix -n`, `node --check`, schémas JSON/ACL `rpcd`, simulation `procd`, hotplug WAN, idempotence `fw4` et contrôle SHA-256 de l'installateur) :

```sh
bash contrib/openwrt/tests/test_openwrt_pkg.sh
```
