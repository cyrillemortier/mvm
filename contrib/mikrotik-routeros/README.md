# Intégration communautaire MVM — MikroTik RouterOS v7.6+ (`container.npk`)

*Licence : **`Apache-2.0`** ([`../../LICENSE-APACHE`](../../LICENSE-APACHE)) — Compatible **MVM (`rust-mesh` v0.16.7+)** ([https://vpn.mortier.live](https://vpn.mortier.live) · [GitHub](https://github.com/cyrillemortier/mvm))*

Déploiement natif d'un agent Zero-Trust **MVM (`mesh daemon`)** directement sur un routeur **MikroTik RouterOS v7.6+** via le paquet officiel MikroTik `container.npk`. Permet de raccorder un site complet (équipements industriels, automates, imprimantes, caméras IP, BMC/IPMI, NAS dépourvus d'agent) au maillage WireGuard Zero-Trust MVM, avec routage site-à-site sans NAT ou masquerade sélectif instantané.

---

## Architecture réseau sur RouterOS v7

```text
  Pairs MVM distants (UDP 51820 P2P / Relais HTTPS 443)
                         │
                         ▼
         ┌───────────────────────────────┐
         │   MikroTik RouterOS v7.6+     │
         │                               │
         │  WAN ◄──► Pare-feu RouterOS   │◄── /tool/netwatch (HTTP GET 30 s)
         │                 │             │    http://172.19.0.2:8089/healthz
         │           bridge-mvm          │
         │          172.19.0.1/30        │
         │                 │             │
         │             veth-mvm          │
         │    ┌────────────┴───────────┐ │
         │    │ Conteneur MVM (Alpine) │ │
         │    │  eth0   : 172.19.0.2   │ │
         │    │  mesh0  : 10.73.x.y    │ │
         │    │  IPC    : meshd.sock   │ │
         │    │  Volume : /usb1/mvm-*  │ │
         │    └────────────────────────┘ │
         │                 │             │
         │   Liste MVM-ALLOWED-LANS      │
         │      (ex. 192.168.88.0/24)    │
         └─────────────────┼─────────────┘
                           ▼
           Équipements LAN (NAS, automates, BMC, caméras)
```

### Points clés de l'intégration

1. **Image OCI ultra-légère (`alpine:3.20`, `< 12 Mo` hors binaire `mesh`)** :
   - Embarque uniquement `ca-certificates`, `iproute2`, `nftables`, `iptables`, `socat`, `gcompat` et `libgcc`.
   - Création automatique de `/dev/net/tun` (`mknod /dev/net/tun c 10 200`) au démarrage lorsque `container.npk` ne pré-peuple pas `/dev/net` dans l'espace du conteneur.
2. **Isolation stricte du plan d'administration RouterOS** :
   - `mvm-setup.rsc` bloque par défaut tout flux entrant non sollicité depuis `bridge-mvm` vers la chaîne `input` du routeur (WinBox `8291`, SSH `22`, WebFig `80/443`, API `8728/8729`) et limite le routage `forward` aux seuls sous-réseaux inscrits dans la liste `MVM-ALLOWED-LANS`.
3. **Supervision locale sans exposition sur le mesh** :
   - `mvm-healthcheck.sh` interroge `/run/rust-mesh/meshd.sock` avec `{"cmd":"status"}`.
   - `entrypoint-routeros.sh` expose optionnellement `http://172.19.0.2:8089/healthz` **uniquement** sur l'adresse `veth` `172.19.0.2` (jamais sur `0.0.0.0` ni sur `mesh0`), consommée toutes les 30 s par MikroTik `/tool/netwatch`.

---

## Matrice de compatibilité matérielle MikroTik

Le paquet officiel `container.npk` de MikroTik est supporté à partir de **RouterOS v7.6** sur les architectures **`arm64`** (`linux/arm64`) et **`x86_64`** (`linux/amd64`).

| Gamme / Modèle MikroTik | Architecture | CPU / RAM | Stockage recommandé pour `/var/lib/rust-mesh` | Archive `.tar` cible |
|---|---|---|---|---|
| **RB5009UG+S+IN** / **RB5009UPr+S+IN** | `arm64` | Marvell 88F7040 (4 cœurs) · 1 Gio | Clé **USB 3.0** (`usb1`) | `mvm-routeros-arm64.tar` |
| **CCR2004-16G-2S+** / **CCR2004-1G-12S+2XS** | `arm64` | Annapurna Alpine v2 (4 cœurs) · 4 Gio | Stockage USB / disque externe | `mvm-routeros-arm64.tar` |
| **CCR2116-12G-4S+** / **CCR2216-1G-12XS-2XQ** | `arm64` | AL73400 (16 cœurs) · 16 Gio | SSD **M.2 NVMe** (`nvme1`) | `mvm-routeros-arm64.tar` |
| **hAP ax³** (`C53UiG+5HPaxD2HPaxD`) | `arm64` | Qualcomm IPQ-6010 (4 cœurs) · 1 Gio | Clé **USB 3.0** (`usb1` — flash interne 128 Mo trop étroite) | `mvm-routeros-arm64.tar` |
| **Chateau 5G ax** / **Chateau LTE18 ax** | `arm64` | Qualcomm IPQ-6010 (4 cœurs) · 1 Gio | Clé **USB 3.0** (`usb1` — compatible CGNAT 4G/5G via relais MVM) | `mvm-routeros-arm64.tar` |
| **hAP ax²** (`C52iG-5HaxD2HaxD-TC`) | `arm64` | Qualcomm IPQ-6010 (4 cœurs) · 1 Gio | Flash interne 128 Mo (sans port USB : réserver `root-dir` en RAM/disque externe monté ou préférer hAP ax³ / RB5009) | `mvm-routeros-arm64.tar` |
| **CHR (Cloud Hosted Router)** / **x86_64** | `amd64` | KVM, Proxmox, VMware, Hyper-V, appliance x86 | Disque virtuel dédié (`disk1`) | `mvm-routeros-amd64.tar` |

> **Note** : les anciens routeurs MikroTik MIPSBE, MMIPS, SMIPS ou Tile (ex. hEX RB750Gr3, RB2011, CCR1009) ne disposent pas du paquet `container.npk` chez MikroTik.

---

## Structure du dossier

```text
contrib/mikrotik-routeros/
├── Dockerfile                              # Build multi-arch (linux/arm64, linux/amd64) Alpine 3.20
├── README.md                               # Ce guide de déploiement
├── rootfs/
│   └── usr/local/bin/
│       ├── entrypoint-routeros.sh          # /dev/net/tun, routage/NAT, /healthz Netwatch, mesh daemon
│       └── mvm-healthcheck.sh              # Sonde IPC meshd.sock ({"cmd":"status"}) CLI & HTTP
├── routeros/
│   ├── mvm-setup.rsc                       # Déploiement RouterOS v7.6+ complet et idempotent
│   └── mvm-teardown.rsc                    # Désinstallation propre RouterOS
├── scripts/
│   └── build-routeros-tar.sh               # Constructeur d'archives mvm-routeros-{arm64,amd64}.tar
└── tests/
    └── test_routeros_scripts.sh            # Suite de validation POSIX, .rsc, RFC 1918 et mock IPC
```

---

## Guide de déploiement pas-à-pas

### Étape 1 — Installer `container.npk` et activer `device-mode`

1. Téléchargez l'archive **Extra packages (`all_packages-arm64-7.x.zip` ou `x86`)** correspondant exactement à votre version de RouterOS sur le site officiel MikroTik, déposez `container-7.x-arm64.npk` dans **Files** (WinBox / SCP) puis redémarrez le routeur :
   ```rsc
   /system/reboot
   ```
2. Activez l'autorisation matérielle des conteneurs dans `device-mode` :
   ```rsc
   /system/device-mode/update container=yes
   ```
   **Confirmation physique obligatoire** : MikroTik exige un appui court sur le bouton physique **Mode** / **Reset** du routeur (ou une coupure électrique franche) dans les 5 minutes suivant la commande. Vérifiez ensuite :
   ```rsc
   /system/device-mode/print
   # container: yes
   ```

### Étape 2 — Préparer le stockage externe (USB / NVMe)

Pour préserver la mémoire flash NAND interne contre l'usure et éviter toute saturation d'espace disque, formatez une clé USB 3.0 ou un disque NVMe en `ext4` directement depuis RouterOS :

```rsc
/disk/print
# Repérer le nom du support externe (ex. usb1)
/disk/format-drive usb1 file-system=ext4 label=mvm-storage
```

### Étape 3 — Générer une invitation MVM pour le routeur

Sur votre autorité MVM (ou un nœud disposant du rôle `invite`), générez un jeton d'invitation à usage unique annonçant le(s) sous-réseau(x) LAN routés par le MikroTik :

```sh
mesh invite --ttl 1h --uses 1 --route 192.168.88.0/24
# Produit : rminv1.… (ou un lien https://.../j/<code>#ak=<empreinte>)
```

> Au premier démarrage du conteneur, `MESH_INVITE` enrôle le routeur et persiste son certificat Ed25519 dans `/usb1/mvm-state` (`/var/lib/rust-mesh`). Aux redémarrages suivants, `MESH_INVITE` est automatiquement ignorée.

### Étape 4 — Construire et transférer l'archive `.tar` (recommandé)

Sur votre poste d'administration Linux / macOS :

```sh
cd contrib/mikrotik-routeros

# Construction ARM64 (RB5009, CCR2004, hAP ax3, Chateau 5G) :
./scripts/build-routeros-tar.sh --arch arm64 --version v0.16.7

# Ou construction AMD64 pour MikroTik CHR :
./scripts/build-routeros-tar.sh --arch amd64 --version v0.16.7

# Transfert vers le stockage USB du routeur MikroTik :
scp dist/mvm-routeros-arm64.tar admin@192.168.88.1:/usb1/mvm-routeros-arm64.tar
```

*(Alternative sans archive `.tar` : dans `routeros/mvm-setup.rsc`, passez `:local mvmUseTar false` pour tirer directement `ghcr.io/cyrillemortier/mvm:0.16.7` depuis le registre OCI.)*

### Étape 5 — Adapter et appliquer `routeros/mvm-setup.rsc`

1. Ouvrez `routeros/mvm-setup.rsc` et renseignez au minimum :
   - `:local mvmInvite "rminv1...."` (jeton généré à l'étape 3)
   - `:local mvmDefaultLanCidr "192.168.88.0/24"` (sous-réseau LAN local à exposer au mesh)
   - `:local mvmStorageDisk "usb1"` (nom du disque vu dans `/disk/print`)
2. Copiez et importez le script sur RouterOS :
   ```sh
   scp routeros/mvm-setup.rsc admin@192.168.88.1:/mvm-setup.rsc
   ssh admin@192.168.88.1 "/import file-name=mvm-setup.rsc"
   ```
3. Vérifiez l'état du conteneur et de la sonde de santé :
   ```rsc
   /container/print detail
   /tool/fetch url="http://172.19.0.2:8089/healthz" output=user
   /tool/netwatch/print detail where comment~"^MVM:"
   ```

---

## Choix du mode réseau : Routage site-à-site pur vs Mode NAT rapide

| Critère | Mode 1 : Routage site-à-site sans NAT *(recommandé, défaut)* | Mode 2 : Masquerade sélectif LAN *(déploiement express)* |
|---|---|---|
| **Variable `MVM_NAT_LAN_SUBNETS`** | `""` *(vide)* | `"192.168.88.0/24"` *(ou liste séparée par virgules)* |
| **Route retour RouterOS** | `/ip/route/add dst-address=10.73.0.0/16 gateway=172.19.0.2` *(posée par `mvm-setup.rsc`)* | Optionnelle pour les équipements cibles |
| **IP source vue par le LAN** | Vraie IP MVM du pair distant (`10.73.x.y`) — idéal pour journaux d'audit et ACL fines | IP `veth` du conteneur (`172.19.0.2`) routée par `bridge-mvm` |
| **Initiation LAN → Mesh** | Oui (bidirectionnel) | Mesh → LAN uniquement (sauf route retour présente) |
| **Cas d'usage idéal** | Interconnexion de sites, serveurs, VLAN segmentés Zero-Trust | Automates industriels (PLC), caméras, BMC ou vieux NAS dont la passerelle par défaut est figée ou absente |

Pour activer le **Mode 2 (NAT rapide)** dans `mvm-setup.rsc` :

```rsc
:local mvmNatLanSubnets "192.168.88.0/24"
```

Ou à chaud sur un conteneur existant :

```rsc
/container/envs/add list=mvm-env key="MVM_NAT_LAN_SUBNETS" value="192.168.88.0/24"
/container/stop [find where comment="MVM: Zero-Trust Agent"]
:delay 3s
/container/start [find where comment="MVM: Zero-Trust Agent"]
```

### Autoriser plusieurs VLAN locaux

Les règles pare-feu créées par `mvm-setup.rsc` s'appuient sur la liste d'adresses `MVM-ALLOWED-LANS`. Pour ouvrir un second VLAN (ex. `192.168.90.0/24`, équipements IoT/industriels) sans modifier les règles de filtrage :

```rsc
/ip/firewall/address-list/add list=MVM-ALLOWED-LANS address=192.168.90.0/24 comment="MVM: VLAN industriel"
```

*(Pensez également à inclure `--route 192.168.90.0/24` lors de l'émission du certificat du nœud sur l'autorité MVM.)*

### Annoncer le résolveur DNS interne du site (`MESH_DNS_SHARE`)

Si le MikroTik (ou un serveur local sur `192.168.88.1`) résout un domaine interne (ex. `site.example.internal`), le routeur peut l'annoncer automatiquement à tous les membres du mesh :

1. Sur l'autorité MVM, accordez le rôle `dns` au nœud MikroTik :
   ```sh
   mesh grant rb5009-mvm dns
   ```
2. Dans `mvm-setup.rsc` (ou `/container/envs`), renseignez :
   ```rsc
   :local mvmDnsShare "site.example.internal=192.168.88.1"
   ```

---

## Référence des variables d'environnement

| Variable | Défaut | Description |
|---|---|---|
| `MESH_INVITE` | *(vide)* | Jeton `rminv1.…` ou URL d'enrôlement. Consommé uniquement au premier démarrage (tant qu'aucun certificat n'est présent dans `MESH_STATE_DIR`). |
| `MESH_NODE_NAME` | `<identity>-mvm` | Nom du nœud dans la topologie MVM. |
| `MESH_LISTEN_PORT` | `51820` | Port UDP WireGuard du moteur MVM. |
| `MESH_SEEDS` | *(vide)* | Seeds additionnels `hôte:port` séparés par des virgules. |
| `MESH_AUTO_UP` | `true` | Monte automatiquement l'interface TUN `mesh0` au lancement du démon. |
| `MESH_DNS_SHARE` | *(vide)* | Domaines DNS partagés (`domaine=ip[,ip];domaine2=ip` — requiert le rôle `dns`). |
| `MESH_STATE_DIR` | `/var/lib/rust-mesh` | Répertoire persistant contenant clés et certificats (monté sur `/usb1/mvm-state`). |
| `MESH_SOCKET` | `/run/rust-mesh/meshd.sock` | Chemin du socket Unix IPC du démon `mesh`. |
| `MESH_WEB` | *(actif sur IP mesh)* | Mettre à `off` pour désactiver la page de statut interne sur `<IP mesh>:8080`. |
| `RUST_LOG` | `info` | Niveau de journalisation (`error`, `warn`, `info`, `debug`, `trace`). |
| `MVM_NAT_LAN_SUBNETS` | *(vide)* | Sous-réseaux IPv4 séparés par des virgules vers lesquels appliquer un masquerade `nftables` sélectif depuis `MVM_MESH_CIDR`. Vide = routage pur sans NAT. |
| `MVM_MESH_CIDR` | `10.73.0.0/16` | Plage CIDR overlay du mesh utilisée pour filtrer la source du masquerade sélectif. |
| `MVM_LAN_IFACE` | `eth0` | Nom de l'interface `veth` côté conteneur. |
| `MVM_TUN_IFACE` | `mesh0` | Nom de l'interface TUN créée par `mesh daemon`. |
| `MVM_HEALTH_PORT` | `8089` | Port TCP de l'endpoint lecture seule `/healthz` pour `/tool/netwatch` (`0` ou `off` pour désactiver). |
| `MVM_HEALTH_BIND` | *(IPv4 de `eth0`)* | Adresse IPv4 d'écoute de `/healthz` (auto-détectée sur `172.19.0.2`, refuse `0.0.0.0`). |

---

## Exploitation & Dépannage

### Consulter les journaux et l'état détaillé de l'agent

```rsc
# Journaux du conteneur dans RouterOS (logging=yes) :
/log/print where topics~"container"

# Exécuter la CLI mesh directement dans le conteneur :
/container/shell [find where comment="MVM: Zero-Trust Agent"]
# Puis dans le shell Alpine :
mesh status
/usr/local/bin/mvm-healthcheck.sh
exit
```

### Diagnostics courants

1. **Le conteneur passe immédiatement à `stopped` après `/container/start`** :
   - Activez les logs système des conteneurs : `/system/logging/add topics=container action=memory`, relancez le conteneur et lisez `/log/print where topics~"container"`.
   - Vérifiez que l'architecture du `.tar` correspond au CPU (`/system/resource/print` → `architecture-name: arm64` vs `x86_64`).
2. **Netwatch indique `down` (`503 Service Unavailable`) après le premier démarrage** :
   - Interrogez `http://172.19.0.2:8089/healthz` :
     ```rsc
     /tool/fetch url="http://172.19.0.2:8089/healthz" output=user
     ```
   - Si `"state":"needs-join"`, la variable `MESH_INVITE` n'a pas été renseignée ou a expiré avant le premier démarrage. Générez une nouvelle invitation et mettez à jour `mvm-env`.
   - Si le conteneur n'atteint pas Internet (portail d'enrôlement ou seeds UDP), vérifiez que votre règle générale de `masquerade` WAN RouterOS couvre `172.19.0.0/30` (ex. `out-interface-list=WAN action=masquerade` sans restriction `src-address` trop étroite).
3. **Les pairs MVM joignent `10.73.x.y` (le conteneur) mais pas `192.168.88.x` (les équipements LAN)** :
   - Vérifiez que `192.168.88.0/24` figure bien dans `/ip/firewall/address-list/print where list="MVM-ALLOWED-LANS"`.
   - Vérifiez que le certificat du nœud MikroTik autorise la route `192.168.88.0/24` (`mesh status` dans le conteneur).
   - Si l'équipement cible `192.168.88.x` n'utilise pas le MikroTik comme passerelle par défaut, activez `MVM_NAT_LAN_SUBNETS="192.168.88.0/24"`.
4. **Performances & FastTrack RouterOS** :
   - En mode routage pur (`10.73.0.0/16 <-> 192.168.88.0/24`), les paquets traversant `bridge-mvm` sont déjà déchiffrés par `mesh0` dans le conteneur et peuvent bénéficier normalement du routage matériel/FastTrack IPv4 de RouterOS sans interférer avec IPSec.

---

## Désinstallation propre

```sh
scp routeros/mvm-teardown.rsc admin@192.168.88.1:/mvm-teardown.rsc
ssh admin@192.168.88.1 "/import file-name=mvm-teardown.rsc"
```

Par défaut, `mvm-teardown.rsc` retire Netwatch, le conteneur, les variables `mvm-env`, le point de montage, la route `10.73.0.0/16`, les règles pare-feu `MVM:*` et les interfaces `veth-mvm` / `bridge-mvm`, tout en préservant `/usb1/mvm-state` (passez `:local mvmPurgeState true` en tête du script pour effacer également les clés locales).

---

## Validation automatisée (CI / Développement)

```sh
bash contrib/mikrotik-routeros/tests/test_routeros_scripts.sh
```
