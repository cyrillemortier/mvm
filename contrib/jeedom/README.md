# Plugin communautaire Jeedom v4.4+ — MVM (`mvm`)

*Licence : **`Apache-2.0`** ([`../../LICENSE-APACHE`](../../LICENSE-APACHE)) — Compatible **`rust-mesh` v0.16.7***

Plugin officiel communautaire **Jeedom v4.4+** permettant de raccorder une box domotique **Jeedom** (Debian 11, 12 et 13 en `amd64` ou `arm64` : **Jeedom Luna**, **Jeedom Smart**, **Jeedom Atlas**, **Raspberry Pi**, machine virtuelle ou conteneur LXC avec `/dev/net/tun`) à un maillage pair-à-pair **MVM (`rust-mesh`)**.

Il offre un **accès distant HTTPS chiffré de bout en bout** (WireGuard + échange de clés hybride post-quantique **ML-KEM-768 / FIPS 203**) et expose la télémétrie temps réel du maillage sous forme d'équipements et de commandes Jeedom exploitables dans vos scénarios domotiques.

---

## Points forts pour la domotique

- **Zéro ouverture de port, zéro DNS dynamique** : fonctionne nativement derrière une box fibre grand public, un routeur **4G/5G sous CGNAT opérateur** ou une connexion **Starlink**.
- **Chiffrement de bout en bout sans tiers déchiffrant** : contrairement à un proxy HTTP cloud, le trafic HTTPS entre votre smartphone (application Android MVM) ou votre poste et l'interface Jeedom reste intégralement chiffré dans le tunnel jusqu'à la box (`10.73.x.y`).
- **Empreinte ultra-légère (~8,2 Mio de RAM)** : binaire Rust statique sans dépendance Python/Node, adapté aux box ARM à mémoire contrainte (1 à 2 Go de RAM).
- **Supervision native Jeedom** : gestion automatique des dépendances (`install_apt.sh` vérifié par SHA-256), supervision du démon (`rust-mesh.service`) et rafraîchissement chaque minute par `cron`.

---

## Guide d'installation dans Jeedom

### Option A — Depuis le Market Jeedom ou une source GitHub (ZIP)

1. Dans l'interface Jeedom (**Réglages → Système → Configuration → Mises à jour / Market**), activez la source **GitHub** (ou téléchargez l'archive du dépôt [`https://github.com/cyrillemortier/mvm`](https://github.com/cyrillemortier/mvm)).
2. Copiez le contenu du dossier `contrib/jeedom/` dans `/var/www/html/plugins/mvm` sur votre box Jeedom :
   ```bash
   sudo mkdir -p /var/www/html/plugins/mvm
   sudo cp -a contrib/jeedom/. /var/www/html/plugins/mvm/
   sudo chown -R www-data:www-data /var/www/html/plugins/mvm
   ```
3. Dans Jeedom, ouvrez **Plugins → Gestion des plugins → MVM (Mortier VPN Mesh)** et cliquez sur **Activer**.
4. Dans l'encart **Dépendances**, cliquez sur **Relancer** :
   - Le script `resources/install_apt.sh` télécharge `SHA256SUMS` et le paquet `.deb` officiel (`amd64` ou `arm64`) depuis `https://vpn.mortier.live/downloads/`, vérifie cryptographiquement son empreinte **SHA-256**, installe `/usr/local/bin/mesh`, active `rust-mesh.service` et configure le wrapper sécurisé `/usr/local/bin/jeedom-mvm-ctl`.
5. Dans l'encart **Configuration**, collez votre jeton d'invitation (`rminv1.…` ou lien `https://vpn.mortier.live/…` généré depuis un nœud autorisé via `mesh invite`), choisissez le **Nom du nœud Jeedom** (ex. `jeedom-maison`), puis cliquez sur **Enrôler ce nœud**.
6. Le démon passe à l'état **OK** et l'adresse IP privée MVM (`10.73.x.y`) apparaît dans **Plugins → Communication → MVM**.

---

## Configuration derrière un routeur 4G/5G (CGNAT) ou Starlink

Dans une résidence secondaire raccordée en **4G/5G** ou **Starlink**, l'opérateur attribue une adresse IPv4 partagée (CGNAT `100.64.0.0/10`) qui interdit toute redirection de port entrante :

1. **Aucune règle NAT / PAT à créer** sur le routeur 4G/5G ou Starlink.
2. `rust-mesh` tente d'abord une traversée NAT directe en **UDP** (IPv4 et IPv6 double pile avec détection automatique du type de NAT).
3. Si l'opérateur mobile bloque totalement l'UDP entrant (NAT symétrique strict), le démon bascule automatiquement et sans coupure sur le **relais WebSocket TLS sortant (`WSS :443`)**, tout en conservant le chiffrement WireGuard + `ML-KEM-768` de bout en bout.
4. Dans Jeedom (**Réglages → Système → Configuration → Réseaux**), vous pouvez conserver votre accès interne habituel et accéder à Jeedom à distance via `https://10.73.x.y` (ou via le nom DNS du mesh `<nom-noeud>.<mesh>.mesh` si le DNS du mesh est activé sur votre appareil client).
5. **Options avancées du plugin** :
   - **Utiliser les DNS partagés du mesh** (`mesh dns shared on`) : permet à Jeedom d'interroger des équipements ou API hébergés sur un autre site du maillage par leur nom interne.
   - **Nœud de sortie (Exit Node)** : laissez **vide** pour que Jeedom sorte directement sur Internet via sa propre connexion locale (recommandé), ou indiquez `auto` / le nom d'un pair `exit` pour router les flux sortants de la box via le maillage.

---

## Modèle de sécurité (`www-data` / `jeedom-mvm-ctl`)

Le serveur web Jeedom s'exécute sous l'utilisateur non privilégié `www-data`. Le plugin applique une séparation stricte des privilèges :

1. **Zéro droit `root` générique pour `www-data`** :
   - La règle `/etc/sudoers.d/jeedom-mvm` (mode `0440`, validée par `visudo -cf`) impose `env_reset`, un `secure_path` figé et n'autorise **qu'un seul binaire** appartenant à `root:root` : `/usr/local/bin/jeedom-mvm-ctl`.
2. **Lecture de télémétrie par socket Unix IPC** :
   - Le démon expose `/run/rust-mesh/meshd.sock` (`0660 root:rust-mesh`). Lorsqu'il est accessible, `mvm.class.php` envoie directement la requête JSON `{"cmd":"status"}\n` sur le socket Unix sans invoquer `sudo`.
3. **Wrapper root auditable sans interprétation shell** :
   - `jeedom-mvm-ctl` n'utilise jamais `eval` ni `sh -c`.
   - Côté PHP, l'appel passe exclusivement par `proc_open(['sudo', '-n', '/usr/local/bin/jeedom-mvm-ctl', ...])` sous forme de tableau `argv` (aucun passage par `/bin/sh`).
   - Liste blanche fermée de sous-commandes : `status-json`, `up`, `down`, `join`, `exit-use`, `exit-off`, `dns-shared`, `service-state`, `service-start`, `service-stop`.
   - Tous les arguments (`invite_token`, `node_name`, `exit_node`) sont filtrés contre les espaces, retours chariot et métacaractères shell (`;`, `|`, `$`, `` ` ``, `()`, `<>`, quotes, `\`, `*`) puis validés par expressions régulières ancrées avant tout appel à `/usr/local/bin/mesh`.
4. **Hygiène des secrets** :
   - Le champ `invite_token` est masqué (`type="password"`) et **immédiatement purgé** de la configuration Jeedom (`config::remove('invite_token', 'mvm')`) dès que `mesh join` réussit.

---

## Commandes Jeedom exposées (scénarios & dashboard)

### Équipement principal : `Nœud local MVM (Jeedom)` (`logicalId: local_node`)

| `logicalId` | Nom par défaut | Type / Sous-type | Unité | Description |
|---|---|---|---|---|
| `connected` | Connecté | `info` / `binary` | — | `1` si le démon est `running` et possède une IP mesh valide, `0` sinon |
| `state` | État du démon | `info` / `string` | — | État exact `rust-mesh` (`running`, `stopped`, `needs-join`, `joining`, `revoked`, `recovery`, `error`) |
| `mesh_ip` | IP Mesh | `info` / `string` | — | Adresse IPv4 privée du nœud Jeedom dans le maillage (ex. `10.73.0.14`) |
| `mesh_name` | Nom du Mesh | `info` / `string` | — | Nom du réseau mesh rejoint |
| `peers_online` | Pairs en ligne | `info` / `numeric` | — | Nombre de pairs actuellement joignables (`offline == false`) |
| `peers_total` | Pairs total | `info` / `numeric` | — | Nombre total de pairs connus dans le maillage |
| `min_rtt_ms` | Latence RTT min | `info` / `numeric` | `ms` | Plus faible latence RTT mesurée vers un pair en ligne (`0` si aucun) |
| `up` | Activer le tunnel | `action` / `other` | — | Démarre le service si nécessaire et exécute `mesh up` |
| `down` | Couper le tunnel | `action` / `other` | — | Coupe le plan de données (`mesh down`) |
| `exit_off` | Sortie directe | `action` / `other` | — | Désactive tout nœud de sortie (`mesh exit off`) pour revenir au routage direct |
| `refresh` | Rafraîchir | `action` / `other` | — | Force une lecture immédiate de la télémétrie MVM |

### Équipements pairs optionnels (`Créer automatiquement les équipements pairs`)

Lorsque l'option est cochée dans la configuration du plugin, un équipement `MVM Pair - <nom>` est maintenu à jour pour chaque pair du maillage avec les commandes :
- `online` (`info` / `binary`) : présence du pair dans le maillage ;
- `mesh_ip` (`info` / `string`) : IPv4 mesh du pair ;
- `rtt_ms` (`info` / `numeric`, `ms`) : latence aller-retour vers ce pair ;
- `path` (`info` / `string`) : mode d'acheminement actif (`lan`, `internet`, `relay` ou `inconnu`) ;
- `pq_active` (`info` / `binary`) : `1` lorsque la session WireGuard est protégée par `ML-KEM-768` ;
- `refresh` (`action` / `other`) : rafraîchissement immédiat.

### Exemples de scénarios domotiques Jeedom

- **Alerte bascule sur relais HTTPS (4G dégradée)** : déclencheur `#[Maison][MVM Pair - passerelle][path]# == "relay"` → notification Jeedom informant que le lien direct UDP est tombé et que le relais WSS `:443` a pris le relais.
- **Accès distant à la demande uniquement** : couper le tunnel la nuit (`#[Maison][Nœud local MVM (Jeedom)][Couper le tunnel]#`) et ne l'ouvrir (`#[Maison][Nœud local MVM (Jeedom)][Activer le tunnel]#`) que sur réception d'un SMS Jeedom ou lors de l'activation du mode « Absence ».
- **Supervision inter-sites** : déclencheur `#[Maison][Nœud local MVM (Jeedom)][Connecté]# == 0` pendant plus de 5 minutes → redémarrage électrique de la prise commandée du routeur 4G local.

---

## Validation et tests automatisés

La suite de tests vérifie le manifeste Jeedom, la syntaxe `bash -n`, la règle `sudoers`, le filtrage anti-injection de `jeedom-mvm-ctl`, l'intégrité PHP (`php -l` et analyse structurelle) ainsi que la simulation du contrat JSON `DaemonStatus` :

```bash
python3 contrib/jeedom/tests/test_jeedom_plugin.py
```
