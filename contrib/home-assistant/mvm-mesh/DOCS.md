# Documentation de l'Add-on Home Assistant — MVM (Mortier VPN Mesh)

*Licence : **`Apache-2.0`** · Version de l'agent : **`v0.16.7`** · Portail officiel : [https://vpn.mortier.live](https://vpn.mortier.live)*

L'Add-on **MVM (`mvm_mesh`)** raccorde votre instance **Home Assistant OS** ou **Home Assistant Supervised** (`amd64` / `aarch64`) à votre réseau maillé privé post-quantique **MVM (`rust-mesh`)** **sans ouvrir aucun port entrant** sur votre routeur ou box Internet, tout en exposant automatiquement l'état du maillage et la présence des pairs sous forme de capteurs natifs Home Assistant.

---

## 1. Prérequis

1. Une instance **Home Assistant OS** ou **Home Assistant Supervised** sur architecture `amd64` (Mini-PC, NUC, VM) ou `aarch64` (Home Assistant Green/Yellow, Raspberry Pi 4/5).
2. Un réseau **MVM (`rust-mesh`)** existant et un jeton d'invitation à usage unique généré depuis un nœud autorisé :

```bash
mesh invite --ttl 1h --uses 1
```

Vous obtenez un jeton `rminv1.…` ou un lien d'enrôlement `https://<votre-portail>/j/<code>#ak=<empreinte>`.

---

## 2. Installation pas-à-pas

1. Dans Home Assistant, ouvrez **Paramètres → Modules complémentaires → Boutique des modules complémentaires**.
2. Cliquez sur le menu **`⋮`** (en haut à droite) → **Dépôts**, puis ajoutez l'URL du dépôt MVM :
   `https://github.com/cyrillemortier/mvm`
3. Sélectionnez **MVM (Mortier VPN Mesh)** dans la liste, puis cliquez sur **Installer**.
4. Ouvrez l'onglet **Configuration** :
   - Renseignez **`invite_token`** avec votre jeton `rminv1.…` ou lien d'accueil.
   - Choisissez **`node_name`** (par défaut `homeassistant`).
   - Ajustez au besoin **`use_shared_dns`**, **`mesh_dns`** et **`exit_node`**.
5. Enregistrez, activez **Démarrer au boot** et **Chien de garde (Watchdog)**, puis cliquez sur **Démarrer**.

> **Note de sécurité** : une fois l'enrôlement initial effectué, l'identité cryptographique du nœud (`Ed25519`, `X25519`, certificat membre) est persistée dans le volume isolé `/data/rust-mesh` (`chmod 0700`). Lors des redémarrages suivants, `invite_token` est automatiquement ignoré et vous pouvez même l'effacer de l'interface.

---

## 3. Référence des options de configuration

| Option | Type | Défaut | Description |
| :--- | :--- | :--- | :--- |
| `invite_token` | `password?` | `""` | Jeton `rminv1.…` ou lien d'invitation utilisé **uniquement** au premier démarrage avant enrôlement. |
| `node_name` | `str` | `"homeassistant"` | Nom du nœud dans la topologie MVM et le DNS interne (`homeassistant.<mesh>.mesh`). |
| `listen_port` | `port` | `51820` | Port UDP local pour les tunnels WireGuard directs P2P (traversée NAT sortante automatique). |
| `use_shared_dns` | `bool` | `true` | Active l'utilisation des domaines split-DNS annoncés par les pairs du mesh (`dns-share: use-on`). |
| `mesh_dns` | `bool` | `true` | Active le résolveur DNS interne du mesh (`dns: on`). |
| `exit_node` | `str` | `"off"` | Sortie Internet : `"off"` (trafic direct), `"auto"` (sortie la plus rapide), ou nom d'un pair `exit`. |
| `telemetry_interval_secs` | `int(5,3600)` | `15` | Période de rafraîchissement (en secondes) des entités Home Assistant via le socket IPC local. |
| `log_level` | `list` | `"info"` | Niveau de journalisation (`trace`, `debug`, `info`, `warn`, `error`). |

---

## 4. Entités Home Assistant publiées

Le démon `mvm_ha_bridge.py` (bibliothèque standard Python 3 uniquement, aucune dépendance externe) interroge `/run/rust-mesh/meshd.sock` en lecture seule (`{"cmd":"status"}`) et publie les entités suivantes via `http://supervisor/core/api/states/<entity_id>` :

### Capteur global : `binary_sensor.mvm_mesh_connected`

- **État** : `on` lorsque `mesh daemon` est `running` et possède une IP mesh active, `off` sinon.
- **Attributs** :
  - `mesh_ip` : adresse IPv4 du nœud Home Assistant dans le maillage (ex. `100.64.0.10`)
  - `mesh_name` : nom du réseau MVM rejoint
  - `node_name` : nom local du nœud
  - `peers_online` : nombre de pairs actuellement connectés
  - `peers_total` : nombre total de pairs connus dans le mesh
  - `post_quantum` : `"X25519+ML-KEM-768"`
  - `is_authority` : booléen indiquant si ce nœud porte un rôle d'autorité

### Capteurs par pair : `binary_sensor.mvm_peer_<slug>`

Un capteur est créé automatiquement pour chaque pair du maillage (`<slug>` correspond au nom du pair normalisé en minuscules ASCII `a-z0-9_`).

- **État** : `on` (session WireGuard établie et pair actif) ou `off`.
- **Attributs** :
  - `mesh_ip` : adresse IPv4 mesh du pair
  - `rtt_ms` : latence aller-retour mesurée en millisecondes (`null` si hors ligne)
  - `transport_mode` : `"direct"` (UDP LAN / Internet direct) ou `"relay"` (relais WebSocket TLS chiffré de bout en bout), `"unknown"` si hors ligne
  - `rx_bytes` / `tx_bytes` : compteurs d'octets chiffrés reçus et émis
  - `routes` : liste des sous-réseaux CIDR routés par ce pair (ex. `["192.168.1.0/24"]`)

---

## 5. Exemples d'automatisations Home Assistant

### Alerte en cas de coupure d'une passerelle de site distant

```yaml
automation:
  - alias: "MVM — Alerte perte passerelle résidence secondaire"
    description: "Notifie si le routeur MVM du site distant passe hors ligne plus de 2 minutes"
    triggers:
      - trigger: state
        entity_id: binary_sensor.mvm_peer_chalet_montagne
        to: "off"
        for:
          minutes: 2
    actions:
      - action: notify.mobile_app_telephone
        data:
          title: "Réseau MVM — Site distant hors ligne"
          message: >-
            La passerelle Chalet-Montagne ({{ state_attr('binary_sensor.mvm_peer_chalet_montagne', 'mesh_ip') }})
            ne répond plus sur le mesh MVM.
```

### Notification de bascule en mode relais ou dégradation RTT

```yaml
automation:
  - alias: "MVM — Surveillance qualité lien P2P"
    description: "Avertit si un pair critique bascule sur le relais WSS avec une latence élevée"
    triggers:
      - trigger: template
        value_template: >-
          {{ is_state('binary_sensor.mvm_peer_routeur_salon', 'on')
             and state_attr('binary_sensor.mvm_peer_routeur_salon', 'transport_mode') == 'relay'
             and (state_attr('binary_sensor.mvm_peer_routeur_salon', 'rtt_ms') | int(0)) > 120 }}
        for:
          minutes: 5
    actions:
      - action: persistent_notification.create
        data:
          title: "MVM — Lien en relais WebSocket"
          message: >-
            Le pair Routeur-Salon communique via relais WSS
            (RTT : {{ state_attr('binary_sensor.mvm_peer_routeur_salon', 'rtt_ms') }} ms).
```

---

## 6. Dépannage

- **État `binary_sensor.mvm_mesh_connected` à `off` après installation** : ouvrez l'onglet **Journal (Logs)** du module complémentaire. Si le démon affiche `needs-join`, vérifiez que votre `invite_token` n'a pas expiré (`--ttl`) ou dépassé son quota (`--uses`).
- **Accéder à l'interface Home Assistant à distance via MVM** : vérifiez dans `configuration.yaml` de Home Assistant que Home Assistant écoute sur toutes les interfaces (comportement par défaut sur le port `8123`), puis ouvrez directement `http://<mesh_ip>:8123` ou `http://homeassistant.<mesh>.mesh:8123` depuis votre smartphone ou ordinateur connecté à MVM.
