# Intégration Communautaire MVM — Home Assistant Add-on & Télémétrie IPC

*Licence : **`Apache-2.0`** ([`../../LICENSE-APACHE`](../../LICENSE-APACHE)) · Version : **`v0.16.7`** · Portail : [https://vpn.mortier.live](https://vpn.mortier.live)*

Ce répertoire fournit un **dépôt d'Add-ons Home Assistant officiel** prêt à l'emploi permettant d'exécuter un nœud **MVM (`rust-mesh`)** directement au sein de **Home Assistant OS / Supervised** (`amd64` et `aarch64`), **sans ouvrir aucun port entrant** sur votre box Internet, et de superviser en temps réel l'état du maillage post-quantique dans vos tableaux de bord et automatisations domotiques.

---

## Architecture complète

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ Conteneur Add-on Home Assistant « mvm_mesh » (host_network, NET_ADMIN, tun)  │
│                                                                              │
│  ┌──────────────────────────────┐     Socket Unix stream (1 ligne JSON)      │
│  │  /usr/local/bin/mesh daemon  │◄────────────────────────────────────────┐  │
│  │  • WireGuard userspace       │     /run/rust-mesh/meshd.sock           │  │
│  │  • Hybride X25519+ML-KEM-768 │     {"cmd":"status"}\n (lecture seule)  │  │
│  │  • État : /data/rust-mesh    │                                         │  │
│  └──────────────┬───────────────┘                                         │  │
│                 │ Interface /dev/net/tun (mesh0)                          │  │
│                 ▼                                                         │  │
│     Accès distant P2P direct (UDP / IPv6 / 4G)             ┌──────────────┴─┐│
│     ou repli relais WSS Zero-Knowledge (0 port ouvert)     │mvm_ha_bridge.py││
│                                                            │(Python 3 stdlib││
│                                                            │ 0 dép. pip)    ││
│                                                            └───────┬────────┘│
└────────────────────────────────────────────────────────────────────┼─────────┘
                                                                     │ HTTP POST
                                             Bearer SUPERVISOR_TOKEN │ /core/api/states/*
                                                                     ▼
                                                    ┌──────────────────────────┐
                                                    │   Home Assistant Core    │
                                                    │ • mvm_mesh_connected     │
                                                    │ • mvm_peer_<slug>        │
                                                    └──────────────────────────┘
```

### Garanties de sécurité & d'isolation

1. **Zéro port WAN ouvert** : traversée NAT UDP directe bidirectionnelle avec repli automatique sur relais WebSocket TLS chiffré de bout en bout (`X25519 + ML-KEM-768`, FIPS 203).
2. **Intégrité de la chaîne logistique** : lors de la construction de l'Add-on (`Dockerfile`), l'archive officielle `rust-mesh` téléchargée depuis `https://vpn.mortier.live/downloads/` est systématiquement contrôlée par `sha256sum -c` contre `SHA256SUMS` selon `BUILD_ARCH` (`amd64` / `aarch64`).
3. **Séparation stricte des secrets** : les clés privées résident exclusivement dans `/data/rust-mesh` (`chmod 0700`). Le pont télémétrique `mvm_ha_bridge.py` n'accède jamais au système de fichiers cryptographique et consomme uniquement `{"cmd":"status"}` sur `/run/rust-mesh/meshd.sock`.
4. **Zéro dépendance tierce Python** : `mvm_ha_bridge.py` repose à 100 % sur la bibliothèque standard Python 3.

---

## Arborescence du dépôt Add-on

```text
contrib/home-assistant/
├── repository.yaml                         # Métadonnées du dépôt Home Assistant Add-ons
├── README.md                               # Architecture, installation et automatisations
├── mvm-mesh/
│   ├── config.yaml                         # Manifeste Add-on (v0.16.7, amd64/aarch64, schéma typé)
│   ├── build.yaml                          # Images de base Alpine Home Assistant
│   ├── Dockerfile                          # Téléchargement vérifié SHA-256 + rootfs
│   ├── DOCS.md                             # Guide utilisateur affiché dans l'UI Home Assistant
│   ├── translations/
│   │   ├── fr.yaml                         # Traduction française de l'écran de configuration
│   │   └── en.yaml                         # Traduction anglaise de l'écran de configuration
│   └── rootfs/usr/bin/
│       ├── run-mvm.sh                      # Superviseur : options.json -> mesh daemon + IPC à chaud
│       └── mvm_ha_bridge.py                # Pont télémétrique IPC Unix -> API REST Supervisor
└── tests/
    └── test_ha_bridge.py                   # Suite unittest (parsing IPC, slugs, socket Unix réel)
```

---

## Installation en 3 clics dans Home Assistant

1. **Ajouter le dépôt** : dans Home Assistant, ouvrez **Paramètres → Modules complémentaires → Boutique des modules complémentaires → `⋮` → Dépôts** et collez `https://github.com/cyrillemortier/mvm` (ou copiez le dossier `mvm-mesh/` dans `/addons/mvm-mesh` pour un déploiement local).
2. **Enrôler le nœud** : installez **MVM (Mortier VPN Mesh)**, ouvrez l'onglet **Configuration**, collez un jeton `rminv1.…` généré par `mesh invite --ttl 1h --uses 1` dans `invite_token`, puis enregistrez.
3. **Démarrer** : cliquez sur **Démarrer** — votre instance Home Assistant rejoint immédiatement le mesh (accessible sur `http://<mesh_ip>:8123` ou `http://homeassistant.<mesh>.mesh:8123`) et publie ses capteurs de connectivité en moins de 15 secondes.

> Pour utiliser l'image conteneur officielle en dehors de Home Assistant OS (par exemple avec Home Assistant Container sous Docker Compose), utilisez directement `ghcr.io/cyrillemortier/mvm:0.16.7` avec `NET_ADMIN` et `/dev/net/tun`.

---

## Entités exposées dans Home Assistant Core

| Entité | Type | États | Attributs exposés |
| :--- | :--- | :--- | :--- |
| `binary_sensor.mvm_mesh_connected` | Connectivité globale | `on` / `off` | `mesh_ip`, `mesh_name`, `node_name`, `peers_online`, `peers_total`, `post_quantum` (`"X25519+ML-KEM-768"`), `is_authority` |
| `binary_sensor.mvm_peer_<slug>` | Présence de chaque pair | `on` / `off` | `mesh_ip`, `rtt_ms`, `transport_mode` (`direct` / `relay` / `unknown`), `rx_bytes`, `tx_bytes`, `routes` |

---

## Exemples d'automatisations YAML

### 1. Détection d'arrivée / présence réseau d'un appareil mobile

```yaml
automation:
  - alias: "MVM — Connexion mobile sur le mesh"
    triggers:
      - trigger: state
        entity_id: binary_sensor.mvm_peer_telephone_mobile
        from: "off"
        to: "on"
    actions:
      - action: logbook.log
        data:
          name: "MVM Mesh"
          message: >-
            Appareil mobile connecté en mode {{ state_attr('binary_sensor.mvm_peer_telephone_mobile', 'transport_mode') }}
            (RTT {{ state_attr('binary_sensor.mvm_peer_telephone_mobile', 'rtt_ms') }} ms).
```

### 2. Surveillance d'un tunnel inter-sites (routeur distant)

```yaml
automation:
  - alias: "MVM — Alerte coupure inter-sites"
    triggers:
      - trigger: state
        entity_id: binary_sensor.mvm_peer_routeur_bureau
        to: "off"
        for:
          minutes: 3
    actions:
      - action: notify.persistent_notification
        data:
          title: "Alerte MVM — Tunnel inter-sites interrompu"
          message: >-
            Le pair routeur_bureau annonçant les sous-réseaux
            {{ state_attr('binary_sensor.mvm_peer_routeur_bureau', 'routes') | join(', ') }}
            est injoignable depuis plus de 3 minutes.
```

### 3. Alerte globale si le démon MVM perd la connectivité au maillage

```yaml
automation:
  - alias: "MVM — Perte connectivité globale"
    triggers:
      - trigger: state
        entity_id: binary_sensor.mvm_mesh_connected
        to: "off"
        for:
          minutes: 1
    actions:
      - action: persistent_notification.create
        data:
          title: "MVM — Maillage déconnecté"
          message: "Le démon MVM local n'est plus raccordé au mesh post-quantique."
```

---

## Validation locale & tests automatisés

Depuis `contrib/home-assistant/` :

```bash
chmod +x mvm-mesh/rootfs/usr/bin/run-mvm.sh mvm-mesh/rootfs/usr/bin/mvm_ha_bridge.py
bash -n mvm-mesh/rootfs/usr/bin/run-mvm.sh
python3 -m unittest discover -s tests -v
```
