# Plug-in communautaire pour MVM — Home Assistant Add-on

*Licence : **`Apache-2.0`** ([`../../LICENSE-APACHE`](../../LICENSE-APACHE))*

Spécification et gabarit d'intégration communautaire permettant d'exécuter un nœud **MVM (`mvm-core`)** sous **Home Assistant OS / Supervised** (`amd64` et `aarch64`) sans ouvrir aucun port entrant sur la box Internet.

---

## Architecture cible

1. **Conteneur Add-on minimal (`NET_ADMIN`, `/dev/net/tun`)** :
   - Embarque le binaire statique `mesh` (~8,2 Mio RAM) et persiste son identité membre sous `/data/rust-mesh` (aucune exposition de clé privée hors du volume isolé de l'Add-on).
   - Paramètres `config.yaml` de l'Add-on : `invite_url` (jeton d'enrôlement initial), `advertise_routes` (optionnel, ex. sous-réseau IoT local), `exit_node_mode` (`off`, `auto` ou nom de pair).
2. **Pont télémétrique IPC scopé (`status:read`)** :
   - Un démon léger interroge `/run/rust-mesh/meshd.sock` (`{"cmd":"status"}`) toutes les 15 secondes et publie vers l'API Supervisor / MQTT Discovery :
     - **`binary_sensor.mvm_peer_<nom>`** : état de présence direct P2P / relais WSS de chaque terminal mobile ou site distant ;
     - **`sensor.mvm_peer_<nom>_rtt_ms`** : latence RTT mesurée en millisecondes et mode de transport (`udp-direct`, `ipv6-4g`, `wss-relay`) ;
     - **`select.mvm_exit_node`** : sélecteur natif permettant de basculer à chaud le nœud de sortie (`off`, `auto`, ou pair déclaré).

## Sécurité

- Aucun port TCP/UDP entrant ouvert sur le routeur domestique.
- Le connecteur domotique consomme uniquement la vue d'état `status:read` du socket Unix local sans jamais lire les clés `X25519`, `ML-KEM-768` ou `Ed25519`.
