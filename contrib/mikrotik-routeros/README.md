# Plug-in communautaire pour MVM — MikroTik RouterOS v7 (`container.npk`)

*Licence : **`Apache-2.0`** ([`../../LICENSE-APACHE`](../../LICENSE-APACHE))*

Spécification d'intégration d'un agent **MVM (`mvm-core`)** directement au sein d'un routeur **MikroTik RouterOS v7.6+** (RB5009, CCR2004, hAP ax2/ax3, Chateau 5G — architectures `arm64` et `arm`) via le paquet officiel MikroTik `container.npk`.

---

## Architecture cible

1. **Image OCI ultra-légère (`< 10 Mo` sur disque, `~8,2 Mio` RAM)** :
   - Binaire Rust compilé statiquement (`aarch64-unknown-linux-musl` / `armv7-unknown-linux-musleabihf`) empaqueté dans une image `scratch` / `alpine-minirootfs` minimale avec `ca-certificates`.
   - Exposition de `/dev/net/tun` dans l'espace réseau `veth` dédié du conteneur RouterOS.
2. **Topologie réseau RouterOS (`veth` + routage sans NAT inutile)** :
   - Interface virtuelle `veth-mvm` rattachée à un pont dédié `bridge-containers` (ex. `172.19.0.2/30`, passerelle RouterOS `172.19.0.1`).
   - Route statique sur RouterOS dirigeant le préfixe du mesh (`10.73.0.0/16`) vers `172.19.0.2`, permettant à tous les équipements du LAN (automates industriels, imprimantes, caméras, NAS ne pouvant pas embarquer d'agent) d'être joints à travers les ACL Zero-Trust MVM.
3. **Supervision locale** :
   - Interrogation de l'état via `/run/rust-mesh/meshd.sock` (`status:read`) ou sonde Netwatch RouterOS vers l'adresse overlay locale.

## Prérequis RouterOS v7

```rsc
/system/device-mode/update container=yes
# Après confirmation physique sur le routeur :
/interface/veth/add name=veth-mvm address=172.19.0.2/30 gateway=172.19.0.1
/container/mounts/add name=mvm-state src=/usb1/mvm-state dst=/var/lib/rust-mesh
```
