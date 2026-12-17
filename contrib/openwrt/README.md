# Plug-in communautaire pour MVM — OpenWrt (`procd` & UCI)

*Licence : **`Apache-2.0`** ([`../../LICENSE-APACHE`](../../LICENSE-APACHE))*

Spécification du paquet léger pour routeurs **OpenWrt 23.05 / 24.10+** (`opkg` `.ipk` et `apk` OpenWrt, cibles `aarch64_generic`, `x86_64`, `arm_cortex-a7_neon-vfpv4`).

---

## Architecture cible

1. **Binaire statique `musl` & dépendance minimale (`kmod-tun`)** :
   - Compilation avec `strip = true`, `lto = "fat"` et `opt-level = 3` pour tenir sur les flashes SPI/NAND contraintes (aucune dépendance OpenSSL ou Python requise).
   - Seul le module noyau standard `kmod-tun` (`/dev/net/tun`) est requis.
2. **Intégration native `procd` (`/etc/init.d/mvm`) et UCI (`/etc/config/mvm`)** :
   - Gestion automatique du cycle de vie, respawn contrôlé (`procd_set_param respawn`) et rechargement sur changement d'interface WAN/WWAN (`/etc/hotplug.d/iface/95-mvm`) pour accélérer la bascule fibre <-> secours 4G.
   - Déclaration automatique de l'interface `mvm0` dans une zone pare-feu dédiée `fw4` (`nftables`) en refus entrant par défaut.
3. **Inspection IPC sans privilège** :
   - Exposition optionnelle d'une page d'état `luci-app-mvm` en lecture seule connectée au socket `/run/rust-mesh/meshd.sock` (`status:read`), sans manipulation ni lecture des clés privées `/etc/mvm/` depuis l'interface Web LuCI.

## Exemple de configuration UCI cible (`/etc/config/mvm`)

```uci
config mvm 'main'
    option enabled '1'
    option state_dir '/etc/mvm'
    option socket '/run/rust-mesh/meshd.sock'
    option exit_node 'off'
    list advertise_route '192.168.10.0/24'
```
