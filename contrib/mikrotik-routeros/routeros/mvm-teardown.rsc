# SPDX-License-Identifier: Apache-2.0
# ==============================================================================
# MVM (rust-mesh v0.16.7) — Script de désinstallation MikroTik RouterOS v7.6+
# ==============================================================================
# Supprime proprement la sonde Netwatch, le conteneur MVM, sa route statique,
# ses règles de pare-feu, ses listes d'adresses et les interfaces réseau de
# transit (`veth-mvm`, `bridge-mvm`).
#
# Par sécurité, le répertoire d'identité persistante (`/usb1/mvm-state`) est
# conservé par défaut afin d'éviter la perte accidentelle de la clé Ed25519 du
# nœud. Passez `mvmPurgeState` à `true` pour supprimer également ces fichiers.
#
# Exécution :
#   /import file-name=mvm-teardown.rsc
# ==============================================================================

{
    :local mvmContainerComment "MVM: Zero-Trust Agent"
    :local mvmVethName "veth-mvm"
    :local mvmBridgeName "bridge-mvm"
    :local mvmAllowedLanList "MVM-ALLOWED-LANS"
    :local mvmRfc1918List "MVM-RFC1918"
    :local mvmStorageDisk "usb1"
    :local mvmMountName "mvm-state"
    :local mvmEnvList "mvm-env"
    :local mvmPurgeState false

    :put "[MVM] Suppression de la sonde /tool/netwatch..."
    /tool/netwatch/remove [/tool/netwatch/find where comment~"^MVM:"]

    :put "[MVM] Arret et suppression du conteneur MVM..."
    :local ctrIds [/container/find where comment=$mvmContainerComment]
    :foreach cid in=$ctrIds do={
        :local st [/container/get $cid status]
        :if ($st = "running") do={
            /container/stop $cid
        }
        :local waitLoops 0
        :while (([/container/get $cid status] != "stopped") and ($waitLoops < 20)) do={
            :delay 1s
            :set waitLoops ($waitLoops + 1)
        }
        /container/remove $cid
    }

    :put "[MVM] Nettoyage des variables d'environnement et montages conteneur..."
    :do { /container/envs/remove [/container/envs/find where list=$mvmEnvList] } on-error={}
    :do { /container/envs/remove [/container/envs/find where name=$mvmEnvList] } on-error={}
    /container/mounts/remove [/container/mounts/find where name=$mvmMountName]

    :put "[MVM] Suppression de la route statique MVM Overlay Mesh..."
    /ip/route/remove [/ip/route/find where comment="MVM Overlay Mesh"]

    :put "[MVM] Suppression des regles pare-feu et listes d'adresses MVM..."
    /ip/firewall/filter/remove [/ip/firewall/filter/find where comment~"^MVM:"]
    /ip/firewall/nat/remove [/ip/firewall/nat/find where comment~"^MVM:"]
    /ip/firewall/address-list/remove [/ip/firewall/address-list/find where list=$mvmAllowedLanList]
    /ip/firewall/address-list/remove [/ip/firewall/address-list/find where list=$mvmRfc1918List]

    :put "[MVM] Suppression des interfaces de transit ($mvmVethName / $mvmBridgeName)..."
    /ip/address/remove [/ip/address/find where interface=$mvmBridgeName]
    /interface/bridge/port/remove [/interface/bridge/port/find where bridge=$mvmBridgeName]
    /interface/veth/remove [/interface/veth/find where name=$mvmVethName]
    /interface/bridge/remove [/interface/bridge/find where name=$mvmBridgeName]

    :local rootDirPath ($mvmStorageDisk . "/mvm-root")
    :if ([:len [/file/find where name=$rootDirPath]] > 0) do={
        /file/remove [find where name=$rootDirPath]
    }

    :if ($mvmPurgeState) do={
        :local stateDirPath ($mvmStorageDisk . "/mvm-state")
        :put ("[MVM] Purge explicite de l'etat persistant (" . $stateDirPath . ")...")
        :if ([:len [/file/find where name=$stateDirPath]] > 0) do={
            /file/remove [find where name=$stateDirPath]
        }
    } else={
        :put ("[MVM] Etat persistant conserve dans /" . $mvmStorageDisk . "/mvm-state (mvmPurgeState=false).")
    }

    :put "[MVM] Desinstallation RouterOS terminee."
}
