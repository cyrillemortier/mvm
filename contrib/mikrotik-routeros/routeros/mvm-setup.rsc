# SPDX-License-Identifier: Apache-2.0
# ==============================================================================
# MVM (rust-mesh v0.16.7) — Script d'installation MikroTik RouterOS v7.6+
# ==============================================================================
# Prérequis :
#   1. RouterOS v7.6 ou supérieur avec le paquet officiel `container.npk` installé.
#   2. Mode conteneur activé (confirmation physique requise une seule fois) :
#        /system/device-mode/update container=yes
#   3. Stockage externe recommandé (USB3 / NVMe, ex. `usb1`) pour préserver la
#      mémoire flash NAND interne du routeur.
#   4. Archive OCI copiée sur le routeur (SCP / SFTP / WinBox Files) :
#        scp dist/mvm-routeros-arm64.tar admin@192.168.88.1:/usb1/mvm-routeros-arm64.tar
#
# Exécution :
#   /import file-name=mvm-setup.rsc
#
# Ce script est idempotent : il peut être ré-exécuté sans créer de doublons.
# ==============================================================================

{
    # --------------------------------------------------------------------------
    # 1. Paramètres à adapter à votre topologie
    # --------------------------------------------------------------------------
    :local mvmContainerComment "MVM: Zero-Trust Agent"
    :local mvmVethName "veth-mvm"
    :local mvmBridgeName "bridge-mvm"

    # Lien de transit point-à-point /30 entre RouterOS (.1) et le conteneur (.2)
    :local mvmHostIpCidr "172.19.0.1/30"
    :local mvmHostIp "172.19.0.1"
    :local mvmContainerIpCidr "172.19.0.2/30"
    :local mvmContainerIp "172.19.0.2"

    # Plage d'adressage overlay du mesh MVM et sous-réseau LAN autorisé par défaut
    :local mvmMeshCidr "10.73.0.0/16"
    :local mvmAllowedLanList "MVM-ALLOWED-LANS"
    :local mvmRfc1918List "MVM-RFC1918"
    :local mvmDefaultLanCidr "192.168.88.0/24"

    # Durcissement administration RouterOS : false bloque tout accès entrant
    # depuis le mesh vers les services d'administration du routeur (WinBox/SSH/API)
    :local mvmAllowRouterAdminFromMesh false

    # Stockage persistant (USB / NVMe / disque dédié — éviter la flash interne)
    :local mvmStorageDisk "usb1"
    :local mvmMountName "mvm-state"
    :local mvmEnvList "mvm-env"

    # Source de l'image : true = archive .tar locale (recommandé), false = registre OCI
    :local mvmUseTar true
    :local mvmTarFile "usb1/mvm-routeros-arm64.tar"
    :local mvmRemoteImage "ghcr.io/cyrillemortier/mvm:0.16.7"

    # Configuration de l'agent MVM (rust-mesh)
    :local mvmNodeName ([/system/identity/get name] . "-mvm")
    :local mvmInvite "REMPLACER_PAR_JETON_RMINV1"
    :local mvmListenPort "51820"
    :local mvmHealthPort 8089
    # Vide = routage pur site-à-site sans NAT (recommandé).
    # Renseigner ex. "192.168.88.0/24" pour activer le masquerade sélectif dans le conteneur.
    :local mvmNatLanSubnets ""
    :local mvmDnsShare ""
    :local mvmRustLog "info"

    :put "[MVM] Configuration du réseau de transit conteneur ($mvmBridgeName / $mvmVethName)..."

    # --------------------------------------------------------------------------
    # 2. Interfaces bridge-mvm et veth-mvm
    # --------------------------------------------------------------------------
    :if ([:len [/interface/bridge/find where name=$mvmBridgeName]] = 0) do={
        /interface/bridge/add \
            name=$mvmBridgeName \
            protocol-mode=none \
            comment="MVM: Transit Bridge"
    }

    :if ([:len [/interface/veth/find where name=$mvmVethName]] = 0) do={
        /interface/veth/add \
            name=$mvmVethName \
            address=$mvmContainerIpCidr \
            gateway=$mvmHostIp \
            comment="MVM: Container veth"
    } else={
        /interface/veth/set [find where name=$mvmVethName] \
            address=$mvmContainerIpCidr \
            gateway=$mvmHostIp
    }

    :if ([:len [/interface/bridge/port/find where bridge=$mvmBridgeName and interface=$mvmVethName]] = 0) do={
        /interface/bridge/port/add \
            bridge=$mvmBridgeName \
            interface=$mvmVethName \
            comment="MVM: Attach veth-mvm"
    }

    :if ([:len [/ip/address/find where interface=$mvmBridgeName and address=$mvmHostIpCidr]] = 0) do={
        /ip/address/add \
            address=$mvmHostIpCidr \
            interface=$mvmBridgeName \
            comment="MVM: Transit Gateway"
    }

    # --------------------------------------------------------------------------
    # 3. Listes d'adresses et règles pare-feu /ip/firewall/filter sécurisées
    # --------------------------------------------------------------------------
    :put "[MVM] Application des listes d'adresses et règles pare-feu Zero-Trust..."

    :if ([:len [/ip/firewall/address-list/find where list=$mvmAllowedLanList and address=$mvmDefaultLanCidr]] = 0) do={
        /ip/firewall/address-list/add \
            list=$mvmAllowedLanList \
            address=$mvmDefaultLanCidr \
            comment="MVM: LAN autorise par defaut (ajouter vos VLAN ici)"
    }

    :foreach rfcNet in={"10.0.0.0/8"; "172.16.0.0/12"; "192.168.0.0/16"} do={
        :if ([:len [/ip/firewall/address-list/find where list=$mvmRfc1918List and address=$rfcNet]] = 0) do={
            /ip/firewall/address-list/add \
                list=$mvmRfc1918List \
                address=$rfcNet \
                comment="MVM: Plages privees RFC 1918"
        }
    }

    # Suppression idempotente des anciennes règles MVM avant recréation ordonnée
    /ip/firewall/filter/remove [/ip/firewall/filter/find where comment~"^MVM:"]

    # --- Chaîne INPUT : protection stricte du plan d'administration RouterOS ---
    :local firstInput [/ip/firewall/filter/find where chain="input" and dynamic=no]
    :if ([:len $firstInput] > 0) do={
        :local anchorInput ($firstInput->0)
        /ip/firewall/filter/add chain=input action=accept \
            connection-state=established,related in-interface=$mvmBridgeName \
            place-before=$anchorInput \
            comment="MVM: allow input established/related (Netwatch)"
        /ip/firewall/filter/add chain=input action=accept \
            protocol=icmp in-interface=$mvmBridgeName \
            place-before=$anchorInput \
            comment="MVM: allow input ICMP diagnostic"
        :if ($mvmAllowRouterAdminFromMesh) do={
            /ip/firewall/filter/add chain=input action=accept \
                in-interface=$mvmBridgeName src-address=$mvmMeshCidr \
                place-before=$anchorInput \
                comment="MVM: allow explicit RouterOS admin from mesh"
        }
        /ip/firewall/filter/add chain=input action=drop \
            in-interface=$mvmBridgeName \
            place-before=$anchorInput \
            comment="MVM: block unsolicited input to RouterOS admin"
    } else={
        /ip/firewall/filter/add chain=input action=accept \
            connection-state=established,related in-interface=$mvmBridgeName \
            comment="MVM: allow input established/related (Netwatch)"
        /ip/firewall/filter/add chain=input action=accept \
            protocol=icmp in-interface=$mvmBridgeName \
            comment="MVM: allow input ICMP diagnostic"
        :if ($mvmAllowRouterAdminFromMesh) do={
            /ip/firewall/filter/add chain=input action=accept \
                in-interface=$mvmBridgeName src-address=$mvmMeshCidr \
                comment="MVM: allow explicit RouterOS admin from mesh"
        }
        /ip/firewall/filter/add chain=input action=drop \
            in-interface=$mvmBridgeName \
            comment="MVM: block unsolicited input to RouterOS admin"
    }

    # --- Chaîne FORWARD : contrôle granulaire entre mesh 10.73.0.0/16 et VLAN ---
    :local firstForward [/ip/firewall/filter/find where chain="forward" and dynamic=no]
    :if ([:len $firstForward] > 0) do={
        :local anchorFwd ($firstForward->0)
        /ip/firewall/filter/add chain=forward action=accept \
            connection-state=established,related in-interface=$mvmBridgeName \
            place-before=$anchorFwd \
            comment="MVM: forward established from container"
        /ip/firewall/filter/add chain=forward action=accept \
            connection-state=established,related out-interface=$mvmBridgeName \
            place-before=$anchorFwd \
            comment="MVM: forward established to container"
        /ip/firewall/filter/add chain=forward action=accept \
            in-interface=$mvmBridgeName src-address=$mvmMeshCidr dst-address-list=$mvmAllowedLanList \
            place-before=$anchorFwd \
            comment="MVM: allow overlay mesh to authorized VLANs"
        /ip/firewall/filter/add chain=forward action=accept \
            in-interface=$mvmBridgeName src-address=$mvmContainerIp dst-address-list=$mvmAllowedLanList \
            place-before=$anchorFwd \
            comment="MVM: allow container selective NAT to authorized VLANs"
        /ip/firewall/filter/add chain=forward action=accept \
            out-interface=$mvmBridgeName src-address-list=$mvmAllowedLanList dst-address=$mvmMeshCidr \
            place-before=$anchorFwd \
            comment="MVM: allow authorized VLANs to overlay mesh"
        /ip/firewall/filter/add chain=forward action=accept \
            in-interface=$mvmBridgeName src-address=$mvmContainerIp dst-address-list=!$mvmRfc1918List \
            place-before=$anchorFwd \
            comment="MVM: allow container outbound WAN (WireGuard UDP & HTTPS relay)"
        /ip/firewall/filter/add chain=forward action=drop \
            in-interface=$mvmBridgeName \
            place-before=$anchorFwd \
            comment="MVM: block unauthorized lateral movement from container"
    } else={
        /ip/firewall/filter/add chain=forward action=accept \
            connection-state=established,related in-interface=$mvmBridgeName \
            comment="MVM: forward established from container"
        /ip/firewall/filter/add chain=forward action=accept \
            connection-state=established,related out-interface=$mvmBridgeName \
            comment="MVM: forward established to container"
        /ip/firewall/filter/add chain=forward action=accept \
            in-interface=$mvmBridgeName src-address=$mvmMeshCidr dst-address-list=$mvmAllowedLanList \
            comment="MVM: allow overlay mesh to authorized VLANs"
        /ip/firewall/filter/add chain=forward action=accept \
            in-interface=$mvmBridgeName src-address=$mvmContainerIp dst-address-list=$mvmAllowedLanList \
            comment="MVM: allow container selective NAT to authorized VLANs"
        /ip/firewall/filter/add chain=forward action=accept \
            out-interface=$mvmBridgeName src-address-list=$mvmAllowedLanList dst-address=$mvmMeshCidr \
            comment="MVM: allow authorized VLANs to overlay mesh"
        /ip/firewall/filter/add chain=forward action=accept \
            in-interface=$mvmBridgeName src-address=$mvmContainerIp dst-address-list=!$mvmRfc1918List \
            comment="MVM: allow container outbound WAN (WireGuard UDP & HTTPS relay)"
        /ip/firewall/filter/add chain=forward action=drop \
            in-interface=$mvmBridgeName \
            comment="MVM: block unauthorized lateral movement from container"
    }

    # --------------------------------------------------------------------------
    # 4. Route statique du mesh overlay (10.73.0.0/16 -> 172.19.0.2)
    # --------------------------------------------------------------------------
    :put "[MVM] Configuration de la route statique $mvmMeshCidr -> $mvmContainerIp..."
    /ip/route/remove [/ip/route/find where comment="MVM Overlay Mesh"]
    /ip/route/add \
        dst-address=$mvmMeshCidr \
        gateway=$mvmContainerIp \
        check-gateway=ping \
        distance=1 \
        comment="MVM Overlay Mesh"

    # --------------------------------------------------------------------------
    # 5. Montage persistant, variables d'environnement et conteneur MVM
    # --------------------------------------------------------------------------
    :put "[MVM] Configuration du montage persistant et de l'environnement ($mvmEnvList)..."

    /container/config/set \
        tmpdir=($mvmStorageDisk . "/mvm-tmp") \
        registry-url="https://ghcr.io"

    :local mvmStateSrc ("/" . $mvmStorageDisk . "/mvm-state")
    :if ([:len [/container/mounts/find where name=$mvmMountName]] = 0) do={
        /container/mounts/add \
            name=$mvmMountName \
            src=$mvmStateSrc \
            dst="/var/lib/rust-mesh" \
            comment="MVM: Persistent State"
    } else={
        /container/mounts/set [find where name=$mvmMountName] \
            src=$mvmStateSrc \
            dst="/var/lib/rust-mesh"
    }

    # Compatible RouterOS v7.6..v7.13 (name=) et RouterOS v7.14+ (list=)
    :do { /container/envs/remove [/container/envs/find where list=$mvmEnvList] } on-error={}
    :do { /container/envs/remove [/container/envs/find where name=$mvmEnvList] } on-error={}

    :local mvmEnvPairs ({
        "MESH_NODE_NAME"=$mvmNodeName;
        "MESH_LISTEN_PORT"=$mvmListenPort;
        "MESH_AUTO_UP"="true";
        "MESH_STATE_DIR"="/var/lib/rust-mesh";
        "MESH_SOCKET"="/run/rust-mesh/meshd.sock";
        "MVM_HEALTH_PORT"=[:tostr $mvmHealthPort];
        "MVM_NAT_LAN_SUBNETS"=$mvmNatLanSubnets;
        "MESH_DNS_SHARE"=$mvmDnsShare;
        "RUST_LOG"=$mvmRustLog
    })

    :foreach envKey,envVal in=$mvmEnvPairs do={
        :if ([:len $envVal] > 0) do={
            :do {
                /container/envs/add list=$mvmEnvList key=$envKey value=$envVal
            } on-error={
                /container/envs/add name=$mvmEnvList key=$envKey value=$envVal
            }
        }
    }

    :if (($mvmInvite != "REMPLACER_PAR_JETON_RMINV1") and ([:len $mvmInvite] > 0)) do={
        :do {
            /container/envs/add list=$mvmEnvList key="MESH_INVITE" value=$mvmInvite
        } on-error={
            /container/envs/add name=$mvmEnvList key="MESH_INVITE" value=$mvmInvite
        }
    } else={
        :log warning "MVM: MESH_INVITE non renseigne dans mvm-setup.rsc (remplacez REMPLACER_PAR_JETON_RMINV1 avant le premier enrolement)."
    }

    :local mvmRootDir ($mvmStorageDisk . "/mvm-root")
    :local existingCtr [/container/find where comment=$mvmContainerComment]

    :if ([:len $existingCtr] = 0) do={
        :if ($mvmUseTar) do={
            :if ([:len [/file/find where name=$mvmTarFile]] > 0) do={
                :put "[MVM] Importation du conteneur depuis l'archive $mvmTarFile..."
                /container/add \
                    file=$mvmTarFile \
                    interface=$mvmVethName \
                    envlist=$mvmEnvList \
                    mounts=$mvmMountName \
                    root-dir=$mvmRootDir \
                    hostname=$mvmNodeName \
                    start-on-boot=yes \
                    logging=yes \
                    comment=$mvmContainerComment
            } else={
                :log warning ("MVM: Archive OCI introuvable (" . $mvmTarFile . "). Copiez-la par SCP puis relancez mvm-setup.rsc.")
                :put ("[MVM] ATTENTION : archive " . $mvmTarFile . " absente. Reseau et pare-feu prets ; copiez le .tar puis relancez ce script.")
            }
        } else={
            :put "[MVM] Telechargement du conteneur depuis le registre OCI $mvmRemoteImage..."
            /container/add \
                remote-image=$mvmRemoteImage \
                interface=$mvmVethName \
                envlist=$mvmEnvList \
                mounts=$mvmMountName \
                root-dir=$mvmRootDir \
                hostname=$mvmNodeName \
                start-on-boot=yes \
                logging=yes \
                comment=$mvmContainerComment
        }
    } else={
        /container/set $existingCtr \
            envlist=$mvmEnvList \
            mounts=$mvmMountName \
            start-on-boot=yes \
            logging=yes
    }

    # Attente de la fin d'extraction éventuelle puis démarrage du conteneur
    :local ctrId [/container/find where comment=$mvmContainerComment]
    :if ([:len $ctrId] > 0) do={
        :local waitLoops 0
        :while (([/container/get ($ctrId->0) status] = "extracting") and ($waitLoops < 30)) do={
            :delay 1s
            :set waitLoops ($waitLoops + 1)
        }
        :if ([/container/get ($ctrId->0) status] = "stopped") do={
            :put "[MVM] Demarrage du conteneur MVM..."
            /container/start ($ctrId->0)
        }
    }

    # --------------------------------------------------------------------------
    # 6. Supervision /tool/netwatch sur http://172.19.0.2:8089/healthz
    # --------------------------------------------------------------------------
    :put "[MVM] Configuration de la sonde /tool/netwatch (http://172.19.0.2:8089/healthz)..."
    /tool/netwatch/remove [/tool/netwatch/find where comment~"^MVM:"]
    /tool/netwatch/add \
        host=$mvmContainerIp \
        port=$mvmHealthPort \
        type=http-get \
        src-address=$mvmHostIp \
        interval=30s \
        timeout=5s \
        up-script=":log info \"MVM Netwatch: agent actif (http://172.19.0.2:8089/healthz -> 200 OK)\"" \
        down-script=":log warning \"MVM Netwatch: agent indisponible ou en cours d'enrolement (http://172.19.0.2:8089/healthz)\"" \
        comment="MVM: Netwatch http://172.19.0.2:8089/healthz"

    :put "[MVM] Installation terminee. Verifiez l'etat avec : /container/print et /tool/fetch url=\"http://172.19.0.2:8089/healthz\" output=user"
}
