#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Point d'entrée conteneur MVM (rust-mesh) pour MikroTik RouterOS v7.6+ (container.npk).
#
# Responsabilités :
#   1. Garantir la présence du périphérique /dev/net/tun (c 10 200), non pré-peuplé
#      par container.npk sur plusieurs versions de MikroTik RouterOS v7.
#   2. Préparer les répertoires persistants (/var/lib/rust-mesh) et IPC (/run/rust-mesh).
#   3. Activer le routage IPv4 entre l'interface veth (eth0) et l'interface TUN (mesh0),
#      en routage pur site-à-site sans NAT (défaut recommandé) ou avec masquerade sélectif
#      nftables/iptables vers MVM_NAT_LAN_SUBNETS (ex. 192.168.88.0/24).
#   4. Démarrer optionnellement l'endpoint HTTP lecture seule /healthz (port 8089 lié
#      exclusivement à l'IP veth du conteneur, ex. 172.19.0.2) pour MikroTik /tool/netwatch.
#   5. Exécuter `mesh daemon` avec propagation propre des signaux SIGTERM/SIGINT.

set -eu

MVM_LAN_IFACE="${MVM_LAN_IFACE:-eth0}"
MVM_TUN_IFACE="${MVM_TUN_IFACE:-mesh0}"
MVM_MESH_CIDR="${MVM_MESH_CIDR:-10.73.0.0/16}"
MVM_NAT_LAN_SUBNETS="${MVM_NAT_LAN_SUBNETS:-}"
MVM_HEALTH_PORT="${MVM_HEALTH_PORT:-8089}"
MVM_HEALTH_BIND="${MVM_HEALTH_BIND:-}"
MVM_ENABLE_IPV6="${MVM_ENABLE_IPV6:-false}"
MESH_STATE_DIR="${MESH_STATE_DIR:-/var/lib/rust-mesh}"
MESH_SOCKET="${MESH_SOCKET:-/run/rust-mesh/meshd.sock}"

export MESH_STATE_DIR MESH_SOCKET

FW_BACKEND="none"
HEALTH_PID=""
MESH_PID=""

log_info() {
    printf '[mvm-routeros] INFO  %s\n' "$*" >&2
}

log_warn() {
    printf '[mvm-routeros] WARN  %s\n' "$*" >&2
}

log_err() {
    printf '[mvm-routeros] ERROR %s\n' "$*" >&2
}

is_valid_iface() {
    printf '%s' "$1" | grep -Eq '^[A-Za-z0-9_.-]{1,15}$'
}

is_valid_ipv4_cidr() {
    printf '%s' "$1" | awk -F'[./]' '
    NF != 5 { exit 1 }
    {
        for (i = 1; i <= 4; i++) {
            if ($i !~ /^[0-9]+$/ || $i + 0 < 0 || $i + 0 > 255) exit 1
        }
        if ($5 !~ /^[0-9]+$/ || $5 + 0 < 0 || $5 + 0 > 32) exit 1
    }'
}

ensure_tun_device() {
    if [ -c /dev/net/tun ]; then
        return 0
    fi
    log_info "/dev/net/tun absent du conteneur RouterOS ; création via mknod (c 10 200)..."
    mkdir -p /dev/net
    if ! mknod /dev/net/tun c 10 200; then
        log_err "Impossible de créer /dev/net/tun (c 10 200). Vérifiez container.npk et /system/device-mode."
        exit 1
    fi
    chmod 0600 /dev/net/tun
}

ensure_directories() {
    mkdir -p "$MESH_STATE_DIR"
    chmod 0700 "$MESH_STATE_DIR" 2>/dev/null || true

    sock_dir="$(dirname "$MESH_SOCKET")"
    mkdir -p "$sock_dir"
    if [ -S "$MESH_SOCKET" ]; then
        rm -f "$MESH_SOCKET"
    fi
}

enable_sysctl_if_needed() {
    sysctl_path="$1"
    desired="$2"
    label="$3"

    if [ ! -r "$sysctl_path" ]; then
        log_warn "Paramètre noyau non lisible : ${sysctl_path}"
        return 0
    fi
    current="$(cat "$sysctl_path" 2>/dev/null || true)"
    if [ "$current" = "$desired" ]; then
        return 0
    fi
    if [ -w "$sysctl_path" ] && printf '%s' "$desired" > "$sysctl_path" 2>/dev/null; then
        log_info "${label} activé (${sysctl_path}=${desired})."
    else
        log_warn "Impossible d'écrire ${sysctl_path}=${desired} (/proc/sys en lecture seule ; valeur actuelle=${current})."
    fi
}

detect_lan_ipv4() {
    if ! command -v ip >/dev/null 2>&1; then
        return 1
    fi
    ip -4 -o addr show dev "$MVM_LAN_IFACE" 2>/dev/null \
        | awk '{split($4, a, "/"); if (a[1] != "") { print a[1]; exit }}'
}

configure_forwarding_and_nat() {
    if ! is_valid_iface "$MVM_LAN_IFACE" || ! is_valid_iface "$MVM_TUN_IFACE"; then
        log_err "Nom d'interface invalide (MVM_LAN_IFACE='${MVM_LAN_IFACE}', MVM_TUN_IFACE='${MVM_TUN_IFACE}')."
        exit 1
    fi
    if ! is_valid_ipv4_cidr "$MVM_MESH_CIDR"; then
        log_err "CIDR mesh invalide : MVM_MESH_CIDR='${MVM_MESH_CIDR}'."
        exit 1
    fi

    enable_sysctl_if_needed "/proc/sys/net/ipv4/ip_forward" "1" "Routage IPv4"
    case "$(printf '%s' "$MVM_ENABLE_IPV6" | tr 'A-Z' 'a-z')" in
        1|true|yes|on)
            enable_sysctl_if_needed "/proc/sys/net/ipv6/conf/all/forwarding" "1" "Routage IPv6"
            ;;
    esac

    clean_subnets=""
    nft_set=""
    if [ -n "$MVM_NAT_LAN_SUBNETS" ]; then
        normalized="$(printf '%s' "$MVM_NAT_LAN_SUBNETS" | tr ',;' '  ')"
        for cidr in $normalized; do
            if ! is_valid_ipv4_cidr "$cidr"; then
                log_err "Sous-réseau invalide dans MVM_NAT_LAN_SUBNETS : '${cidr}'."
                exit 1
            fi
            if [ -z "$clean_subnets" ]; then
                clean_subnets="$cidr"
                nft_set="$cidr"
            else
                clean_subnets="${clean_subnets} ${cidr}"
                nft_set="${nft_set}, ${cidr}"
            fi
        done
    fi

    # Tentative 1 : nftables (table dédiée inet mvm_routeros, distincte de inet rust_mesh)
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet mvm_routeros >/dev/null 2>&1 || true
        if [ -n "$nft_set" ]; then
            if nft -f - <<EOF >/dev/null 2>&1
table inet mvm_routeros {
    chain forward {
        type filter hook forward priority 0; policy accept;
        ct state established,related accept
        iifname "${MVM_TUN_IFACE}" oifname "${MVM_LAN_IFACE}" ip saddr ${MVM_MESH_CIDR} ip daddr { ${nft_set} } accept
        iifname "${MVM_LAN_IFACE}" oifname "${MVM_TUN_IFACE}" ip saddr { ${nft_set} } ip daddr ${MVM_MESH_CIDR} accept
    }
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        iifname "${MVM_TUN_IFACE}" oifname "${MVM_LAN_IFACE}" ip saddr ${MVM_MESH_CIDR} ip daddr { ${nft_set} } masquerade
    }
}
EOF
            then
                FW_BACKEND="nft"
                log_info "Masquerade sélectif nftables actif (${MVM_MESH_CIDR} -> ${nft_set} via ${MVM_LAN_IFACE})."
                return 0
            fi
        else
            if nft -f - <<EOF >/dev/null 2>&1
table inet mvm_routeros {
    chain forward {
        type filter hook forward priority 0; policy accept;
        ct state established,related accept
        iifname "${MVM_TUN_IFACE}" oifname "${MVM_LAN_IFACE}" accept
        iifname "${MVM_LAN_IFACE}" oifname "${MVM_TUN_IFACE}" accept
    }
}
EOF
            then
                FW_BACKEND="nft"
                log_info "Routage pur sans NAT actif entre ${MVM_TUN_IFACE} et ${MVM_LAN_IFACE} (nftables)."
                return 0
            fi
        fi
    fi

    # Tentative 2 : repli iptables si nftables n'est pas exposé au conteneur RouterOS
    if command -v iptables >/dev/null 2>&1; then
        iptables -C FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
            || iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
        iptables -C FORWARD -i "$MVM_TUN_IFACE" -o "$MVM_LAN_IFACE" -j ACCEPT 2>/dev/null \
            || iptables -A FORWARD -i "$MVM_TUN_IFACE" -o "$MVM_LAN_IFACE" -j ACCEPT 2>/dev/null || true
        iptables -C FORWARD -i "$MVM_LAN_IFACE" -o "$MVM_TUN_IFACE" -j ACCEPT 2>/dev/null \
            || iptables -A FORWARD -i "$MVM_LAN_IFACE" -o "$MVM_TUN_IFACE" -j ACCEPT 2>/dev/null || true

        if [ -n "$clean_subnets" ]; then
            for cidr in $clean_subnets; do
                if ! iptables -t nat -C POSTROUTING -s "$MVM_MESH_CIDR" -d "$cidr" -o "$MVM_LAN_IFACE" -j MASQUERADE 2>/dev/null; then
                    iptables -t nat -A POSTROUTING -s "$MVM_MESH_CIDR" -d "$cidr" -o "$MVM_LAN_IFACE" -j MASQUERADE
                fi
            done
            FW_BACKEND="iptables-nat"
            log_info "Masquerade sélectif iptables actif (${MVM_MESH_CIDR} -> ${clean_subnets} via ${MVM_LAN_IFACE})."
        else
            FW_BACKEND="iptables"
            log_info "Routage pur sans NAT actif entre ${MVM_TUN_IFACE} et ${MVM_LAN_IFACE} (iptables)."
        fi
        return 0
    fi

    if [ -n "$clean_subnets" ]; then
        log_err "MVM_NAT_LAN_SUBNETS défini mais ni nftables ni iptables n'ont pu être configurés."
        exit 1
    fi
    log_info "Routage pur noyau actif (aucune règle NAT requise)."
}

cleanup_firewall() {
    case "$FW_BACKEND" in
        nft)
            nft delete table inet mvm_routeros >/dev/null 2>&1 || true
            ;;
        iptables-nat)
            normalized="$(printf '%s' "$MVM_NAT_LAN_SUBNETS" | tr ',;' '  ')"
            for cidr in $normalized; do
                iptables -t nat -D POSTROUTING -s "$MVM_MESH_CIDR" -d "$cidr" -o "$MVM_LAN_IFACE" -j MASQUERADE 2>/dev/null || true
            done
            ;;
    esac
}

start_health_server() {
    case "$(printf '%s' "$MVM_HEALTH_PORT" | tr 'A-Z' 'a-z')" in
        ""|0|off|false|no)
            log_info "Serveur HTTP /healthz désactivé (MVM_HEALTH_PORT=${MVM_HEALTH_PORT:-off})."
            return 0
            ;;
    esac

    if ! printf '%s' "$MVM_HEALTH_PORT" | grep -Eq '^[0-9]+$' \
        || [ "$MVM_HEALTH_PORT" -lt 1 ] || [ "$MVM_HEALTH_PORT" -gt 65535 ]; then
        log_err "Port MVM_HEALTH_PORT invalide : '${MVM_HEALTH_PORT}'."
        exit 1
    fi

    if ! command -v socat >/dev/null 2>&1; then
        log_warn "socat introuvable : serveur HTTP /healthz non démarré."
        return 0
    fi

    bind_ip="$MVM_HEALTH_BIND"
    if [ -z "$bind_ip" ]; then
        bind_ip="$(detect_lan_ipv4 || true)"
    fi
    if [ -z "$bind_ip" ]; then
        bind_ip="127.0.0.1"
        log_warn "Aucune IPv4 détectée sur ${MVM_LAN_IFACE} ; liaison de /healthz sur ${bind_ip}:${MVM_HEALTH_PORT}."
    fi
    if [ "$bind_ip" = "0.0.0.0" ] && [ "${MVM_HEALTH_ALLOW_ANY:-false}" != "true" ]; then
        log_err "Refus d'exposer /healthz sur 0.0.0.0 sans MVM_HEALTH_ALLOW_ANY=true (utilisez l'IP veth ex. 172.19.0.2)."
        exit 1
    fi

    socat -T 5 \
        "TCP4-LISTEN:${MVM_HEALTH_PORT},bind=${bind_ip},reuseaddr,fork" \
        "EXEC:/usr/local/bin/mvm-healthcheck.sh --http" &
    HEALTH_PID="$!"
    log_info "Sonde HTTP Netwatch prête sur http://${bind_ip}:${MVM_HEALTH_PORT}/healthz (lecture seule)."
}

shutdown_handler() {
    log_info "Signal d'arrêt reçu, fermeture propre de MVM..."
    if [ -n "$HEALTH_PID" ]; then
        kill -TERM "$HEALTH_PID" 2>/dev/null || true
    fi
    if [ -n "$MESH_PID" ]; then
        kill -TERM "$MESH_PID" 2>/dev/null || true
        wait "$MESH_PID" 2>/dev/null || true
    fi
    cleanup_firewall
    exit 0
}

main() {
    if [ "$#" -eq 0 ]; then
        set -- mesh daemon
    fi

    # Si l'appelant invoque une sous-commande ponctuelle (ex. `mesh status`), exécution directe sans démoniser /healthz
    if [ "$1" = "mesh" ] && [ "${2:-}" != "daemon" ]; then
        exec "$@"
    fi

    ensure_tun_device
    ensure_directories
    configure_forwarding_and_nat
    start_health_server

    if [ -z "$HEALTH_PID" ] && [ "$FW_BACKEND" = "none" ]; then
        log_info "Démarrage direct en PID 1 : $*"
        exec "$@"
    fi

    trap 'shutdown_handler' TERM INT QUIT

    log_info "Démarrage du démon : $*"
    "$@" &
    MESH_PID="$!"

    rc=0
    wait "$MESH_PID" || rc=$?

    if [ -n "$HEALTH_PID" ]; then
        kill -TERM "$HEALTH_PID" 2>/dev/null || true
    fi
    cleanup_firewall
    exit "$rc"
}

main "$@"
