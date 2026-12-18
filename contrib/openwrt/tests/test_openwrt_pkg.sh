#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Suite de tests automatisés du feed OpenWrt MVM (mvm + luci-app-mvm + install-openwrt-direct.sh)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPENWRT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

PASS=0
FAIL=0

pass() {
	PASS=$((PASS + 1))
	printf '  [OK] %s\n' "$1"
}

fail() {
	FAIL=$((FAIL + 1))
	printf '  [FAIL] %s\n' "$1" >&2
}

assert_contains() {
	local haystack="$1"
	local needle="$2"
	local msg="$3"
	if [[ "$haystack" == *"$needle"* ]]; then
		pass "$msg"
	else
		fail "$msg (attendu: '$needle' dans '$haystack')"
	fi
}

assert_not_contains() {
	local haystack="$1"
	local needle="$2"
	local msg="$3"
	if [[ "$haystack" != *"$needle"* ]]; then
		pass "$msg"
	else
		fail "$msg (inattendu: '$needle' présent dans '$haystack')"
	fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

printf '=== 1. Vérification de l'\''arborescence du feed OpenWrt ===\n'
REQUIRED_FILES=(
	"mvm/Makefile"
	"mvm/files/mvm.config"
	"mvm/files/mvm.init"
	"mvm/files/95-mvm.hotplug"
	"mvm/files/99-mvm-fw4.uci-defaults"
	"luci-app-mvm/Makefile"
	"luci-app-mvm/root/usr/share/rpcd/acl.d/luci-app-mvm.json"
	"luci-app-mvm/root/usr/libexec/rpcd/luci.mvm"
	"luci-app-mvm/root/usr/share/luci/menu.d/luci-app-mvm.json"
	"luci-app-mvm/htdocs/luci-static/resources/view/mvm/config.js"
	"scripts/install-openwrt-direct.sh"
	"README.md"
)

for rel in "${REQUIRED_FILES[@]}"; do
	if [[ -f "${OPENWRT_DIR}/${rel}" ]]; then
		pass "Fichier présent : ${rel}"
	else
		fail "Fichier manquant : ${rel}"
	fi
done

printf '\n=== 2. Validation syntaxique POSIX sh -n ===\n'
POSIX_SCRIPTS=(
	"mvm/files/mvm.init"
	"mvm/files/95-mvm.hotplug"
	"mvm/files/99-mvm-fw4.uci-defaults"
	"luci-app-mvm/root/usr/libexec/rpcd/luci.mvm"
	"scripts/install-openwrt-direct.sh"
)

for rel in "${POSIX_SCRIPTS[@]}"; do
	if sh -n "${OPENWRT_DIR}/${rel}" && bash --posix -n "${OPENWRT_DIR}/${rel}"; then
		pass "sh -n & bash --posix -n : ${rel}"
	else
		fail "Erreur de syntaxe POSIX dans ${rel}"
	fi
done

printf '\n=== 3. Validation syntaxique JavaScript LuCI (node --check) ===\n'
JS_VIEW="${OPENWRT_DIR}/luci-app-mvm/htdocs/luci-static/resources/view/mvm/config.js"
if node --check "$JS_VIEW"; then
	pass "node --check : luci-app-mvm/.../view/mvm/config.js"
else
	fail "Erreur JS dans config.js"
fi

printf '\n=== 4. Validation JSON & moindre privilège (ACL rpcd & menu LuCI) ===\n'
ACL_JSON="${OPENWRT_DIR}/luci-app-mvm/root/usr/share/rpcd/acl.d/luci-app-mvm.json"
MENU_JSON="${OPENWRT_DIR}/luci-app-mvm/root/usr/share/luci/menu.d/luci-app-mvm.json"

python3 - "$ACL_JSON" "$MENU_JSON" <<'PY'
import json
import sys

acl_path, menu_path = sys.argv[1], sys.argv[2]

with open(acl_path, "r", encoding="utf-8") as f:
    acl = json.load(f)

entry = acl["luci-app-mvm"]
assert entry["read"]["uci"] == ["mvm"], f"ACL read.uci inattendu: {entry['read']['uci']}"
assert entry["write"]["uci"] == ["mvm"], f"ACL write.uci inattendu: {entry['write']['uci']}"
assert entry["read"]["ubus"] == {"luci.mvm": ["status"]}, f"ACL read.ubus inattendu: {entry['read']['ubus']}"
assert "file" not in entry["read"], "ACL read ne doit exposer aucun fichier (/etc/mvm interdit)"
assert "file" not in entry["write"], "ACL write ne doit exposer aucun fichier"
assert "ubus" not in entry["write"], "ACL write ne doit exposer aucun appel ubus"

with open(menu_path, "r", encoding="utf-8") as f:
    menu = json.load(f)

item = menu["admin/vpn/mvm"]
assert item["action"]["type"] == "view" and item["action"]["path"] == "mvm/config"
assert "luci-app-mvm" in item["depends"]["acl"]
assert item["depends"]["uci"] == {"mvm": True}
PY
pass "JSON valides et ACL rpcd strictement bornée (zéro accès fichiers /etc/mvm)"

printf '\n=== 5. Test fonctionnel rpcd (luci.mvm list & call status avec mesh mocké) ===\n'
RPCD_SCRIPT="${OPENWRT_DIR}/luci-app-mvm/root/usr/libexec/rpcd/luci.mvm"
MOCK_MESH="${TMP_DIR}/mock-mesh"
MOCK_SOCK="${TMP_DIR}/meshd.sock"

python3 - "$MOCK_SOCK" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[1])
PY

cat > "$MOCK_MESH" <<'EOF'
#!/bin/sh
if [ "${MOCK_FAIL:-0}" = "1" ]; then
	printf 'le démon ne tourne pas : lancez /etc/init.d/mvm start\n' >&2
	exit 1
fi
if [ "$1" = "status" ] && [ "$2" = "--json" ]; then
	cat <<'JSON'
{
  "state": "running",
  "pending_auth": null,
  "error": null,
  "is_authority": false,
  "mesh": {
    "version": "0.16.7",
    "mesh_name": "edge-wan",
    "node_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "node_name": "openwrt-gw",
    "mesh_ip": "10.73.0.12",
    "listen_port": 51820,
    "dns_enabled": true,
    "dns_suffix": "edge-wan.mesh",
    "dns_use_shared": true,
    "exit_route_on": false,
    "peers": [
      {
        "node_id": "f0e1d2c3b4a5968778695a4b3c2d1e0f",
        "name": "hq-relay",
        "mesh_ip": "10.73.0.1",
        "path": "internet",
        "rtt_ms": 14,
        "rx_bytes": 20480,
        "tx_bytes": 10240,
        "offline": false
      }
    ]
  }
}
JSON
	exit 0
fi
printf 'unexpected args: %s\n' "$*" >&2
exit 2
EOF
chmod +x "$MOCK_MESH"

LIST_OUT="$(sh "$RPCD_SCRIPT" list)"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert "status" in d' "$LIST_OUT"
pass "luci.mvm list retourne une signature JSON rpcd valide"

CALL_OK_OUT="$(printf '{}\n' | MVM_BIN="$MOCK_MESH" MESH_SOCKET="$MOCK_SOCK" MVM_FUNCTIONS_SH="/nonexistent" sh "$RPCD_SCRIPT" call status)"
python3 - "$CALL_OK_OUT" <<'PY'
import json, sys
resp = json.loads(sys.argv[1])
assert resp["ok"] is True
assert resp["daemon_running"] is True
assert resp["data"]["state"] == "running"
assert resp["data"]["mesh"]["node_name"] == "openwrt-gw"
assert resp["data"]["mesh"]["mesh_ip"] == "10.73.0.12"
assert len(resp["data"]["mesh"]["peers"]) == 1
PY
pass "luci.mvm call status encapsule proprement la sortie de mesh status --json"

CALL_ERR_OUT="$(printf '{}\n' | MOCK_FAIL=1 MVM_BIN="$MOCK_MESH" MESH_SOCKET="$MOCK_SOCK" MVM_FUNCTIONS_SH="/nonexistent" sh "$RPCD_SCRIPT" call status)"
python3 - "$CALL_ERR_OUT" <<'PY'
import json, sys
resp = json.loads(sys.argv[1])
assert resp["ok"] is False
assert resp["daemon_running"] is False
assert "démon" in resp["error"]
PY
pass "luci.mvm call status gère proprement un démon arrêté en JSON valide"

printf '\n=== 6. Test fonctionnel procd /etc/init.d/mvm (env, MESH_INVITE, MESH_DNS_SHARE & post-start IPC) ===\n'
PROCD_LOG="${TMP_DIR}/procd.log"
IPC_LOG="${TMP_DIR}/ipc.log"
STATE_DIR="${TMP_DIR}/etc-mvm"
MOCK_FUNCTIONS="${TMP_DIR}/functions.sh"
MOCK_RC_COMMON="${TMP_DIR}/rc.common"

cat > "$MOCK_MESH" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$IPC_LOG"
if [ "\$1" = "status" ] && [ "\$2" = "--json" ]; then
	printf '{"state":"running","is_authority":false,"mesh":{"node_name":"openwrt-gw"}}\n'
fi
exit 0
EOF
chmod +x "$MOCK_MESH"

cat > "$MOCK_FUNCTIONS" <<EOF
config_load() { :; }
config_get() {
	local var="\$1" sec="\$2" opt="\$3" def="\${4:-}"
	case "\$opt" in
		state_dir) eval "\$var='$STATE_DIR'" ;;
		socket) eval "\$var='$MOCK_SOCK'" ;;
		node_name) eval "\$var='openwrt-gw'" ;;
		listen_port) eval "\$var='51820'" ;;
		invite) eval "\$var='rminv1.testtoken'" ;;
		exit_node) eval "\$var='auto'" ;;
		log_level) eval "\$var='info'" ;;
		*) eval "\$var='\$def'" ;;
	esac
}
config_get_bool() {
	local var="\$1" sec="\$2" opt="\$3" def="\${4:-0}"
	case "\$opt" in
		enabled|auto_up|mesh_dns|use_shared_dns) eval "\$var=1" ;;
		*) eval "\$var='\$def'" ;;
	esac
}
config_list_foreach() {
	local sec="\$1" list="\$2" cb="\$3"
	case "\$list" in
		seed)
			"\$cb" "198.51.100.10:51820"
			"\$cb" "203.0.113.20:51820"
			;;
		dns_share)
			"\$cb" "lan.example.internal=192.168.1.1"
			"\$cb" "corp.example.internal=192.168.10.1,192.168.10.2"
			;;
	esac
}
EOF

cat > "$MOCK_RC_COMMON" <<EOF
. "$MOCK_FUNCTIONS"
procd_open_instance() { printf 'OPEN %s\n' "\$*" >> "$PROCD_LOG"; }
procd_set_param() { printf 'SET %s\n' "\$*" >> "$PROCD_LOG"; }
procd_append_param() { printf 'APPEND %s\n' "\$*" >> "$PROCD_LOG"; }
procd_close_instance() { printf 'CLOSE\n' >> "$PROCD_LOG"; }
procd_add_reload_trigger() { printf 'TRIGGER %s\n' "\$*" >> "$PROCD_LOG"; }
logger() { :; }
. "${OPENWRT_DIR}/mvm/files/mvm.init"
start_service
service_triggers
wait
EOF

MVM_BIN="$MOCK_MESH" MVM_POST_START_TRIES=3 MVM_POST_START_SLEEP=0 sh "$MOCK_RC_COMMON"

PROCD_CONTENT="$(cat "$PROCD_LOG")"
IPC_CONTENT="$(cat "$IPC_LOG")"

assert_contains "$PROCD_CONTENT" "SET command $MOCK_MESH daemon" "procd lance 'mesh daemon'"
assert_contains "$PROCD_CONTENT" "MESH_STATE_DIR=$STATE_DIR" "procd passe MESH_STATE_DIR"
assert_contains "$PROCD_CONTENT" "MESH_SOCKET=$MOCK_SOCK" "procd passe MESH_SOCKET"
assert_contains "$PROCD_CONTENT" "MESH_NODE_NAME=openwrt-gw" "procd passe MESH_NODE_NAME"
assert_contains "$PROCD_CONTENT" "MESH_SEEDS=198.51.100.10:51820,203.0.113.20:51820" "procd construit MESH_SEEDS séparé par virgules"
assert_contains "$PROCD_CONTENT" "MESH_DNS_SHARE=lan.example.internal=192.168.1.1;corp.example.internal=192.168.10.1,192.168.10.2" "procd construit MESH_DNS_SHARE séparé par points-virgules"
assert_contains "$PROCD_CONTENT" "MESH_INVITE=rminv1.testtoken" "procd passe MESH_INVITE avant le premier enrôlement"
assert_contains "$PROCD_CONTENT" "SET respawn 3600 5 5" "procd configure respawn 3600 5 5"
assert_contains "$PROCD_CONTENT" "TRIGGER mvm" "procd enregistre le trigger UCI mvm"
assert_contains "$IPC_CONTENT" "dns on" "post-start applique mesh dns on"
assert_contains "$IPC_CONTENT" "dns shared on" "post-start applique mesh dns shared on"
assert_contains "$IPC_CONTENT" "exit use auto" "post-start applique mesh exit use auto"

# Deuxième démarrage après création de node.toml : MESH_INVITE ne doit PLUS être passé
: > "$PROCD_LOG"
touch "${STATE_DIR}/node.toml"
MVM_BIN="$MOCK_MESH" MVM_POST_START_TRIES=2 MVM_POST_START_SLEEP=0 sh "$MOCK_RC_COMMON"
PROCD_CONTENT_SECOND="$(cat "$PROCD_LOG")"
assert_not_contains "$PROCD_CONTENT_SECOND" "MESH_INVITE=" "procd omet MESH_INVITE dès que node.toml existe"

printf '\n=== 7. Test fonctionnel hotplug 95-mvm (bascule Fibre <-> 4G LTE) ===\n'
: > "$IPC_LOG"
ACTION=ifup INTERFACE=lan MVM_BIN="$MOCK_MESH" MVM_FUNCTIONS_SH="$MOCK_FUNCTIONS" \
	MVM_HOTPLUG_STAMP="${TMP_DIR}/hp.stamp" MVM_HOTPLUG_SYNC=1 \
	sh "${OPENWRT_DIR}/mvm/files/95-mvm.hotplug"
if [[ ! -s "$IPC_LOG" ]]; then
	pass "hotplug ignore l'interface LAN"
else
	fail "hotplug ne doit pas réagir sur l'interface LAN"
fi

rm -f "${TMP_DIR}/hp.stamp"
ACTION=ifup INTERFACE=wwan DEVICE=wwan0 MVM_BIN="$MOCK_MESH" MVM_FUNCTIONS_SH="$MOCK_FUNCTIONS" \
	MVM_HOTPLUG_STAMP="${TMP_DIR}/hp.stamp" MVM_HOTPLUG_SYNC=1 \
	sh "${OPENWRT_DIR}/mvm/files/95-mvm.hotplug"
HP_CONTENT="$(cat "$IPC_LOG")"
assert_contains "$HP_CONTENT" "down" "hotplug wwan déclenche mesh down"
assert_contains "$HP_CONTENT" "up" "hotplug wwan déclenche mesh up"

printf '\n=== 8. Test idempotence uci-defaults fw4 (99-mvm-fw4.uci-defaults) ===\n'
UCI_STORE="${TMP_DIR}/uci.store"
MOCK_UCI="${TMP_DIR}/uci"
touch "$UCI_STORE"

cat > "$MOCK_UCI" <<EOF
#!/bin/sh
[ "\${1:-}" = "-q" ] && shift
cmd="\$1"
shift
case "\$cmd" in
	get)
		key="\$1"
		val="\$(awk -F= -v k="\$key" '\$1 == k { print \$2 }' "$UCI_STORE" | tail -n 1)"
		[ -n "\$val" ] || exit 1
		printf '%s\n' "\$val" | sed -e "s/^'//" -e "s/'\$//"
		;;
	set)
		kv="\$1"
		k="\${kv%%=*}"
		v="\${kv#*=}"
		awk -F= -v k="\$k" '\$1 != k { print \$0 }' "$UCI_STORE" > "${UCI_STORE}.tmp" 2>/dev/null || true
		mv "${UCI_STORE}.tmp" "$UCI_STORE"
		case "\$k" in
			*.*.*) printf "%s='%s'\n" "\$k" "\$v" >> "$UCI_STORE" ;;
			*) printf '%s=%s\n' "\$k" "\$v" >> "$UCI_STORE" ;;
		esac
		;;
	add_list)
		kv="\$1"
		k="\${kv%%=*}"
		v="\${kv#*=}"
		printf "%s='%s'\n" "\$k" "\$v" >> "$UCI_STORE"
		;;
	show)
		pkg="\$1"
		grep "^\${pkg}\." "$UCI_STORE" || true
		;;
	commit)
		printf 'COMMIT %s\n' "\$1" >> "${TMP_DIR}/uci.commits"
		;;
esac
EOF
chmod +x "$MOCK_UCI"

UCI_BIN="$MOCK_UCI" MVM_SKIP_RELOAD=1 sh "${OPENWRT_DIR}/mvm/files/99-mvm-fw4.uci-defaults"
FIRST_STORE="$(cat "$UCI_STORE")"
FIRST_COMMITS="$(wc -l < "${TMP_DIR}/uci.commits")"

assert_contains "$FIRST_STORE" "network.mvm0.proto='none'" "uci-defaults configure network.mvm0 proto=none"
assert_contains "$FIRST_STORE" "network.mvm0.device='mesh0'" "uci-defaults configure network.mvm0 device=mesh0"
assert_contains "$FIRST_STORE" "firewall.mvm_zone.name='mvm'" "uci-defaults crée la zone fw4 mvm"
assert_contains "$FIRST_STORE" "firewall.mvm_zone.input='REJECT'" "zone fw4 mvm en input REJECT"
assert_contains "$FIRST_STORE" "firewall.mvm_zone.forward='REJECT'" "zone fw4 mvm en forward REJECT"
assert_contains "$FIRST_STORE" "firewall.mvm_lan_fwd.enabled='0'" "forwarding lan->mvm pré-créé désactivé par défaut"

# Deuxième exécution : zéro modification ni nouveau commit
UCI_BIN="$MOCK_UCI" MVM_SKIP_RELOAD=1 sh "${OPENWRT_DIR}/mvm/files/99-mvm-fw4.uci-defaults"
SECOND_COMMITS="$(wc -l < "${TMP_DIR}/uci.commits")"
if [[ "$FIRST_COMMITS" -eq "$SECOND_COMMITS" ]]; then
	pass "99-mvm-fw4.uci-defaults est strictement idempotent"
else
	fail "99-mvm-fw4.uci-defaults a refait un commit lors du 2e passage"
fi

printf '\n=== 9. Test install-openwrt-direct.sh (vérification SHA-256 & déploiement sandbox) ===\n'
DEST_SANDBOX="${TMP_DIR}/router-root"
mkdir -p "${DEST_SANDBOX}/www/luci-static/resources/view"
EXPECTED_HASH="$(sha256sum "$MOCK_MESH" | awk '{print $1}')"

MVM_DEST_ROOT="$DEST_SANDBOX" sh "${OPENWRT_DIR}/scripts/install-openwrt-direct.sh" \
	--arch x86_64 \
	--binary "$MOCK_MESH" \
	--sha256 "$EXPECTED_HASH" \
	--with-luci \
	--skip-deps >/dev/null

if [[ -x "${DEST_SANDBOX}/usr/bin/mesh" && -x "${DEST_SANDBOX}/etc/init.d/mvm" && -f "${DEST_SANDBOX}/www/luci-static/resources/view/mvm/config.js" ]]; then
	pass "install-openwrt-direct.sh installe mesh, procd, UCI, fw4 et LuCI après contrôle SHA-256"
else
	fail "install-openwrt-direct.sh n'a pas posé tous les fichiers attendus"
fi

BAD_HASH="0000000000000000000000000000000000000000000000000000000000000000"
if MVM_DEST_ROOT="${TMP_DIR}/bad-root" sh "${OPENWRT_DIR}/scripts/install-openwrt-direct.sh" \
	--arch aarch64 \
	--binary "$MOCK_MESH" \
	--sha256 "$BAD_HASH" \
	--skip-deps >/dev/null 2>&1; then
	fail "install-openwrt-direct.sh aurait dû rejeter un SHA-256 erroné"
else
	pass "install-openwrt-direct.sh bloque immédiatement un binaire au SHA-256 invalide"
fi

printf '\n=== Résumé : %d réussis, %d échoués ===\n' "$PASS" "$FAIL"
if [[ "$FAIL" -ne 0 ]]; then
	exit 1
fi
exit 0
