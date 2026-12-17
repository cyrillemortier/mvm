#!/usr/bin/env bash
# Test e2e révocation + renouvellement. Lancer :  unshare -rn bash scripts/e2e-revoke.sh
# A (autorité) dans ce netns, B et C dans des netns enfants reliés par un bridge (br0) dans le netns de A.
#  - B reçoit un certificat de 60 s (--cert-ttl 60s) : il doit être renouvelé automatiquement.
#  - A révoque C : B retire C, le ping B->C échoue, le démon de C passe à "revoked".
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
M=${MESH_BIN:-$ROOT/target/debug/mesh}
W=$(mktemp -d)
PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; if [ "${KEEP:-0}" != 1 ]; then rm -rf "$W"; fi; }
trap cleanup EXIT
fail() { echo "ECHEC : $*"; for f in a b c; do echo "== log $f"; tail -15 "$W/$f.log" 2>/dev/null; done; exit 1; }

ip link set lo up
ip link add br0 type bridge; ip addr add 192.168.77.1/24 dev br0; ip link set br0 up
unshare -n sleep 400 & NB=$!; PIDS+=($NB)
unshare -n sleep 400 & NC=$!; PIDS+=($NC)
sleep 0.3
i=0
for pair in "$NB:2" "$NC:3"; do
  pid=${pair%%:*}; n=${pair##*:}
  ip link add vh$n type veth peer name vn$n netns $pid
  ip link set vh$n master br0; ip link set vh$n up
  nsenter -t $pid -n sh -c "ip link set lo up; ip addr add 192.168.77.$n/24 dev vn$n; ip link set vn$n up"
done

as_a() { MESH_SOCKET=$W/a.sock "$M" "$@"; }
as_b() { MESH_SOCKET=$W/b.sock nsenter -t $NB -n "$M" "$@"; }
as_c() { MESH_SOCKET=$W/c.sock nsenter -t $NC -n "$M" "$@"; }
peers_b() { as_b status --json 2>/dev/null | jq -r '[.mesh.peers[].name] | sort | join(",")'; }
b_field() { as_b status --json 2>/dev/null | jq -r ".mesh.$1"; }

# --- A : autorité
MESH_STATE_DIR=$W/A MESH_SOCKET=$W/a.sock MESH_INIT_MESH_NAME=e2e MESH_NODE_NAME=nodeA \
  MESH_SEEDS=192.168.77.1:51820 RUST_LOG=info "$M" daemon > $W/a.log 2>&1 & PIDS+=($!)
for _ in $(seq 50); do [ -S $W/a.sock ] && break; sleep 0.1; done
sleep 1

# --- B (certificat 60 s) et C (sans expiration) rejoignent par invitation
INV_B=$(as_a invite --ttl 5m --uses 1 --cert-ttl 60s 2>/dev/null) || fail "invitation B"
INV_C=$(as_a invite --ttl 5m --uses 1 2>/dev/null) || fail "invitation C"
MESH_STATE_DIR=$W/B MESH_SOCKET=$W/b.sock MESH_INVITE=$INV_B MESH_NODE_NAME=nodeB \
  RUST_LOG=info nsenter -t $NB -n "$M" daemon > $W/b.log 2>&1 & PIDS+=($!)
MESH_STATE_DIR=$W/C MESH_SOCKET=$W/c.sock MESH_INVITE=$INV_C MESH_NODE_NAME=nodeC \
  RUST_LOG=info nsenter -t $NC -n "$M" daemon > $W/c.log 2>&1 & PIDS+=($!)
for _ in $(seq 60); do [ "$(peers_b)" = "nodeA,nodeC" ] && break; sleep 0.5; done
[ "$(peers_b)" = "nodeA,nodeC" ] || fail "B devrait voir nodeA et nodeC (vu : $(peers_b))"
SERIAL0=$(b_field cert_serial); EXP0=$(b_field cert_expires_at)
echo "B : série $SERIAL0, expire à $EXP0 (dans $((EXP0 - $(date +%s))) s)"
[ "$EXP0" != "null" ] || fail "le certificat de B devrait expirer"

IPB=$(as_a nodes --json | jq -r '.[]|select(.name=="nodeB")|.mesh_ip')
IPC=$(as_a nodes --json | jq -r '.[]|select(.name=="nodeC")|.mesh_ip')
echo "== ping B ($IPB) <-> C ($IPC)"
as_a nodes
nsenter -t $NB -n ping -c 2 -W 2 $IPC >/dev/null || fail "ping B->C avant révocation"
nsenter -t $NC -n ping -c 2 -W 2 $IPB >/dev/null || fail "ping C->B avant révocation"

# --- révocation de C
echo "== mesh revoke nodeC"
as_a revoke nodeC --reason "test e2e" || fail "revoke"
ok=0
for _ in $(seq 20); do [ "$(peers_b)" = "nodeA" ] && { ok=1; break; }; sleep 0.5; done
[ $ok = 1 ] || fail "B voit encore C : $(peers_b)"
echo "B ne voit plus C : OK"
nsenter -t $NB -n ping -c 2 -W 1 $IPC >/dev/null 2>&1 && fail "ping B->C devrait échouer après révocation"
echo "ping B->C échoue : OK"
ok=0
for _ in $(seq 20); do
  [ "$(as_c status --json 2>/dev/null | jq -r .state)" = "revoked" ] && { ok=1; break; }; sleep 0.5
done
[ $ok = 1 ] || fail "le démon de C devrait être 'revoked'"
echo "== status C"; as_c status
as_c status | grep -q "RÉVOQUÉ" || fail "mesh status de C n'explique pas la révocation"
as_a nodes | grep -q "RÉVOQUÉ" || fail "mesh nodes ne marque pas C révoqué"
as_a nodes
# C ne peut pas se relancer
as_c up 2>&1 | grep -qi "révoqué" || fail "mesh up sur C devrait être refusé (révoqué)"
# B et A restent connectés
nsenter -t $NB -n ping -c 2 -W 2 10.73.0.1 >/dev/null || fail "ping B->A après révocation de C"
# la liste est persistée chez B
[ -s $W/B/revocations.toml ] || fail "revocations.toml absent chez B"
# C ne peut plus être réadmis (même NodeId) : l'autorité refuse
as_a nodes --json | jq -e '.[] | select(.name=="nodeC") | .revoked' >/dev/null || fail "nodes --json"

# --- renouvellement : attendre que le certificat initial de B soit dépassé
echo "== attente de l'expiration initiale du certificat de B ($EXP0)"
while [ "$(date +%s)" -le $((EXP0 + 3)) ]; do sleep 1; done
SERIAL1=$(b_field cert_serial); EXP1=$(b_field cert_expires_at)
echo "B : série $SERIAL1, expire à $EXP1"
[ "$SERIAL1" -gt "$SERIAL0" ] || fail "le certificat de B n'a pas été renouvelé ($SERIAL0 -> $SERIAL1)"
[ "$EXP1" -gt "$EXP0" ] || fail "nouvelle échéance non repoussée"
nsenter -t $NB -n ping -c 3 -W 2 10.73.0.1 >/dev/null || fail "ping B->A après l'expiration initiale"
ping -c 3 -W 2 $IPB >/dev/null || fail "ping A->B après l'expiration initiale"
as_a nodes | grep nodeB
# le certificat renouvelé est persisté chez B
MESH_STATE_DIR=$W/B "$M" show | grep -q "Série     : $SERIAL1" || fail "cert.toml de B pas à jour"
grep -q "certificat renouvelé" $W/a.log || fail "log de renouvellement absent chez A"

echo "OK"
