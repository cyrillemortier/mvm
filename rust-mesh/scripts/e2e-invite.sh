#!/usr/bin/env bash
# Test e2e des invitations en ligne. Lancer :  unshare -rn bash scripts/e2e-invite.sh
# Nœud A (autorité) dans ce netns, nœud B dans un netns enfant relié par veth.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
M=${MESH_BIN:-$ROOT/target/debug/mesh}
W=$(mktemp -d)
PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; if [ "${KEEP:-0}" != 1 ]; then rm -rf "$W"; fi; }
trap cleanup EXIT
fail() { echo "ECHEC : $*"; for f in a b; do echo "== log $f"; tail -20 "$W/$f.log"; done; exit 1; }

ip link set lo up
unshare -n sleep 120 & CHILD=$!; PIDS+=($CHILD)
sleep 0.3
ip link add va type veth peer name vb netns $CHILD
ip addr add 192.168.77.1/24 dev va; ip link set va up
nsenter -t $CHILD -n sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev vb; ip link set vb up'

# Nœud A : crée le mesh au démarrage, annonce son adresse comme seed.
MESH_STATE_DIR=$W/A MESH_SOCKET=$W/a.sock MESH_INIT_MESH_NAME=e2e MESH_NODE_NAME=nodeA \
  MESH_SEEDS=192.168.77.1:51820 RUST_LOG=info $M daemon > $W/a.log 2>&1 & PIDS+=($!)
for _ in $(seq 50); do [ -S $W/a.sock ] && break; sleep 0.1; done
sleep 1
MESH_SOCKET=$W/a.sock $M status | head -3
INV=$(MESH_SOCKET=$W/a.sock $M invite --ttl 5m --uses 1 2>/dev/null) || fail "création d'invitation"
echo "invitation : ${INV:0:30}…"

# Nœud B : rejoint en ligne via MESH_INVITE.
MESH_STATE_DIR=$W/B MESH_SOCKET=$W/b.sock MESH_INVITE=$INV MESH_NODE_NAME=nodeB \
  RUST_LOG=info nsenter -t $CHILD -n $M daemon > $W/b.log 2>&1 & PIDS+=($!)
sleep 5

echo "== ping B -> A (10.73.0.1)"
nsenter -t $CHILD -n ping -c 3 -W 2 10.73.0.1 || fail "ping B->A"
echo "== ping A -> B (10.73.0.2)"
ping -c 3 -W 2 10.73.0.2 || fail "ping A->B"
echo "== status A"; MESH_SOCKET=$W/a.sock $M status
echo "== status B"; MESH_SOCKET=$W/b.sock nsenter -t $CHILD -n $M status

# L'invitation (1 usage) ne doit pas fonctionner pour un troisième nœud.
mkdir -p $W/C
OUT=$(MESH_STATE_DIR=$W/C MESH_SOCKET=$W/c.sock MESH_INVITE=$INV RUST_LOG=info timeout 25 nsenter -t $CHILD -n $M daemon 2>&1 &
  sleep 22; MESH_SOCKET=$W/c.sock nsenter -t $CHILD -n $M status 2>&1)
echo "$OUT" | grep -q "épuisée" || fail "l'invitation épuisée aurait dû être refusée : $OUT"
echo "invitation épuisée correctement refusée"

echo "OK"
