#!/usr/bin/env bash
# Test e2e de la topologie annoncée (Hello `links`). Lancer :  unshare -rn bash scripts/e2e-topology.sh
# A (autorité) dans ce netns, B et C dans des netns enfants, tous sur un bridge. Vérifie que la page de
# statut de C expose l'arête A–B (liens annoncés par A et B) en plus de ses propres liens.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
M=${MESH_BIN:-$ROOT/target/debug/mesh}
W=$(mktemp -d)
PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; if [ "${KEEP:-0}" != 1 ]; then rm -rf "$W"; fi; }
trap cleanup EXIT
fail() { echo "ECHEC : $*"; for f in a b c; do [ -f "$W/$f.log" ] && { echo "== log $f"; tail -15 "$W/$f.log"; }; done; exit 1; }

ip link set lo up
ip link add br0 type bridge; ip addr add 192.168.77.1/24 dev br0; ip link set br0 up
unshare -n sleep 180 & NB=$!; PIDS+=($NB)
unshare -n sleep 180 & NC=$!; PIDS+=($NC)
sleep 0.3
i=2
for P in $NB $NC; do
  ip link add h$i type veth peer name eth0 netns $P
  ip link set h$i master br0; ip link set h$i up
  nsenter -t $P -n sh -c "ip link set lo up; ip addr add 192.168.77.$i/24 dev eth0; ip link set eth0 up"
  i=$((i+1))
done

MESH_STATE_DIR=$W/A MESH_SOCKET=$W/a.sock MESH_INIT_MESH_NAME=e2e MESH_NODE_NAME=nodeA \
  MESH_SEEDS=192.168.77.1:51820 RUST_LOG=info $M daemon > $W/a.log 2>&1 & PIDS+=($!)
for _ in $(seq 50); do [ -S $W/a.sock ] && break; sleep 0.1; done
sleep 1
INV=$(MESH_SOCKET=$W/a.sock $M invite --ttl 5m --uses 2 2>/dev/null) || fail "création d'invitation"
MESH_STATE_DIR=$W/B MESH_SOCKET=$W/b.sock MESH_INVITE=$INV MESH_NODE_NAME=nodeB \
  RUST_LOG=info nsenter -t $NB -n $M daemon > $W/b.log 2>&1 & PIDS+=($!)
MESH_STATE_DIR=$W/C MESH_SOCKET=$W/c.sock MESH_INVITE=$INV MESH_NODE_NAME=nodeC \
  RUST_LOG=info nsenter -t $NC -n $M daemon > $W/c.log 2>&1 & PIDS+=($!)
sleep 6
nsenter -t $NC -n ping -c 2 -W 2 10.73.0.1 >/dev/null || fail "ping C->A"

A_ID=$(curl -fs http://10.73.0.1:8080/api/status | jq -r .node_id) || fail "statut de A"
B_ID=$(curl -fs http://10.73.0.1:8080/api/status | jq -r '.peers[] | select(.name=="nodeB") | .node_id')
[ -n "$B_ID" ] || fail "node_id de B introuvable"
C_IP=$(curl -fs http://10.73.0.1:8080/api/status | jq -r '.peers[] | select(.name=="nodeC") | .mesh_ip')
echo "A=$A_ID B=$B_ID C_IP=$C_IP"

# Les Hello périodiques (~15 s) propagent les liens : on attend l'arête A–B dans le statut de C.
OK=0
for _ in $(seq 40); do
  T=$(curl -fs http://$C_IP:8080/api/status | jq -c '.topology')
  if echo "$T" | jq -e --arg a "$A_ID" --arg b "$B_ID" 'any(.[]; (.a==$a and .b==$b) or (.a==$b and .b==$a))' >/dev/null; then OK=1; break; fi
  sleep 2
done
echo "topologie de C : $T"
[ $OK = 1 ] || fail "l'arête A–B est absente de la topologie de C"
echo "$T" | jq -e 'all(.[]; .a < .b)' >/dev/null || fail "arêtes non normalisées (a < b)"
echo "OK"
