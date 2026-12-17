#!/usr/bin/env bash
# Lancé via `unshare -rn` : nœud A dans ce netns, nœud B dans un netns enfant, reliés par veth.
set -u
M=${MESH_BIN:-/home/mc/git/homelab/homelab-vpn/rust-mesh/target/debug/mesh}
cd "${E2E_DIR:?définir E2E_DIR (dossier contenant les state dirs A, B, C)}"
ip link set lo up
unshare -n sleep 60 & CHILD=$!
sleep 0.3
ip link add va type veth peer name vb netns $CHILD
ip addr add 192.168.77.1/24 dev va; ip link set va up
nsenter -t $CHILD -n sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev vb; ip link set vb up'
RUST_LOG=info $M --state-dir A up > a.log 2>&1 & PA=$!
RUST_LOG=info nsenter -t $CHILD -n $M --state-dir B up > b.log 2>&1 & PB=$!
sleep 5
echo "== ping B -> A (10.73.0.1) via mesh"
nsenter -t $CHILD -n ping -c 3 -W 2 10.73.0.1
echo "== ping A -> B (10.73.0.2) via mesh"
ping -c 3 -W 2 10.73.0.2
echo "== status A"; $M --state-dir A status
echo "== ip addr B"; nsenter -t $CHILD -n ip -br addr
kill $PA $PB; wait $PA $PB 2>/dev/null; kill $CHILD
echo "== log A"; tail -15 a.log; echo "== log B"; tail -15 b.log
