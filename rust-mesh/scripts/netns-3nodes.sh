#!/usr/bin/env bash
# A (netns parent, sur br0) ; B et C dans des netns enfants reliés au bridge.
# C ne connaît que B comme seed : il doit découvrir A via les hints de B.
set -u
M=${MESH_BIN:-/home/mc/git/homelab/homelab-vpn/rust-mesh/target/debug/mesh}
cd "${E2E_DIR:?définir E2E_DIR (dossier contenant les state dirs A, B, C)}"
ip link set lo up
ip link add br0 type bridge; ip addr add 192.168.77.1/24 dev br0; ip link set br0 up
unshare -n sleep 60 & NB=$!
unshare -n sleep 60 & NC=$!
sleep 0.3
i=2
for P in $NB $NC; do
  ip link add h$i type veth peer name eth0 netns $P
  ip link set h$i master br0; ip link set h$i up
  nsenter -t $P -n sh -c "ip link set lo up; ip addr add 192.168.77.$i/24 dev eth0; ip link set eth0 up"
  i=$((i+1))
done
RUST_LOG=info $M --state-dir A up > a.log 2>&1 & PA=$!
RUST_LOG=info nsenter -t $NB -n $M --state-dir B up > b.log 2>&1 & PB=$!
RUST_LOG=info nsenter -t $NC -n $M --state-dir C up > c.log 2>&1 & PC=$!
sleep 8
echo "== C -> A (appris par hint)"; nsenter -t $NC -n ping -c 2 -W 2 10.73.0.1 | tail -2
echo "== C -> B"; nsenter -t $NC -n ping -c 2 -W 2 10.73.0.2 | tail -2
echo "== status C"; $M --state-dir C status
kill $PA $PB $PC $NB $NC 2>/dev/null; wait 2>/dev/null
echo "== log C"; grep -v DEBUG c.log | tail -12 | sed 's/\x1b\[[0-9;]*m//g'
