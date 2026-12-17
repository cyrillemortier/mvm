#!/usr/bin/env bash
# Banc de débit : veth brut vs rust-mesh (boringtun userspace) vs WireGuard kernel.
# Usage : unshare -rn bash scripts/bench-throughput.sh   (aucun root requis)
# Prérequis : iperf3, wireguard-tools, binaire release (cargo build --release -p mesh-agent).
set -eu
REPO=$(cd "$(dirname "$0")/.." && pwd)
M=${MESH_BIN:-$REPO/target/release/mesh}
DUR=${DUR:-10}
W=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT

ip link set lo up
unshare -n sleep 3600 & NB=$!
sleep 0.3
inb() { nsenter -t $NB -n "$@"; }
ip link add va type veth peer name vb netns $NB
ip addr add 192.168.77.1/24 dev va; ip link set va up
inb sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev vb; ip link set vb up'

inb iperf3 -s -D -1 >/dev/null 2>&1 || true
run() { # $1=label $2=ip $3=parallel
  inb iperf3 -s -D >/dev/null 2>&1; sleep 0.5
  local r; r=$(iperf3 -c "$2" -t "$DUR" -P "$3" -J | python3 -I -c 'import json,sys;d=json.load(sys.stdin)["end"];print("%.2f %d"%(d["sum_received"]["bits_per_second"]/1e9, d["sum_sent"].get("retransmits",0)))')
  inb pkill iperf3 || true; sleep 0.3
  printf "%-28s P=%s  %6s Gbit/s  retrans=%s\n" "$1" "$3" ${r% *} ${r#* }
}
cpu_ticks() { awk '{print $14+$15}' /proc/$1/stat; }

echo "## CPU : $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2) ($(nproc) threads)"
echo "## 1. veth brut (référence, sans tunnel)"
run "veth" 192.168.77.2 1
run "veth" 192.168.77.2 4

echo "## 2. rust-mesh (boringtun userspace)"
"$M" --state-dir $W/A init --mesh-name bench --name a --port 51820 >/dev/null 2>&1
REQ=$("$M" --state-dir $W/B request --name b --port 51821 2>/dev/null)
ADM=$("$M" --state-dir $W/A admit "$REQ" --seed 192.168.77.1:51820 2>/dev/null)
"$M" --state-dir $W/B apply "$ADM" >/dev/null 2>&1
MESH_STATE_DIR=$W/A MESH_SOCKET=$W/a.sock MESH_AUTO_UP=true "$M" daemon >$W/a.log 2>&1 & PA=$!
nsenter -t $NB -n env MESH_STATE_DIR=$W/B MESH_SOCKET=$W/b.sock MESH_AUTO_UP=true "$M" daemon >$W/b.log 2>&1 & PB=$!
for i in $(seq 40); do ping -c1 -W1 10.73.0.2 >/dev/null 2>&1 && break; sleep 0.25; done
for P in 1 4; do
  t0=$(cpu_ticks $PA); s0=$(date +%s.%N)
  run "rust-mesh" 10.73.0.2 $P
  t1=$(cpu_ticks $PA); s1=$(date +%s.%N)
  python3 -I -c "print('    CPU démon émetteur : %.0f %% d\'un cœur' % (($t1-$t0)/$(getconf CLK_TCK)/($s1-$s0)*100))"
done
kill $PA $PB; wait $PA $PB 2>/dev/null || true

echo "## 3. WireGuard kernel"
wg genkey > $W/ka; wg pubkey < $W/ka > $W/pa; wg genkey > $W/kb; wg pubkey < $W/kb > $W/pb
ip link add wg0 type wireguard
wg set wg0 private-key $W/ka listen-port 51830 peer $(cat $W/pb) allowed-ips 10.99.0.2/32 endpoint 192.168.77.2:51830
ip addr add 10.99.0.1/24 dev wg0; ip link set wg0 mtu 1280 up
inb ip link add wg0 type wireguard
inb wg set wg0 private-key $W/kb listen-port 51830 peer $(cat $W/pa) allowed-ips 10.99.0.1/32 endpoint 192.168.77.1:51830
inb sh -c 'ip addr add 10.99.0.2/24 dev wg0; ip link set wg0 mtu 1280 up'
ping -c1 -W2 10.99.0.2 >/dev/null
run "wireguard-kernel" 10.99.0.2 1
run "wireguard-kernel" 10.99.0.2 4
