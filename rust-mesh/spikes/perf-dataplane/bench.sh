#!/usr/bin/env bash
# Banc du spike perf-dataplane. Usage (aucun root requis) :
#   unshare -rn bash spikes/perf-dataplane/bench.sh [variante ...]
# Env : DUR=8 (secondes/test)  MTU=1280  REV=1 (aussi sens inverse)  REF=1 (lignes veth + wg kernel)
#       PARS="1 4"  NOBUILD=1  WORKERS=4
# Sortie : tableau markdown (Gbit/s reçu, retransmissions TCP, CPU% de chaque perf-node).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DUR=${DUR:-8}; MTU=${MTU:-1280}; REV=${REV:-1}; REF=${REF:-1}; PARS=${PARS:-"1 4"}; WORKERS=${WORKERS:-4}
[ -z "${NOBUILD:-}" ] && (cd "$HERE" && cargo build --release --offline -q 2>&1 | tail -5)
BIN=$HERE/target/release/perf-node
VARIANTS=${*:-"v0-baseline v1-threads v2-batch v3-offload v4-multicore"}
W=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT
HZ=$(getconf CLK_TCK)

ip link set lo up
unshare -n sleep 3600 & NB=$!
sleep 0.3
inb() { nsenter -t $NB -n "$@"; }
ip link add va type veth peer name vb netns $NB
ip addr add 192.168.77.1/24 dev va; ip link set va up
inb sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev vb; ip link set vb up'

ticks() { awk '{print $14+$15}' /proc/$1/stat; }
# run LABEL MTU TARGET_IP P REVERSE PID_A PID_B
run() {
  local label=$1 mtu=$2 ip=$3 P=$4 rev=$5 pa=${6:-} pb=${7:-} flag="" dir="A→B"
  [ "$rev" = 1 ] && { flag="-R"; dir="B→A"; }
  local a0=0 b0=0 a1=0 b1=0
  [ -n "$pa" ] && { a0=$(ticks $pa); b0=$(ticks $pb); }
  local s0=$(date +%s.%N)
  local r; r=$(iperf3 -c "$ip" -t "$DUR" -P "$P" $flag -J 2>/dev/null | python3 -I -c 'import json,sys
try:
  d=json.load(sys.stdin)["end"]; print("%.2f %d"%(d["sum_received"]["bits_per_second"]/1e9, d["sum_sent"].get("retransmits",0)))
except Exception: print("ERR 0")')
  local s1=$(date +%s.%N) ca="-" cb="-"
  if [ -n "$pa" ]; then
    a1=$(ticks $pa); b1=$(ticks $pb)
    ca=$(python3 -I -c "print('%.0f'%(($a1-$a0)/$HZ/($s1-$s0)*100))")
    cb=$(python3 -I -c "print('%.0f'%(($b1-$b0)/$HZ/($s1-$s0)*100))")
  fi
  printf "| %s | %s | %s | %s | %s | %s | %s | %s |\n" "$label" "$mtu" "$P" "$dir" "${r% *}" "${r#* }" "$ca" "$cb"
}

echo "## CPU : $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2) ($(nproc) threads) — DUR=${DUR}s"
echo "| variante | MTU | P | sens | Gbit/s | retrans | CPU% A | CPU% B |"
echo "|---|---|---|---|---|---|---|---|"
inb iperf3 -s -D >/dev/null 2>&1; sleep 0.5

if [ "$REF" = 1 ]; then
  for P in $PARS; do run veth - 192.168.77.2 $P 0; done
  wg genkey > $W/ka; wg pubkey < $W/ka > $W/pa; wg genkey > $W/kb; wg pubkey < $W/kb > $W/pb
  ip link add wg0 type wireguard
  wg set wg0 private-key $W/ka listen-port 51830 peer $(cat $W/pb) allowed-ips 10.99.0.2/32 endpoint 192.168.77.2:51830
  ip addr add 10.99.0.1/24 dev wg0; ip link set wg0 mtu $MTU up
  inb ip link add wg0 type wireguard
  inb wg set wg0 private-key $W/kb listen-port 51830 peer $(cat $W/pa) allowed-ips 10.99.0.1/32 endpoint 192.168.77.1:51830
  inb sh -c "ip addr add 10.99.0.2/24 dev wg0; ip link set wg0 mtu $MTU up"
  ping -c1 -W2 10.99.0.2 >/dev/null
  for P in $PARS; do run wireguard-kernel $MTU 10.99.0.2 $P 0; [ "$REV" = 1 ] && run wireguard-kernel $MTU 10.99.0.2 $P 1; done
  ip link del wg0; inb ip link del wg0
fi

for V in $VARIANTS; do
  "$BIN" --variant $V --tun-ip 10.80.0.1/24 --listen 51900 --peer-endpoint 192.168.77.2:51901 --peer-tun-ip 10.80.0.2 --key-seed 1 --peer-key-seed 2 --mtu $MTU --workers $WORKERS >$W/a.log 2>&1 & PA=$!
  nsenter -t $NB -n "$BIN" --variant $V --tun-ip 10.80.0.2/24 --listen 51901 --peer-endpoint 192.168.77.1:51900 --peer-tun-ip 10.80.0.1 --key-seed 2 --peer-key-seed 1 --mtu $MTU --workers $WORKERS >$W/b.log 2>&1 & PB=$!
  ok=0
  for i in $(seq 40); do
    kill -0 $PA 2>/dev/null && kill -0 $PB 2>/dev/null || break
    ping -c1 -W1 10.80.0.2 >/dev/null 2>&1 && { ok=1; break; }; sleep 0.25
  done
  if [ $ok = 0 ]; then echo "| $V | $MTU | - | - | ECHEC (ping) : $(tail -c 200 $W/a.log $W/b.log | tr '\n' ' ') | | | |"; kill $PA $PB 2>/dev/null; wait $PA $PB 2>/dev/null || true; continue; fi
  for P in $PARS; do
    run $V $MTU 10.80.0.2 $P 0 $PA $PB
    [ "$REV" = 1 ] && run $V $MTU 10.80.0.2 $P 1 $PA $PB
  done
  kill -0 $PA 2>/dev/null && kill -0 $PB 2>/dev/null || echo "| $V | (processus mort pendant le test : $(tail -c 150 $W/a.log $W/b.log | tr '\n' ' ')) |"
  kill $PA $PB 2>/dev/null; wait $PA $PB 2>/dev/null || true; sleep 0.5
done
