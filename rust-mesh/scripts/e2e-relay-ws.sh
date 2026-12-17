#!/usr/bin/env bash
# Test e2e du relais WSS (Contrats v8). Lancer :  unshare -rn bash scripts/e2e-relay-ws.sh
# A = autorité + portail + relais WSS (MESH_RELAY_WS=on) dans ce netns ; B = membre (UDP direct vers A) ; C = membre
# dont l'UDP vers A et B est bloqué (nft dans son netns) : seul le TCP (HTTP / WebSocket) vers A passe.
# Attendu : tunnel C <-> B par le relais (chemin `relay`), puis `direct` une fois l'UDP débloqué ;
# un client sans certificat valide est rejeté en < 100 ms sans session.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
M=${MESH_BIN:-$ROOT/target/debug/mesh}
W=$(mktemp -d)
PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; if [ "${KEEP:-0}" != 1 ]; then rm -rf "$W"; fi; }
trap cleanup EXIT
fail() { echo "ECHEC : $*"; for f in a b c; do [ -f "$W/$f.log" ] && { echo "== log $f"; tail -25 "$W/$f.log"; }; done; exit 1; }
H=(-H "X-Forwarded-Email: alice@example.org" -H "X-Forwarded-User: alice" -H "X-Forwarded-Groups: famille" -H "X-Requested-With: mesh-portal")
PP=18081; RP=18082

ip link set lo up
unshare -n sleep 300 & NB=$!; PIDS+=($NB)
unshare -n sleep 300 & NC=$!; PIDS+=($NC)
sleep 0.3
ip link add va type veth peer name vb netns $NB
ip addr add 192.168.77.1/24 dev va; ip link set va up
nsenter -t $NB -n sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev vb; ip link set vb up'
ip link add vc type veth peer name vd netns $NC
ip addr add 192.168.78.1/24 dev vc; ip link set vc up
nsenter -t $NC -n sh -c 'ip link set lo up; ip addr add 192.168.78.2/24 dev vd; ip link set vd up; ip route add 192.168.77.0/24 via 192.168.78.1'
nsenter -t $NB -n ip route add 192.168.78.0/24 via 192.168.77.1
sysctl -qw net.ipv4.ip_forward=1

BASE=http://192.168.77.1:$PP
MESH_STATE_DIR=$W/A MESH_SOCKET=$W/a.sock MESH_INIT_MESH_NAME=e2e MESH_NODE_NAME=nodeA \
  MESH_SEEDS=192.168.77.1:51820 MESH_PORTAL_ADDR=0.0.0.0:$PP MESH_PUBLIC_URL=$BASE \
  MESH_RELAY_ADDR=0.0.0.0:$RP MESH_RELAY_WS=on RUST_LOG=info,mesh_dataplane=debug $M daemon > $W/a.log 2>&1 & PIDS+=($!)
for _ in $(seq 50); do curl -fs $BASE/api/info >/dev/null 2>&1 && break; sleep 0.2; done
curl -fs $BASE/api/info >/dev/null || fail "portail injoignable"

mklink() { curl -fs "${H[@]}" -X POST -d '{"ttl_secs":900,"max_uses":1}' $BASE/api/codes | sed -n 's/.*"url":"\([^"]*\)".*/\1/p'; }
LB=$(mklink); LC=$(mklink)
[ -n "$LB" ] && [ -n "$LC" ] || fail "création des liens"
LC=${LC//192.168.77.1/192.168.78.1}

# C : UDP vers tout sauf loopback bloqué AVANT le démarrage (TCP, donc HTTP et WebSocket, passe).
nsenter -t $NC -n nft -f - <<'NFT' || fail "nft (C)"
table inet e2e {
  chain out { type filter hook output priority 0; policy accept; ip daddr != 127.0.0.0/8 meta l4proto udp drop; }
  chain inp { type filter hook input priority 0; policy accept; ip saddr != 127.0.0.0/8 meta l4proto udp drop; }
}
NFT

MESH_STATE_DIR=$W/B MESH_SOCKET=$W/b.sock MESH_INVITE="$LB" MESH_NODE_NAME=nodeB \
  RUST_LOG=info,mesh_dataplane=debug nsenter -t $NB -n $M daemon > $W/b.log 2>&1 & PIDS+=($!)
MESH_STATE_DIR=$W/C MESH_SOCKET=$W/c.sock MESH_INVITE="$LC" MESH_NODE_NAME=nodeC \
  MESH_RELAY_URL=ws://192.168.78.1:$RP/relay RUST_LOG=info,mesh_dataplane=debug nsenter -t $NC -n $M daemon > $W/c.log 2>&1 & PIDS+=($!)

peer_path() { MESH_SOCKET=$W/c.sock $M status --json 2>/dev/null | jq -r ".mesh.peers[]? | select(.name==\"$1\") | .path"; }
wait_path() { # nom chemin... : attend (30 s) que le chemin du pair soit l'un de ceux demandés
  local n=$1; shift
  for _ in $(seq 30); do
    local p; p=$(peer_path "$n")
    for w in "$@"; do [ "$p" = "$w" ] && return 0; done
    sleep 1
  done
  return 1
}
echo "== attente du tunnel C <-> B par le relais"
ok=0
for _ in $(seq 40); do
  nsenter -t $NC -n ping -c 1 -W 1 10.73.0.3 >/dev/null 2>&1 && { ok=1; break; }; sleep 1
done
[ $ok = 1 ] || fail "ping C -> B par le relais"
nsenter -t $NC -n ping -c 3 -W 2 10.73.0.3 >/dev/null || fail "ping C -> B instable"
ping -c 3 -W 2 10.73.0.3 >/dev/null || fail "ping A -> B"
echo "C -> B : OK"
wait_path nodeB relay || fail "le chemin C -> B devrait être 'relay' (obtenu : $(peer_path nodeB))"
wait_path nodeA relay || fail "le chemin C -> A devrait être 'relay' (obtenu : $(peer_path nodeA))"
echo "chemin relay : OK"

echo "== client sans certificat valide rejeté en < 100 ms, sans session"
T0=$(date +%s%N)
python3 - "$RP" <<'PY' || fail "client invalide non rejeté"
import socket,sys,os,base64,struct
port=int(sys.argv[1]); s=socket.create_connection(("192.168.77.1",port)); 
key=base64.b64encode(os.urandom(16)).decode()
s.sendall(f"GET /relay HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
buf=b""
while b"\r\n\r\n" not in buf: buf+=s.recv(4096)
assert b" 101 " in buf.split(b"\r\n")[0]
junk=os.urandom(200); mask=os.urandom(4)
s.sendall(bytes([0x82,0x80|len(junk)])+mask+bytes(b^mask[i%4] for i,b in enumerate(junk)))
s.settimeout(1.0); d=s.recv(64)
# trame Close (0x88) attendue, code 1008 (0x03f0)
assert d and d[0]==0x88 and d[2:4]==b"\x03\xf0", d
PY
T1=$(date +%s%N); MS=$(( (T1-T0)/1000000 ))
echo "rejet en ${MS} ms"
[ $MS -lt 100 ] || fail "rejet trop lent (${MS} ms)"
grep -q "relais WSS connecté" $W/c.log || fail "C ne s'est pas connecté au relais"

echo "== UDP débloqué : bascule en direct"
nsenter -t $NC -n nft delete table inet e2e
wait_path nodeA internet lan || fail "C -> A n'est pas passé en direct (chemin : $(peer_path nodeA))"
nsenter -t $NC -n ping -c 3 -W 2 10.73.0.1 >/dev/null || fail "ping C -> A après bascule"
echo "bascule direct C -> A : OK ($(peer_path nodeA))"
echo "OK"
