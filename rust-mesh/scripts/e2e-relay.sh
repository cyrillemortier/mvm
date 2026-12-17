#!/usr/bin/env bash
# Test e2e du relais d'enrôlement et de l'API d'invitation par le mesh (Contrats v7).
# Lancer :  unshare -rn bash scripts/e2e-relay.sh
# A = autorité (ce netns, sans portail ni URL publique joignable) ; B = membre avec le rôle `invite` et un relais
# (MESH_RELAY_ADDR) ; C = nouveau nœud qui rejoint par `lan=` (relais de B) ; D = membre SANS droit d'inviter.
# L'URL publique du lien (https://mesh.invalid) est injoignable : seul le relais de B répond à C.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
M=${MESH_BIN:-$ROOT/target/debug/mesh}
W=$(mktemp -d)
PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; if [ "${KEEP:-0}" != 1 ]; then rm -rf "$W"; fi; }
trap cleanup EXIT
fail() { echo "ECHEC : $*"; for f in a b c d; do [ -f "$W/$f.log" ] && { echo "== log $f"; tail -15 "$W/$f.log"; }; done; exit 1; }

ip link set lo up
ip link add br0 type bridge; ip addr add 192.168.77.1/24 dev br0; ip link set br0 up
unshare -n sleep 240 & NB=$!; PIDS+=($NB)
unshare -n sleep 240 & NC=$!; PIDS+=($NC)
unshare -n sleep 240 & ND=$!; PIDS+=($ND)
sleep 0.3
i=2
for P in $NB $NC $ND; do
  ip link add h$i type veth peer name eth0 netns $P
  ip link set h$i master br0; ip link set h$i up
  nsenter -t $P -n sh -c "ip link set lo up; ip addr add 192.168.77.$i/24 dev eth0; ip link set eth0 up"
  i=$((i+1))
done

# --- A : autorité (aucune adresse publique joignable)
MESH_STATE_DIR=$W/A MESH_SOCKET=$W/a.sock MESH_INIT_MESH_NAME=e2e MESH_NODE_NAME=nodeA \
  MESH_SEEDS=192.168.77.1:51820 MESH_PUBLIC_URL=https://mesh.invalid RUST_LOG=info $M daemon > $W/a.log 2>&1 & PIDS+=($!)
for _ in $(seq 50); do [ -S $W/a.sock ] && break; sleep 0.1; done
sleep 1
INV_B=$(MESH_SOCKET=$W/a.sock $M invite --ttl 5m --uses 1 --role invite 2>/dev/null) || fail "invitation de B"
INV_D=$(MESH_SOCKET=$W/a.sock $M invite --ttl 5m --uses 1 2>/dev/null) || fail "invitation de D"

# --- B : membre avec droit d'inviter + relais ; D : membre sans droit
MESH_STATE_DIR=$W/B MESH_SOCKET=$W/b.sock MESH_INVITE=$INV_B MESH_NODE_NAME=nodeB MESH_RELAY_ADDR=0.0.0.0:8099 \
  RUST_LOG=info nsenter -t $NB -n $M daemon > $W/b.log 2>&1 & PIDS+=($!)
MESH_STATE_DIR=$W/D MESH_SOCKET=$W/d.sock MESH_INVITE=$INV_D MESH_NODE_NAME=nodeD \
  RUST_LOG=info nsenter -t $ND -n $M daemon > $W/d.log 2>&1 & PIDS+=($!)
sleep 6
nsenter -t $NB -n ping -c 2 -W 2 10.73.0.1 >/dev/null || fail "ping B->A"
nsenter -t $ND -n ping -c 2 -W 2 10.73.0.1 >/dev/null || fail "ping D->A"
MESH_SOCKET=$W/b.sock nsenter -t $NB -n $M show >/dev/null 2>&1; MESH_STATE_DIR=$W/B $M show | grep -q "invite" || fail "le certificat de B devrait porter le rôle invite"

# --- B crée un code par l'API mesh de l'autorité (identité = IP mesh de B)
LINK=$(MESH_SOCKET=$W/b.sock nsenter -t $NB -n $M invite --qr --ttl 15m --uses 1 --lan 192.168.77.2:8099 2>$W/b.qr) || { cat $W/b.qr; fail "B n'a pas pu créer de code par le mesh"; }
echo "lien : ${LINK:0:70}…"
echo "$LINK" | grep -q "#ak=.*&lan=192.168.77.2:8099" || fail "le lien devrait porter ak et lan"
echo "$LINK" | grep -q "^https://mesh.invalid/j/" || fail "l'URL publique devrait rester la base du lien"
grep -q "█\|▀\|▄" $W/b.qr || fail "QR Unicode absent"

# --- le relais de B ne sert que les routes publiques
[ "$(nsenter -t $NC -n curl -s -o /dev/null -w '%{http_code}' http://192.168.77.2:8099/api/info)" = 200 ] || fail "/api/info via le relais"
for p in /api/mesh/codes /api/codes /api/status /; do
  [ "$(nsenter -t $NC -n curl -s -o /dev/null -w '%{http_code}' http://192.168.77.2:8099$p)" = 404 ] || fail "le relais ne doit pas exposer $p"
done
# l'URL publique est injoignable depuis C (aucun accès direct à l'autorité en HTTP avant d'être membre)
nsenter -t $NC -n curl -s -m 3 http://10.73.0.1:8080/api/info >/dev/null && fail "C ne devrait pas joindre l'autorité avant d'être membre"

# --- C rejoint par le relais de B (lan)
MESH_STATE_DIR=$W/C MESH_SOCKET=$W/c.sock MESH_INVITE="$LINK" MESH_NODE_NAME=nodeC \
  RUST_LOG=info nsenter -t $NC -n $M daemon > $W/c.log 2>&1 & PIDS+=($!)
sleep 8
echo "== ping C -> A (10.73.0.1)"
nsenter -t $NC -n ping -c 3 -W 2 10.73.0.1 || fail "ping C->A"
echo "== ping A -> C"
C_IP=$(MESH_SOCKET=$W/a.sock $M nodes | awk '$1=="nodeC"{print $2}')
[ -n "$C_IP" ] || fail "nodeC absent de 'mesh nodes'"
ping -c 3 -W 2 $C_IP || fail "ping A->C"
MESH_SOCKET=$W/a.sock $M nodes | awk '$1=="nodeC"' | grep -q nodeB || fail "propriétaire de C devrait être nodeB (nom du nœud invitant)"
grep -q "nœud admis par le portail" $W/a.log || fail "journal d'admission absent"
grep -q "code d'enrôlement créé par le mesh" $W/a.log || fail "journal de création absent"

# --- code à usage unique : un second nœud ne peut pas le réutiliser
mkdir -p $W/E
nsenter -t $ND -n env MESH_STATE_DIR=$W/E MESH_SOCKET=$W/e.sock MESH_INVITE="$LINK" MESH_NODE_NAME=nodeE RUST_LOG=info timeout 15 $M daemon > $W/e.log 2>&1 &
PIDS+=($!)
sleep 8
grep -q "refusé" $W/e.log || MESH_SOCKET=$W/e.sock nsenter -t $ND -n $M status 2>&1 | grep -q "refusé" || fail "le code réutilisé aurait dû être refusé"
echo "code à usage unique correctement refusé"

# --- D (sans droit d'inviter) : refusé
if MESH_SOCKET=$W/d.sock nsenter -t $ND -n $M invite --qr >$W/d.out 2>$W/d.err; then fail "D (sans droit) a pu créer un code"; fi
grep -q "droit d'inviter" $W/d.err || { cat $W/d.err; fail "le refus de D devrait citer le droit d'inviter"; }
echo "refus de D : $(tail -1 $W/d.err)"
echo "OK"
