#!/usr/bin/env bash
# Test e2e du portail d'enrôlement (Contrats v5). Lancer :  unshare -rn bash scripts/e2e-portal.sh
# Nœud A (autorité + portail HTTP) dans ce netns, nœud B dans un netns enfant relié par veth.
# Le portail écoute sur 0.0.0.0 (le nœud B, dans un autre netns, ne joindrait pas 127.0.0.1) ; l'identité
# oauth2-proxy est simulée par des en-têtes X-Forwarded-*. L'enrôlement passe uniquement par HTTP.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
M=${MESH_BIN:-$ROOT/target/debug/mesh}
PORT=${PORTAL_PORT:-18081}
W=$(mktemp -d)
PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; if [ "${KEEP:-0}" != 1 ]; then rm -rf "$W"; fi; }
trap cleanup EXIT
fail() { echo "ECHEC : $*"; for f in a b c; do [ -f "$W/$f.log" ] && { echo "== log $f"; tail -20 "$W/$f.log"; }; done; exit 1; }
H=(-H "X-Forwarded-Email: alice@example.org" -H "X-Forwarded-User: alice" -H "X-Forwarded-Groups: famille" -H "X-Requested-With: mesh-portal")

ip link set lo up
unshare -n sleep 180 & CHILD=$!; PIDS+=($CHILD)
sleep 0.3
ip link add va type veth peer name vb netns $CHILD
ip addr add 192.168.77.1/24 dev va; ip link set va up
nsenter -t $CHILD -n sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev vb; ip link set vb up'

# Nœud A : autorité + portail (URL publique = adresse joignable par B dans ce test).
BASE=http://192.168.77.1:$PORT
MESH_STATE_DIR=$W/A MESH_SOCKET=$W/a.sock MESH_INIT_MESH_NAME=e2e MESH_NODE_NAME=nodeA \
  MESH_SEEDS=192.168.77.1:51820 MESH_PORTAL_ADDR=0.0.0.0:$PORT MESH_PUBLIC_URL=$BASE RUST_LOG=info \
  $M daemon > $W/a.log 2>&1 & PIDS+=($!)
for _ in $(seq 50); do curl -fs $BASE/api/info >/dev/null 2>&1 && break; sleep 0.2; done
curl -fs $BASE/api/info || fail "portail injoignable"; echo

# Sans identité : 401 ; publique : 200.
[ "$(curl -s -o /dev/null -w '%{http_code}' $BASE/api/codes)" = 401 ] || fail "/api/codes devrait répondre 401 sans identité"
[ "$(curl -s -o /dev/null -w '%{http_code}' $BASE/j/QUELCONQUE)" = 200 ] || fail "/j/<code> devrait être public"

# Création d'un lien (1 usage) par alice.
LINK=$(curl -fs "${H[@]}" -X POST -d '{"ttl_secs":900,"max_uses":1,"note":"e2e"}' $BASE/api/codes | sed -n 's/.*"url":"\([^"]*\)".*/\1/p')
[ -n "$LINK" ] || fail "création du lien"
echo "lien : ${LINK:0:60}…"

# Nœud B : rejoint via le lien (MESH_INVITE accepte désormais une URL d'enrôlement).
MESH_STATE_DIR=$W/B MESH_SOCKET=$W/b.sock MESH_INVITE="$LINK" MESH_NODE_NAME=nodeB \
  RUST_LOG=info nsenter -t $CHILD -n $M daemon > $W/b.log 2>&1 & PIDS+=($!)
sleep 6

echo "== ping B -> A (10.73.0.1)"
nsenter -t $CHILD -n ping -c 3 -W 2 10.73.0.1 || fail "ping B->A"
echo "== ping A -> B (10.73.0.2)"
ping -c 3 -W 2 10.73.0.2 || fail "ping A->B"
echo "== page de statut de A (depuis B, via le mesh)"
nsenter -t $CHILD -n curl -fs http://10.73.0.1:8080/api/status | grep -q nodeB || fail "page de statut de A"
echo "== propriétaire inscrit dans le certificat"
MESH_SOCKET=$W/a.sock $M nodes | grep -q alice || fail "propriétaire alice absent de 'mesh nodes'"
grep -q "nœud admis par le portail" $W/a.log || fail "journal d'admission absent"

# Le lien (1 usage) ne doit pas fonctionner pour un troisième nœud.
mkdir -p $W/C
nsenter -t $CHILD -n env MESH_STATE_DIR=$W/C MESH_SOCKET=$W/c.sock MESH_INVITE="$LINK" RUST_LOG=info timeout 20 $M daemon > $W/c.log 2>&1 &
PIDS+=($!)
sleep 8
MESH_SOCKET=$W/c.sock nsenter -t $CHILD -n $M status 2>&1 | tee $W/c.status
grep -q "refusé" $W/c.status || fail "le code réutilisé aurait dû être refusé"
echo "code réutilisé correctement refusé"

# Empreinte d'autorité erronée : refusée côté client, avant tout envoi (le code n'est pas consommé).
LINK2=$(curl -fs "${H[@]}" -X POST -d '{"ttl_secs":900,"max_uses":1}' $BASE/api/codes | sed -n 's/.*"url":"\([^"]*\)".*/\1/p')
mkdir -p $W/D
BAD=$(echo "$LINK2" | sed 's/#ak=.*/#ak=0000000000000000000000000000000000000000000000000000000000000000/')
nsenter -t $CHILD -n env MESH_STATE_DIR=$W/D MESH_SOCKET=$W/d.sock MESH_INVITE="$BAD" RUST_LOG=info timeout 10 $M daemon > $W/d.log 2>&1 &
PIDS+=($!)
sleep 5
grep -q "empreinte" $W/d.log || fail "ak erroné aurait dû être refusé"
echo "empreinte erronée correctement refusée"
echo "OK"
