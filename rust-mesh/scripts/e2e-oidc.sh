#!/usr/bin/env bash
# Test e2e de l'enrôlement avec Keycloak (OIDC device flow) — Contrats v4.
#   bash scripts/e2e-oidc.sh            (sans sudo ; docker requis)
# 1. démarre (ou réutilise) le Keycloak de test (docker/keycloak, 127.0.0.1:8080) ;
# 2. relaie 127.0.0.1:8080 vers les netns de test via un socket unix (les sockets unix
#    traversent les netns, pas le TCP loopback de l'hôte) ;
# 3. dans `unshare -rn` : autorité A (netns courant) + joiner B (netns enfant, veth) ;
# 4. l'humain est simulé par scripts/oidc-approve.py (login Keycloak avec curl-like) ; le code produit
#    suit bien le device flow RFC 8628.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
M=${MESH_BIN:-$ROOT/target/debug/mesh}
ISSUER=http://127.0.0.1:8080/realms/rust-mesh

if [ "${1:-}" != "--inner" ]; then
  W=$(mktemp -d); STARTED=0; RELAY=
  cleanup() {
    [ -n "$RELAY" ] && kill "$RELAY" 2>/dev/null
    if [ "$STARTED" = 1 ] && [ "${KEEP_KC:-0}" != 1 ]; then (cd "$ROOT/docker/keycloak" && docker compose down >/dev/null 2>&1); fi
    rm -rf "$W"
  }
  trap cleanup EXIT
  if ! curl -sf "$ISSUER/.well-known/openid-configuration" >/dev/null; then
    echo "== démarrage de Keycloak (premier lancement : import du realm, ~20 s)"
    (cd "$ROOT/docker/keycloak" && docker compose up -d >/dev/null) || { echo "ECHEC : docker compose"; exit 1; }
    STARTED=1
    for _ in $(seq 90); do curl -sf "$ISSUER/.well-known/openid-configuration" >/dev/null && break; sleep 2; done
    curl -sf "$ISSUER/.well-known/openid-configuration" >/dev/null || { echo "ECHEC : Keycloak ne répond pas"; exit 1; }
  else
    echo "== Keycloak déjà démarré : réutilisé"
  fi
  python3 -I "$ROOT/scripts/tcp-unix-relay.py" unix-listen "$W/kc.sock" 127.0.0.1:8080 & RELAY=$!
  for _ in $(seq 50); do [ -S "$W/kc.sock" ] && break; sleep 0.1; done
  export E2E_KC_SOCK=$W/kc.sock E2E_RELAY_PID=$RELAY E2E_W=$W
  unshare -rn bash "$0" --inner; RC=$?
  exit $RC
fi

# ---------------------------------------------------------------- intérieur (netns)
W=$(mktemp -d)
PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; if [ "${KEEP:-0}" != 1 ]; then rm -rf "$W"; fi; }
trap cleanup EXIT
fail() { echo "ECHEC : $*"; for f in a b c; do [ -f "$W/$f.log" ] && { echo "== log $f"; tail -15 "$W/$f.log"; }; done; exit 1; }

ip link set lo up
unshare -n sleep 300 & CHILD=$!; PIDS+=($CHILD)
sleep 0.3
ip link add va type veth peer name vb netns $CHILD
ip addr add 192.168.77.1/24 dev va; ip link set va up
nsenter -t $CHILD -n sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev vb; ip link set vb up'
# Keycloak joignable en 127.0.0.1:8080 dans les deux netns.
python3 -I "$ROOT/scripts/tcp-unix-relay.py" tcp-listen 127.0.0.1:8080 "$E2E_KC_SOCK" & PIDS+=($!)
nsenter -t $CHILD -n python3 -I "$ROOT/scripts/tcp-unix-relay.py" tcp-listen 127.0.0.1:8080 "$E2E_KC_SOCK" & PIDS+=($!)
sleep 0.5
curl -sf "$ISSUER/.well-known/openid-configuration" >/dev/null || fail "Keycloak injoignable depuis le netns A"
nsenter -t $CHILD -n curl -sf "$ISSUER/.well-known/openid-configuration" >/dev/null || fail "Keycloak injoignable depuis le netns B"

A="env MESH_SOCKET=$W/a.sock $M"
B="env MESH_SOCKET=$W/b.sock nsenter -t $CHILD -n $M"
Cc="env MESH_SOCKET=$W/c.sock nsenter -t $CHILD -n $M"

echo "== autorité A + configuration OIDC (groupe mesh-users)"
MESH_STATE_DIR=$W/A MESH_SOCKET=$W/a.sock MESH_INIT_MESH_NAME=e2e MESH_NODE_NAME=nodeA \
  MESH_SEEDS=192.168.77.1:51820 RUST_LOG=info $M daemon > $W/a.log 2>&1 & PIDS+=($!)
for _ in $(seq 50); do [ -S $W/a.sock ] && break; sleep 0.1; done
sleep 1
$A oidc set --issuer $ISSUER --client-id rust-mesh --group mesh-users || fail "oidc set"
$A oidc show | tee $W/oidc.txt; grep -q "mesh-users" $W/oidc.txt || fail "oidc show"
INV=$($A invite --ttl 10m --uses 5 2>/dev/null) || fail "création d'invitation"
echo "invitation OIDC : ${INV:0:24}…"

# Démons B et C (sans mesh) dans le netns enfant.
MESH_STATE_DIR=$W/B MESH_NODE_NAME=nodeB MESH_SOCKET=$W/b.sock RUST_LOG=info \
  nsenter -t $CHILD -n $M daemon > $W/b.log 2>&1 & PIDS+=($!)
MESH_STATE_DIR=$W/C MESH_NODE_NAME=nodeC MESH_LISTEN_PORT=51821 MESH_SOCKET=$W/c.sock RUST_LOG=info \
  nsenter -t $CHILD -n $M daemon > $W/c.log 2>&1 & PIDS+=($!)
for _ in $(seq 50); do [ -S $W/b.sock ] && [ -S $W/c.sock ] && break; sleep 0.1; done

# ---- bob : authentifié par Keycloak mais hors du groupe -> refusé par l'autorité
echo "== bob (sans groupe) doit être refusé"
$Cc join "$INV" > $W/join-c.out 2>&1 & JC=$!
for _ in $(seq 50); do grep -q "Code de l'appareil" $W/join-c.out 2>/dev/null && break; sleep 0.2; done
URL_C=$(grep -A1 "Ouvrez" $W/join-c.out | tail -1 | tr -d ' ')
[ -n "$URL_C" ] || fail "pas d'URL de vérification (bob) : $(cat $W/join-c.out)"
python3 -I $ROOT/scripts/oidc-approve.py "$URL_C" bob bob-dev-pw || fail "login bob"
wait $JC && fail "bob aurait dû être refusé : $(cat $W/join-c.out)"
grep -q "non autorisé" $W/join-c.out || fail "motif de refus inattendu : $(cat $W/join-c.out)"
echo "bob refusé : $(tail -1 $W/join-c.out)"

# ---- alice : dans le groupe -> admise, certificat avec owner=alice
echo "== alice (groupe mesh-users) rejoint"
$B join "$INV" > $W/join-b.out 2>&1 & JB=$!
for _ in $(seq 50); do grep -q "Code de l'appareil" $W/join-b.out 2>/dev/null && break; sleep 0.2; done
URL_B=$(grep -A1 "Ouvrez" $W/join-b.out | tail -1 | tr -d ' ')
[ -n "$URL_B" ] || fail "pas d'URL de vérification (alice) : $(cat $W/join-b.out)"
echo "URL : $URL_B"
$B status | tee $W/status-wait.txt
grep -q "en attente d'authentification" $W/status-wait.txt || fail "status devrait afficher l'attente d'authentification"
python3 -I $ROOT/scripts/oidc-approve.py "$URL_B" alice alice-dev-pw || fail "login alice"
wait $JB || fail "alice devrait rejoindre : $(cat $W/join-b.out)"
sleep 3
echo "== ping B -> A (10.73.0.1)"
nsenter -t $CHILD -n ping -c 3 -W 2 10.73.0.1 || fail "ping B->A"
echo "== mesh nodes (A)"; $A nodes | tee $W/nodes.txt
grep -E "nodeB.*alice" $W/nodes.txt >/dev/null || fail "owner=alice absent de mesh nodes"
echo "== mesh show (B)"; $M show --state-dir $W/B | tee $W/show.txt
grep -q "Propriétaire : alice" $W/show.txt || fail "owner absent du certificat de B"

# ---- Keycloak coupé : les tunnels en cours ne sont pas affectés
echo "== Keycloak coupé : le tunnel doit survivre"
kill "$E2E_RELAY_PID" 2>/dev/null; sleep 1
curl -sf --max-time 3 "$ISSUER/.well-known/openid-configuration" >/dev/null && echo "(relais encore actif côté netns, mais plus de Keycloak côté hôte)"
nsenter -t $CHILD -n ping -c 3 -W 2 10.73.0.1 || fail "ping B->A sans Keycloak"
ping -c 3 -W 2 10.73.0.2 || fail "ping A->B sans Keycloak"
echo "OK"
