#!/usr/bin/env bash
# CI : construit l'APK via docker build (sans montage) et le copie dans $1 (défaut : out/).
#
# Signature (optionnelle) : si ANDROID_KEYSTORE_FILE désigne un keystore (fichier hors dépôt, décodé
# du secret ANDROID_KEYSTORE_B64 par le workflow), l'APK est re-signé avec apksigner dans un
# conteneur éphémère de l'image de build : le keystore n'entre dans aucune couche d'image.
# Variables : ANDROID_KEYSTORE_PASSWORD (défaut android), ANDROID_KEY_ALIAS (défaut androiddebugkey),
# ANDROID_KEY_PASSWORD (défaut = mot de passe du keystore).
# Sans keystore : l'APK garde la clé debug aléatoire du build (forks, builds locaux).
# L'empreinte SHA-256 du signataire est toujours affichée ; si ANDROID_CERT_SHA256 est défini ET
# qu'un keystore est fourni, une empreinte différente fait échouer le script.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/../out}"
TAG="ci-${GITHUB_RUN_ID:-local}"
BUILDER=rust-mesh-android-build
APKSIGNER=/opt/android-sdk/build-tools/35.0.0/apksigner
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"   # absolu : le cd qui suit ne doit pas changer la cible
BUILD_TYPE="${APK_BUILD_TYPE:-release}"
APK="$OUT/${APK_NAME:-rust-mesh-${BUILD_TYPE}.apk}"
cd "$ROOT"
docker build -t "$BUILDER" -f docker/android-build.Dockerfile docker
docker build --build-arg BUILDER="$BUILDER" --build-arg APK_BUILD_TYPE="$BUILD_TYPE" -f docker/android-apk.Dockerfile -t "rust-mesh-apk:$TAG" .
cid=$(docker create "rust-mesh-apk:$TAG")
tools=""
trap 'docker rm -f "$cid" $tools >/dev/null 2>&1 || true; docker rmi "rust-mesh-apk:$TAG" >/dev/null 2>&1 || true' EXIT
if [ "$BUILD_TYPE" = "debug" ]; then
  docker cp "$cid:/work/android/app/build/outputs/apk/debug/app-debug.apk" "$APK"
else
  docker cp "$cid:/work/android/app/build/outputs/apk/release/app-release-unsigned.apk" "$APK"
fi

# Conteneur d'outils éphémère (apksigner) : l'APK et, le cas échéant, le keystore y sont copiés.
tools=$(docker create --entrypoint sleep "$BUILDER" 600)
docker start "$tools" >/dev/null
docker cp "$APK" "$tools:/tmp/in.apk"

signed=0
if [ -n "${ANDROID_KEYSTORE_FILE:-}" ]; then
    [ -s "$ANDROID_KEYSTORE_FILE" ] || { echo "keystore Android vide ou introuvable"; exit 1; }
    ks_pass="${ANDROID_KEYSTORE_PASSWORD:-android}"
    docker cp "$ANDROID_KEYSTORE_FILE" "$tools:/tmp/ks"
    # Mots de passe transmis par l'environnement du processus, jamais sur la ligne de commande.
    docker exec -e KS_PASS="$ks_pass" -e KEY_PASS="${ANDROID_KEY_PASSWORD:-$ks_pass}" \
        -e KEY_ALIAS="${ANDROID_KEY_ALIAS:-androiddebugkey}" "$tools" bash -c \
        "$APKSIGNER sign --ks /tmp/ks --ks-pass env:KS_PASS --ks-key-alias \"\$KEY_ALIAS\" \
            --key-pass env:KEY_PASS --out /tmp/out.apk /tmp/in.apk && rm -f /tmp/ks"
    docker cp "$tools:/tmp/out.apk" "$APK"
    docker cp "$APK" "$tools:/tmp/in.apk"
    signed=1
    echo "APK signé avec le keystore fourni par la CI"
else
    echo "Aucun keystore fourni (ANDROID_KEYSTORE_B64 absent) : APK signé avec la clé debug aléatoire du build"
fi

# Empreinte du signataire (visible dans le journal CI).
got=$(docker exec "$tools" "$APKSIGNER" verify --print-certs /tmp/in.apk \
      | sed -n 's/^Signer #1 certificate SHA-256 digest: //p' | head -1 | tr 'a-f' 'A-F')
[ -n "$got" ] || { echo "empreinte du signataire introuvable"; exit 1; }
echo "Empreinte SHA-256 du signataire de l'APK : $got"
if [ "$signed" = 1 ] && [ -n "${ANDROID_CERT_SHA256:-}" ]; then
    want=$(echo "$ANDROID_CERT_SHA256" | tr -d ': ' | tr 'a-f' 'A-F')
    if [ "$got" != "$want" ]; then
        echo "ERREUR : l'empreinte de l'APK ne correspond pas à ANDROID_CERT_SHA256 (attendu $want)"
        rm -f "$APK"
        exit 1
    fi
    echo "Empreinte conforme à ANDROID_CERT_SHA256"
fi
ls -l "$OUT"
