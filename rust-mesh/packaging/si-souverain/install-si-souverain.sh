#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

MESH_BIND_IP="${MESH_BIND_IP:-}"
SI_SOUVERAIN_DOMAIN="${SI_SOUVERAIN_DOMAIN:-cabinet.internal}"
SI_SOUVERAIN_ADMIN_EMAIL="${SI_SOUVERAIN_ADMIN_EMAIL:-admin@${SI_SOUVERAIN_DOMAIN}}"
SI_SOUVERAIN_ENABLE_MATRIX="${SI_SOUVERAIN_ENABLE_MATRIX:-false}"
SI_SOUVERAIN_ENTRA_ID_FEDERATION="${SI_SOUVERAIN_ENTRA_ID_FEDERATION:-false}"

if [[ -z "$MESH_BIND_IP" ]]; then
  echo "ERREUR : MESH_BIND_IP est obligatoire (ex. 10.73.0.10 ou fd73::10)." >&2
  exit 1
fi

if [[ "$MESH_BIND_IP" == "0.0.0.0" || "$MESH_BIND_IP" == "::" ]]; then
  echo "ERREUR : liaison wildcard '$MESH_BIND_IP' interdite (exposition overlay uniquement)." >&2
  exit 1
fi

if [[ "$MESH_BIND_IP" != 10.73.* && "$MESH_BIND_IP" != fd* ]]; then
  echo "ERREUR : MESH_BIND_IP='$MESH_BIND_IP' doit appartenir à l'overlay 10.73.0.0/16 ou ULA fd00::/8." >&2
  exit 1
fi

if [[ "$SI_SOUVERAIN_DOMAIN" == "mssante.fr" || "$SI_SOUVERAIN_DOMAIN" == *.mssante.fr ]]; then
  echo "ERREUR : séparation MSSanté/Mailiz violée pour le domaine '$SI_SOUVERAIN_DOMAIN'." >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERREUR : openssl est requis pour générer les secrets locaux." >&2
  exit 1
fi

RR_TYPE="A"
if [[ "$MESH_BIND_IP" == *:* ]]; then
  RR_TYPE="AAAA"
fi

COMPOSE_PROFILES=""
if [[ "$SI_SOUVERAIN_ENABLE_MATRIX" == "true" ]]; then
  COMPOSE_PROFILES="matrix"
fi

gen_secret() {
  openssl rand -hex 24
}

umask 077

POSTGRES_PASSWORD="$(gen_secret)"
KEYCLOAK_ADMIN_PASSWORD="$(gen_secret)"
LLDAP_JWT_SECRET="$(gen_secret)"
LLDAP_KEY_SEED="$(gen_secret)"
LLDAP_LDAP_USER_PASS="$(gen_secret)"
NEXTCLOUD_ADMIN_PASSWORD="$(gen_secret)"
COLLABORA_ADMIN_PASSWORD="$(gen_secret)"
STALWART_ADMIN_SECRET="$(gen_secret)"
OIDC_CLIENT_SECRET_NEXTCLOUD="$(gen_secret)"
OIDC_CLIENT_SECRET_STALWART="$(gen_secret)"
OIDC_CLIENT_SECRET_ROUNDCUBE="$(gen_secret)"
OIDC_CLIENT_SECRET_ELEMENT="$(gen_secret)"
OIDC_CLIENT_SECRET_RUSTMESH="$(gen_secret)"
SYNAPSE_REGISTRATION_SECRET="$(gen_secret)"

cat > .env <<EOF
# Généré localement par install-si-souverain.sh (permissions 0600, hors Git)
MESH_BIND_IP=${MESH_BIND_IP}
SI_SOUVERAIN_DOMAIN=${SI_SOUVERAIN_DOMAIN}
SI_SOUVERAIN_ADMIN_EMAIL=${SI_SOUVERAIN_ADMIN_EMAIL}
SI_SOUVERAIN_VARIANT=nextcloud_hub_talk
COMPOSE_PROFILES=${COMPOSE_PROFILES}
SI_SOUVERAIN_ENTRA_ID_FEDERATION=${SI_SOUVERAIN_ENTRA_ID_FEDERATION}
SI_SOUVERAIN_MSSANTE_SEPARATION=strict
POSTGRES_PASSWORD=${POSTGRES_PASSWORD}
KEYCLOAK_ADMIN_PASSWORD=${KEYCLOAK_ADMIN_PASSWORD}
LLDAP_JWT_SECRET=${LLDAP_JWT_SECRET}
LLDAP_KEY_SEED=${LLDAP_KEY_SEED}
LLDAP_LDAP_USER_PASS=${LLDAP_LDAP_USER_PASS}
NEXTCLOUD_ADMIN_PASSWORD=${NEXTCLOUD_ADMIN_PASSWORD}
COLLABORA_ADMIN_PASSWORD=${COLLABORA_ADMIN_PASSWORD}
STALWART_ADMIN_SECRET=${STALWART_ADMIN_SECRET}
OIDC_CLIENT_SECRET_NEXTCLOUD=${OIDC_CLIENT_SECRET_NEXTCLOUD}
OIDC_CLIENT_SECRET_STALWART=${OIDC_CLIENT_SECRET_STALWART}
OIDC_CLIENT_SECRET_ROUNDCUBE=${OIDC_CLIENT_SECRET_ROUNDCUBE}
OIDC_CLIENT_SECRET_ELEMENT=${OIDC_CLIENT_SECRET_ELEMENT}
OIDC_CLIENT_SECRET_RUSTMESH=${OIDC_CLIENT_SECRET_RUSTMESH}
SYNAPSE_REGISTRATION_SECRET=${SYNAPSE_REGISTRATION_SECRET}
EOF

mkdir -p generated

sed \
  -e "s|__MESH_BIND_IP__|${MESH_BIND_IP}|g" \
  -e "s|__SI_SOUVERAIN_DOMAIN__|${SI_SOUVERAIN_DOMAIN}|g" \
  -e "s|__SI_SOUVERAIN_ADMIN_EMAIL__|${SI_SOUVERAIN_ADMIN_EMAIL}|g" \
  -e "s|__RR_TYPE__|${RR_TYPE}|g" \
  config/unbound/unbound-si-souverain.conf > generated/unbound-si-souverain.conf

sed \
  -e "s|__SI_SOUVERAIN_DOMAIN__|${SI_SOUVERAIN_DOMAIN}|g" \
  -e "s|__LLDAP_LDAP_USER_PASS__|${LLDAP_LDAP_USER_PASS}|g" \
  -e "s|__OIDC_CLIENT_SECRET_NEXTCLOUD__|${OIDC_CLIENT_SECRET_NEXTCLOUD}|g" \
  -e "s|__OIDC_CLIENT_SECRET_STALWART__|${OIDC_CLIENT_SECRET_STALWART}|g" \
  -e "s|__OIDC_CLIENT_SECRET_ROUNDCUBE__|${OIDC_CLIENT_SECRET_ROUNDCUBE}|g" \
  -e "s|__OIDC_CLIENT_SECRET_ELEMENT__|${OIDC_CLIENT_SECRET_ELEMENT}|g" \
  -e "s|__OIDC_CLIENT_SECRET_RUSTMESH__|${OIDC_CLIENT_SECRET_RUSTMESH}|g" \
  config/keycloak/realm-si-souverain.template.json > generated/realm-si-souverain.json

sed \
  -e "s|__SI_SOUVERAIN_DOMAIN__|${SI_SOUVERAIN_DOMAIN}|g" \
  -e "s|__OIDC_CLIENT_SECRET_STALWART__|${OIDC_CLIENT_SECRET_STALWART}|g" \
  config/stalwart/config.template.toml > generated/stalwart-config.toml

echo "Pack SI Souverain initialisé (secrets écrits dans .env et generated/ en umask 077)."
echo ""
echo "=== URLs Overlay Mesh (${MESH_BIND_IP}) ==="
echo "  - SSO Keycloak : https://auth.${SI_SOUVERAIN_DOMAIN} (console admin : https://${MESH_BIND_IP}:8443)"
echo "  - Nextcloud Hub/Talk : https://cloud.${SI_SOUVERAIN_DOMAIN}"
echo "  - Collabora CODE : https://office.${SI_SOUVERAIN_DOMAIN}"
echo "  - Webmail Roundcube : https://webmail.${SI_SOUVERAIN_DOMAIN}"
echo "  - Stalwart SMTP/IMAP : mail.${SI_SOUVERAIN_DOMAIN} (465/587/993 sur ${MESH_BIND_IP})"
if [[ "$SI_SOUVERAIN_ENABLE_MATRIX" == "true" ]]; then
  echo "  - Matrix/Element : https://chat.${SI_SOUVERAIN_DOMAIN} (homeserver : https://matrix.${SI_SOUVERAIN_DOMAIN})"
fi
echo ""
echo "=== Enregistrements DNS (SPF / DKIM / DMARC) ==="
echo "  ${SI_SOUVERAIN_DOMAIN}.       IN MX 10 mail.${SI_SOUVERAIN_DOMAIN}."
echo "  ${SI_SOUVERAIN_DOMAIN}.       IN TXT \"v=spf1 mx -all\""
echo "  _dmarc.${SI_SOUVERAIN_DOMAIN}. IN TXT \"v=DMARC1; p=reject; rua=mailto:${SI_SOUVERAIN_ADMIN_EMAIL}\""
echo "  rsa._domainkey.${SI_SOUVERAIN_DOMAIN}. IN TXT \"v=DKIM1; k=rsa; p=<CLE_PUBLIQUE_STALWART_GENEREE>\""
echo ""
echo "Démarrage : docker compose -f compose.si-souverain.yml up -d"
