#!/usr/bin/env bash
# Installe la CLI Docker (binaire statique) dans un job CI dont l'image n'en a pas.
# Le démon est celui du runner (socket /var/run/docker.sock monté dans le job). Idempotent.
set -euo pipefail
VERSION=${DOCKER_CLI_VERSION:-29.9.3}
if ! command -v docker >/dev/null; then
  command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null; }
  tmp=$(mktemp -d)
  curl -fsSL "https://download.docker.com/linux/static/stable/x86_64/docker-${VERSION}.tgz" | tar -xz -C "$tmp" docker/docker
  install -m 0755 "$tmp/docker/docker" /usr/local/bin/docker
  rm -rf "$tmp"
fi
docker version --format 'client {{.Client.Version}}, démon {{.Server.Version}}'
