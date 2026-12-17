#!/usr/bin/env bash
# CI : installe la chaîne Rust (rustup, profil minimal) dans l'image du job (node:bookworm, qui a
# Node pour les actions JS ; l'image rust:* n'en a pas). Idempotent : ~/.rustup et ~/.cargo sont en cache.
#   ci-rust.sh [composant|cible ...]   ex. ci-rust.sh clippy   ou   ci-rust.sh x86_64-pc-windows-gnu
set -euo pipefail
TOOLCHAIN=${RUST_TOOLCHAIN:-1.100.0}
export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v rustup >/dev/null; then
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain "$TOOLCHAIN" --no-modify-path
fi
rustup toolchain install "$TOOLCHAIN" --profile minimal
rustup default "$TOOLCHAIN"
for x in "$@"; do
  case "$x" in
    *-*-*) rustup target add "$x" ;;
    *) rustup component add "$x" ;;
  esac
done
[ -n "${GITHUB_PATH:-}" ] && echo "$HOME/.cargo/bin" >> "$GITHUB_PATH"
rustc --version
