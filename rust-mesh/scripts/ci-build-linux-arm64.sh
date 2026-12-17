#!/usr/bin/env bash
# CI : binaire Linux arm64 (Raspberry Pi 4/5, serveurs ARM) par cross-compilation gcc.
#   ci-build-linux-arm64.sh <dossier de sortie> [nom]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:?dossier de sortie}"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
NAME="${2:-rust-mesh-linux-arm64}"
export PATH="$HOME/.cargo/bin:$PATH"
command -v aarch64-linux-gnu-gcc >/dev/null || { apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross >/dev/null; }
"$ROOT/scripts/ci-rust.sh" aarch64-unknown-linux-gnu
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
cd "$ROOT"
cargo build --release --target aarch64-unknown-linux-gnu -p mesh-agent
tar -czf "$OUT/$NAME.tar.gz" --transform 's,^target/aarch64-unknown-linux-gnu/release/,,' \
  target/aarch64-unknown-linux-gnu/release/mesh packaging/linux
ls -l "$OUT"
