#!/usr/bin/env bash
# CI : binaire macOS universel (x86_64 + arm64) par cargo-zigbuild depuis Linux, puis DMG (genisoimage).
#   ci-build-macos-dmg.sh <dossier de sortie> [nom]
# Pas de SDK Apple nécessaire (aucun framework lié). DMG non signé ni notarisé.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:?dossier de sortie}"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
NAME="${2:-rust-mesh-macos-universal}"
ZIG_VERSION=${ZIG_VERSION:-0.17.1}
export PATH="$HOME/.cargo/bin:$HOME/.local/zig:$PATH"
"$ROOT/scripts/ci-rust.sh" x86_64-apple-darwin aarch64-apple-darwin
if ! command -v zig >/dev/null || [ "$(zig version)" != "$ZIG_VERSION" ]; then
  rm -rf "$HOME/.local/zig"; mkdir -p "$HOME/.local/zig"
  curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz" \
    | tar -xJ -C "$HOME/.local/zig" --strip-components=1
fi
command -v cargo-zigbuild >/dev/null || cargo install --locked cargo-zigbuild
command -v genisoimage >/dev/null || { apt-get update -qq && apt-get install -y -qq --no-install-recommends genisoimage xz-utils >/dev/null; }
cd "$ROOT"
cargo zigbuild --release --target universal2-apple-darwin -p mesh-agent -p mesh-admin-gui
STAGE=$(mktemp -d)/rust-mesh
mkdir -p "$STAGE"
cp target/universal2-apple-darwin/release/mesh "$STAGE/"
cp target/universal2-apple-darwin/release/mesh-admin-gui "$STAGE/"
cp packaging/macos/com.rustmesh.agent.plist packaging/macos/*.command "$STAGE/"
[ -f "$ROOT/../LICENSE" ] && cp "$ROOT/../LICENSE" "$STAGE/LICENSE.txt"
[ -f "$ROOT/../THIRD-PARTY-NOTICES.txt" ] && cp "$ROOT/../THIRD-PARTY-NOTICES.txt" "$STAGE/THIRD-PARTY-NOTICES.txt"
chmod +x "$STAGE/"*.command
[ -f packaging/macos/VolumeIcon.icns ] && cp packaging/macos/VolumeIcon.icns "$STAGE/.VolumeIcon.icns"
cat > "$STAGE/LISEZMOI.txt" <<TXT
MVM (Mortier VPN Mesh) pour macOS (Intel et Apple Silicon).
1. Double-cliquer sur Installer.command (clic droit > Ouvrir si macOS bloque : application non signée).
2. Interface graphique Admin : double-cliquer sur « Console Admin.command » (ou `mesh admin-gui` dans un terminal).
3. En ligne de commande : mesh join <invitation>, puis mesh status.
Désinstaller : Desinstaller.command.
TXT
genisoimage -quiet -V rust-mesh -D -R -apple -no-pad -o "$OUT/$NAME.dmg" "$STAGE"
file target/universal2-apple-darwin/release/mesh target/universal2-apple-darwin/release/mesh-admin-gui || true
ls -l "$OUT"
