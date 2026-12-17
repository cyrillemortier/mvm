#!/usr/bin/env python3
"""Génère SHA256SUMS et latest.json pour le dossier site/downloads/."""
import hashlib
import json
import sys
from pathlib import Path

PATTERNS = [
    ("windows-setup", lambda n: n.endswith("-windows-x86_64-setup.exe")),
    ("windows-zip", lambda n: n.endswith("-windows-x86_64.zip")),
    ("linux-amd64-deb", lambda n: n.endswith("-linux-amd64.deb")),
    ("linux-arm64-deb", lambda n: n.endswith("-linux-arm64.deb")),
    ("linux-amd64-rpm", lambda n: n.endswith("-linux-amd64.rpm")),
    ("linux-arm64-rpm", lambda n: n.endswith("-linux-arm64.rpm")),
    ("linux-amd64-arch", lambda n: n.endswith("-linux-amd64.pkg.tar.zst")),
    ("linux-arm64-arch", lambda n: n.endswith("-linux-arm64.pkg.tar.zst")),
    ("linux-x86_64-tar", lambda n: n.endswith("-linux-x86_64.tar.gz")),
    ("linux-arm64-tar", lambda n: n.endswith("-linux-arm64.tar.gz")),
    ("macos-dmg", lambda n: n.endswith("-macos-universal.dmg")),
    ("android-apk", lambda n: n.endswith("-android.apk")),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} <version> <downloads_dir>")
    version = sys.argv[1]
    dl_dir = Path(sys.argv[2])
    files = sorted(
        p for p in dl_dir.iterdir()
        if p.is_file() and p.name not in {"SHA256SUMS", "latest.json"}
    )

    sums_lines = []
    assets = {}
    for path in files:
        digest = sha256_file(path)
        size = path.stat().st_size
        sums_lines.append(f"{digest}  {path.name}")
        for key, pred in PATTERNS:
            if pred(path.name):
                assets[key] = {
                    "filename": path.name,
                    "url": f"/downloads/{path.name}",
                    "size": size,
                    "sha256": digest,
                }
                break

    (dl_dir / "SHA256SUMS").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    (dl_dir / "latest.json").write_text(
        json.dumps({"version": version, "assets": assets}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Généré SHA256SUMS ({len(sums_lines)} fichiers) et latest.json ({len(assets)} entrées)")


if __name__ == "__main__":
    main()
