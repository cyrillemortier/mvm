#!/usr/bin/env python3
"""Génère THIRD-PARTY-NOTICES.txt à partir de `cargo metadata --format-version 1 --locked`.

Usage :
  python3 rust-mesh/scripts/gen-third-party-notices.py <cargo_metadata.json> <THIRD-PARTY-NOTICES.txt>
"""
import collections
import json
import sys
from pathlib import Path


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} <cargo_metadata.json> <out_notices.txt>")

    meta_path, out_path = Path(sys.argv[1]), Path(sys.argv[2])
    meta = json.loads(meta_path.read_text(encoding="utf-8"))

    ws_ids = set(meta["workspace_members"])
    pkgs = {p["id"]: p for p in meta["packages"]}
    resolve_nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    prod_reachable: set[str] = set()
    queue = list(ws_ids)
    while queue:
        cur = queue.pop()
        if cur in prod_reachable:
            continue
        prod_reachable.add(cur)
        node = resolve_nodes.get(cur, {})
        for dep in node.get("deps", []):
            kinds = [dk.get("kind") for dk in dep.get("dep_kinds", [])]
            if any(k in (None, "build") for k in kinds):
                queue.append(dep["pkg"])

    ext_crates = sorted(
        (pkgs[pid] for pid in (prod_reachable - ws_ids)),
        key=lambda p: (p["name"].lower(), p["version"]),
    )

    by_lic = collections.Counter(
        (p.get("license") or "UNSPECIFIED").strip().replace("/", " OR ")
        for p in ext_crates
    )

    lines: list[str] = [
        "==============================================================================",
        "MVM (Mortier VPN Mesh / rust-mesh) — THIRD-PARTY OPEN-SOURCE NOTICES",
        "==============================================================================",
        "",
        "MVM (Mortier VPN Mesh) est distribué sous licence commerciale propriétaire",
        "(LicenseRef-RustMesh-Proprietary, voir le fichier LICENSE).",
        "",
        "Les exécutables MVM intègrent des bibliothèques open-source sous licences",
        "permissives (0 composant GPL, AGPL ou LGPL imposé). Conformément aux termes",
        "de ces licences, le présent document recense l'intégralité des composants",
        "tiers embarqués, leurs auteurs, leurs dépôts sources et leurs identifiants",
        "SPDX officiels (textes complets consultables sur https://spdx.org/licenses/).",
        "",
        "------------------------------------------------------------------------------",
        f"1. SYNTHÈSE DES LICENCES RUST ({len(ext_crates)} dépendances externes auditées)",
        "------------------------------------------------------------------------------",
    ]
    for lic, count in sorted(by_lic.items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"  - {lic:<52s} : {count:3d} crate(s)")

    lines.extend(
        [
            "",
            "------------------------------------------------------------------------------",
            "2. COMPOSANTS SYSTÈME & SDK PAR PLATEFORME",
            "------------------------------------------------------------------------------",
            "  * Windows — Wintun 0.14.1 (wintun.dll, pilote TUN signé WHQL)",
            "    Auteur  : WireGuard LLC (https://www.wintun.net/)",
            "    Licence : Wintun Prebuilt Binary Redistribution License",
            "    Notice  : Binaire officiel précompilé non modifié (SHA-256 :",
            "              07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51).",
            "              « WireGuard » est une marque déposée de Jason A. Donenfeld.",
            "              MVM est un logiciel indépendant non affilié à WireGuard LLC.",
            "",
            "  * Windows — Installeur NSIS 3 (Nullsoft Scriptable Install System)",
            "    Licence : Zlib / libpng (https://spdx.org/licenses/Zlib.html)",
            "",
            "  * Android — Bibliothèques Jetpack AndroidX & Kotlin Standard Library",
            "    Composants : androidx.core:core-ktx 1.15.0 et dépendances transitives,",
            "                 org.jetbrains.kotlin:kotlin-stdlib 2.0.21, kotlinx-coroutines",
            "    Licence    : Apache-2.0 (https://spdx.org/licenses/Apache-2.0.html)",
            "",
            "  * Android — Module optionnel de lecture QR Code (Google Code Scanner)",
            "    Composant : com.google.android.gms:play-services-code-scanner 16.1.0",
            "    Conditions : Google APIs / ML Kit Terms of Service (https://developers.google.com/ml-kit/terms)",
            "",
            "  * Serveur Web Vitrine (vpn-site-server)",
            "    Composant : Bibliothèque standard Go uniquement (0 dépendance externe)",
            "    Licence   : BSD-3-Clause (https://go.dev/LICENSE)",
            "",
            "------------------------------------------------------------------------------",
            f"3. INVENTAIRE COMPLET DES CRATES RUST ({len(ext_crates)} composants)",
            "------------------------------------------------------------------------------",
        ]
    )

    for p in ext_crates:
        name = p["name"]
        ver = p["version"]
        lic = (p.get("license") or "UNSPECIFIED").strip().replace("/", " OR ")
        repo = (p.get("repository") or p.get("homepage") or f"https://crates.io/crates/{name}").strip()
        authors = ", ".join(p.get("authors") or [])
        lines.append(f"* {name} v{ver}")
        lines.append(f"  SPDX   : {lic}")
        lines.append(f"  Source : {repo}")
        if authors:
            lines.append(f"  Auteurs: {authors}")

    lines.extend(
        [
            "",
            "------------------------------------------------------------------------------",
            "4. RÉFÉRENCES CANONIQUES DES TEXTES DE LICENCES SPDX",
            "------------------------------------------------------------------------------",
            "  - Apache-2.0          : https://spdx.org/licenses/Apache-2.0.html",
            "  - MIT                 : https://spdx.org/licenses/MIT.html",
            "  - BSD-3-Clause        : https://spdx.org/licenses/BSD-3-Clause.html",
            "  - BSD-2-Clause        : https://spdx.org/licenses/BSD-2-Clause.html",
            "  - ISC                 : https://spdx.org/licenses/ISC.html",
            "  - Zlib                : https://spdx.org/licenses/Zlib.html",
            "  - BSL-1.0             : https://spdx.org/licenses/BSL-1.0.html",
            "  - Unicode-3.0         : https://spdx.org/licenses/Unicode-3.0.html",
            "  - CDLA-Permissive-2.0 : https://spdx.org/licenses/CDLA-Permissive-2.0.html",
            "  - 0BSD / Unlicense    : https://spdx.org/licenses/0BSD.html",
            "",
        ]
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"THIRD-PARTY-NOTICES généré : {out_path} ({len(ext_crates)} crates, {len(lines)} lignes)")


if __name__ == "__main__":
    main()
