#!/usr/bin/env python3
"""Génère un SBOM CycloneDX 1.5 JSON enrichi avec les expressions SPDX depuis Cargo.lock et cargo metadata.

Usage :
  python3 rust-mesh/scripts/gen-sbom.py <version> <Cargo.lock> <out.cdx.json> [--metadata <cargo_metadata.json>]
"""
import datetime
import json
import sys
import tomllib
import uuid
from pathlib import Path


def load_spdx_map(meta_path: Path | None) -> dict[tuple[str, str], dict]:
    if not meta_path or not meta_path.is_file():
        return {}
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    ws_ids = set(meta.get("workspace_members", []))
    out: dict[tuple[str, str], dict] = {}
    for p in meta.get("packages", []):
        if p.get("id") in ws_ids:
            continue
        key = (p.get("name", ""), p.get("version", ""))
        out[key] = {
            "license": (p.get("license") or "").strip(),
            "repository": (p.get("repository") or "").strip(),
            "authors": p.get("authors") or [],
        }
    return out


def main() -> None:
    args = sys.argv[1:]
    meta_path: Path | None = None
    if "--metadata" in args:
        idx = args.index("--metadata")
        meta_path = Path(args[idx + 1])
        del args[idx : idx + 2]

    if len(args) != 3:
        sys.exit(
            f"usage: {sys.argv[0]} <version> <Cargo.lock> <out.cdx.json> [--metadata <meta.json>]"
        )

    version, lock_path, out_path = args[0], Path(args[1]), Path(args[2])
    clean_ver = version.lstrip("v")
    spdx_map = load_spdx_map(meta_path)
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))

    components = []
    for pkg in data.get("package", []):
        name = pkg.get("name", "")
        ver = pkg.get("version", "")
        if not name or not ver:
            continue
        is_local = "source" not in pkg
        comp: dict = {
            "type": "library" if not is_local else "application",
            "name": name,
            "version": ver,
            "purl": f"pkg:cargo/{name}@{ver}",
        }
        if "checksum" in pkg:
            comp["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum"]}]
        if is_local:
            comp["licenses"] = [{"expression": "LicenseRef-RustMesh-Proprietary"}]
        else:
            info = spdx_map.get((name, ver))
            if info and info["license"]:
                # Normalise legacy slash separator into SPDX OR
                expr = info["license"].replace("/", " OR ")
                comp["licenses"] = [{"expression": expr}]
            if info and info["repository"]:
                comp["externalReferences"] = [
                    {"type": "vcs", "url": info["repository"]}
                ]
        components.append(comp)

    # Composants binaires / SDK additionnels selon la plateforme cible
    components.extend(
        [
            {
                "type": "library",
                "name": "wintun",
                "version": "0.14.1",
                "purl": "pkg:generic/wintun@0.14.1",
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
                    }
                ],
                "licenses": [
                    {"license": {"name": "Wintun Prebuilt Binary Redistribution License"}}
                ],
                "externalReferences": [
                    {"type": "website", "url": "https://www.wintun.net/"}
                ],
            },
            {
                "type": "library",
                "name": "androidx.core:core-ktx",
                "version": "1.15.0",
                "purl": "pkg:maven/androidx.core/core-ktx@1.15.0",
                "licenses": [{"expression": "Apache-2.0"}],
            },
            {
                "type": "library",
                "name": "org.jetbrains.kotlin:kotlin-stdlib",
                "version": "2.0.21",
                "purl": "pkg:maven/org.jetbrains.kotlin/kotlin-stdlib@2.0.21",
                "licenses": [{"expression": "Apache-2.0"}],
            },
        ]
    )

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "component": {
                "type": "application",
                "name": "mvm-rust-mesh",
                "version": clean_ver,
                "licenses": [{"expression": "LicenseRef-RustMesh-Proprietary"}],
                "supplier": {"name": "Cyrille Mortier (mortier.live)"},
            },
        },
        "components": components,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    with_lic = sum(1 for c in components if "licenses" in c)
    print(
        f"SBOM CycloneDX 1.5 généré : {out_path} ({len(components)} composants, {with_lic} avec licence SPDX)"
    )


if __name__ == "__main__":
    main()
