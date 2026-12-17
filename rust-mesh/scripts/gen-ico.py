#!/usr/bin/env python3
"""Génère un fichier Windows .ico multi-résolution (16, 32, 48, 256 px) depuis un SVG.

Utilise rsvg-convert si présent, sinon dessine une icône PNG propre en Python pur
(aucune dépendance externe requise).
"""
import math
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

SIZES = (16, 32, 48, 256)


def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def render_fallback_png(size: int) -> bytes:
    """Rendu minimaliste du bouclier bleu + nœud émeraude en RGBA PNG."""
    rows = bytearray()
    for y in range(size):
        rows.append(0)
        ny = (y + 0.5) / size * 64.0
        for x in range(size):
            nx = (x + 0.5) / size * 64.0
            # Bouclier simplifié
            in_shield = False
            if 6 <= ny <= 58 and 10 <= nx <= 54:
                if ny <= 32:
                    in_shield = True
                else:
                    t = (ny - 32.0) / 26.0
                    half_w = 22.0 * (1.0 - t * t)
                    in_shield = abs(nx - 32.0) <= half_w
            if not in_shield:
                rows.extend((0, 0, 0, 0))
                continue
            # Dégradé bleu (#1e3a8a -> #2563eb)
            g = (nx + ny) / 128.0
            r = int(30 + (37 - 30) * g)
            gr = int(58 + (99 - 58) * g)
            b = int(138 + (235 - 138) * g)
            a = 255
            # Nœud central émeraude (#34d399)
            if math.hypot(nx - 32.0, ny - 32.0) <= 5.5:
                r, gr, b = 52, 211, 153
            # 3 nœuds blancs périphériques
            elif (
                math.hypot(nx - 32.0, ny - 19.0) <= 4.5
                or math.hypot(nx - 20.0, ny - 39.0) <= 4.5
                or math.hypot(nx - 44.0, ny - 39.0) <= 4.5
            ):
                r, gr, b = 255, 255, 255
            rows.extend((r, gr, b, a))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), 9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", idat)
        + png_chunk(b"IEND", b"")
    )


def render_png(svg_path: Path, size: int) -> bytes:
    rsvg = shutil.which("rsvg-convert")
    if rsvg:
        with tempfile.NamedTemporaryFile(suffix=".png") as tmp:
            subprocess.run(
                [rsvg, "-w", str(size), "-h", str(size), str(svg_path), "-o", tmp.name],
                check=True,
            )
            return Path(tmp.name).read_bytes()
    return render_fallback_png(size)


def build_ico(svg_path: Path, out_path: Path) -> None:
    images = [(s, render_png(svg_path, s)) for s in SIZES]
    header = struct.pack("<HHH", 0, 1, len(images))
    entries = bytearray()
    offset = 6 + 16 * len(images)
    payload = bytearray()
    for size, data in images:
        dim = 0 if size >= 256 else size
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
        payload.extend(data)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(header + bytes(entries) + bytes(payload))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} <icon.svg> <out.ico>")
    build_ico(Path(sys.argv[1]), Path(sys.argv[2]))
