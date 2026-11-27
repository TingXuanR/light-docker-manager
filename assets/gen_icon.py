#!/usr/bin/env python3
"""Pure-Python macOS .icns generator (PNG-wrapped Apple Icon Image, zero third-party deps)."""

from __future__ import annotations

import math
import os
import struct
import zlib


def encode_png_rgba(width: int, height: int, rgba: bytearray) -> bytes:
    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        start = y * stride
        raw.extend(rgba[start : start + stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def render_icon_rgba(size: int) -> bytearray:
    buf = bytearray(size * size * 4)
    radius = size * 0.225
    margin = size * 0.08
    inner_half = (size / 2.0) - margin

    # Rounded-square background + clean container cube motif
    for y in range(size):
        dy = abs((y + 0.5) - size / 2.0)
        for x in range(size):
            dx = abs((x + 0.5) - size / 2.0)
            # Signed distance to rounded rectangle
            qx = max(dx - (inner_half - radius), 0.0)
            qy = max(dy - (inner_half - radius), 0.0)
            dist = math.hypot(qx, qy) - radius
            if dist > 1.0:
                continue

            alpha = 1.0 if dist <= -1.0 else max(0.0, min(1.0, 0.5 - dist * 0.5))
            t = ((x / size) * 0.55 + (y / size) * 0.45)
            r = int(10 * (1 - t) + 6 * t)
            g = int(102 * (1 - t) + 182 * t)
            b = int(255 * (1 - t) + 212 * t)

            # White container grid blocks centered inside
            nx = (x + 0.5) / size
            ny = (y + 0.5) / size
            in_block = False
            blocks = [
                (0.24, 0.44, 0.37, 0.57),
                (0.42, 0.44, 0.55, 0.57),
                (0.60, 0.44, 0.73, 0.57),
                (0.42, 0.27, 0.55, 0.40),
                (0.22, 0.61, 0.78, 0.71),
            ]
            for x0, y0, x1, y1 in blocks:
                if x0 <= nx <= x1 and y0 <= ny <= y1:
                    in_block = True
                    break

            if in_block:
                r, g, b = 255, 255, 255

            idx = (y * size + x) * 4
            buf[idx] = r
            buf[idx + 1] = g
            buf[idx + 2] = b
            buf[idx + 3] = int(round(alpha * 255))
    return buf


def build_icns(out_path: str) -> None:
    entries = [
        (b"ic07", 128),
        (b"ic08", 256),
        (b"ic09", 512),
    ]
    chunks = []
    for ostype, dim in entries:
        png = encode_png_rgba(dim, dim, render_icon_rgba(dim))
        chunks.append(ostype + struct.pack(">I", len(png) + 8) + png)
    body = b"".join(chunks)
    total_len = len(body) + 8
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(b"icns" + struct.pack(">I", total_len) + body)


if __name__ == "__main__":
    script_dir = os.path.dirname(os.path.abspath(__file__))
    target = os.path.join(script_dir, "AppIcon.icns")
    build_icns(target)
    print(f"Generated {target}")
