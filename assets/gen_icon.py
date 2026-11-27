"""Generate a clean multi-resolution PNG-in-ICO icon (16, 32, 48, 256) using Python stdlib only."""
import math
import os
import struct
import zlib


def make_png(size: int) -> bytes:
    w = h = size
    rows = []
    cx = (w - 1) / 2.0
    cy = (h - 1) / 2.0
    pad = w * 0.08
    radius = w * 0.22
    half = w / 2.0 - pad

    def rounded_rect_alpha(x: float, y: float) -> float:
        dx = max(abs(x - cx) - (half - radius), 0.0)
        dy = max(abs(y - cy) - (half - radius), 0.0)
        dist = math.hypot(dx, dy) - radius
        if dist <= -0.7:
            return 1.0
        if dist >= 0.7:
            return 0.0
        return 0.5 - dist / 1.4

    def seg_dist(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
        vx, vy = bx - ax, by - ay
        wx, wy = px - ax, py - ay
        c1 = wx * vx + wy * vy
        if c1 <= 0:
            return math.hypot(px - ax, py - ay)
        c2 = vx * vx + vy * vy
        if c2 <= c1:
            return math.hypot(px - bx, py - by)
        t = c1 / c2
        return math.hypot(px - (ax + t * vx), py - (ay + t * vy))

    # Isometric cube vertices scaled to icon size
    r_hex = w * 0.31
    top = (cx, cy - r_hex)
    rt = (cx + r_hex * 0.866, cy - r_hex * 0.5)
    rb = (cx + r_hex * 0.866, cy + r_hex * 0.5)
    bot = (cx, cy + r_hex)
    lb = (cx - r_hex * 0.866, cy + r_hex * 0.5)
    lt = (cx - r_hex * 0.866, cy - r_hex * 0.5)
    center = (cx, cy)

    edges = [
        (top, rt), (rt, rb), (rb, bot), (bot, lb), (lb, lt), (lt, top),
        (lt, center), (rt, center), (center, bot),
    ]
    stroke_r = max(0.85, w * 0.042)

    for y in range(h):
        row = bytearray([0])  # filter type 0
        for x in range(w):
            bg_a = rounded_rect_alpha(x, y)
            if bg_a <= 0.0:
                row.extend((0, 0, 0, 0))
                continue

            # Dark zinc background (#18181b) with subtle vertical sheen
            t_y = y / max(1, h - 1)
            br = int(28 - t_y * 6)
            bg = int(28 - t_y * 6)
            bb = int(32 - t_y * 6)

            d_min = min(seg_dist(x, y, a[0], a[1], b[0], b[1]) for a, b in edges)
            fg_cov = max(0.0, min(1.0, (stroke_r + 0.65 - d_min) / 1.3))

            # Crisp off-white stroke (#f4f4f5)
            r_col = int(br * (1 - fg_cov) + 244 * fg_cov)
            g_col = int(bg * (1 - fg_cov) + 244 * fg_cov)
            b_col = int(bb * (1 - fg_cov) + 245 * fg_cov)
            a_col = int(round(bg_a * 255))
            row.extend((r_col, g_col, b_col, a_col))
        rows.append(bytes(row))

    raw = b"".join(rows)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def write_ico(out_path: str) -> None:
    sizes = [16, 32, 48, 256]
    pngs = [make_png(s) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = []
    for s, data in zip(sizes, pngs):
        dim = 0 if s >= 256 else s
        entries.append(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    with open(out_path, "wb") as f:
        f.write(header + b"".join(entries) + b"".join(pngs))


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    target = os.path.join(here, "app.ico")
    write_ico(target)
    print(f"Generated {target} ({os.path.getsize(target)} bytes)")
