#!/usr/bin/env python3
"""Генерирует иконки приложения (PNG + ICO) без внешних зависимостей.

Запуск:  python3 icons/make_icons.py
Результат: icons/{32x32,128x128,128x128@2x,icon}.png, icons/icon.ico
"""
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))

TOP = (0x3B, 0x5B, 0xDB)      # #3B5BDB
BOTTOM = (0x21, 0x30, 0x5F)   # #21305F
WHITE = (255, 255, 255)


def rounded_rect_sdf(x, y, w, h, r):
    """Signed distance to rounded rect centered at origin (negative inside)."""
    cx, cy = w / 2, h / 2
    qx = abs(x - cx) - (cx - r)
    qy = abs(y - cy) - (cy - r)
    return (max(qx, 0) ** 2 + max(qy, 0) ** 2) ** 0.5 + min(max(qx, qy), 0) - r


def seg_dist(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    L2 = vx * vx + vy * vy
    t = 0.0 if L2 == 0 else max(0.0, min(1.0, ((px - ax) * vx + (py - ay) * vy) / L2))
    return ((px - (ax + t * vx)) ** 2 + (py - (ay + t * vy)) ** 2) ** 0.5


def render(size, ss=4):
    """RGB-пиксели size×size, суперсэмплинг ss×ss."""
    px = bytearray(size * size * 3)
    pad = size * 0.04
    radius = size * 0.22
    # Геометрия росчерка «подпись»: галочка + подчёркивание (в долях стороны).
    s = size
    a = (0.27 * s, 0.50 * s)
    b = (0.44 * s, 0.68 * s)
    c = (0.75 * s, 0.32 * s)
    u1 = (0.27 * s, 0.79 * s)
    u2 = (0.74 * s, 0.79 * s)
    t_check = s * 0.085
    t_line = s * 0.05
    for y in range(size):
        for x in range(size):
            bg = [0, 0, 0]
            bg_a = 0.0
            glyph = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    fx = x + (sx + 0.5) / ss
                    fy = y + (sy + 0.5) / ss
                    d = rounded_rect_sdf(fx - pad, fy - pad, size - 2 * pad, size - 2 * pad, radius)
                    inside = d <= 0
                    if inside:
                        k = min(1.0, -d * ss)  # сглаживание края
                        # Вертикальный градиент + лёгкий блик слева сверху.
                        g = fy / size
                        col = [TOP[i] * (1 - g) + BOTTOM[i] * g for i in range(3)]
                        glow = max(0.0, 1 - (((fx - size * 0.3) ** 2 + (fy - size * 0.25) ** 2) ** 0.5) / (size * 0.9))
                        col = [min(255, ci + 40 * glow) for ci in col]
                        bg = [bg[i] * (1 - k) + col[i] * k for i in range(3)]
                        bg_a = max(bg_a, k)
                    dc = min(seg_dist(fx, fy, *a, *b), seg_dist(fx, fy, *b, *c))
                    dl = seg_dist(fx, fy, *u1, *u2)
                    cov = 0.0
                    if dc < t_check / 2:
                        cov = 1.0
                    elif dc < t_check / 2 + 0.75:
                        cov = 1 - (dc - t_check / 2) / 0.75
                    if dl < t_line / 2:
                        cov = max(cov, 1.0)
                    elif dl < t_line / 2 + 0.75:
                        cov = max(cov, 1 - (dl - t_line / 2) / 0.75)
                    glyph += cov * (1 if inside else 0)
            glyph /= ss * ss
            i = (y * size + x) * 3
            r = bg[0] * (1 - glyph) + WHITE[0] * glyph
            g = bg[1] * (1 - glyph) + WHITE[1] * glyph
            b_ = bg[2] * (1 - glyph) + WHITE[2] * glyph
            px[i], px[i + 1], px[i + 2] = int(r), int(g), int(b_)
    return bytes(px)


def png_bytes(size, rgb):
    def chunk(kind, data):
        c = struct.pack(">I", len(data)) + kind + data
        return c + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    raw = bytearray()
    for y in range(size):
        raw.append(0)
        raw += rgb[y * size * 3:(y + 1) * size * 3]
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b""))


def write_icons():
    pngs = {}
    for s in (16, 32, 48, 128, 256, 512):
        pngs[s] = png_bytes(s, render(s, ss=3 if s <= 48 else 2))
    files = {
        "32x32.png": pngs[32],
        "128x128.png": pngs[128],
        "128x128@2x.png": pngs[256],
        "icon.png": pngs[512],
    }
    for name, data in files.items():
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)
    # ICO с PNG-слоями (16/32/48/256).
    sizes = [16, 32, 48, 256]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = b""
    blob = b""
    for s in sizes:
        data = pngs[s]
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(data), offset)
        blob += data
        offset += len(data)
    with open(os.path.join(HERE, "icon.ico"), "wb") as f:
        f.write(header + entries + blob)
    print("icons written:", ", ".join(sorted(os.listdir(HERE))))


if __name__ == "__main__":
    write_icons()
