#!/usr/bin/env python3
"""Generate placeholder icons (PNG + ICO) with stdlib only.

The repo is pushed as text files, so binary icons are generated in CI
before building. Replace with real artwork later.
"""
import os
import struct
import zlib

OUT = os.path.join(os.path.dirname(__file__), "..", "src-tauri", "icons")


def png_rgba(size, rgba):
    raw = b""
    row = bytes(rgba) * size
    for _ in range(size):
        raw += b"\x00" + row

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        c += struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        return c

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def ico_from_png(png_bytes, size):
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack(
        "<BBBBHHII",
        size if size < 256 else 0,
        size if size < 256 else 0,
        0,
        0,
        1,
        32,
        len(png_bytes),
        len(header) + 16,
    )
    return header + entry + png_bytes


def main():
    os.makedirs(OUT, exist_ok=True)
    color = (0x2B, 0x6C, 0xB0, 0xFF)  # placeholder blue
    for name, size in [
        ("32x32.png", 32),
        ("128x128.png", 128),
        ("128x128@2x.png", 256),
        ("icon.png", 512),
    ]:
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(png_rgba(size, color))
    with open(os.path.join(OUT, "icon.ico"), "wb") as f:
        f.write(ico_from_png(png_rgba(256, color), 256))
    print("icons generated in", OUT)


if __name__ == "__main__":
    main()
