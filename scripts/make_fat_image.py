#!/usr/bin/env python3
"""Builds a small deterministic FAT32 disk image used by the QEMU q35 FAT32 test.

Layout: 512-byte sectors, 1 sector/cluster, 32 reserved sectors, 2 FATs, 4096 sectors total.
Root directory is cluster 2 containing two 8.3 files:
  HELLO.TXT -> "Hello from FAT32!\n"   (cluster 3)
  INFO.TXT  -> "RustOS FAT32 volume\n" (cluster 4)
"""

import struct
import sys

SECTOR = 512
RESERVED = 32
NUM_FATS = 2
TOTAL_SECTORS = 4096
SPC = 1


def compute_layout():
    fat_size = 1
    while True:
        data_start = RESERVED + NUM_FATS * fat_size
        clusters = (TOTAL_SECTORS - data_start) // SPC
        need = ((clusters + 2) * 4 + SECTOR - 1) // SECTOR
        if need <= fat_size:
            return fat_size, data_start, clusters
        fat_size = need


def dir_entry(name: str, ext: str, attr: int, first_cluster: int, size: int) -> bytes:
    raw = (name.ljust(8)[:8] + ext.ljust(3)[:3]).encode("ascii")
    ent = bytearray(32)
    ent[0:11] = raw
    ent[11] = attr
    struct.pack_into("<H", ent, 20, (first_cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", ent, 26, first_cluster & 0xFFFF)
    struct.pack_into("<I", ent, 28, size)
    return bytes(ent)


def build_image() -> bytes:
    fat_size, data_start, clusters = compute_layout()
    img = bytearray(TOTAL_SECTORS * SECTOR)

    # Boot sector (BPB + FAT32 extended + boot signature)
    bs = bytearray(SECTOR)
    bs[0:3] = b"\xeb\x58\x90"
    bs[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bs, 11, SECTOR)        # bytes per sector
    bs[13] = SPC                                  # sectors per cluster
    struct.pack_into("<H", bs, 14, RESERVED)      # reserved sectors
    bs[16] = NUM_FATS
    struct.pack_into("<H", bs, 17, 0)             # root entries (0 for FAT32)
    struct.pack_into("<H", bs, 19, 0)             # total sectors 16 (0 for FAT32)
    bs[21] = 0xF8                                 # media
    struct.pack_into("<H", bs, 22, 0)             # FAT size 16 (0 for FAT32)
    struct.pack_into("<H", bs, 24, 63)            # sectors per track
    struct.pack_into("<H", bs, 26, 255)           # heads
    struct.pack_into("<I", bs, 28, 0)             # hidden sectors
    struct.pack_into("<I", bs, 32, TOTAL_SECTORS)
    struct.pack_into("<I", bs, 36, fat_size)
    struct.pack_into("<H", bs, 40, 0)             # ext flags
    struct.pack_into("<H", bs, 42, 0)             # fs version
    struct.pack_into("<I", bs, 44, 2)             # root cluster
    struct.pack_into("<H", bs, 48, 1)             # fsinfo sector
    struct.pack_into("<H", bs, 50, 6)             # backup boot sector
    bs[64] = 0x80                                 # drive number
    bs[66] = 0x29                                 # extended boot signature
    struct.pack_into("<I", bs, 67, 0x52555354)    # volume id
    bs[71:82] = b"RUSTOS     "                    # volume label (11 bytes)
    bs[82:90] = b"FAT32   "                       # filesystem type
    struct.pack_into("<H", bs, 510, 0xAA55)
    img[0:SECTOR] = bs
    img[6 * SECTOR : 7 * SECTOR] = bs             # backup boot sector

    # FSInfo sector
    fsi = bytearray(SECTOR)
    struct.pack_into("<I", fsi, 0, 0x41615252)
    struct.pack_into("<I", fsi, 484, 0x61417272)
    struct.pack_into("<I", fsi, 488, clusters - 3)
    struct.pack_into("<I", fsi, 492, 5)
    struct.pack_into("<I", fsi, 508, 0xAA550000)
    img[SECTOR : 2 * SECTOR] = fsi

    # FAT tables
    fat = bytearray(fat_size * SECTOR)
    struct.pack_into("<I", fat, 0, 0x0FFFFFF8)
    struct.pack_into("<I", fat, 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 8, 0x0FFFFFFF)    # cluster 2 (root dir)
    struct.pack_into("<I", fat, 12, 0x0FFFFFFF)   # cluster 3 (HELLO.TXT)
    struct.pack_into("<I", fat, 16, 0x0FFFFFFF)   # cluster 4 (INFO.TXT)
    struct.pack_into("<I", fat, 20, 0x0FFFFFFF)   # cluster 5 (SUB directory)
    struct.pack_into("<I", fat, 24, 0x0FFFFFFF)   # cluster 6 (SUB/NOTE.TXT)
    for i in range(NUM_FATS):
        off = (RESERVED + i * fat_size) * SECTOR
        img[off : off + len(fat)] = fat

    # Data clusters
    hello = b"Hello from FAT32!\n"
    info = b"RustOS FAT32 volume\n"
    note = b"Nested FAT32 note\n"
    root = bytearray(SPC * SECTOR)
    entries = (
        dir_entry("HELLO", "TXT", 0x20, 3, len(hello))
        + dir_entry("INFO", "TXT", 0x20, 4, len(info))
        + dir_entry("SUB", "", 0x10, 5, 0)
    )
    root[0 : len(entries)] = entries
    c2 = data_start * SECTOR
    img[c2 : c2 + len(root)] = root
    c3 = (data_start + SPC) * SECTOR
    img[c3 : c3 + len(hello)] = hello
    c4 = (data_start + 2 * SPC) * SECTOR
    img[c4 : c4 + len(info)] = info

    # Subdirectory SUB (cluster 5) with "." / ".." and NOTE.TXT (cluster 6).
    sub = bytearray(SPC * SECTOR)
    dot = dir_entry(".", "", 0x10, 5, 0)
    dotdot = dir_entry("..", "", 0x10, 0, 0)
    note_ent = dir_entry("NOTE", "TXT", 0x20, 6, len(note))
    sub[0 : len(dot)] = dot
    sub[32 : 32 + len(dotdot)] = dotdot
    sub[64 : 64 + len(note_ent)] = note_ent
    c5 = (data_start + 3 * SPC) * SECTOR
    img[c5 : c5 + len(sub)] = sub
    c6 = (data_start + 4 * SPC) * SECTOR
    img[c6 : c6 + len(note)] = note
    return bytes(img)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "fat.img"
    data = build_image()
    with open(out, "wb") as f:
        f.write(data)
    print(f"wrote {out} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
