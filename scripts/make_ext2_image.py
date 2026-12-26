#!/usr/bin/env python3
"""Builds a raw disk image with an MBR partition (type 0x83) containing a small ext2
filesystem (1 KiB blocks) with:
  /HELLO.TXT      -> "Hello from ext2!\n"
  /SUB/NOTE.TXT   -> "Nested ext2 note\n"
Used by the QEMU q35 partition + ext2 tests.
"""

import struct
import sys

SECTOR = 512
PART_START = 2048
PART_SECTORS = 2048
BLOCK = 1024
BLOCKS = (PART_SECTORS * SECTOR) // BLOCK  # 1024
INODES = 32
INODE_SIZE = 128
INODE_TABLE_BLOCK = 5
INODES_PER_BLOCK = BLOCK // INODE_SIZE

HELLO = b"Hello from ext2!\n"
NOTE = b"Nested ext2 note\n"


def dir_entry(ino: int, name: str, rec_len: int, ftype: int) -> bytes:
    nb = name.encode("ascii")
    ent = bytearray(rec_len)
    struct.pack_into("<IHBB", ent, 0, ino, rec_len, len(nb), ftype)
    ent[8 : 8 + len(nb)] = nb
    return bytes(ent)


def make_inode(mode: int, size: int, links: int, blocks_512: int, first_block: int) -> bytes:
    ino = bytearray(INODE_SIZE)
    struct.pack_into("<H", ino, 0, mode)
    struct.pack_into("<I", ino, 4, size)
    struct.pack_into("<H", ino, 26, links)
    struct.pack_into("<I", ino, 28, blocks_512)
    struct.pack_into("<I", ino, 40, first_block)
    return bytes(ino)


def build_partition() -> bytes:
    part = bytearray(PART_SECTORS * SECTOR)

    # Block usage: 0 boot, 1 superblock, 2 GDT, 3 block bitmap, 4 inode bitmap,
    # 5..8 inode table, 9 root dir, 10 HELLO data, 11 SUB dir, 12 NOTE data.
    used_blocks = 13
    used_inodes = 5
    free_blocks = BLOCKS - used_blocks
    free_inodes = INODES - used_inodes

    # Superblock at byte offset 1024 (block 1)
    sb = bytearray(BLOCK)
    struct.pack_into("<I", sb, 0, INODES)
    struct.pack_into("<I", sb, 4, BLOCKS)
    struct.pack_into("<I", sb, 8, 0)
    struct.pack_into("<I", sb, 12, free_blocks)
    struct.pack_into("<I", sb, 16, free_inodes)
    struct.pack_into("<I", sb, 20, 1)          # s_first_data_block
    struct.pack_into("<I", sb, 24, 0)          # s_log_block_size (1 KiB)
    struct.pack_into("<I", sb, 28, 0)
    struct.pack_into("<I", sb, 32, 8192)       # s_blocks_per_group
    struct.pack_into("<I", sb, 36, 8192)
    struct.pack_into("<I", sb, 40, INODES)     # s_inodes_per_group
    struct.pack_into("<I", sb, 44, 0)
    struct.pack_into("<I", sb, 48, 0)
    struct.pack_into("<H", sb, 52, 0)
    struct.pack_into("<H", sb, 54, 0xFFFF)
    struct.pack_into("<H", sb, 56, 0xEF53)     # s_magic
    struct.pack_into("<H", sb, 58, 1)          # s_state clean
    struct.pack_into("<H", sb, 60, 1)
    struct.pack_into("<I", sb, 72, 0)
    struct.pack_into("<I", sb, 76, 1)          # s_rev_level = 1 (dynamic)
    struct.pack_into("<I", sb, 84, 11)         # s_first_ino
    struct.pack_into("<H", sb, 88, INODE_SIZE)
    sb[104:120] = bytes(range(1, 17))          # s_uuid
    sb[120:136] = b"RUSTOS_EXT2".ljust(16, b"\x00")
    part[BLOCK : 2 * BLOCK] = sb

    # Group descriptor table at block 2
    gd = bytearray(BLOCK)
    struct.pack_into("<I", gd, 0, 3)           # bg_block_bitmap
    struct.pack_into("<I", gd, 4, 4)           # bg_inode_bitmap
    struct.pack_into("<I", gd, 8, INODE_TABLE_BLOCK)
    struct.pack_into("<H", gd, 12, free_blocks)
    struct.pack_into("<H", gd, 14, free_inodes)
    struct.pack_into("<H", gd, 16, 2)          # bg_used_dirs_count
    part[2 * BLOCK : 3 * BLOCK] = gd

    # Block bitmap (block 3): with 1 KiB blocks, bit i maps to block (1 + i);
    # blocks 1..12 are used (block 0 is the boot block outside any block group).
    bb = bytearray(BLOCK)
    for b in range(1, used_blocks):
        bit = b - 1
        bb[bit // 8] |= 1 << (bit % 8)
    part[3 * BLOCK : 4 * BLOCK] = bb

    # Inode bitmap (block 4): inodes 1..5 set
    ib = bytearray(BLOCK)
    for i in range(used_inodes):
        ib[i // 8] |= 1 << (i % 8)
    part[4 * BLOCK : 5 * BLOCK] = ib

    # Inode table (blocks 5..8): inode N at offset (N-1)*128
    table = bytearray((INODES // INODES_PER_BLOCK) * BLOCK)
    inodes = {
        2: make_inode(0x41ED, BLOCK, 3, 2, 9),         # / (dir 0755)
        3: make_inode(0x81A4, len(HELLO), 1, 2, 10),   # HELLO.TXT (file 0644)
        4: make_inode(0x41ED, BLOCK, 2, 2, 11),        # SUB (dir 0755)
        5: make_inode(0x81A4, len(NOTE), 1, 2, 12),    # SUB/NOTE.TXT
    }
    for ino_num, data in inodes.items():
        off = (ino_num - 1) * INODE_SIZE
        table[off : off + INODE_SIZE] = data
    part[INODE_TABLE_BLOCK * BLOCK : INODE_TABLE_BLOCK * BLOCK + len(table)] = table

    # Root directory block 9
    root = bytearray(BLOCK)
    e0 = dir_entry(2, ".", 12, 2)
    e1 = dir_entry(2, "..", 12, 2)
    e2 = dir_entry(3, "HELLO.TXT", 20, 1)
    off = 0
    for e in (e0, e1, e2):
        root[off : off + len(e)] = e
        off += len(e)
    e3 = dir_entry(4, "SUB", BLOCK - off, 2)
    root[off : off + len(e3)] = e3
    part[9 * BLOCK : 10 * BLOCK] = root

    part[10 * BLOCK : 10 * BLOCK + len(HELLO)] = HELLO

    # SUB directory block 11
    sub = bytearray(BLOCK)
    e0 = dir_entry(4, ".", 12, 2)
    e1 = dir_entry(2, "..", 12, 2)
    e2 = dir_entry(5, "NOTE.TXT", BLOCK - 24, 1)
    off = 0
    for e in (e0, e1, e2):
        sub[off : off + len(e)] = e
        off += len(e)
    part[11 * BLOCK : 12 * BLOCK] = sub

    part[12 * BLOCK : 12 * BLOCK + len(NOTE)] = NOTE
    return bytes(part)


def build_image() -> bytes:
    total_sectors = PART_START + PART_SECTORS
    img = bytearray(total_sectors * SECTOR)
    mbr = bytearray(SECTOR)
    off = 446
    mbr[off] = 0x00
    mbr[off + 4] = 0x83  # Linux partition
    struct.pack_into("<I", mbr, off + 8, PART_START)
    struct.pack_into("<I", mbr, off + 12, PART_SECTORS)
    struct.pack_into("<H", mbr, 510, 0xAA55)
    img[0:SECTOR] = mbr
    part = build_partition()
    img[PART_START * SECTOR : PART_START * SECTOR + len(part)] = part
    return bytes(img)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "ext2.img"
    data = build_image()
    with open(out, "wb") as f:
        f.write(data)
    print(f"wrote {out} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
