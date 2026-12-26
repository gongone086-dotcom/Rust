#!/usr/bin/env python3
"""Creates a 2 MiB raw NVMe disk image with a RUSTOS_NVME marker at LBA 16."""
import sys

SECTOR = 512
SECTORS = 4096
MARKER = b"RUSTOS_NVME"


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "nvme.img"
    img = bytearray(SECTOR * SECTORS)
    img[16 * SECTOR:16 * SECTOR + len(MARKER)] = MARKER
    with open(out, "wb") as f:
        f.write(img)
    print(f"wrote {out} ({len(img)} bytes)")


if __name__ == "__main__":
    main()
