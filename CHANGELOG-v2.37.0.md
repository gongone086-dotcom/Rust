# RustOS Secure Kernel v2.37.0

## Additions (unified block device layer + 256-line page cache)
- **`src/blockdev.rs`**: flat registry exposing every AHCI drive (index = AHCI slot) followed
  by the NVMe namespace (when present) as 512-byte-sector block devices:
  - `device_count()`, `info(index) -> BlockDevInfo { index, kind, model, sectors, sector_size }`,
    `read_sector(index, lba, &mut [u8; 512])`, `write_sector(index, lba, &[u8; 512])`,
    `is_nvme(index)`.
  - Routes each request to the AHCI driver (`ahci::read_sector_at` / `write_sector_at`) or to
    the NVMe driver (`nvme::read_block` / `write_block`, 512-byte LBA only, bounds-checked
    against `NSZE`).
  - `blockdev::self_test()` verifies two consistent reads of sector 0 on every device and
    checks the `RUSTOS_NVME` marker at LBA 16 through the unified layer (`blk_ok=true` in
    `hardening_ok` and the boot line).
- **Page cache** (`src/block_cache.rs`): capacity raised from 64 to **256 lines (128 KiB)**
  with LRU eviction; reads/writes now go through `blockdev` instead of AHCI directly, so the
  FAT32/ext2 cache also works over NVMe-backed devices.
- **Partition scanner** (`src/partition.rs`): reads sectors through `blockdev`, so MBR/GPT
  scanning covers NVMe as well; `test-boot` scans every registered block device.
- **Boot output**: `[BLK] dev=N kind=ahci|nvme model='…' sectors=… sector_size=…` per device.
- **Shell**: new `blk` command lists all registered block devices.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (e1000 + FAT32 + ext2 + NVMe) `test-boot` exits 33
  with `[BLK] dev=3 kind=nvme ...` and `blk_ok=true`; CI grep simulation: 118/118 pass.
