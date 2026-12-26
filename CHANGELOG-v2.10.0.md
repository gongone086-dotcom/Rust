# RustOS Secure Kernel v2.10.0

## Additions (FAT32 read-only filesystem over AHCI)
- **Multi-drive AHCI**: `src/ahci.rs` now brings up up to 4 SATA ports (separate DMA slot per
  port) and exposes `port_count()`, `info_at(i)`, `read_sector_at(i, lba, buf)`.
- **`src/fat.rs`**: read-only FAT32 driver — BPB validation (`FAT32   ` signature, sector and
  cluster geometry), FAT chain traversal, 8.3 directory listing, case-insensitive lookup, and
  full file reads.
- **Auto-mount**: `fat::init()` probes every AHCI drive and mounts the first valid FAT32
  volume (the raw bootimage disk is skipped); validates `HELLO.TXT` content in `fat_ok`.
- **Shell commands**: `fatls` (label, clusters, root entries) and `fatcat <file>`.
- **`scripts/make_fat_image.py`**: deterministic 2 MiB FAT32 image (4000 clusters) with
  `HELLO.TXT` and `INFO.TXT` for tests/CI.
- **QEMU q35 verification with two drives**:
  `[AHCI] slot=1 port=1 … sectors=4096`,
  `[FAT] mounted=true drive=1 label='RUSTOS' clusters=4000 root_entries=2 hello_ok=true`.
  CI q35 step now generates and attaches the FAT image and greps `fat_ok=true`,
  `[FAT] mounted=true`, `hello_ok=true`.
- AHCI/FAT init moved after kernel heap initialization (FAT listing uses `Vec`).

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true` incl. `FAT=true`, `[FAT] mounted=false`).
- QEMU q35 with FAT drive: `test-boot` exits 33 with `fat_ok=true`, `ahci_ok=true`,
  `ecam=true`, `mcfg=true`, `hello_ok=true`.
