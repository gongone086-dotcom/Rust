# RustOS Secure Kernel v2.11.0

## Additions (FAT32 write support)
- **`ahci::write_sector_at`**: issues ATA `WRITE DMA EXT (0x35)` with the command-header W bit
  set, copying 512 bytes into the DMA buffer before submission.
- **`fat::write_file`**: creates or overwrites 8.3-named files in the FAT32 root directory:
  allocates and links a cluster chain from the FAT, writes the data sectors, updates the
  directory entry and every FAT copy, and frees the previous cluster chain on overwrite
  (no cluster leaks).
- **Boot self-check**: `fat::init` writes `KWRITE.TXT` ("Written by RustOS FAT32!\n"), reads
  it back and verifies it; `fat_ok=true` now requires `write_ok=true`.
- **Shell**: new `fatwrite <file> <text>` command.
- **Host-side verification**: after a QEMU q35 run, parsing `fat.img` confirmed `KWRITE.TXT`
  at cluster 5 (size 25, exact content), identical FAT copies, and a second boot exercised
  the overwrite path (moved to cluster 6, cluster 5 freed, still identical FAT copies).
- **CI**: q35 step also greps `write_ok=true`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true`, `[FAT] mounted=false`).
- QEMU q35 with FAT drive: `test-boot` exits 33 with
  `[FAT] mounted=true drive=1 label='RUSTOS' clusters=4000 root_entries=3 hello_ok=true write_ok=true`.
