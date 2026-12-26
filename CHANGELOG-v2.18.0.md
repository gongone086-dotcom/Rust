# RustOS Secure Kernel v2.18.0

## Additions (FAT32 long file names + block cache)
- **LFN read support** (`src/fat.rs`): reassembles long file names from LFN entries
  (13 UTF-16LE units per entry, sequence order, `0x40` last flag) validated against the 8.3
  checksum; listings and lookups use the long name while directory-slot operations use the
  stored 8.3 name. `delete_path` resolves entries by long or short name.
- **`src/block_cache.rs`**: 64-line write-through sector cache with LRU eviction shared by
  FAT32 and ext2 on top of AHCI, with hit/miss/entry statistics, a `cache` shell command, and
  a `cache_ok` self-test (second read of the same sector must hit).
- **Test image**: `scripts/make_fat_image.py` now adds `LongFileName.txt` (LFN entries +
  short alias `LONGFI~1.TXT`); `fat::init` verifies reading it (`lfn_ok=true`).
- **Observed on QEMU q35**: `[FAT] mounted=true drive=1 label='RUSTOS' clusters=4000
  root_entries=5 hello_ok=true lfn_ok=true write_ok=true dir_ops=true`,
  `[CACHE] hits=312 misses=28 entries=37`, `cache_ok=true`.
- CI greps `cache_ok=true` (boot) and `lfn_ok=true` (q35).

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true` incl. `CACHE=true`).
- QEMU q35 (3 drives): `test-boot` exits 33 with `lfn_ok=true`, `cache_ok=true`,
  `ext2_ok=true`, `vfs_ok=true`, `fat_ok=true`, `power_ok=true`.
