# RustOS Secure Kernel v2.20.0

## Additions (FAT32 long file name creation)
- **LFN write support** (`src/fat.rs`): `write_file`/`write_file_path` accept names up to 255
  chars. Non-8.3 names get a unique short alias (`KERNEL~1.TXT`, `~N` counter) and proper LFN
  entries (UTF-16LE, 13 units per entry, `0x40` last-entry flag, 8.3 checksum) written into a
  free run of directory slots before the short entry.
- **Overwrite** resolves entries by long or short name and updates the short entry in place
  (keeping LFN entries) while freeing the old cluster chain.
- **Boot self-check `lfn_write_ok`**: creates `KernelLongFile.txt`, reads it back and verifies
  the content (`Created with a long FAT name\n`); required by `fat_ok` and grepped in CI.
- **Host-side verification**: after QEMU q35, `fat.img` shows
  `LFN seq=2 'e.txt'` + `LFN seq=1 'KernelLongFil'` + `KERNEL~1.TXT` (cluster 9, size 29,
  exact content), `root_entries=6`, `lfn_ok=true lfn_write_ok=true write_ok=true dir_ops=true`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true`, `PIE_OK`, `THREAD_OK`,
  `total_reaped=13`).
- QEMU q35 (3 drives): `test-boot` exits 33 with `lfn_write_ok=true`, `cache_ok=true`,
  `ext2_ok=true`, `vfs_ok=true`, `power_ok=true`.
