# RustOS Secure Kernel v2.16.0

## Additions (ext2 write support)
- **Block/inode allocation in `src/ext2.rs`**: reads/updates block and inode bitmaps, allocates
  and frees blocks/inodes while keeping the superblock and group-descriptor free counters in
  sync, and writes inodes/blocks through AHCI (`write_sector_at`).
- **File operations**: `write_file_path` (create/overwrite, up to 12 direct blocks plus one
  single-indirect block; frees the old block chain on overwrite), `mkdir_path` (with `.`/`..`
  entries), and `delete_path` (files or empty directories; merges the removed entry into its
  predecessor).
- **VFS**: writes/removals/mkdir now work on `/ext2` (`write /ext2/N.TXT hi`, `mkdir
  /ext2/DOCS`, `rm /ext2/N.TXT`); `vfs_ok` self-test exercises a `/ext2` write/read/remove
  round trip.
- **Shell**: new `ext2write`, `ext2mkdir`, `ext2rm` commands.
- **Boot self-check**: writes/reads `KWRITE.TXT`, then `mkdir KDIR` -> write `KDIR/A.TXT` ->
  read -> delete file -> delete dir; results reported as `write_ok=true dir_ops=true` in
  `[EXT2]` and required by `ext2_ok`.
- **Host-side verification**: after QEMU q35, `ext2.img` contains `KWRITE.TXT` (inode 11,
  block 13, size 24, content `Written by RustOS ext2!\n`), and superblock/group-descriptor
  free counters match the bitmaps (1010 free blocks, 26 free inodes).
- CI q35 grep updated for `hello_ok=true nested_ok=true write_ok=true dir_ops=true`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true` incl. `EXT2=true`).
- QEMU q35 (3 drives): `test-boot` exits 33 with `ext2_ok=true`, `vfs_ok=true`,
  `fat_ok=true`, `ahci_ok=true`, `hpet_ok=true`, `ioapic_ok=true`.
