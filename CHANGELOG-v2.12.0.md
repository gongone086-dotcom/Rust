# RustOS Secure Kernel v2.12.0

## Additions (unified VFS layer)
- **`src/vfs.rs`**: minimal virtual filesystem exposing a virtual root `/` with mount points
  `/ram` (RamFS) and `/fat` (FAT32), plus unified `list/read/write/remove` operations with a
  classified `VfsError`. Bare names still resolve to `/ram/<name>` for backwards
  compatibility; `.`/`..` and nested paths are rejected.
- **Shell updates**: `ls [path]` (default `/ram`; `ls /` for mounts; `ls /fat` for FAT32),
  `cat <path>`, `write <path> <text>`, `rm <path>` (RamFS only), and new `mounts` command.
- **Self-test `vfs_ok`**: virtual root entries, `/ram/version` read, RamFS write/read/remove
  round trip, invalid-path rejection, and (when FAT32 is mounted) `/fat/HELLO.TXT` read plus
  `/fat/VFS.TXT` write/read-back.
- **Host-side verification**: after QEMU q35 with the FAT image, `fat.img` contained
  `VFS.TXT` (cluster 6, size 28, content `VFS wrote this through /fat\n`), proving VFS writes
  reach the disk through AHCI.
- CI q35 step also greps `vfs_ok=true`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true`, `vfs_ok=true`, `PIE_OK`,
  `total_reaped=11`).
- QEMU q35 with FAT drive: `test-boot` exits 33 with `vfs_ok=true`, `fat_ok=true`,
  `ahci_ok=true`, `ecam=true`, `mcfg=true`.
