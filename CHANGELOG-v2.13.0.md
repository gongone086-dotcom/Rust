# RustOS Secure Kernel v2.13.0

## Additions (FAT32 subdirectories + delete, nested VFS paths)
- **`fat.rs`**: `resolve_dir`, `list_path`, `find_path`, `write_file_path`, `mkdir_path`,
  `delete_path` — nested path resolution from the root, directory creation with `.` / `..`
  entries, file deletion (frees cluster chain, marks entry `0xE5`), and empty-directory
  deletion (non-empty directories are refused).
- **`vfs.rs`**: nested paths on `/fat` (`ls /fat/SUB`, `cat /fat/SUB/NOTE.TXT`,
  `write /fat/SUB/N.TXT hi`), `vfs::mkdir`, and FAT removal through `vfs::remove`.
- **Shell**: path-aware `fatls/fatcat/fatwrite` plus new `fatmkdir`, `fatrm`, `mkdir`.
- **Automatic self-check `dir_ops`**: reads `SUB/NOTE.TXT`, then mkdir `KTEST` → write
  `KTEST/A.TXT` → read back → delete file → delete directory; wired into `fat_ok` and CI
  (`dir_ops=true`).
- **Test image**: `scripts/make_fat_image.py` now creates `SUB/NOTE.TXT` (cluster 5/6).
- **Host-side verification**: final `fat.img` shows root entries (HELLO.TXT, INFO.TXT, SUB,
  KWRITE.TXT, VFS.TXT), SUB contents (`.`, `..`, NOTE.TXT, deleted `0xE5` slot from
  `VFS2.TXT`), identical FAT copies, and clusters 2..8 allocated / rest free.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true`, `vfs_ok=true`, `PIE_OK`,
  `total_reaped=11`).
- QEMU q35 with FAT drive: `test-boot` exits 33 with `dir_ops=true`, `write_ok=true`,
  `hello_ok=true`, `vfs_ok=true`, `ecam=true`, `mcfg=true`.
