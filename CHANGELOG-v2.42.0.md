# RustOS Secure Kernel v2.42.0

## Additions (VFS dentry cache + synthetic inode numbers)
- **Dentry cache** (`src/vfs.rs`): 64-slot LRU cache mapping resolved paths to cached
  `VfsStat` metadata (size/uid/gid/mode/type/inode). `stat()` is served from the cache on a
  hit and inserts on a miss; counters track `hits`, `misses`, `invalidations` and live
  entries (`vfs::cache_stats()`).
- **Invalidation**: every VFS mutation (`write`, `write_owned`, `remove`, `mkdir`,
  `set_mode`, `symlink`) invalidates the affected path (and children under `path/`), so
  stale metadata is never returned; `cache_flush()` clears the whole cache.
- **Synthetic inode numbers**: `VfsStat` gains `ino: u64` — stable FNV-1a hashes of
  `(mount tag, path)` for files, fixed 1..4 for root and mount points; never zero.
- **`SYS_FS_STAT`**: the 32-byte snapshot now carries the inode in bytes `[24..32]`
  (u64 LE); SDK `FsStat` exposes `ino`.
- **Self-test** `vfs::cache_self_test()` (`dentry_ok=true` in `hardening_ok` and the boot
  line): verifies repeated `stat` hits the cache with a stable non-zero inode, a new file
  gets a different inode, growing a file invalidates the cached size, removal leaves no
  stale entry, and the inode is stable across a cache flush.
- **Shell**: new `vfs` command prints dentry cache counters and `ino/size/mode` for the
  root, mounts and `/ram/motd`.
- **`fs_app.elf`** extended: after the size check it calls `fs_stat` twice and verifies a
  stable non-zero inode plus mode 0644 (`FS_INO_OK`); CI greps `FS_INO_OK` and
  `dentry_ok=true`.

## Notes
- Inode numbers are path-derived (no on-disk inode mapping for FAT32/ext2 yet); real
  inode/deny tables from the filesystem drivers and per-FS permissions remain future work.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (Ring 3 suite also passes with `-smp 2`); `-smp 2`
  test-boot exits 33 with `dentry_ok=true`; q35 (e1000 + FAT32 + ext2 + NVMe) exits 33;
  CI grep simulation: 134/134 pass.
