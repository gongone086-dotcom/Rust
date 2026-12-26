# RustOS Secure Kernel v2.35.0

## Additions (UID/GID credentials + file permissions + symlinks)
- **Process credentials** (`src/process.rs`): every PCB now stores `uid`/`gid` (default 0 =
  root). New syscalls `SYS_GETUID (33)`, `SYS_SETUID (34)` (root may switch to any UID;
  non-root only to its current UID), `SYS_GETGID (35)`, `SYS_SETGID (36)` (root or same GID).
  Caps bits 33..40 added to `CAPS_STANDARD_USER`.
- **RamFS metadata** (`src/ramfs.rs`): each file stores `uid`, `gid`, `mode` and an optional
  symlink target; `write_owned` sets the owner on creation (existing files keep owner/mode),
  `stat`, `set_mode`, `symlink`, `readlink` added; read-only system files get mode 0444 and
  new files 0644.
- **VFS** (`src/vfs.rs`): `VfsStat` + `stat`, `write_owned`, `set_mode`, `symlink`,
  `readlink`; `read`/`write`/`stat` follow RamFS symlinks (up to 4 levels, absolute targets
  or relative to `/ram`).
- **File descriptors** (`src/fd.rs`): `open(pid, uid, gid, path, flags)` enforces POSIX
  read/write permission bits (owner/group/other; root bypasses), creates new files owned by
  the caller, rejects directories; `chmod(uid, path, mode)` restricted to owner or root;
  `perm_self_test()` covers ownership, denial for another UID, chmod, root bypass and
  symlink create/follow/readlink (`perm_ok=true` in `hardening_ok` and the boot line).
- **New syscalls**: `SYS_FS_STAT (37)` (32-byte stat snapshot), `SYS_FS_CHMOD (38)`,
  `SYS_FS_SYMLINK (39)`, `SYS_FS_READLINK (40)`.
- **SDK**: `getuid/setuid/getgid/setgid`, `fs_stat` (`FsStat`), `fs_chmod`, `fs_symlink`,
  `fs_readlink`.
- **New Ring 3 program `perm_app.elf`** (`userland/perm_app`): starts as root, drops to
  gid/uid 1000 (and verifies it cannot regain root), creates `/ram/userfile.txt`
  (`PERM_OWNER_OK`), is denied write access to root-owned `/ram/motd` (`PERM_DENY_OK`) but
  can read it (`PERM_READ_OK`), chmods its own file to 0600 (`PERM_CHMOD_OK`), is denied
  chmod on root's file (`PERM_CHMOD_DENY`), creates `/ram/link` → `/ram/userfile.txt` and
  reads through it (`PERM_SYMLINK_OK`) and via `SYS_FS_READLINK` (`PERM_READLINK_OK`).
- **Observed in `test-ring3`**: `spawned=20 reaped_now=23 total_reaped=24` with all `PERM_*`
  markers; CI greps the markers, `perm_ok=true` and `total_reaped=24`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (e1000 + FAT32 + ext2 + NVMe) `test-boot` exits 33;
  CI grep simulation: 109/109 checks pass.
