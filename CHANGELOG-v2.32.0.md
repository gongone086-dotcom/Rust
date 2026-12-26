# RustOS Secure Kernel v2.32.0

## Additions (VFS file-descriptor syscalls + Rust Ring 3 file app)
- **`src/fd.rs`**: per-process file descriptor table (16 slots, owned by PID) over the VFS:
  `open(pid, path, flags)` with `O_RDONLY (0)` (must exist) and `O_WRONLY (1)` (create or
  truncate), streaming `read` with offset/EOF, append `write` through `vfs::write` (4 KiB cap),
  `close`, `size`, `close_all(pid)` cleanup on process reap, and a kernel self-test
  (`fd_ok=true`, part of `hardening_ok` and the boot line).
- **New syscalls** (`CAPS_STANDARD_USER` bits 24..28):
  - `SYS_FS_OPEN (24)`: `(path_ptr, path_len, flags)` → fd.
  - `SYS_FS_READ (25)`: `(fd, buf_ptr, max_len)` → bytes read (0 = EOF).
  - `SYS_FS_WRITE (26)`: `(fd, buf_ptr, len)` → bytes written.
  - `SYS_FS_CLOSE (27)`: `(fd)` → 0.
  - `SYS_FS_SIZE (28)`: `(path_ptr, path_len)` → file size.
- **Stack-safety fix**: large syscall buffers (VFS 4 KiB, UDP 1472 B) are now heap-allocated
  instead of living in `dispatch()`'s stack frame, which previously overflowed the 16 KiB
  kernel stacks during Ring 3 syscalls (double fault in the guard page).
- **SDK**: `fs_open`, `fs_read`, `fs_write`, `fs_close`, `fs_size`, `O_RDONLY`, `O_WRONLY`.
- **New Ring 3 program `fs_app.elf`** (`userland/fs_app`): creates `/ram/fsapp.txt`, writes
  `HELLO_FS_RING3`, closes, checks `SYS_FS_SIZE`, reopens read-only, verifies content
  (`FS_READ_OK`), checks EOF on the second read (`FS_EOF_OK`), closes and verifies that
  closing an already-closed fd fails (`FSAPP_DONE`).
- **Observed in `test-ring3`**: `spawned=18 reaped_now=21 total_reaped=22` with `FSAPP_START`,
  `FS_READ_OK`, `FS_EOF_OK`, `FSAPP_DONE`; CI greps the markers and `total_reaped=22`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (e1000 + FAT32 + ext2 + NVMe) `test-boot` exits 33;
  CI grep simulation: 96/96 checks pass.
