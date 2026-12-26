# RustOS Secure Kernel v2.24.0

## Additions (Rust SDK for Ring 3)
- **New `userland/rustos-sdk` crate** (`#![no_std]`, zero dependencies): syscall number
  constants (1..=15), error codes (`ERR_*`), `PROT_*`, IPC/heap/mmap limits, raw
  `syscall1/2/3`, and safe wrappers: `write`, `print`, `read`, `getpid`, `yield_now`,
  `exit`, `brk`, `mmap`, `munmap`, `ipc_create`, `ipc_send`, `ipc_recv`, `clone_thread`,
  `kill`, `waitpid`, `futex_wait`, `futex_wake`.
- **`userland/rust_app` v0.2.0** now depends on `rustos-sdk` and uses the safe wrappers
  (`getpid`, `brk` heap write/read-back, `write`, `yield_now`, `exit`); rebuilt ELF
  (2232 bytes) embedded into `src/initrd.rs`.
- **Verified in `test-ring3`**: SDK-built program prints
  `Hello from REAL Rust Ring3 ELF (PID=4)!`; suite still reports
  `spawned=14 reaped_now=16 total_reaped=17` with `THREAD_OK`, `SIGNAL_SELF`, `FUTEX_OK`,
  `JOIN_OK`.
- Build recipe: `cd userland/rust_app && cargo build --release` (uses `x86_64-rust_os.json`,
  `linker.ld`, `build-std`), then `python scripts/build_initrd.py`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (3 drives) `test-boot` exits 33; CI grep
  simulation: 66/66 checks pass.
