# RustOS Secure Kernel v2.22.0

## Additions (futex + waitpid thread join)
- **`SYS_FUTEX` (14)**: `op=0` WAIT compares the user `u32` with `val` (mismatch -> `-7 Again`),
  marks the calling thread `Blocked`, registers it in a 16-entry waiter table and yields;
  `op=1` WAKE marks up to `val` blocked waiters on the same address `Ready`. New caps
  `CAP_FUTEX` / `CAP_WAITPID` added to `CAPS_STANDARD_USER`.
- **`SYS_WAITPID` (15)**: yields until the target process/thread is `Terminated` and returns
  its exit code (thread join before reaping).
- **Lifecycle fixes**: `reap_terminated` now also reclaims kernel PCBs (no address space)
  even though they share the active kernel CR3; `MAX_PROCESSES` raised to 20.
- **`futex.elf`**: leader clones a thread, blocks on a futex word until the thread sets it and
  wakes, prints `FUTEX_OK`, then joins the thread with `SYS_WAITPID` and prints `JOIN_OK`.
- **Observed in `test-ring3`**: `spawned=14 reaped_now=16 total_reaped=17` with `THREAD_OK`,
  `SIGNAL_SELF`, `FUTEX_OK`, `JOIN_OK`.
- `scripts/build_initrd.py` generates `futex.elf`; CI greps `FUTEX_OK`, `JOIN_OK`,
  `total_reaped=17`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (3 drives) `test-boot` exits 33.
