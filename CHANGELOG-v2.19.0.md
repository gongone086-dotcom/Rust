# RustOS Secure Kernel v2.19.0

## Additions (basic threads via SYS_CLONE)
- **`SYS_CLONE` (12)**: `SYS_CLONE(entry, stack_top)` creates a Ring 3 thread that shares the
  caller's `UserAddressSpace`, `CR3` and capabilities. Each thread gets its own kernel stack,
  user stack (`stack_top`, 16-byte aligned) and an `iretq` frame entered via
  `user_mode_trampoline`.
- **Scheduler/lifecycle**: threads are round-robin scheduled like processes; `SYS_EXIT`
  terminates only the calling thread; `mmap`/`brk`/`munmap` from a thread operate on the
  shared address space (`current_space_mut`); `reap_terminated` defers reaping an
  address-space owner while any thread sharing it is still runnable.
- **`CAP_CLONE`** added to `CAPS_STANDARD_USER`; new `thread.elf` Ring 3 test: the leader
  clones a thread that increments a shared BSS counter, waits for it, prints `THREAD_OK`.
- **Observed in `test-ring3`**: `spawned=12 reaped_now=13 total_reaped=13`, `THREAD_OK`.
- `scripts/build_initrd.py` now generates `thread.elf`; CI greps `THREAD_OK` and
  `total_reaped=13`.
- Docs: README v2.19.0, ROADMAP thread statuses, `docs/SYSCALL-ABI.md` updated with
  `SYS_CLONE`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true`, `PIE_OK`, `THREAD_OK`,
  `total_reaped=13`).
