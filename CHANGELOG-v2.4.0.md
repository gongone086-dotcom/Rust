# RustOS Secure Kernel v2.4.0

## Additions (Phase 1 quick wins)
- **Dynamic Kernel Heap Expansion**: when an allocation fails, the allocator slow path calls
  `memory::grow_kernel_heap()`, which maps another 256 KiB chunk of zeroed RW+NX pages right
  after the current heap end (capped at 16 MiB), rolls back on partial failure, and appends
  the region to the coalescing free list via `allocator::extend_region()`. Covered by
  `allocator::self_test_heap_growth`.
- **OOM Handler**: `#[alloc_error_handler]` logs the failed `size`/`align` to the HMAC audit
  log, records a `CrashInfo` entry, prints on VGA + serial, and halts (or exits QEMU with the
  failure code in `test-*` builds).
- **CrashRecord**: `security_log::CrashInfo { kind, vector, error_code, rip, cr2, cr3, pid }`
  is captured on `#PF`, `#GP`, other CPU exceptions, kernel panic, and OOM; new shell command
  `crash` prints the last record. Covered by `security_log::self_test_crash_record`.
- CI `hardening_ok=true` now also requires `HeapGrow` and `Crash` self-tests.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU runs: `test-boot`, `test-ring3`, `test-ro-fault`, `test-nx-fault`, `test-smap-fault`,
  `test-kguard-fault` all exit with code 33 and pass CI marker checks.
