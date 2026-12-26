# RustOS Secure Kernel v2.25.0

## Additions (per-thread TLS)
- **`SYS_SET_TLS` (16)**: sets the calling thread's `IA32_FS_BASE` (0 or a user-space address);
  `CAP_SET_TLS` added to `CAPS_STANDARD_USER`.
- **Context switching**: each PCB stores `fs_base`; `prepare_switch`/`apply_switch_hardware`
  reload MSR `0xC0000100` on every switch so threads have isolated TLS pointers (`fs:[0]`).
- **SDK**: `rustos_sdk::set_tls(base)` and `SYS_SET_TLS` constant.
- **`tls.elf`**: leader sets TLS A (0x1111) and clones; the thread sets TLS B (0x2222), reads
  `fs:[0]`, sets a marker and exits; after `SYS_WAITPID` the leader verifies its own `fs:[0]`
  is still 0x1111 plus the marker, then prints `TLS_OK`.
- **Observed in `test-ring3`**: `TLS_OK` with `spawned=15 reaped_now=18 total_reaped=19`
  (alongside `THREAD_OK`, `SIGNAL_SELF`, `FUTEX_OK`, `JOIN_OK`).
- `scripts/build_initrd.py` generates `tls.elf`; CI greps `TLS_OK` and `total_reaped=19`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (3 drives) `test-boot` exits 33; CI grep
  simulation: 67/67 checks pass.
