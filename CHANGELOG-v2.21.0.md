# RustOS Secure Kernel v2.21.0

## Additions (basic signals)
- **`SYS_KILL` (13)**: `SYS_KILL(pid, sig)` queues signal `sig` (1..=31) in the target PCB's
  `pending_signals` bitmask (PID 0 is protected). `CAP_KILL` added to `CAPS_STANDARD_USER`.
- **Default actions**: terminating signals set the target to `Terminated` with exit code
  `128 + sig` (SIGCHLD=17 ignored), record an audit-log entry and print
  `[SIGNAL] PID X terminated by signal N (exit=...)`; self-signals switch away immediately
  through `exit_current`.
- **`signal.elf` Ring 3 test**: prints `SIGNAL_SELF`, then calls `SYS_KILL(getpid(), 15)`.
  `test-ring3` now reports `spawned=13 reaped_now=14 total_reaped=14` with
  `[SIGNAL] PID 14 terminated by signal 15 (exit=143)`.
- `scripts/build_initrd.py` generates `signal.elf`; CI greps `SIGNAL_SELF`, `[SIGNAL] PID`
  and `total_reaped=14`.
- Docs: README v2.21.0, ROADMAP signals status, `docs/SYSCALL-ABI.md` updated with
  `SYS_KILL`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (3 drives) `test-boot` exits 33.
