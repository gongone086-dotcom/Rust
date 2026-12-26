# RustOS Secure Kernel v2.27.0

## Additions (user-space signal handlers)
- **`SYS_SIGACTION` (17)**: installs a user handler per signal (`0 = SIG_DFL`, `1 = SIG_IGN`,
  otherwise a mapped user address); returns the previous handler. `CAP_SIGACTION`.
- **`SYS_SIGRETURN` (18)**: restores RIP/RSP/RFLAGS/RDI and the previous signal mask from the
  kernel-built user frame (TF cleared, IF forced on). `CAP_SIGRETURN`.
- **`SYS_SIGPROCMASK` (19)**: replaces the blocked-signal bitmask and returns the old one.
  `CAP_SIGPROCMASK`. All three caps are part of `CAPS_STANDARD_USER`.
- **Delivery**: when a signal with a user handler is pending, it is delivered on return to
  Ring 3 — from `syscall_dispatch_c` (syscall exit, both `int 0x80` and `SYSCALL/SYSRET`) and
  asynchronously from the timer IRQ for an interrupted user context. The kernel writes a
  48-byte frame below the user stack (`rip, rsp, rflags, old_mask, sig, rdi`), auto-blocks
  the signal, sets `RDI = sig`, and resumes at the handler. Default termination is unchanged
  for signals without a user handler (`SIGCHLD` and `SIG_IGN` are ignored).
- **Syscall entry stubs** (`interrupts.rs` `syscall_entry`, `syscall_msr.rs`
  `syscall_fast_entry`) now publish the user return context to `signal::RET_*` slots and
  re-apply any rewritten RIP/RSP/RFLAGS/RDI before `iretq`/`sysretq`; the fast path also
  preserves the user's `RDI`.
- **SDK**: `rustos_sdk::sigaction/sigprocmask/sigreturn` + `SIG_DFL`/`SIG_IGN`.
- **`sighandler.elf`** (new initrd program): installs a handler for SIGUSR1, blocks it, sends
  itself SIGUSR1 (stays queued: prints `SIG_BLOCKED`), unblocks it — the handler prints
  `SIG_HANDLED` and returns via `SYS_SIGRETURN` — then prints `SIG_RETURNED` and exits.
- **Observed in `test-ring3`**: `SIG_MAIN`, `SIG_BLOCKED`,
  `[SIGNAL] PID 17 delivering signal 10 to user handler 0x40000081`, `SIG_HANDLED`,
  `SIG_RETURNED`; `spawned=16 reaped_now=19 total_reaped=20`.
- CI greps the four `SIG_*` markers, the delivery line, and `total_reaped=20`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (3 drives) `test-boot` exits 33; CI grep
  simulation: 75/75 checks pass.
