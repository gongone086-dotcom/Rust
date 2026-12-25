# RustOS Secure Kernel v2.0.7

## Changes
- Hardened scheduler fallback semantics around worker termination/faults.
- Kept PID 0 as a non-terminable bootstrap context.
- Explicitly excluded terminated tasks from runnable selection.
- Kept unsupported Ring 3 task creation and process-control syscalls fail-closed.
- Updated version metadata and boot/CI labels.

## Important limitations
This is not yet a full multi-process Ring 3 implementation. The demo still
enters user mode directly from `kernel_main`; `SYS_GETPID`, `SYS_YIELD`, and
`SYS_EXIT` remain denied. Full support requires task-owned `iretq` frames,
per-task user stacks/address spaces, task-specific `TSS.RSP0`, and scheduler
integration.

## Verification
Static source/manifest/workflow checks only. Rust compilation and QEMU boot
were not run because the generation environment has no Rust toolchain or QEMU.
