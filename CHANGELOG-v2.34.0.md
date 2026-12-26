# RustOS Secure Kernel v2.34.0

## Additions (KPTI-lite: restricted Ring 3 page tables + CR3 switching)
- **Two CR3s per process** (`src/memory.rs`): `create_user_address_space()` now also builds a
  restricted **user PML4** (`UserAddressSpace::user_pml4_phys`, owned frame) used while the
  process runs in Ring 3:
  - `PML4[0]` → the per-process user PDPT (user code/heap/mmap/stack + low identity mappings),
  - `PML4[0x88]` → a private kernel PDPT that keeps **only** the kernel image (PDPT 0x110)
    and the kernel stack arena (PDPT 0x112), both supervisor-only.
  - The kernel heap (PDPT 0x111), the MMIO/DMA arena (PDPT 0x113: ECAM/AHCI/DMA/HPET/IOAPIC/
    LAPIC/e1000/NVMe) and every other PML4 entry (physical memory map, etc.) are **unmapped**
    in the Ring 3 address space.
- **CR3 pair tracking**: `CURRENT_KERNEL_CR3` / `CURRENT_USER_CR3` globals updated on every
  context switch (`apply_switch_hardware`), with `enter_kernel_cr3()` / `leave_kernel_cr3()`
  helpers; kernel-only threads and PID 0 use the kernel CR3 for both.
- **Entry/exit switching**:
  - `SYSCALL/SYSRET` fast stub and `int 0x80` stub switch to the kernel CR3 on entry and
    restore the restricted user CR3 before `sysretq`/`iretq` (using saved `rax` as scratch).
  - `user_mode_trampoline` loads the restricted user CR3 before the first `iretq` to Ring 3.
  - Timer, keyboard, serial1 and mouse IRQ handlers call `enter_kernel_cr3()` at entry and
    `leave_kernel_cr3()` before returning to a Ring 3 frame; fault paths that may schedule
    (`handle_ring3_or_halt`, `page_fault_handler`) enter the kernel CR3 first.
  - Fast-path canonical-RIP check now preserves `r10` (`push r10` / `pop r10` around it).
- **Self-test**: `memory::kpti_self_test()` creates a temporary address space and verifies
  that the kernel image + kernel stacks are mapped in the restricted PML4 while the kernel
  heap, MMIO arena and physical memory map are not, and that the kernel PML4 still maps
  heap + MMIO. `kpti_ok=true` is part of `hardening_ok` and the boot line; CI greps it.

## Notes
- This is a "lite" KPTI: the kernel image and kernel stacks remain mapped (supervisor-only)
  in the user CR3 so interrupt entry stubs and handlers can run before switching CR3. A full
  trampoline-based variant (no kernel text mapped in user CR3) remains future work.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (Ring 3 suite: spawned=19 total_reaped=23, all apps OK);
  q35 (e1000 + FAT32 + ext2 + NVMe) `test-boot` exits 33; CI grep simulation: 101/101 pass.
