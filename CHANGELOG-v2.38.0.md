# RustOS Secure Kernel v2.38.0

## Additions (SMP bring-up: SIPI trampoline + per-CPU GS areas + LAPIC/IPI)
- **MADT LAPIC IDs** (`src/acpi.rs`): MADT type-0 entries now record each enabled processor's
  Local APIC ID (`AcpiInfo::lapic_ids`).
- **`src/smp.rs`**: application-processor bring-up:
  - Real-mode → 32-bit → 64-bit **trampoline** copied to physical/identity 0x8000
    (`lgdt`, CR4.PAE, CR3 = kernel PML4, EFER.LME|NXE, CR0.PG|PE, far jumps through
    0x08/0x10/0x18 GDT entries, 64-bit stack + CPU index from the 0x8f00 boot area, jump to
    `smp_ap_main`).
  - BSP runs the **INIT → SIPI → SIPI** sequence per AP through the Local APIC ICR
    (`ioapic::send_ipi`, `ICR_INIT`/`ICR_SIPI`, 10 ms INIT delay, 200 ms online wait with a
    second SIPI retry).
  - Each AP gets its own kernel stack (arena slots 29..31), enables its Local APIC
    (`lapic_enable_ap`), sets `IA32_GS_BASE` to its `PerCpuArea` (self pointer, CPU index,
    LAPIC ID, tick counter, online flag) and idles in `cli; hlt`.
  - BSP also owns a per-CPU area; `smp::report()` returns
    `SmpReport { cpu_count, online, bsp_lapic, ap_count, ap_lapics }`; `smp::self_test()`
    checks all MADT CPUs are online and their per-CPU areas are populated (`smp_ok=true` in
    `hardening_ok` and the boot line).
- **Boot output**: `[SMP] cpus=2 online=2 bsp_lapic=0 ap_lapics=[1]` (verified with
  `-smp 2` and `-smp 4`: `cpus=4 online=4 ap_lapics=[1, 2, 3]`).
- **CI**: the i440fx boot step now runs QEMU with `-smp 2` and greps `smp_ok=true` and
  `[SMP] cpus=2 online=2`.

## Notes
- This is the SMP foundation: all processors are online with per-CPU GS areas, but the
  scheduler and interrupt load balancing still run on the bootstrap processor (APs idle);
  per-CPU run queues, IPIs/reschedule, TLB shootdown and spinlock auditing are next.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (Ring 3 suite also passes with `-smp 2`); `-smp 2`/`-smp 4`
  test-boot exits 33 with all CPUs online; q35 (e1000 + FAT32 + ext2 + NVMe) exits 33; CI grep
  simulation: 120/120 pass.
