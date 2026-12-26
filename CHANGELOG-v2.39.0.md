# RustOS Secure Kernel v2.39.0

## Additions (SMP IPIs + TLB shootdown + per-CPU interrupt handling)
- **AP interrupt enablement** (`src/smp.rs` trampoline): the long-mode stub now loads the
  kernel GDTR (captured with `sgdt` at 0x8f60) and reloads CS with kernel selector 0x08 via
  `retfq`, loads the kernel IDTR (captured with `sidt` at 0x8f50), then `smp_ap_main` enables
  interrupts (`sti`) before idling in `hlt` so APs can service IPIs.
- **Per-CPU IPI counters**: `PerCpuArea` gains `ipis` (offset 40) and `shootdowns`
  (offset 48); `smp::current_cpu()` reads the CPU index from `gs:[8]`.
- **IPI vectors** (`src/interrupts.rs`): IDT entries for vector `0xF1` (reschedule/ping) and
  `0xF2` (TLB shootdown) call `smp::handle_ipi(vector)`, which updates the per-CPU counter,
  flushes the local TLB for `0xF2`, and acknowledges the LAPIC EOI.
- **`smp::ping_all()` / `smp::tlb_shootdown()`**: broadcast a fixed-delivery IPI to every
  other online CPU through the LAPIC ICR and wait (200 ms) for all acknowledgements;
  `memory::flush_tlb_local()` reloads CR3 to flush the local TLB.
- **Self-test**: with more than one CPU online, `smp::self_test()` requires all APs to
  acknowledge both the ping IPI and the TLB-shootdown IPI (`smp_ok=true`); boot output:
  `[SMP] cpus=2 online=2 bsp_lapic=0 ap_lapics=[1] ipi_acks=1 shootdown_acks=1`
  (verified with `-smp 4`: `ipi_acks=3 shootdown_acks=3`).
- **CI**: boot step greps `ipi_acks=1 shootdown_acks=1`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (Ring 3 suite also passes with `-smp 2`); `-smp 2` boot
  exits 33 with `ipi_acks=1 shootdown_acks=1`; q35 (e1000 + FAT32 + ext2 + NVMe) exits 33;
  CI grep simulation: 121/121 pass.
