# RustOS Secure Kernel v2.26.0

## Additions (APIC mode: LAPIC timer + IOAPIC routing)
- **LAPIC timer**: `ioapic::enable_apic_mode(timer_hz)` enables the Local APIC (SVR software
  enable + spurious vector 0xFF, TPR 0), masks every LVT source, calibrates the timer
  (divide-by-16) against the HPET over ~10 ms, and programs a periodic tick on vector 32
  (`VECTOR_TIMER`) at 100 Hz.
- **IOAPIC routing**: every redirection entry is masked first, then IRQ1 (keyboard, vector 33),
  IRQ4 (COM1, vector 36) and IRQ12 (PS/2 mouse, vector 44) are routed to this CPU's Local APIC
  with fixed delivery, physical destination, active-high, edge-triggered. The legacy 8259 PIC
  is fully masked once APIC mode is active.
- **EOI**: interrupt handlers acknowledge via the Local APIC (`ioapic::eoi()` writing LAPIC EOI
  register 0xB0) when APIC mode is active, and fall back to the 8259 PIC otherwise. A dedicated
  IDT handler for spurious vector 0xFF returns without EOI.
- **Graceful fallback**: if the APIC is not present or the HPET cannot calibrate the timer,
  `enable_apic_mode` returns false and the kernel keeps running on the PIC/PIT path.
- **Observability**: `ioapic::status()` returns `(apic_mode, timer_hz, ticks_per_ms,
  routed_mask, timer_vector)`; the shell `ioapic` command prints APIC mode/timer/routing, and
  `test-boot` emits `[APIC] mode=true timer_hz=100 ticks_per_ms=... timer_vector=32 routed=0x1012 eoi=lapic`.
- **Self-test**: `ioapic::self_test()` (part of `hardening_ok` and `ioapic_ok`) now also checks
  the LAPIC enable bit, the periodic timer LVT vector, that the timer current-count register is
  advancing, and that the three routed redirection entries read back unmasked with the expected
  vector and destination APIC ID.
- **Boot line**: adds `apic_ok=true`; CI greps `apic_ok=true` and `[APIC] mode=true timer_hz=100`
  in both the i440fx boot log and the q35 hardware log.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`[APIC] mode=true timer_hz=100 ticks_per_ms=64889
  timer_vector=32 routed=0x1012 eoi=lapic`, `apic_ok=true`); q35 (3 drives) `test-boot` exits 33
  with `[APIC] mode=true`; CI grep simulation: 70/70 checks pass.
