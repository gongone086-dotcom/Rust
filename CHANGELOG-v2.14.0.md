# RustOS Secure Kernel v2.14.0

## Additions (HPET clock + IOAPIC/LAPIC discovery)
- **`src/hpet.rs`**: maps the ACPI-reported HPET MMIO block as uncached MMIO, parses `GCAP_ID`
  (period in fs, timer count, 64-bit/legacy capability, vendor, revision), enables the main
  counter and exposes `counter()`, `frequency_hz()` and `uptime_ns()` (monotonic nanosecond
  clock).
- **`src/ioapic.rs`**: maps IOAPIC and Local APIC MMIO pages from ACPI MADT addresses and
  reads IOAPIC id/version/max-redirection, the masked state of all 24 redirection entries,
  and LAPIC id/version/max LVT (interrupt routing remains on the legacy PIC/PIT for now).
- **Shell**: `hpet` (period, MHz, counter, uptime ns/ms) and `ioapic` (IOAPIC + LAPIC info).
- **Self-tests `hpet_ok` / `ioapic_ok`** wired into `hardening_ok`, the boot summary and CI;
  `test-boot` prints `[HPET]` and `[IOAPIC]` serial lines.
- **Observed on QEMU**: `[HPET] period_fs=10000000 freq_hz=100000000 timers=3 capable_64=true`,
  `[IOAPIC] id=0 version=0x20 max_redir=0x17 redir=24 masked=24 lapic_id=0 lapic_version=0x14`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true` incl. `HPET=true IOAPIC=true`).
- QEMU q35 with FAT drive: `test-boot` exits 33 with `hpet_ok=true`, `ioapic_ok=true`,
  `vfs_ok=true`, `fat_ok=true`, `ecam=true`, `mcfg=true`.
