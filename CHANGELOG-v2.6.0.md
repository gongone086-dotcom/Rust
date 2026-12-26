# RustOS Secure Kernel v2.6.0

## Additions (Hardware Foundation: ACPI)
- **ACPI table discovery** (`src/acpi.rs`): scans EBDA (BDA `0x40E`) and the BIOS ROM area
  (`0xE0000..0x100000`) for the `RSD PTR ` signature with checksum validation, then walks
  `RSDT`/`XSDT` (32/64-bit entries) validating each table checksum.
- **Table parsing**: `FACP` presence, `APIC`/MADT (CPU LAPIC count, I/O APIC count/address,
  LAPIC address override), `HPET` (timer block base address), and `MCFG` (PCIe ECAM base and
  bus range when present).
- **Shell `acpi` command**: prints RSDP address/revision, table list (signature/address/length),
  and MADT/HPET/MCFG summary.
- **CI**: `acpi_ok=true` in the boot summary and `ACPI=true` in `hardening_ok`; `test-boot`
  prints an `[ACPI]` summary line to serial (QEMU i440fx: `cpus=1 ioapics=1 lapic=0xfee00000
  ioapic=0xfec00000`).

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU: all 6 suites exit with code 33; `hardening_ok=true`, `pci_ok=true`, `acpi_ok=true`,
  `PIE_OK`, `total_reaped=11`.
