# RustOS Secure Kernel v2.7.0

## Additions (PCI foundation for drivers)
- **BAR decoding** (`pci::read_bar`, `pci::for_each_bar`): decodes I/O, 32-bit memory, and
  64-bit memory BARs (with prefetchable flag), skipping the upper half of 64-bit BARs.
- **Capabilities** (`pci::capabilities`, `pci::capability_name`): walks the capability linked
  list from config offset `0x34` with cycle protection; names for PM, MSI, MSI-X, PCIe, SATA,
  vendor-specific, etc.
- **Command/status access**: `command`, `status`, `set_command_bits`, `enable_memory_space`,
  `enable_io_space`, `enable_bus_master`, `write_config_u32` — prerequisites for future drivers.
- **Extended `lspci`**: prints BARs (`BAR0: mem32 0xfd000000`, `BAR4: io 0xc040`) and the
  capability list per device.
- **Runtime self-test**: `pci::self_test` now also verifies the QEMU VGA memory BAR and does a
  command-register round trip (set IO/mem/bus-master bits, read back, restore).
- **`test-boot` serial dump**: `[PCI]` lines list every device with BARs and capabilities.
  Verified on QEMU i440fx (VGA 1234:1111, e1000 8086:100e) and q35 (e1000 caps: PM MSI PCIe
  MSI-X; AHCI: MSI SATA; ACPI MCFG present).

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU: all 6 suites exit with code 33; `hardening_ok=true`, `pci_ok=true`, `acpi_ok=true`,
  `PIE_OK`, `total_reaped=11`. Also booted `-machine q35` test-boot successfully (exit 33).
