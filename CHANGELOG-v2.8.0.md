# RustOS Secure Kernel v2.8.0

## Additions (PCIe ECAM)
- **`memory::map_mmio_region`**: maps 4 KiB MMIO physical pages into a fixed kernel virtual
  range with uncached flags (`NO_CACHE | WRITE_THROUGH | NO_EXECUTE`), allocating intermediate
  page tables from the frame allocator.
- **PCIe ECAM support** (`pci::configure_ecam`): when ACPI MCFG is present, the first
  `ECAM_MAX_BUSES` (4) buses of the ECAM region are mapped at `ECAM_VA_BASE` and
  `read_config_u32` / `write_config_u32` switch to MMIO config-space access for those buses.
  Buses outside the mapped ECAM range (or platforms without MCFG, e.g. QEMU i440fx) keep using
  legacy mechanism #1 (`0xCF8/0xCFC`).
- **Consistency self-test**: with ECAM active, `pci::self_test` compares ECAM vs legacy reads
  for all 256 bus-0 functions and performs the command-register round trip through ECAM.
- `lspci` and the `test-boot` `[PCI]` summary now report `ecam=true/false`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`ecam=false`, `hardening_ok=true`, `pci_ok=true`,
  `acpi_ok=true`, `PIE_OK`, `total_reaped=11`).
- QEMU q35: `test-boot` exits 33 with `ecam=true`, `mcfg=true`, `pci_ok=true`.
