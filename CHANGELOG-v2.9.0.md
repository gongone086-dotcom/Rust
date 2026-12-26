# RustOS Secure Kernel v2.9.0

## Additions (first real storage driver: AHCI)
- **`src/ahci.rs`**: discovers the AHCI controller via PCI (`class 01:06`, `prog_if 01`),
  enables memory space + bus master, maps BAR5 (ABAR) as uncached MMIO.
- **DMA buffers** (`memory::alloc_dma_region`): two zeroed pages for the command list,
  received-FIS area, command table, and a 512-byte data buffer (physical addresses via
  `translate_addr`).
- **Port bring-up**: stops/starts the command engine (`ST`/`FRE`), programs `CLB`/`FB`,
  selects the first implemented port with an established link (`SSTS.DET=3`) and an
  ATA signature (`0x101`).
- **ATA commands**: `IDENTIFY DEVICE (0xEC)` (model, serial, LBA48 support, sector count)
  and `READ DMA EXT (0x25)` for 512-byte sector reads (`ahci::read_sector`).
- **Runtime validation**: scans the first 512 sectors for the `RustOS` marker (found at
  sector 105 on QEMU q35); `ahci::self_test` requires IDENTIFY + two identical non-trivial
  sector-0 reads + the marker. Platforms without AHCI (QEMU i440fx) skip cleanly.
- **Shell `ahci` command** and `test-boot` `[AHCI]` serial summary.
- **CI**: new q35 step verifying `ecam=true`, `mcfg=true`, `ahci_ok=true`,
  `model='QEMU HARDDISK'`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true`, `pci_ok=true`, `acpi_ok=true`,
  `ahci_ok=true` (absent), `PIE_OK`, `total_reaped=11`).
- QEMU q35: `test-boot` exits 33 with `ecam=true`, `mcfg=true`, `ahci_ok=true`,
  `[AHCI] port=0 sig=0x101 lba48=true sectors=2033 model='QEMU HARDDISK' marker_sector=Some(105)`.
