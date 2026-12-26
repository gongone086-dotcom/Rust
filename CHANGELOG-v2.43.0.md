# RustOS Secure Kernel v2.43.0

## Additions (PCI MSI — Message Signaled Interrupts + real delivery test)
- **`src/pci.rs`**: `find_capability()` walks the capability list for a given ID;
  `msi_info()` reports `(has_msi, has_msix, msi_addr64)`; `enable_msi(bus, dev, func,
  vector, lapic_id)` programs the MSI capability (message address `0xFEE0_0000 |
  (lapic_id << 12)`, 64-bit address support, 1 vector, enable bit); `disable_msi()` clears
  the enable bit. 16-bit config helpers handle the message-control/data fields.
- **`src/msi.rs`**: MSI self-test on the QEMU e1000e NIC (`8086:10D3`, which exposes both
  MSI and MSI-X): maps BAR0, enables MSI with `MSI_TEST_VECTOR = 0x50`, unmasks causes
  (`IMS`), raises a link-status interrupt through `ICS` (`1 << 2`), and verifies delivery.
  Because early boot self-tests run with interrupts disabled, delivery is accepted either
  by the IDT handler (`[MSI]` counter) or by the LAPIC IRR bit
  (`ioapic::lapic_irr_pending(0x50)`). Afterwards the device is masked (`IMC`) and MSI is
  disabled again.
- **`src/ioapic.rs`**: `lapic_irr_pending(vector)` reads the Local APIC IRR register
  (`0x200 + (vector / 32) * 0x10`).
- **`src/interrupts.rs`**: IDT vector `0x50` handler `msi_interrupt_handler` →
  `msi::on_interrupt()` (counts and sends LAPIC EOI).
- **Boot output**: `[MSI] present=true msi=true msix=true addr64=true vector=0x50
  delivered=1 ok=true` with `msi_ok=true` in `hardening_ok` and the boot line.
- **Shell**: new `msi` command shows the report and total MSI interrupts received.
- **CI**: boot and q35 steps now also attach `-netdev user,id=n1 -device e1000e,netdev=n1`
  and grep `msi_ok=true`, `[MSI] present=true msi=true` and
  `vector=0x50 delivered=1 ok=true`.

## Notes
- QEMU's `e1000` (82540EM) has no MSI capability; the test uses the `e1000e` (82574L)
  device, which exposes MSI + MSI-X. MSI-X table programming and per-device MSI interrupt
  handlers in drivers (e.g. e1000e RX, AHCI, NVMe) remain future work.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (Ring 3 suite also passes with `-smp 2`); `-smp 2`
  test-boot exits 33 with `[MSI] ... delivered=1 ok=true`; q35 (e1000 + e1000e + FAT32 +
  ext2 + NVMe) exits 33; CI grep simulation: 137/137 pass.
