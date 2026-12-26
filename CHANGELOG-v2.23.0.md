# RustOS Secure Kernel v2.23.0

## Additions (PS/2 mouse driver)
- **`src/mouse.rs`**: initializes the i8042 auxiliary port (command `0xA8`), enables IRQ12 in
  the controller configuration byte (`0x20`/`0x60`, aux clock on), then sends
  `Set Defaults (0xF6)` and `Enable Data Reporting (0xF4)` waiting for ACK (`0xFA`).
- **IRQ12 packet decoding**: 3-byte PS/2 packets with first-byte sync check (bit 3), 9-bit
  signed X/Y deltas, button state, and `packets`/`resyncs` counters.
- **Interrupt wiring**: new `InterruptIndex::Mouse = PIC_2_OFFSET + 4` (vector 44) with
  `mouse_interrupt_handler`; master PIC unmasks IRQ2 (cascade) and slave PIC unmasks IRQ4.
- **Shell `mouse` command**, `test-boot` `[MOUSE]` serial line, and `mouse_ok` in
  `hardening_ok` / boot summary / CI.
- **Observed on QEMU**: `[MOUSE] enabled=true x=0 y=0 buttons=0x0 packets=0 resyncs=0`,
  `mouse_ok=true`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true` incl. `MOUSE=true`); q35 (3 drives)
  `test-boot` exits 33. CI grep simulation: 66/66 checks pass.
