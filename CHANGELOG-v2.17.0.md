# RustOS Secure Kernel v2.17.0

## Additions (ACPI power management + syscall ABI documentation)
- **FADT parsing** (`src/acpi.rs`): reads `PM1a_CNT_BLK` (offset 64), `PM1b_CNT_BLK` (68),
  the reset register GAS (116..128) and `RESET_VALUE` (128).
- **`src/power.rs`**: `shutdown()` writes `SLP_TYP=0 | SLP_EN` (0x2000) to `PM1a_CNT_BLK`
  (ACPI S5); `reboot()` uses the FADT reset register when present, otherwise the 8042 pulse.
- **Shell**: `power` (PM1a_CNT/PM1b/reset register info), `shutdown` (ACPI S5), and `reboot`
  now routed through `power::reboot`.
- **`power_ok`** added to `hardening_ok`, boot summary and CI: i440fx reports
  `[POWER] pm1a_cnt=0x604 reset_reg=false`; q35 reports `reset_reg=true addr=0xcf9 value=0x0f`.
- **`docs/SYSCALL-ABI.md`**: full documentation of the syscall ABI — calling conventions
  (`int 0x80`, `syscall/sysret`), error codes, capability bits, the 11-syscall table with
  argument/return semantics, pointer validation/SMAP, mmap/munmap rules, IPC ownership and
  lossless receive, PIE loading, and a Rust userland example.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true` incl. `POWER=true`).
- QEMU q35 (3 drives): `test-boot` exits 33 with `power_ok=true`, `ext2_ok=true`, `vfs_ok=true`,
  `fat_ok=true`, `ahci_ok=true`, `ecam=true`, `mcfg=true`.
