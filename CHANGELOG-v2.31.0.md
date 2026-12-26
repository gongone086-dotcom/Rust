# RustOS Secure Kernel v2.31.0

## Additions (NVMe driver)
- **`src/nvme.rs`**: PCI discovery of the NVMe controller (class `01:08:02`), BAR0 (16 KiB
  MMIO) mapping, controller disable/reset, admin queue setup (`AQA`/`ASQ`/`ACQ`), controller
  enable (`CC`: EN, NVM command set, 4 KiB pages, IOSQES=6, IOCQES=4) with `CSTS.RDY`
  polling, and HPET-bounded completion polling with CQ phase-bit handling.
- **Admin commands**: IDENTIFY Controller (serial + model strings, trimmed), IDENTIFY
  Namespace 1 (`NSZE`, `LBADS` → LBA size 512/4096), Create I/O CQ (QID 1) and Create I/O SQ
  (QID 1, CQID 1).
- **I/O**: 8-entry SQ/CQ pair, single-block READ (opcode 0x02) and WRITE (opcode 0x01) via
  PRP1 DMA buffer; `read_block(lba, buf)` / `write_block(lba, data)` with bounds checks
  against `NSZE`.
- **Self-test**: reads the `RUSTOS_NVME` marker at LBA 16 and verifies a write/read-back
  pattern at LBA 32 (`marker_ok=true write_ok=true`). Skipped (reported ok) when no NVMe
  controller is present, so i440fx runs are unaffected; `nvme_ok` is part of `hardening_ok`
  and the boot line.
- **Shell**: new `nvme` command (model/serial/nsze/lba_size/IO counters + LBA 16 marker check).
- **Boot output**: `[NVME] model='QEMU NVMe Ctrl' serial='rustos' nsze=4096 lba_size=512
  reads=2 writes=1 errors=0 marker_ok=true write_ok=true` on q35.
- **CI**: `scripts/make_nvme_image.py` generates a 2 MiB image with the marker; the q35 step
  attaches `-drive ...,if=none,id=nvme0 -device nvme,serial=rustos,drive=nvme0` and greps
  `nvme_ok=true`, `[NVME] model='QEMU NVMe Ctrl'`, `marker_ok=true write_ok=true`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (no NVMe controller → `[NVME] present=false`); q35
  (e1000 + FAT32 + ext2 + NVMe) `test-boot` exits 33 with NVMe marker + write/read-back
  verified; CI grep simulation: 91/91 checks pass.
