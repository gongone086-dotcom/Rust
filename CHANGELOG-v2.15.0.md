# RustOS Secure Kernel v2.15.0

## Additions (Partition Manager + read-only ext2)
- **`src/partition.rs`**: parses MBR primary partitions (type, start LBA, sector count) and
  GPT (protective MBR `0xEE` -> `EFI PART` header -> 128-byte entries with first/last LBA and
  UTF-16 name) for any AHCI drive.
- **`src/ext2.rs`**: read-only ext2 driver on MBR/GPT partitions: superblock validation
  (`0xEF53`), 1/2/4 KiB blocks, group descriptor table, inode reads, direct + single/double
  indirect block maps, directory iteration and nested file reads.
- **Auto-mount + VFS**: `ext2::init()` probes every partition of every AHCI drive and mounts
  the first valid ext2 volume at `/ext2` (read-only; writes/removals return `ReadOnly`).
  VFS paths like `ls /ext2`, `cat /ext2/HELLO.TXT`, `cat /ext2/SUB/NOTE.TXT` work.
- **Shell**: `parts`, `ext2ls [path]`, `ext2cat <path>`, updated `mounts`.
- **`scripts/make_ext2_image.py`**: builds a 2 MiB disk with an MBR Linux partition (`0x83`)
  at LBA 2048 containing a 1 KiB-block ext2 filesystem with `HELLO.TXT` and `SUB/NOTE.TXT`.
- **QEMU q35 with three drives**: `[PART] drive=2 idx=0 scheme=mbr start_lba=2048
  sectors=2048 type=0x83`, `[EXT2] mounted=true drive=2 part_lba=2048 block_size=1024
  blocks=1024 inodes=32 root_entries=2 hello_ok=true nested_ok=true`, `ext2_ok=true`.
- CI q35 step generates/attaches the ext2 image and greps partition/ext2 markers.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`hardening_ok=true` incl. `EXT2=true`).
- QEMU q35 (3 drives): `test-boot` exits 33 with `ext2_ok=true`, `vfs_ok=true`,
  `fat_ok=true`, `ahci_ok=true`, `ecam=true`, `mcfg=true`, `hpet_ok=true`, `ioapic_ok=true`.
