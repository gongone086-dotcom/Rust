# RustOS Secure Kernel v2.28.0

## Additions (networking: e1000 + ARP + IPv4/ICMP echo)
- **`src/e1000.rs`**: Intel 8254x (e1000) NIC driver in polling mode. Finds the device on
  the PCI bus (`0x8086:0x100E/0x100F/0x1010/0x1012`), enables memory space + bus mastering,
  maps BAR0 (128 KiB MMIO), resets the controller, reads the MAC from RAL/RAH (EEPROM
  fallback), allocates DMA-coherent RX/TX rings (8 × 16-byte legacy descriptors each, 2048-
  byte buffers), programs RCTL/TCTL/TIPG, and provides `send_frame` / `poll_frame` with
  HPET-bounded completion polling. Exposes `mac()`, `link_up()`, `stats()`.
- **`src/net.rs`**: Ethernet II framing, ARP request/reply with an 8-entry cache (answers ARP
  requests for our IP too), IPv4 header construction with Internet checksum, ICMP echo
  request/reply (`ping`). Configured for QEMU user-mode networking: guest `10.0.2.15/24`,
  gateway `10.0.2.2`. `net::init()` probes the NIC; `net::self_test()` resolves the gateway
  via ARP and pings it; `net::status()` returns a diagnostic snapshot.
- **Boot integration**: `net_ok` is part of `hardening_ok` and the boot line; `test-boot`
  emits `[NET] present=true mac=52:54:00:12:34:56 link_up=true ip=10.0.2.15 gw=10.0.2.2
  arp_ok=true icmp_ok=true ...` and `[NET] self-test arp_ok=true icmp_ok=true`.
- **Shell**: new `net` command prints MAC/link/IP/gateway, ARP/ICMP counters and e1000 stats.
- **CI**: boot and q35 steps attach `-netdev user,id=n0 -device e1000,netdev=n0` and grep
  `net_ok=true`, `[NET] present=true`, `arp_ok=true icmp_ok=true`.

## Notes
- QEMU's e1000 model holds incoming packets until 1 s after the last `RCTL` write
  (`flush_queue_timer`), so the boot self-test allows up to 1.5 s for the first ARP exchange;
  subsequent replies (ICMP echo) are immediate.
- IPv4/TCP/UDP sockets, DHCP/DNS, MSI/MSI-X and virtio-net are follow-up work.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (`arp_ok=true icmp_ok=true`, `net_ok=true`); q35 (e1000 +
  3 drives) `test-boot` exits 33; CI grep simulation: 80/80 checks pass.
