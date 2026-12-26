# RustOS Secure Kernel v2.30.0

## Additions (Socket API syscalls + loopback + Rust Ring 3 network app)
- **Kernel loopback**: `net::udp_send` to `127.0.0.1` queues datagrams in an in-kernel
  4-slot loopback queue; port `7777` is a UDP echo service that returns the payload to the
  sender's port. `net::udp_recv` drains the loopback queue before polling the NIC.
- **New syscalls** (`src/syscall.rs`, `CAPS_STANDARD_USER`):
  - `SYS_UDP_SEND (20)`: `(dst_ip, dst_port, ptr, len)` — 4-argument syscall (arg4 in `r10`);
    sends from per-process port `50000 + (PID & 0x0FFF)`, returns bytes sent.
  - `SYS_UDP_RECV (21)`: `(port, ptr, max_len)` — receives one datagram (~100 ms poll,
    `-7 Again` when none), copies payload to user memory.
  - `SYS_DNS_RESOLVE (22)`: `(name_ptr, name_len, out_ip_ptr)` — resolves an A record and
    writes the 4-byte network-order IPv4 address.
  - `SYS_NET_INFO (23)`: `(out_ptr, out_len)` — 32-byte snapshot (ip/gateway/dns/mac/link/
    dhcp/arp/icmp/dns flags/lease/dns_ip).
- **Dispatcher**: `dispatch()` now takes `arg4`; the fast `SYSCALL/SYSRET` stub now saves and
  restores the **full** user register set (`rdi/rsi/rdx/r8/r9/r10` added), matching the ABI
  guarantee that only `rax` (and `rcx`/`r11`) changes across a syscall.
- **Process table**: `MAX_PROCESSES` raised 20 → 32 to fit the growing Ring 3 test suite.
- **SDK**: `syscall4`, `udp_send`, `udp_recv`, `dns_resolve`, `net_info`, `LOOPBACK_IP`,
  `LOOPBACK_ECHO_PORT`.
- **New Ring 3 program `net_app.elf`** (`userland/net_app`, built with `rustos-sdk` and embedded
  in `initrd.rs`): writes `NETAPP_START`, sends `NET_UDP_ECHO_TEST` to `127.0.0.1:7777`, receives
  the echo (`NET_UDP_OK`), validates `SYS_NET_INFO` (ip 10.0.2.15, present, DHCP up →
  `NET_INFO_OK`), and optionally resolves `example.com` (`NET_DNS_OK`/`NET_DNS_SKIP`).
- **Observed in `test-ring3`**: `spawned=17 reaped_now=20 total_reaped=21` with `NETAPP_START`,
  `NET_UDP_OK`, `NET_INFO_OK`, `NET_DNS_OK`; CI greps the three deterministic markers and
  `total_reaped=21`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (e1000 + 3 drives) `test-boot` exits 33; CI grep
  simulation: 88/88 checks pass.
