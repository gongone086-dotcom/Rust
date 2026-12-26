# RustOS Secure Kernel v2.29.0

## Additions (UDP + DHCP client + DNS resolver)
- **UDP** (`src/net.rs`): `udp_send(dst_ip, src_port, dst_port, payload)` and
  `udp_recv(dst_port, buf, timeout_ms)` with checksum over the IPv4 pseudo-header
  (`0xFFFF` when the result is zero), explicit source-address support for DHCP
  (`0.0.0.0 → 255.255.255.255`), and ARP-cache-aware IPv4 transmit (`ipv4_send_raw`).
- **DHCP client**: `dhcp_acquire(timeout_ms)` runs DISCOVER → OFFER → REQUEST → ACK over
  UDP 68 → 67 (broadcast flag, client-id option 61, parameter request list 1/3/6, hostname
  `rustos`), parses yiaddr/mask/router/DNS/server-id/lease and applies the lease to the
  network state (`ip`, `netmask`, `gateway`, `dns`, `lease_secs`, `dhcp_ok`).
- **DNS resolver**: `dns_resolve(name, timeout_ms)` builds an A-record query (RD, QTYPE A,
  QCLASS IN), sends it via UDP to the configured DNS server, and parses the response
  (compression pointers, CNAME skipping, RCODE checks) returning the IPv4 address.
- **Boot self-test**: DHCP → ARP → ICMP echo → DNS lookup for `example.com`; logs
  `[NET] DHCP lease ip=10.0.2.15 mask=255.255.255.0 gw=10.0.2.2 dns=10.0.2.3 lease=86400s`
  and `[NET] self-test dhcp_ok=true arp_ok=true icmp_ok=true dns_ok=true`.
  The `[NET]` boot line now includes mask/lease/dhcp_ok/dns_ok/dns_ip/udp counters.
- **Shell**: `net` shows the DHCP lease, DNS server/resolved IP, and UDP counters.
- **CI**: boot/q35 steps grep `dhcp_ok=true`, `dns_ok=true`, and
  `[NET] DHCP lease ip=10.0.2.15`; QEMU timeouts raised (25 s / 30 s).

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (DHCP lease + DNS `example.com` resolved);
  q35 (e1000 + 3 drives) `test-boot` exits 33; CI grep simulation: 85/85 checks pass.
