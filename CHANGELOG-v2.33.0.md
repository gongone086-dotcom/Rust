# RustOS Secure Kernel v2.33.0

## Additions (minimal TCP + Ring 3 TCP echo app)
- **`src/tcp.rs`**: TCP segment framing with IPv4 pseudo-header checksum, 4-slot connection
  table owned by PID, and a loopback echo service on `127.0.0.1:8080`.
  - Active open: SYN → SYN-ACK → ACK (`connect`), ISN from a per-stack counter.
  - Data: `send` transmits PSH|ACK segments (≤ 1400 bytes) and advances `snd_nxt`;
    received in-order data is ACKed and buffered (1 KiB RX ring); duplicate/out-of-order
    segments are re-ACKed without duplicating data.
  - Close: FIN|ACK exchange with the echo server; `close_all(pid)` cleans up on process reap.
  - Kernel self-test `tcp::self_test()` (connect → send → echo → close) → `tcp_ok=true` in
    `hardening_ok` and the boot line; shell `net` also prints TCP segment/connection counters.
- **New syscalls** (`CAPS_STANDARD_USER` bits 29..32):
  - `SYS_TCP_CONNECT (29)`: `(dst_ip, dst_port)` → connection handle.
  - `SYS_TCP_SEND (30)`: `(handle, ptr, len)` → bytes sent.
  - `SYS_TCP_RECV (31)`: `(handle, ptr, max_len)` → bytes received (0 = peer closed,
    `-7 Again` on timeout).
  - `SYS_TCP_CLOSE (32)`: `(handle)` → 0.
- **`net::ipv4_send(dst_ip, proto, payload)`**: public IPv4 transmit path used by TCP for
  non-loopback destinations (ARP-resolved next hop).
- **SDK**: `tcp_connect`, `tcp_send`, `tcp_recv`, `tcp_close`, `LOOPBACK_TCP_PORT`.
- **New Ring 3 program `tcp_app.elf`** (`userland/tcp_app`): connects to `127.0.0.1:8080`,
  sends `HELLO_TCP_RING3`, verifies the echoed stream (`TCP_ECHO_OK`), closes gracefully
  (`TCP_CLOSE_OK`).
- **Observed in `test-ring3`**: `spawned=19 reaped_now=22 total_reaped=23` with `TCPAPP_START`,
  `TCP_ECHO_OK`, `TCP_CLOSE_OK`; CI greps the markers and `total_reaped=23`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (e1000 + FAT32 + ext2 + NVMe) `test-boot` exits 33;
  CI grep simulation: 100/100 checks pass.
