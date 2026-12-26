# RustOS Secure Kernel v2.41.0

## Additions (reliable TCP: retransmission timer, fast retransmit, window, NIC RX)
- **RTO retransmission** (`src/tcp.rs`): every unacknowledged data segment is kept in the
  connection (`snd_seq`/`snd_flags`/`snd_data`/`snd_len`) and retransmitted by
  `service_timers()` once its HPET deadline expires. The timeout starts at 120 ms and backs
  off exponentially up to 2 s; an ACK covering `snd_nxt` clears the outstanding segment and
  resets the RTO.
- **Fast retransmit**: three duplicate ACKs for the outstanding segment arm an immediate
  retransmission; `snd_wnd` records the peer's advertised window and `send()` rejects
  payloads larger than the window or a second segment while one is still in flight.
- **NIC TCP receive** (`src/net.rs`): `poll_tcp_rx()` drains the e1000 RX ring and forwards
  IPv4/TCP segments (`proto 6`, non-fragmented, bounds-checked) to `tcp::input_segment`;
  `connect()` and `recv()` call it on every poll iteration, so segments from the network
  reach the TCP state machine.
- **Lossy loopback service**: the in-kernel loopback now hosts two servers (per-port state):
  `127.0.0.1:8080` (echo) and `127.0.0.1:8081` (lossy echo that silently drops the first
  in-order data segment once per connection). The drop is counted in `errors`.
- **Self-test**: `tcp::self_test()` now runs a lossless echo exchange followed by a lossy
  exchange that must recover the dropped segment via retransmission (`retransmits` increments);
  `tcp_ok=true` covers both. Boot output adds
  `[TCP] segments_tx=19 segments_rx=19 errors=1 active_conns=0 retransmits=1`.
- **Shell**: `net` prints `retransmits` alongside the TCP counters.
- **Syscall poll window**: `SYS_TCP_RECV` now polls for ~500 ms (was 100 ms) so a Ring 3
  receiver waits long enough for at least one RTO retransmission (120 ms) plus the reply.
- **SDK + new Ring 3 program `tcpretrans_app.elf`** (`userland/tcpretrans_app`): connects to
  `127.0.0.1:8081`, sends `TCP_RETRANS_PAYLOAD` (first copy dropped), receives the echo of the
  retransmitted copy (`TCP_RETRANS_OK`) and closes (`TCP_RETRANS_CLOSE_OK`).
- **Observed in `test-ring3`**: `spawned=23 reaped_now=30 total_reaped=32` with
  `TCPRETRANS_START`, `TCP_RETRANS_OK`, `TCP_RETRANS_CLOSE_OK`; CI greps the markers,
  `[TCP] segments_tx=`, `retransmits=1` and `total_reaped=32`.

## Notes
- The TCP send path is still stop-and-wait (one outstanding segment per connection); SACK,
  window scaling, TCP options and `bind`/`listen`/`accept` remain future work.
- `TCP_RETRANS_OK` requires the 500 ms receive poll window because the first data segment is
  intentionally dropped and the retransmission fires at the 120 ms RTO.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (Ring 3 suite also passes with `-smp 2`); `-smp 2`
  test-boot exits 33 with `[TCP] ... retransmits=1`; q35 (e1000 + FAT32 + ext2 + NVMe)
  exits 33; CI grep simulation: 132/132 pass.
