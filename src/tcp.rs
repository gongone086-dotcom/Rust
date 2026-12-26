//! Minimal TCP implementation (v2.41.0): segment framing with pseudo-header checksum, a
//! small connection table, active open (SYN → SYN-ACK → ACK), data transfer with ACK and
//! FIN close. Reliability: a retransmission timer (RTO with exponential backoff) resends
//! unacknowledged data, three duplicate ACKs trigger a fast retransmit, and the peer's
//! advertised window bounds `send()`.
//!
//! Transport: the in-kernel loopback (`127.0.0.1`) hosts two services —
//! `8080` = TCP echo, `8081` = lossy echo that drops the first data segment once per
//! connection (used to exercise retransmission). Non-loopback destinations use the IPv4
//! transmit path and received TCP segments from the NIC are demultiplexed by
//! `net::poll_tcp_rx` into [`input_segment`].

use crate::{hpet, net};
use spin::Mutex;

/// Loopback TCP echo service port.
pub const LOOPBACK_TCP_PORT: u16 = 8080;
/// Loopback TCP echo service that drops the first data segment once (lossy link test).
pub const LOOPBACK_TCP_LOSSY_PORT: u16 = 8081;
const IP_PROTO_TCP: u8 = 6;
const RX_BUF: usize = 1024;
const MAX_CONNS: usize = 4;
const MAX_PAYLOAD: usize = 1400;
/// Initial retransmission timeout and its exponential backoff cap.
const RTO_BASE_MS: u64 = 120;
const RTO_MAX_MS: u64 = 2000;

const FLAG_FIN: u8 = 0x01;
const FLAG_SYN: u8 = 0x02;
const FLAG_PSH: u8 = 0x08;
const FLAG_ACK: u8 = 0x10;

const STATE_SYN_SENT: u8 = 1;
const STATE_ESTABLISHED: u8 = 2;
const STATE_FIN_WAIT: u8 = 3;

#[derive(Clone, Copy)]
struct TcpConn {
    pid: u32,
    state: u8,
    local_port: u16,
    remote_ip: u32,
    remote_port: u16,
    snd_nxt: u32,
    snd_una: u32,
    rcv_nxt: u32,
    /// Peer advertised receive window.
    snd_wnd: u16,
    rx: [u8; RX_BUF],
    rx_len: usize,
    peer_closed: bool,
    /// Outstanding (unacknowledged) data segment kept for retransmission.
    snd_seq: u32,
    snd_flags: u8,
    snd_len: usize,
    snd_data: [u8; MAX_PAYLOAD],
    rto_ms: u64,
    /// HPET deadline for the next retransmission (0 = no outstanding data).
    deadline_ns: u64,
    dup_acks: u32,
    retransmits: u64,
}

#[derive(Clone, Copy)]
struct TcpServer {
    established: bool,
    snd_nxt: u32,
    rcv_nxt: u32,
    /// Drop the next in-order data segment once (lossy echo service).
    drop_next_data: bool,
}

#[derive(Clone, Copy)]
struct TcpStack {
    conns: [Option<TcpConn>; MAX_CONNS],
    /// Server states: index 0 = echo (8080), index 1 = lossy echo (8081).
    servers: [TcpServer; 2],
    next_isn: u32,
    segments_tx: u64,
    segments_rx: u64,
    errors: u64,
    retransmits: u64,
}

static STACK: Mutex<TcpStack> = Mutex::new(TcpStack {
    conns: [None; MAX_CONNS],
    servers: [
        TcpServer { established: false, snd_nxt: 0, rcv_nxt: 0, drop_next_data: false },
        TcpServer { established: false, snd_nxt: 0, rcv_nxt: 0, drop_next_data: false },
    ],
    next_isn: 0x1000_0000,
    segments_tx: 0,
    segments_rx: 0,
    errors: 0,
    retransmits: 0,
});

fn tcp_checksum(src_ip: u32, dst_ip: u32, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += (src_ip >> 16) & 0xFFFF;
    sum += src_ip & 0xFFFF;
    sum += (dst_ip >> 16) & 0xFFFF;
    sum += dst_ip & 0xFFFF;
    sum += IP_PROTO_TCP as u32;
    sum += segment.len() as u32;
    let mut i = 0usize;
    while i + 1 < segment.len() {
        sum += u16::from_be_bytes([segment[i], segment[i + 1]]) as u32;
        i += 2;
    }
    if i < segment.len() {
        sum += (segment[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a TCP segment and sends it through the loopback (or IPv4) path.
fn transmit(
    src_port: u16,
    dst_ip: u32,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> bool {
    if payload.len() > MAX_PAYLOAD {
        return false;
    }
    let len = 20 + payload.len();
    let mut seg = [0u8; 20 + MAX_PAYLOAD];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = 5 << 4; // data offset = 20 bytes
    seg[13] = flags;
    seg[14..16].copy_from_slice(&64240u16.to_be_bytes()); // window
    seg[20..len].copy_from_slice(payload);
    let ck = tcp_checksum(net::OUR_IP, dst_ip, &seg[..len]);
    seg[16..18].copy_from_slice(&ck.to_be_bytes());
    let ok = if dst_ip == net::LOOPBACK_IP {
        loopback_tcp(net::OUR_IP, dst_ip, &seg[..len]);
        true
    } else {
        net::ipv4_send(dst_ip, IP_PROTO_TCP, &seg[..len])
    };
    let mut st = STACK.lock();
    if ok {
        st.segments_tx += 1;
    } else {
        st.errors += 1;
    }
    ok
}

/// Public entry point for TCP segments received from the network stack (`net::poll_tcp_rx`).
pub fn input_segment(src_ip: u32, dst_ip: u32, seg: &[u8]) {
    let _ = dst_ip;
    loopback_tcp(src_ip, dst_ip, seg);
}

/// Delivers a TCP segment arriving on the loopback address.
fn loopback_tcp(_src_ip: u32, _dst_ip: u32, seg: &[u8]) {
    if seg.len() < 20 {
        return;
    }
    let sport = u16::from_be_bytes([seg[0], seg[1]]);
    let dport = u16::from_be_bytes([seg[2], seg[3]]);
    let seq = u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]);
    let ack = u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]);
    let doff = ((seg[12] >> 4) as usize) * 4;
    if doff < 20 || doff > seg.len() {
        return;
    }
    let flags = seg[13];
    let window = u16::from_be_bytes([seg[14], seg[15]]);
    let payload = &seg[doff..];
    {
        let mut st = STACK.lock();
        st.segments_rx += 1;
    }
    if let Some(idx) = server_index(dport) {
        handle_server_segment(idx, sport, seq, ack, flags, payload);
    } else {
        let idx = {
            let st = STACK.lock();
            st.conns.iter().position(|c| {
                matches!(c, Some(conn) if conn.local_port == dport && conn.remote_port == sport)
            })
        };
        if let Some(idx) = idx {
            handle_client_segment(idx, seq, ack, window, flags, payload);
        }
    }
}

fn server_index(dport: u16) -> Option<usize> {
    if dport == LOOPBACK_TCP_PORT {
        Some(0)
    } else if dport == LOOPBACK_TCP_LOSSY_PORT {
        Some(1)
    } else {
        None
    }
}

/// Loopback echo servers: SYN → SYN-ACK, data → echoed data (PSH|ACK), FIN → FIN|ACK.
/// Server 1 (lossy) silently drops the first in-order data segment once per connection so
/// the client's retransmission timer has to recover it.
fn handle_server_segment(
    idx: usize,
    sport: u16,
    seq: u32,
    _ack: u32,
    flags: u8,
    payload: &[u8],
) {
    let dport = if idx == 0 {
        LOOPBACK_TCP_PORT
    } else {
        LOOPBACK_TCP_LOSSY_PORT
    };
    let reply = {
        let mut st = STACK.lock();
        let mut reply: Option<(u32, u32, u8, usize)> = None;
        let mut dropped = false;
        let server = &mut st.servers[idx];
        if (flags & FLAG_SYN) != 0 && (flags & FLAG_ACK) == 0 {
            server.established = true;
            server.rcv_nxt = seq.wrapping_add(1);
            let isn = 0x5253_0001u32.wrapping_add((idx as u32) << 12);
            server.snd_nxt = isn.wrapping_add(1);
            server.drop_next_data = idx == 1;
            reply = Some((isn, server.rcv_nxt, FLAG_SYN | FLAG_ACK, 0));
        } else if server.established {
            if (flags & FLAG_FIN) != 0 {
                let a = seq.wrapping_add(payload.len() as u32).wrapping_add(1);
                server.rcv_nxt = a;
                let s = server.snd_nxt;
                server.snd_nxt = s.wrapping_add(1);
                server.established = false;
                reply = Some((s, a, FLAG_FIN | FLAG_ACK, 0));
            } else if !payload.is_empty() && seq == server.rcv_nxt {
                if server.drop_next_data {
                    // Simulated packet loss: drop this segment without ACKing it.
                    server.drop_next_data = false;
                    dropped = true;
                } else {
                    let a = seq.wrapping_add(payload.len() as u32);
                    server.rcv_nxt = a;
                    let s = server.snd_nxt;
                    server.snd_nxt = s.wrapping_add(payload.len() as u32);
                    reply = Some((s, a, FLAG_PSH | FLAG_ACK, payload.len()));
                }
            }
        }
        if dropped {
            st.errors += 1;
        }
        reply
    };
    if let Some((rseq, rack, rflags, plen)) = reply {
        if plen > 0 {
            transmit(
                dport,
                net::LOOPBACK_IP,
                sport,
                rseq,
                rack,
                rflags,
                payload,
            );
        } else {
            transmit(
                dport,
                net::LOOPBACK_IP,
                sport,
                rseq,
                rack,
                rflags,
                &[],
            );
        }
    }
}

/// Client-side segment processing for connection slot `idx`.
fn handle_client_segment(
    idx: usize,
    seq: u32,
    ack: u32,
    window: u16,
    flags: u8,
    payload: &[u8],
) {
    let ack_reply = {
        let mut st = STACK.lock();
        let mut reply: Option<(u16, u16, u32, u32, u8)> = None;
        if let Some(Some(conn)) = st.conns.get_mut(idx) {
            if conn.state == STATE_SYN_SENT && (flags & FLAG_SYN) != 0 && (flags & FLAG_ACK) != 0 {
                if ack == conn.snd_nxt {
                    conn.rcv_nxt = seq.wrapping_add(1);
                    conn.snd_una = ack;
                    conn.snd_wnd = window;
                    conn.state = STATE_ESTABLISHED;
                    conn.snd_len = 0;
                    conn.deadline_ns = 0;
                    conn.rto_ms = RTO_BASE_MS;
                    reply = Some((
                        conn.local_port,
                        conn.remote_port,
                        conn.snd_nxt,
                        conn.rcv_nxt,
                        FLAG_ACK,
                    ));
                }
            } else if conn.state == STATE_ESTABLISHED || conn.state == STATE_FIN_WAIT {
                if (flags & FLAG_ACK) != 0 {
                    conn.snd_wnd = window;
                    let advanced = (ack.wrapping_sub(conn.snd_una) as i32) > 0;
                    if advanced {
                        conn.snd_una = ack;
                        if conn.snd_len > 0 && ack == conn.snd_nxt {
                            // Outstanding segment fully acknowledged.
                            conn.snd_len = 0;
                            conn.deadline_ns = 0;
                            conn.rto_ms = RTO_BASE_MS;
                            conn.dup_acks = 0;
                        }
                    } else if conn.snd_len > 0 && ack == conn.snd_una {
                        // Duplicate ACK: three of them trigger a fast retransmit.
                        conn.dup_acks += 1;
                        if conn.dup_acks >= 3 {
                            conn.deadline_ns = hpet::uptime_ns();
                            conn.dup_acks = 0;
                        }
                    }
                }
                if (flags & FLAG_FIN) != 0 {
                    if seq == conn.rcv_nxt || seq.wrapping_add(payload.len() as u32) == conn.rcv_nxt
                    {
                        conn.rcv_nxt = seq
                            .wrapping_add(payload.len() as u32)
                            .wrapping_add(1);
                        conn.peer_closed = true;
                        reply = Some((
                            conn.local_port,
                            conn.remote_port,
                            conn.snd_nxt,
                            conn.rcv_nxt,
                            FLAG_ACK,
                        ));
                    }
                } else if !payload.is_empty() && seq == conn.rcv_nxt {
                    let space = conn.rx.len() - conn.rx_len;
                    let n = payload.len().min(space);
                    if n > 0 {
                        conn.rx[conn.rx_len..conn.rx_len + n].copy_from_slice(&payload[..n]);
                        conn.rx_len += n;
                    }
                    conn.rcv_nxt = seq.wrapping_add(n as u32);
                    reply = Some((
                        conn.local_port,
                        conn.remote_port,
                        conn.snd_nxt,
                        conn.rcv_nxt,
                        FLAG_ACK,
                    ));
                }
            }
        }
        reply
    };
    if let Some((lport, rport, s, a, fl)) = ack_reply {
        transmit(lport, net::LOOPBACK_IP, rport, s, a, fl, &[]);
    }
}

/// Retransmits any unacknowledged data segment whose RTO expired (exponential backoff,
/// capped at `RTO_MAX_MS`). Returns true when a segment was resent.
fn service_timers() -> bool {
    let now = hpet::uptime_ns();
    let mut resend: Option<(u16, u32, u16, u32, u32, u8, usize, [u8; MAX_PAYLOAD])> = None;
    let mut retransmitted = 0u64;
    {
        let mut st = STACK.lock();
        for i in 0..MAX_CONNS {
            let Some(conn) = st.conns[i].as_mut() else {
                continue;
            };
            if conn.snd_len > 0 && conn.deadline_ns != 0 && now >= conn.deadline_ns {
                conn.retransmits += 1;
                retransmitted += 1;
                conn.rto_ms = (conn.rto_ms.saturating_mul(2)).min(RTO_MAX_MS);
                conn.deadline_ns = now.saturating_add(conn.rto_ms * 1_000_000);
                resend = Some((
                    conn.local_port,
                    conn.remote_ip,
                    conn.remote_port,
                    conn.snd_seq,
                    conn.rcv_nxt,
                    conn.snd_flags,
                    conn.snd_len,
                    conn.snd_data,
                ));
                break;
            }
        }
        st.retransmits += retransmitted;
    }
    if let Some((lport, rip, rport, seq, ack, flags, len, data)) = resend {
        transmit(lport, rip, rport, seq, ack, flags, &data[..len]);
        return true;
    }
    false
}

/// Active open to `dst_ip:dst_port`. Returns the connection handle on success.
pub fn connect(pid: u32, dst_ip: u32, dst_port: u16, timeout_ms: u64) -> Option<usize> {
    if dst_ip != net::LOOPBACK_IP || dst_port == 0 {
        return None;
    }
    let (slot, isn, lport) = {
        let mut st = STACK.lock();
        let slot = st.conns.iter().position(|c| c.is_none())?;
        let isn = st.next_isn;
        st.next_isn = st.next_isn.wrapping_add(0x0101_0001);
        let lport = 42000u16 + ((pid as u16 & 0x3F) << 2) + slot as u16;
        st.conns[slot] = Some(TcpConn {
            pid,
            state: STATE_SYN_SENT,
            local_port: lport,
            remote_ip: dst_ip,
            remote_port: dst_port,
            snd_nxt: isn.wrapping_add(1),
            snd_una: isn,
            rcv_nxt: 0,
            snd_wnd: 64240,
            rx: [0u8; RX_BUF],
            rx_len: 0,
            peer_closed: false,
            snd_seq: 0,
            snd_flags: 0,
            snd_len: 0,
            snd_data: [0u8; MAX_PAYLOAD],
            rto_ms: RTO_BASE_MS,
            deadline_ns: 0,
            dup_acks: 0,
            retransmits: 0,
        });
        (slot, isn, lport)
    };
    // SYN consumes one sequence number; snd_nxt was already advanced past it.
    transmit(lport, dst_ip, dst_port, isn, 0, FLAG_SYN, &[]);
    let deadline = hpet::uptime_ns().saturating_add(timeout_ms * 1_000_000);
    loop {
        net::poll_tcp_rx();
        service_timers();
        let state = {
            let st = STACK.lock();
            st.conns[slot].as_ref().map(|c| c.state)
        };
        if state == Some(STATE_ESTABLISHED) {
            return Some(slot);
        }
        if hpet::uptime_ns() >= deadline {
            break;
        }
        core::hint::spin_loop();
    }
    let mut st = STACK.lock();
    st.conns[slot] = None;
    st.errors += 1;
    None
}

/// Sends `data` on an established connection (PSH|ACK), keeps a copy for retransmission and
/// arms the retransmission timer. The payload must fit the peer's advertised window.
pub fn send(pid: u32, handle: usize, data: &[u8]) -> Result<usize, &'static str> {
    if data.is_empty() || data.len() > MAX_PAYLOAD {
        return Err("invalid length");
    }
    let (lport, rip, rport, seq, ack, now) = {
        let mut st = STACK.lock();
        let Some(Some(conn)) = st.conns.get_mut(handle) else {
            return Err("bad conn");
        };
        if conn.pid != pid || conn.state != STATE_ESTABLISHED {
            return Err("not connected");
        }
        if conn.snd_len > 0 {
            return Err("send in flight");
        }
        if conn.snd_wnd != 0 && data.len() > conn.snd_wnd as usize {
            return Err("exceeds peer window");
        }
        let seq = conn.snd_nxt;
        conn.snd_nxt = conn.snd_nxt.wrapping_add(data.len() as u32);
        conn.snd_seq = seq;
        conn.snd_flags = FLAG_PSH | FLAG_ACK;
        conn.snd_len = data.len();
        conn.snd_data[..data.len()].copy_from_slice(data);
        conn.rto_ms = RTO_BASE_MS;
        let now = hpet::uptime_ns();
        conn.deadline_ns = now.saturating_add(conn.rto_ms * 1_000_000);
        conn.dup_acks = 0;
        (conn.local_port, conn.remote_ip, conn.remote_port, seq, conn.rcv_nxt, now)
    };
    let _ = now;
    if !transmit(lport, rip, rport, seq, ack, FLAG_PSH | FLAG_ACK, data) {
        return Err("tx failed");
    }
    Ok(data.len())
}

/// Receives up to `out.len()` bytes from the connection's receive buffer.
/// Returns 0 when the peer has closed and no data remains. While waiting it polls the NIC
/// for TCP segments and services the retransmission timer.
pub fn recv(
    pid: u32,
    handle: usize,
    out: &mut [u8],
    timeout_ms: u64,
) -> Result<usize, &'static str> {
    let deadline = hpet::uptime_ns().saturating_add(timeout_ms * 1_000_000);
    loop {
        net::poll_tcp_rx();
        service_timers();
        {
            let mut st = STACK.lock();
            let Some(Some(conn)) = st.conns.get_mut(handle) else {
                return Err("bad conn");
            };
            if conn.pid != pid {
                return Err("bad conn");
            }
            if conn.rx_len > 0 {
                let n = conn.rx_len.min(out.len());
                out[..n].copy_from_slice(&conn.rx[..n]);
                conn.rx.copy_within(n..conn.rx_len, 0);
                conn.rx_len -= n;
                return Ok(n);
            }
            if conn.peer_closed || conn.state == STATE_FIN_WAIT {
                return Ok(0);
            }
        }
        if hpet::uptime_ns() >= deadline {
            return Err("again");
        }
        core::hint::spin_loop();
    }
}

/// Sends FIN|ACK and releases the connection slot.
pub fn close(pid: u32, handle: usize) -> Result<(), &'static str> {
    let fin = {
        let mut st = STACK.lock();
        let Some(Some(conn)) = st.conns.get_mut(handle) else {
            return Err("bad conn");
        };
        if conn.pid != pid {
            return Err("bad conn");
        }
        if conn.state == STATE_ESTABLISHED {
            conn.state = STATE_FIN_WAIT;
            let seq = conn.snd_nxt;
            conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
            Some((conn.local_port, conn.remote_ip, conn.remote_port, seq, conn.rcv_nxt))
        } else {
            None
        }
    };
    if let Some((lport, rip, rport, seq, ack)) = fin {
        transmit(lport, rip, rport, seq, ack, FLAG_FIN | FLAG_ACK, &[]);
    }
    let mut st = STACK.lock();
    if let Some(slot) = st.conns.get_mut(handle) {
        *slot = None;
    }
    Ok(())
}

/// Releases every connection owned by `pid` (called when the process is reaped).
pub fn close_all(pid: u32) {
    let mut st = STACK.lock();
    for slot in st.conns.iter_mut() {
        if let Some(conn) = slot {
            if conn.pid == pid {
                *slot = None;
            }
        }
    }
}

/// Diagnostic snapshot: `(segments_tx, segments_rx, errors, active_conns, retransmits)`.
pub fn stats() -> (u64, u64, u64, usize, u64) {
    let st = STACK.lock();
    let active = st.conns.iter().filter(|c| c.is_some()).count();
    (
        st.segments_tx,
        st.segments_rx,
        st.errors,
        active,
        st.retransmits,
    )
}

/// Runs one echo exchange against the loopback service on `port`; returns whether the echo
/// matched, the close succeeded and (when `expect_retransmit`) at least one segment was
/// retransmitted during the exchange.
fn echo_exchange(port: u16, payload: &[u8], recv_timeout_ms: u64, expect_retransmit: bool) -> bool {
    let Ok(handle) = connect(0, net::LOOPBACK_IP, port, 100).ok_or(()) else {
        return false;
    };
    let before = STACK.lock().retransmits;
    if send(0, handle, payload) != Ok(payload.len()) {
        let _ = close(0, handle);
        return false;
    }
    let mut buf = [0u8; 64];
    let ok = match recv(0, handle, &mut buf, recv_timeout_ms) {
        Ok(n) => n == payload.len() && &buf[..n] == payload,
        Err(_) => false,
    };
    let after = STACK.lock().retransmits;
    let retrans_ok = if expect_retransmit {
        after > before
    } else {
        after == before
    };
    let closed = close(0, handle).is_ok();
    ok && retrans_ok && closed
}

/// Self-test: echo exchange on the lossless service, then a lossy exchange that must
/// recover the dropped segment via the retransmission timer.
pub fn self_test() -> bool {
    let normal = echo_exchange(LOOPBACK_TCP_PORT, b"tcp-selftest-payload", 200, false);
    let lossy = echo_exchange(LOOPBACK_TCP_LOSSY_PORT, b"retransmit-me", 1500, true);
    normal && lossy
}
