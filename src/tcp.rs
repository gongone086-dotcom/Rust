//! Minimal TCP implementation (v2.33.0): segment framing with pseudo-header checksum, a
//! small connection table, active open (SYN → SYN-ACK → ACK), data transfer with ACK, and
//! FIN close. The current transport is the in-kernel loopback: `127.0.0.1:8080` runs a TCP
//! echo service (SYN-ACK, echo every data segment, FIN-ACK), and connections to other
//! addresses use the IPv4 transmit path (no RX demux from the NIC yet).

use crate::{hpet, net};
use spin::Mutex;

/// Loopback TCP echo service port.
pub const LOOPBACK_TCP_PORT: u16 = 8080;
const IP_PROTO_TCP: u8 = 6;
const RX_BUF: usize = 1024;
const MAX_CONNS: usize = 4;
const MAX_PAYLOAD: usize = 1400;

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
    rx: [u8; RX_BUF],
    rx_len: usize,
    peer_closed: bool,
}

#[derive(Clone, Copy)]
struct TcpServer {
    established: bool,
    snd_nxt: u32,
    rcv_nxt: u32,
}

#[derive(Clone, Copy)]
struct TcpStack {
    conns: [Option<TcpConn>; MAX_CONNS],
    server: TcpServer,
    next_isn: u32,
    segments_tx: u64,
    segments_rx: u64,
    errors: u64,
}

static STACK: Mutex<TcpStack> = Mutex::new(TcpStack {
    conns: [None; MAX_CONNS],
    server: TcpServer {
        established: false,
        snd_nxt: 0,
        rcv_nxt: 0,
    },
    next_isn: 0x1000_0000,
    segments_tx: 0,
    segments_rx: 0,
    errors: 0,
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
    let payload = &seg[doff..];
    {
        let mut st = STACK.lock();
        st.segments_rx += 1;
    }
    if dport == LOOPBACK_TCP_PORT {
        handle_server_segment(sport, seq, ack, flags, payload);
    } else {
        let idx = {
            let st = STACK.lock();
            st.conns.iter().position(|c| {
                matches!(c, Some(conn) if conn.local_port == dport && conn.remote_port == sport)
            })
        };
        if let Some(idx) = idx {
            handle_client_segment(idx, seq, ack, flags, payload);
        }
    }
}

/// Loopback echo server: SYN → SYN-ACK, data → echoed data (PSH|ACK), FIN → FIN|ACK.
fn handle_server_segment(sport: u16, seq: u32, _ack: u32, flags: u8, payload: &[u8]) {
    let reply = {
        let mut st = STACK.lock();
        let mut reply: Option<(u32, u32, u8, usize)> = None;
        if (flags & FLAG_SYN) != 0 && (flags & FLAG_ACK) == 0 {
            st.server.established = true;
            st.server.rcv_nxt = seq.wrapping_add(1);
            let isn = 0x5253_0001u32;
            st.server.snd_nxt = isn.wrapping_add(1);
            reply = Some((isn, st.server.rcv_nxt, FLAG_SYN | FLAG_ACK, 0));
        } else if st.server.established {
            if (flags & FLAG_FIN) != 0 {
                let a = seq.wrapping_add(payload.len() as u32).wrapping_add(1);
                st.server.rcv_nxt = a;
                let s = st.server.snd_nxt;
                st.server.snd_nxt = s.wrapping_add(1);
                st.server.established = false;
                reply = Some((s, a, FLAG_FIN | FLAG_ACK, 0));
            } else if !payload.is_empty() && seq == st.server.rcv_nxt {
                let a = seq.wrapping_add(payload.len() as u32);
                st.server.rcv_nxt = a;
                let s = st.server.snd_nxt;
                st.server.snd_nxt = s.wrapping_add(payload.len() as u32);
                reply = Some((s, a, FLAG_PSH | FLAG_ACK, payload.len()));
            }
        }
        reply
    };
    if let Some((rseq, rack, rflags, plen)) = reply {
        if plen > 0 {
            transmit(
                LOOPBACK_TCP_PORT,
                net::LOOPBACK_IP,
                sport,
                rseq,
                rack,
                rflags,
                payload,
            );
        } else {
            transmit(
                LOOPBACK_TCP_PORT,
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
fn handle_client_segment(idx: usize, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
    let ack_reply = {
        let mut st = STACK.lock();
        let mut reply: Option<(u16, u16, u32, u32, u8)> = None;
        if let Some(Some(conn)) = st.conns.get_mut(idx) {
            if conn.state == STATE_SYN_SENT && (flags & FLAG_SYN) != 0 && (flags & FLAG_ACK) != 0 {
                if ack == conn.snd_nxt {
                    conn.rcv_nxt = seq.wrapping_add(1);
                    conn.snd_una = ack;
                    conn.state = STATE_ESTABLISHED;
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
                    conn.snd_una = ack;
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
            rx: [0u8; RX_BUF],
            rx_len: 0,
            peer_closed: false,
        });
        (slot, isn, lport)
    };
    // SYN consumes one sequence number; snd_nxt was already advanced past it.
    transmit(lport, dst_ip, dst_port, isn, 0, FLAG_SYN, &[]);
    let deadline = hpet::uptime_ns().saturating_add(timeout_ms * 1_000_000);
    loop {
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

/// Sends `data` on an established connection (PSH|ACK) and advances the send sequence.
pub fn send(pid: u32, handle: usize, data: &[u8]) -> Result<usize, &'static str> {
    if data.is_empty() || data.len() > MAX_PAYLOAD {
        return Err("invalid length");
    }
    let (lport, rip, rport, seq, ack) = {
        let mut st = STACK.lock();
        let Some(Some(conn)) = st.conns.get_mut(handle) else {
            return Err("bad conn");
        };
        if conn.pid != pid || conn.state != STATE_ESTABLISHED {
            return Err("not connected");
        }
        let seq = conn.snd_nxt;
        conn.snd_nxt = conn.snd_nxt.wrapping_add(data.len() as u32);
        (conn.local_port, conn.remote_ip, conn.remote_port, seq, conn.rcv_nxt)
    };
    if !transmit(lport, rip, rport, seq, ack, FLAG_PSH | FLAG_ACK, data) {
        return Err("tx failed");
    }
    Ok(data.len())
}

/// Receives up to `out.len()` bytes from the connection's receive buffer.
/// Returns 0 when the peer has closed and no data remains.
pub fn recv(
    pid: u32,
    handle: usize,
    out: &mut [u8],
    timeout_ms: u64,
) -> Result<usize, &'static str> {
    let deadline = hpet::uptime_ns().saturating_add(timeout_ms * 1_000_000);
    loop {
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

/// Diagnostic snapshot: `(segments_tx, segments_rx, errors, active_conns)`.
pub fn stats() -> (u64, u64, u64, usize) {
    let st = STACK.lock();
    let active = st.conns.iter().filter(|c| c.is_some()).count();
    (st.segments_tx, st.segments_rx, st.errors, active)
}

/// Self-test: connect to the loopback echo service, send data, receive the echo, close.
pub fn self_test() -> bool {
    let Ok(handle) = connect(0, net::LOOPBACK_IP, LOOPBACK_TCP_PORT, 100).ok_or(()) else {
        return false;
    };
    let payload = b"tcp-selftest-payload";
    if send(0, handle, payload) != Ok(payload.len()) {
        let _ = close(0, handle);
        return false;
    }
    let mut buf = [0u8; 64];
    let ok = match recv(0, handle, &mut buf, 100) {
        Ok(n) => n == payload.len() && &buf[..n] == payload,
        Err(_) => false,
    };
    let closed = close(0, handle).is_ok();
    ok && closed
}
