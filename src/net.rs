//! Minimal network stack over the e1000 NIC (v2.28.0): Ethernet II framing, ARP
//! request/reply with a small cache, IPv4 and ICMP echo ("ping"). Polling-based and
//! synchronous; configured for QEMU user-mode networking (10.0.2.15/24, gateway 10.0.2.2).

use crate::{e1000, hpet, security_log, serial};
use spin::Mutex;

/// Guest address assigned by QEMU user-mode networking (SLIRP).
pub const OUR_IP: u32 = 0x0A00_020F; // 10.0.2.15
/// Gateway of QEMU user-mode networking (answers ARP and ICMP echo).
pub const GATEWAY_IP: u32 = 0x0A00_0202; // 10.0.2.2

const ETH_TYPE_ARP: u16 = 0x0806;
const ETH_TYPE_IPV4: u16 = 0x0800;
const IP_PROTO_ICMP: u8 = 1;
const ARP_CACHE_LEN: usize = 8;
const MAX_FRAME_BUF: usize = 1600;
const PING_ID: u16 = 0x5253;

#[derive(Clone, Copy)]
struct ArpEntry {
    ip: u32,
    mac: [u8; 6],
    valid: bool,
}

#[derive(Clone, Copy)]
struct NetState {
    mac: [u8; 6],
    link_up: bool,
    arp: [ArpEntry; ARP_CACHE_LEN],
    arp_ok: bool,
    icmp_ok: bool,
    arp_requests: u64,
    arp_replies: u64,
    icmp_sent: u64,
    icmp_replies: u64,
    frames_tx: u64,
    frames_rx: u64,
    icmp_seq: u16,
}

static NET: Mutex<Option<NetState>> = Mutex::new(None);

/// Snapshot of the network stack state for diagnostics.
#[derive(Clone, Copy)]
pub struct NetStatus {
    pub present: bool,
    pub mac: [u8; 6],
    pub link_up: bool,
    pub ip: u32,
    pub gateway: u32,
    pub arp_ok: bool,
    pub icmp_ok: bool,
    pub arp_requests: u64,
    pub arp_replies: u64,
    pub icmp_sent: u64,
    pub icmp_replies: u64,
    pub frames_tx: u64,
    pub frames_rx: u64,
}

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn put_be16(buf: &mut [u8], off: usize, val: u16) {
    let b = val.to_be_bytes();
    buf[off] = b[0];
    buf[off + 1] = b[1];
}

/// Standard Internet checksum (one's complement of the one's complement sum).
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Initializes the e1000 NIC and the network state. Returns false when no NIC is present.
pub fn init() -> bool {
    if !e1000::init() {
        return false;
    }
    let mac = e1000::mac();
    let link_up = e1000::link_up();
    let state = NetState {
        mac,
        link_up,
        arp: [ArpEntry {
            ip: 0,
            mac: [0; 6],
            valid: false,
        }; ARP_CACHE_LEN],
        arp_ok: false,
        icmp_ok: false,
        arp_requests: 0,
        arp_replies: 0,
        icmp_sent: 0,
        icmp_replies: 0,
        frames_tx: 0,
        frames_rx: 0,
        icmp_seq: 1,
    };
    *NET.lock() = Some(state);
    true
}

pub fn present() -> bool {
    e1000::present()
}

fn our_mac() -> [u8; 6] {
    let guard = NET.lock();
    guard.as_ref().map(|s| s.mac).unwrap_or([0u8; 6])
}

fn arp_lookup(ip: u32) -> Option<[u8; 6]> {
    let guard = NET.lock();
    let st = guard.as_ref()?;
    for e in st.arp.iter() {
        if e.valid && e.ip == ip {
            return Some(e.mac);
        }
    }
    None
}

fn arp_learn(ip: u32, mac: [u8; 6]) {
    let mut guard = NET.lock();
    let Some(st) = guard.as_mut() else { return };
    for e in st.arp.iter_mut() {
        if e.valid && e.ip == ip {
            e.mac = mac;
            return;
        }
    }
    for e in st.arp.iter_mut() {
        if !e.valid {
            e.ip = ip;
            e.mac = mac;
            e.valid = true;
            return;
        }
    }
    // Cache full: replace the first slot.
    st.arp[0] = ArpEntry {
        ip,
        mac,
        valid: true,
    };
}

fn bump<F: FnOnce(&mut NetState)>(f: F) {
    let mut guard = NET.lock();
    if let Some(st) = guard.as_mut() {
        f(st);
    }
}

/// Builds an Ethernet header + payload, pads to the 60-byte minimum, and transmits it.
fn send_eth(dst: [u8; 6], ethertype: u16, payload: &[u8]) -> bool {
    let total = 14 + payload.len();
    if total > e1000::MAX_FRAME {
        return false;
    }
    let mut frame = [0u8; MAX_FRAME_BUF];
    frame[0..6].copy_from_slice(&dst);
    frame[6..12].copy_from_slice(&our_mac());
    put_be16(&mut frame, 12, ethertype);
    frame[14..14 + payload.len()].copy_from_slice(payload);
    let send_len = total.max(60);
    let ok = e1000::send_frame(&frame[..send_len]);
    if ok {
        bump(|st| st.frames_tx += 1);
    }
    ok
}

fn send_arp_request(target_ip: u32) -> bool {
    let mac = our_mac();
    let mut pkt = [0u8; 28];
    put_be16(&mut pkt, 0, 1); // htype = Ethernet
    put_be16(&mut pkt, 2, 0x0800); // ptype = IPv4
    pkt[4] = 6;
    pkt[5] = 4;
    put_be16(&mut pkt, 6, 1); // oper = request
    pkt[8..14].copy_from_slice(&mac);
    pkt[14..18].copy_from_slice(&OUR_IP.to_be_bytes());
    pkt[24..28].copy_from_slice(&target_ip.to_be_bytes());
    if send_eth([0xFF; 6], ETH_TYPE_ARP, &pkt) {
        bump(|st| st.arp_requests += 1);
        true
    } else {
        false
    }
}

fn send_arp_reply(dst_mac: [u8; 6], dst_ip: u32) -> bool {
    let mac = our_mac();
    let mut pkt = [0u8; 28];
    put_be16(&mut pkt, 0, 1);
    put_be16(&mut pkt, 2, 0x0800);
    pkt[4] = 6;
    pkt[5] = 4;
    put_be16(&mut pkt, 6, 2); // oper = reply
    pkt[8..14].copy_from_slice(&mac);
    pkt[14..18].copy_from_slice(&OUR_IP.to_be_bytes());
    pkt[18..24].copy_from_slice(&dst_mac);
    pkt[24..28].copy_from_slice(&dst_ip.to_be_bytes());
    send_eth(dst_mac, ETH_TYPE_ARP, &pkt)
}

fn handle_arp(arp: &[u8]) {
    if arp.len() < 28 {
        return;
    }
    if be16(&arp[0..2]) != 1 || be16(&arp[2..4]) != 0x0800 || arp[4] != 6 || arp[5] != 4 {
        return;
    }
    let oper = be16(&arp[6..8]);
    let mut sha = [0u8; 6];
    sha.copy_from_slice(&arp[8..14]);
    let spa = u32::from_be_bytes([arp[14], arp[15], arp[16], arp[17]]);
    let tpa = u32::from_be_bytes([arp[24], arp[25], arp[26], arp[27]]);
    if spa != 0 {
        arp_learn(spa, sha);
    }
    match oper {
        2 => {
            bump(|st| st.arp_replies += 1);
        }
        1 if tpa == OUR_IP => {
            let _ = send_arp_reply(sha, spa);
        }
        _ => {}
    }
}

/// Inspects a received Ethernet frame, learning ARP mappings (and answering ARP requests
/// for our IP).
fn handle_frame(frame: &[u8]) {
    if frame.len() < 14 {
        return;
    }
    if be16(&frame[12..14]) == ETH_TYPE_ARP {
        handle_arp(&frame[14..]);
    }
}

/// Checks whether `frame` is an ICMP echo reply from `src_ip` matching `id`/`seq`.
fn is_icmp_echo_reply(frame: &[u8], src_ip: u32, id: u16, seq: u16) -> bool {
    if frame.len() < 14 + 20 + 8 || be16(&frame[12..14]) != ETH_TYPE_IPV4 {
        return false;
    }
    let ip = &frame[14..];
    if (ip[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip.len() < ihl + 8 || ip[9] != IP_PROTO_ICMP {
        return false;
    }
    let total_len = be16(&ip[2..4]) as usize;
    if total_len < ihl + 8 {
        return false;
    }
    let src = u32::from_be_bytes([ip[12], ip[13], ip[14], ip[15]]);
    if src != src_ip {
        return false;
    }
    let icmp = &ip[ihl..];
    icmp[0] == 0 && icmp[1] == 0 && be16(&icmp[4..6]) == id && be16(&icmp[6..8]) == seq
}

/// Resolves `ip` to a MAC address: returns a cached entry or broadcasts an ARP request and
/// polls the RX ring until a reply arrives or `timeout_ms` elapses.
pub fn arp_resolve(ip: u32, timeout_ms: u64) -> Option<[u8; 6]> {
    if let Some(mac) = arp_lookup(ip) {
        return Some(mac);
    }
    if !send_arp_request(ip) {
        return None;
    }
    let deadline = hpet::uptime_ns().saturating_add(timeout_ms * 1_000_000);
    let mut frame = [0u8; MAX_FRAME_BUF];
    loop {
        while let Some(len) = e1000::poll_frame(&mut frame) {
            bump(|st| st.frames_rx += 1);
            handle_frame(&frame[..len]);
            if let Some(mac) = arp_lookup(ip) {
                return Some(mac);
            }
        }
        if hpet::uptime_ns() >= deadline {
            break;
        }
        core::hint::spin_loop();
    }
    arp_lookup(ip)
}

/// Sends an ICMP echo request to `ip` (resolving it via ARP first) and polls for the matching
/// echo reply for up to `timeout_ms`.
pub fn ping(ip: u32, timeout_ms: u64) -> bool {
    let Some(dst_mac) = arp_resolve(ip, timeout_ms) else {
        return false;
    };
    let seq = {
        let mut guard = NET.lock();
        let Some(st) = guard.as_mut() else { return false };
        let s = st.icmp_seq;
        st.icmp_seq = st.icmp_seq.wrapping_add(1);
        s
    };
    let payload = b"RustOS-ping-payload";
    let mut icmp = [0u8; 8 + 19];
    icmp[0] = 8; // echo request
    icmp[1] = 0;
    put_be16(&mut icmp, 4, PING_ID);
    put_be16(&mut icmp, 6, seq);
    icmp[8..].copy_from_slice(payload);
    let icmp_ck = checksum(&icmp);
    put_be16(&mut icmp, 2, icmp_ck);

    let mut iph = [0u8; 20];
    iph[0] = 0x45;
    iph[1] = 0;
    put_be16(&mut iph, 2, (20 + icmp.len()) as u16);
    put_be16(&mut iph, 4, 0x1234);
    put_be16(&mut iph, 6, 0);
    iph[8] = 64;
    iph[9] = IP_PROTO_ICMP;
    iph[12..16].copy_from_slice(&OUR_IP.to_be_bytes());
    iph[16..20].copy_from_slice(&ip.to_be_bytes());
    let ip_ck = checksum(&iph);
    put_be16(&mut iph, 10, ip_ck);

    let mut pkt = [0u8; 20 + 27];
    pkt[..20].copy_from_slice(&iph);
    pkt[20..].copy_from_slice(&icmp);
    if !send_eth(dst_mac, ETH_TYPE_IPV4, &pkt) {
        return false;
    }
    bump(|st| st.icmp_sent += 1);

    let deadline = hpet::uptime_ns().saturating_add(timeout_ms * 1_000_000);
    let mut frame = [0u8; MAX_FRAME_BUF];
    loop {
        while let Some(len) = e1000::poll_frame(&mut frame) {
            bump(|st| st.frames_rx += 1);
            handle_frame(&frame[..len]);
            if is_icmp_echo_reply(&frame[..len], ip, PING_ID, seq) {
                bump(|st| st.icmp_replies += 1);
                return true;
            }
        }
        if hpet::uptime_ns() >= deadline {
            break;
        }
        core::hint::spin_loop();
    }
    false
}

/// Boot self-test: ARP for the gateway, then ICMP echo to the gateway.
pub fn self_test() -> bool {
    if !present() {
        return false;
    }
    let arp_ok = arp_resolve(GATEWAY_IP, 1500).is_some();
    // QEMU's e1000 model holds received packets until 1 s after the last RCTL write
    // (flush_queue_timer), so allow up to 1.5 s for the first ARP exchange.
    let icmp_ok = arp_ok && ping(GATEWAY_IP, 1500);
    {
        let mut guard = NET.lock();
        if let Some(st) = guard.as_mut() {
            st.arp_ok = arp_ok;
            st.icmp_ok = icmp_ok;
        }
    }
    security_log::record(
        security_log::Severity::Info,
        security_log::EventKind::Boot,
        ((arp_ok as u64) << 1) | icmp_ok as u64,
        "Network self-test completed (ARP + ICMP echo)",
    );
    serial::_print_panic(format_args!(
        "[NET] self-test arp_ok={} icmp_ok={}\n",
        arp_ok, icmp_ok
    ));
    arp_ok && icmp_ok
}

/// Returns a snapshot of the network stack state.
pub fn status() -> NetStatus {
    let guard = NET.lock();
    match guard.as_ref() {
        Some(st) => NetStatus {
            present: true,
            mac: st.mac,
            link_up: st.link_up,
            ip: OUR_IP,
            gateway: GATEWAY_IP,
            arp_ok: st.arp_ok,
            icmp_ok: st.icmp_ok,
            arp_requests: st.arp_requests,
            arp_replies: st.arp_replies,
            icmp_sent: st.icmp_sent,
            icmp_replies: st.icmp_replies,
            frames_tx: st.frames_tx,
            frames_rx: st.frames_rx,
        },
        None => NetStatus {
            present: false,
            mac: [0; 6],
            link_up: false,
            ip: OUR_IP,
            gateway: GATEWAY_IP,
            arp_ok: false,
            icmp_ok: false,
            arp_requests: 0,
            arp_replies: 0,
            icmp_sent: 0,
            icmp_replies: 0,
            frames_tx: 0,
            frames_rx: 0,
        },
    }
}
