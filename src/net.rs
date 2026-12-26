//! Minimal network stack over the e1000 NIC (v2.30.0): Ethernet II framing, ARP
//! request/reply with a small cache, IPv4, ICMP echo ("ping"), UDP, a DHCP client
//! (DISCOVER/OFFER/REQUEST/ACK) and a DNS A-record resolver. Polling-based and synchronous;
//! defaults match QEMU user-mode networking (guest 10.0.2.15/24, gateway 10.0.2.2,
//! DNS 10.0.2.3) and are refreshed from the DHCP lease when available.

use crate::{e1000, hpet, security_log, serial};
use spin::Mutex;

/// Default guest address assigned by QEMU user-mode networking (SLIRP).
pub const OUR_IP: u32 = 0x0A00_020F; // 10.0.2.15
/// Default gateway of QEMU user-mode networking (answers ARP and ICMP echo).
pub const GATEWAY_IP: u32 = 0x0A00_0202; // 10.0.2.2
/// Default DNS server of QEMU user-mode networking.
pub const DNS_IP: u32 = 0x0A00_0203; // 10.0.2.3
/// Loopback address (127.0.0.1) handled entirely inside the kernel network stack.
pub const LOOPBACK_IP: u32 = 0x7F00_0001;
/// UDP echo service port on the loopback address (self-tests / Ring 3 apps).
pub const LOOPBACK_ECHO_PORT: u16 = 7777;
const BROADCAST_IP: u32 = 0xFFFF_FFFF;
const LOOPBACK_SLOTS: usize = 4;

const ETH_TYPE_ARP: u16 = 0x0806;
const ETH_TYPE_IPV4: u16 = 0x0800;
const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const ARP_CACHE_LEN: usize = 8;
const MAX_FRAME_BUF: usize = 1600;
const PING_ID: u16 = 0x5253;

#[derive(Clone, Copy)]
struct LoopPacket {
    src_ip: u32,
    src_port: u16,
    dst_port: u16,
    len: usize,
    data: [u8; 1472],
}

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
    ip: u32,
    gateway: u32,
    dns: u32,
    netmask: u32,
    lease_secs: u32,
    dhcp_ok: bool,
    arp: [ArpEntry; ARP_CACHE_LEN],
    arp_ok: bool,
    icmp_ok: bool,
    dns_ok: bool,
    dns_ip: u32,
    arp_requests: u64,
    arp_replies: u64,
    icmp_sent: u64,
    icmp_replies: u64,
    udp_sent: u64,
    udp_received: u64,
    loopback_packets: u64,
    frames_tx: u64,
    frames_rx: u64,
    icmp_seq: u16,
    ip_id: u16,
    dns_id: u16,
}

static NET: Mutex<Option<NetState>> = Mutex::new(None);
static LOOPBACK: Mutex<[Option<LoopPacket>; LOOPBACK_SLOTS]> = Mutex::new([None; LOOPBACK_SLOTS]);

/// Snapshot of the network stack state for diagnostics.
#[derive(Clone, Copy)]
pub struct NetStatus {
    pub present: bool,
    pub mac: [u8; 6],
    pub link_up: bool,
    pub ip: u32,
    pub gateway: u32,
    pub dns: u32,
    pub netmask: u32,
    pub lease_secs: u32,
    pub dhcp_ok: bool,
    pub arp_ok: bool,
    pub icmp_ok: bool,
    pub dns_ok: bool,
    pub dns_ip: u32,
    pub arp_requests: u64,
    pub arp_replies: u64,
    pub icmp_sent: u64,
    pub icmp_replies: u64,
    pub udp_sent: u64,
    pub udp_received: u64,
    pub loopback_packets: u64,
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

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn put_be32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_be_bytes());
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
        ip: OUR_IP,
        gateway: GATEWAY_IP,
        dns: DNS_IP,
        netmask: 0xFFFF_FF00,
        lease_secs: 0,
        dhcp_ok: false,
        arp: [ArpEntry {
            ip: 0,
            mac: [0; 6],
            valid: false,
        }; ARP_CACHE_LEN],
        arp_ok: false,
        icmp_ok: false,
        dns_ok: false,
        dns_ip: 0,
        arp_requests: 0,
        arp_replies: 0,
        icmp_sent: 0,
        icmp_replies: 0,
        udp_sent: 0,
        udp_received: 0,
        loopback_packets: 0,
        frames_tx: 0,
        frames_rx: 0,
        icmp_seq: 1,
        ip_id: 0x1000,
        dns_id: 0x2000,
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

fn our_ip() -> u32 {
    let guard = NET.lock();
    guard.as_ref().map(|s| s.ip).unwrap_or(OUR_IP)
}

fn gateway_ip() -> u32 {
    let guard = NET.lock();
    guard.as_ref().map(|s| s.gateway).unwrap_or(GATEWAY_IP)
}

fn dns_ip() -> u32 {
    let guard = NET.lock();
    guard.as_ref().map(|s| s.dns).unwrap_or(DNS_IP)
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
    put_be32(&mut pkt, 14, our_ip());
    put_be32(&mut pkt, 24, target_ip);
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
    put_be32(&mut pkt, 14, our_ip());
    pkt[18..24].copy_from_slice(&dst_mac);
    put_be32(&mut pkt, 24, dst_ip);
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
    let spa = be32(&arp[14..18]);
    let tpa = be32(&arp[24..28]);
    if spa != 0 {
        arp_learn(spa, sha);
    }
    match oper {
        2 => {
            bump(|st| st.arp_replies += 1);
        }
        1 if tpa == our_ip() => {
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

/// Builds and transmits an IPv4 packet with an explicit source address.
fn ipv4_send_raw(src_ip: u32, dst_ip: u32, proto: u8, payload: &[u8]) -> bool {
    let total = 20 + payload.len();
    if total > 1500 {
        return false;
    }
    let dst_mac = if dst_ip == BROADCAST_IP {
        [0xFF; 6]
    } else {
        match arp_resolve(dst_ip, 1500) {
            Some(m) => m,
            None => return false,
        }
    };
    let id = {
        let mut guard = NET.lock();
        match guard.as_mut() {
            Some(st) => {
                let v = st.ip_id;
                st.ip_id = st.ip_id.wrapping_add(1);
                v
            }
            None => 0x1000,
        }
    };
    let mut pkt = [0u8; 1500];
    pkt[0] = 0x45;
    pkt[1] = 0;
    put_be16(&mut pkt, 2, total as u16);
    put_be16(&mut pkt, 4, id);
    put_be16(&mut pkt, 6, 0);
    pkt[8] = 64;
    pkt[9] = proto;
    put_be32(&mut pkt, 12, src_ip);
    put_be32(&mut pkt, 16, dst_ip);
    let ck = checksum(&pkt[..20]);
    put_be16(&mut pkt, 10, ck);
    pkt[20..20 + payload.len()].copy_from_slice(payload);
    send_eth(dst_mac, ETH_TYPE_IPV4, &pkt[..total])
}

/// UDP checksum including the IPv4 pseudo-header (0 is transmitted as 0xFFFF).
fn udp_checksum(src_ip: u32, dst_ip: u32, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += (src_ip >> 16) & 0xFFFF;
    sum += src_ip & 0xFFFF;
    sum += (dst_ip >> 16) & 0xFFFF;
    sum += dst_ip & 0xFFFF;
    sum += IP_PROTO_UDP as u32;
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
    let ck = !(sum as u16);
    if ck == 0 {
        0xFFFF
    } else {
        ck
    }
}

/// Drains the NIC RX ring and forwards every IPv4/TCP segment to the TCP stack (`v2.41.0`).
/// Called from the TCP polling loops so connections can receive segments from the network.
pub fn poll_tcp_rx() {
    let mut frame = [0u8; MAX_FRAME_BUF];
    while let Some(len) = e1000::poll_frame(&mut frame) {
        bump(|st| st.frames_rx += 1);
        let f = &frame[..len];
        handle_frame(f);
        if f.len() < 14 + 20 || be16(&f[12..14]) != ETH_TYPE_IPV4 {
            continue;
        }
        let ip = &f[14..];
        if (ip[0] >> 4) != 4 {
            continue;
        }
        let ihl = ((ip[0] & 0x0F) as usize) * 4;
        if ihl < 20 || ip.len() < ihl + 20 || ip[9] != IP_PROTO_TCP {
            continue;
        }
        if (be16(&ip[6..8]) & 0x3FFF) != 0 {
            continue;
        }
        let total_len = be16(&ip[2..4]) as usize;
        if total_len < ihl + 20 || total_len > ip.len() {
            continue;
        }
        crate::tcp::input_segment(
            be32(&ip[12..16]),
            be32(&ip[16..20]),
            &ip[ihl..total_len],
        );
    }
}

/// Sends an IPv4 packet with protocol `proto` from our address (ARP-resolving `dst_ip`).
pub fn ipv4_send(dst_ip: u32, proto: u8, payload: &[u8]) -> bool {
    ipv4_send_raw(our_ip(), dst_ip, proto, payload)
}

/// Builds a UDP datagram (with checksum over the IPv4 pseudo-header) and sends it.
fn udp_send_raw(src_ip: u32, dst_ip: u32, src_port: u16, dst_port: u16, payload: &[u8]) -> bool {
    let udp_len = 8 + payload.len();
    if udp_len > 1472 {
        return false;
    }
    let mut seg = [0u8; 1472 + 8];
    put_be16(&mut seg, 0, src_port);
    put_be16(&mut seg, 2, dst_port);
    put_be16(&mut seg, 4, udp_len as u16);
    put_be16(&mut seg, 6, 0);
    seg[8..8 + payload.len()].copy_from_slice(payload);
    let ck = udp_checksum(src_ip, dst_ip, &seg[..udp_len]);
    put_be16(&mut seg, 6, ck);
    if ipv4_send_raw(src_ip, dst_ip, IP_PROTO_UDP, &seg[..udp_len]) {
        bump(|st| st.udp_sent += 1);
        true
    } else {
        false
    }
}

/// Queues a loopback datagram. The only service is an echo responder on
/// `LOOPBACK_ECHO_PORT`: the payload is queued back to the sender's port with source
/// `127.0.0.1:LOOPBACK_ECHO_PORT`.
fn loopback_deliver(src_port: u16, dst_port: u16, payload: &[u8]) -> bool {
    if dst_port != LOOPBACK_ECHO_PORT || payload.len() > 1472 {
        return false;
    }
    let mut queue = LOOPBACK.lock();
    let Some(slot) = queue.iter().position(|e| e.is_none()) else {
        return false;
    };
    let mut pkt = LoopPacket {
        src_ip: LOOPBACK_IP,
        src_port: dst_port,
        dst_port: src_port,
        len: payload.len(),
        data: [0u8; 1472],
    };
    pkt.data[..payload.len()].copy_from_slice(payload);
    queue[slot] = Some(pkt);
    drop(queue);
    bump(|st| {
        st.udp_sent += 1;
        st.loopback_packets += 1;
    });
    true
}

fn loopback_take(dst_port: u16, out: &mut [u8]) -> Option<(u32, u16, usize)> {
    let mut queue = LOOPBACK.lock();
    for slot in queue.iter_mut() {
        if let Some(pkt) = slot {
            if pkt.dst_port == dst_port && pkt.len <= out.len() {
                out[..pkt.len].copy_from_slice(&pkt.data[..pkt.len]);
                let result = (pkt.src_ip, pkt.src_port, pkt.len);
                *slot = None;
                return Some(result);
            }
        }
    }
    None
}

/// Sends a UDP datagram from our IP address (or through the in-kernel loopback when
/// `dst_ip == 127.0.0.1`).
pub fn udp_send(dst_ip: u32, src_port: u16, dst_port: u16, payload: &[u8]) -> bool {
    if dst_ip == LOOPBACK_IP {
        return loopback_deliver(src_port, dst_port, payload);
    }
    udp_send_raw(our_ip(), dst_ip, src_port, dst_port, payload)
}

/// Polls for a UDP datagram addressed to `dst_port`. On success copies the payload into
/// `out` and returns `(src_ip, src_port, payload_len)`.
pub fn udp_recv(dst_port: u16, out: &mut [u8], timeout_ms: u64) -> Option<(u32, u16, usize)> {
    if let Some((sip, sport, n)) = loopback_take(dst_port, out) {
        bump(|st| st.udp_received += 1);
        return Some((sip, sport, n));
    }
    let deadline = hpet::uptime_ns().saturating_add(timeout_ms * 1_000_000);
    let mut frame = [0u8; MAX_FRAME_BUF];
    loop {
        while let Some(len) = e1000::poll_frame(&mut frame) {
            bump(|st| st.frames_rx += 1);
            let f = &frame[..len];
            handle_frame(f);
            if let Some((sip, sport, n)) = parse_udp(f, dst_port, out) {
                bump(|st| st.udp_received += 1);
                return Some((sip, sport, n));
            }
        }
        if hpet::uptime_ns() >= deadline {
            break;
        }
        core::hint::spin_loop();
    }
    None
}

/// Parses an Ethernet/IPv4/UDP frame; returns `(src_ip, src_port, payload_len)` if the UDP
/// destination port matches.
fn parse_udp(frame: &[u8], dst_port: u16, out: &mut [u8]) -> Option<(u32, u16, usize)> {
    if frame.len() < 14 + 20 + 8 || be16(&frame[12..14]) != ETH_TYPE_IPV4 {
        return None;
    }
    let ip = &frame[14..];
    if (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip.len() < ihl + 8 || ip[9] != IP_PROTO_UDP {
        return None;
    }
    // Ignore fragmented packets.
    if (be16(&ip[6..8]) & 0x3FFF) != 0 {
        return None;
    }
    let total_len = be16(&ip[2..4]) as usize;
    if total_len < ihl + 8 || total_len > ip.len() {
        return None;
    }
    let udp = &ip[ihl..total_len];
    let sport = be16(&udp[0..2]);
    let dport = be16(&udp[2..4]);
    if dport != dst_port {
        return None;
    }
    let ulen = (be16(&udp[4..6]) as usize).min(udp.len());
    if ulen < 8 {
        return None;
    }
    let payload = &udp[8..ulen];
    if payload.len() > out.len() {
        return None;
    }
    out[..payload.len()].copy_from_slice(payload);
    Some((be32(&ip[12..16]), sport, payload.len()))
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
    let src = be32(&ip[12..16]);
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
    put_be32(&mut iph, 12, our_ip());
    put_be32(&mut iph, 16, ip);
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

// ---------------------------------------------------------------------------------------
// DHCP client
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct DhcpReply {
    msg_type: u8,
    yiaddr: u32,
    server_id: u32,
    router: u32,
    dns: u32,
    netmask: u32,
    lease: u32,
}

fn build_dhcp(
    msg_type: u8,
    xid: u32,
    requested_ip: u32,
    server_id: u32,
    out: &mut [u8],
) -> usize {
    let len = out.len().min(600);
    for b in out[..len].iter_mut() {
        *b = 0;
    }
    out[0] = 1; // BOOTREQUEST
    out[1] = 1; // Ethernet
    out[2] = 6; // MAC length
    out[3] = 0;
    put_be32(out, 4, xid);
    put_be16(out, 10, 0x8000); // broadcast flag
    let mac = our_mac();
    out[28..34].copy_from_slice(&mac);
    out[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
    let mut p = 240usize;
    out[p] = 53;
    out[p + 1] = 1;
    out[p + 2] = msg_type;
    p += 3;
    // Client identifier (option 61): type 1 + MAC.
    out[p] = 61;
    out[p + 1] = 7;
    out[p + 2] = 1;
    out[p + 3..p + 9].copy_from_slice(&mac);
    p += 9;
    if requested_ip != 0 {
        out[p] = 50;
        out[p + 1] = 4;
        put_be32(out, p + 2, requested_ip);
        p += 6;
    }
    if server_id != 0 {
        out[p] = 54;
        out[p + 1] = 4;
        put_be32(out, p + 2, server_id);
        p += 6;
    }
    // Parameter request list: subnet mask, router, DNS.
    out[p] = 55;
    out[p + 1] = 3;
    out[p + 2] = 1;
    out[p + 3] = 3;
    out[p + 4] = 6;
    p += 5;
    // Host name "rustos".
    out[p] = 12;
    out[p + 1] = 6;
    out[p + 2..p + 8].copy_from_slice(b"rustos");
    p += 8;
    out[p] = 255;
    p += 1;
    p.max(300).min(len)
}

fn parse_dhcp(buf: &[u8]) -> Option<DhcpReply> {
    if buf.len() < 240 || buf[0] != 2 || buf[1] != 1 || buf[2] != 6 {
        return None;
    }
    if buf[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut r = DhcpReply {
        msg_type: 0,
        yiaddr: be32(&buf[16..20]),
        server_id: 0,
        router: 0,
        dns: 0,
        netmask: 0xFFFF_FF00,
        lease: 0,
    };
    let mut i = 240usize;
    while i < buf.len() {
        let opt = buf[i];
        i += 1;
        if opt == 0 {
            continue;
        }
        if opt == 255 {
            break;
        }
        if i >= buf.len() {
            break;
        }
        let olen = buf[i] as usize;
        i += 1;
        if i + olen > buf.len() {
            break;
        }
        let v = &buf[i..i + olen];
        match opt {
            53 if olen >= 1 => r.msg_type = v[0],
            1 if olen >= 4 => r.netmask = be32(v),
            3 if olen >= 4 => r.router = be32(v),
            6 if olen >= 4 => r.dns = be32(v),
            54 if olen >= 4 => r.server_id = be32(v),
            51 if olen >= 4 => r.lease = be32(v),
            _ => {}
        }
        i += olen;
    }
    Some(r)
}

fn dhcp_wait(xid: u32, want_type: u8, timeout_ms: u64) -> Option<DhcpReply> {
    let deadline = hpet::uptime_ns().saturating_add(timeout_ms * 1_000_000);
    let mut buf = [0u8; 600];
    loop {
        let now = hpet::uptime_ns();
        if now >= deadline {
            return None;
        }
        let remaining = (deadline - now) / 1_000_000;
        let Some((_sip, _sport, n)) = udp_recv(68, &mut buf, remaining.max(1)) else {
            return None;
        };
        if n < 240 || be32(&buf[4..8]) != xid {
            continue;
        }
        if let Some(r) = parse_dhcp(&buf[..n]) {
            if r.msg_type == want_type {
                return Some(r);
            }
        }
    }
}

/// Runs the DHCP handshake (DISCOVER → OFFER → REQUEST → ACK) and applies the lease
/// (IP, netmask, gateway, DNS, lease time) to the network state.
pub fn dhcp_acquire(timeout_ms: u64) -> bool {
    let xid = 0x5253_0000u32 ^ (hpet::uptime_ns() as u32 & 0xFFFF) ^ 0x4F53;
    let mut msg = [0u8; 600];
    let len = build_dhcp(1, xid, 0, 0, &mut msg);
    if !udp_send_raw(0, BROADCAST_IP, 68, 67, &msg[..len]) {
        return false;
    }
    let Some(offer) = dhcp_wait(xid, 2, timeout_ms) else {
        return false;
    };
    let server = if offer.server_id != 0 {
        offer.server_id
    } else {
        gateway_ip()
    };
    let len = build_dhcp(3, xid, offer.yiaddr, server, &mut msg);
    if !udp_send_raw(0, BROADCAST_IP, 68, 67, &msg[..len]) {
        return false;
    }
    let Some(ack) = dhcp_wait(xid, 5, timeout_ms) else {
        return false;
    };
    let ip = if ack.yiaddr != 0 { ack.yiaddr } else { offer.yiaddr };
    if ip == 0 {
        return false;
    }
    let gw = if ack.router != 0 {
        ack.router
    } else if offer.router != 0 {
        offer.router
    } else {
        gateway_ip()
    };
    let dns = if ack.dns != 0 {
        ack.dns
    } else if offer.dns != 0 {
        offer.dns
    } else {
        dns_ip()
    };
    let mask = if ack.netmask != 0 {
        ack.netmask
    } else {
        offer.netmask
    };
    let lease = if ack.lease != 0 { ack.lease } else { offer.lease };
    {
        let mut guard = NET.lock();
        if let Some(st) = guard.as_mut() {
            st.ip = ip;
            st.gateway = gw;
            st.dns = dns;
            st.netmask = mask;
            st.lease_secs = lease;
            st.dhcp_ok = true;
            // ARP cache entries for the previous gateway may be stale after a lease change.
            for e in st.arp.iter_mut() {
                e.valid = false;
            }
        }
    }
    serial::_print_panic(format_args!(
        "[NET] DHCP lease ip={}.{}.{}.{} mask={}.{}.{}.{} gw={}.{}.{}.{} dns={}.{}.{}.{} lease={}s\n",
        (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF,
        (mask >> 24) & 0xFF, (mask >> 16) & 0xFF, (mask >> 8) & 0xFF, mask & 0xFF,
        (gw >> 24) & 0xFF, (gw >> 16) & 0xFF, (gw >> 8) & 0xFF, gw & 0xFF,
        (dns >> 24) & 0xFF, (dns >> 16) & 0xFF, (dns >> 8) & 0xFF, dns & 0xFF,
        lease
    ));
    true
}

// ---------------------------------------------------------------------------------------
// DNS resolver (A records)
// ---------------------------------------------------------------------------------------

/// Skips a (possibly compressed) DNS name starting at `off`; returns the offset after it.
fn skip_dns_name(buf: &[u8], mut off: usize) -> Option<usize> {
    loop {
        if off >= buf.len() {
            return None;
        }
        let len = buf[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if off + 2 <= buf.len() { Some(off + 2) } else { None };
        }
        off += 1 + len as usize;
    }
}

/// Resolves an IPv4 address for `name` via a DNS A-record query to the configured server.
pub fn dns_resolve(name: &str, timeout_ms: u64) -> Option<u32> {
    let server = dns_ip();
    if server == 0 || name.is_empty() || name.len() > 253 {
        return None;
    }
    let id = {
        let mut guard = NET.lock();
        match guard.as_mut() {
            Some(st) => {
                let v = st.dns_id;
                st.dns_id = st.dns_id.wrapping_add(1);
                v
            }
            None => 0x2000,
        }
    };
    let mut q = [0u8; 512];
    put_be16(&mut q, 0, id);
    put_be16(&mut q, 2, 0x0100); // RD
    put_be16(&mut q, 4, 1); // QDCOUNT
    let mut p = 12usize;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || p + label.len() + 1 > 500 {
            return None;
        }
        q[p] = label.len() as u8;
        p += 1;
        q[p..p + label.len()].copy_from_slice(label.as_bytes());
        p += label.len();
    }
    q[p] = 0;
    p += 1;
    put_be16(&mut q, p, 1); // QTYPE A
    put_be16(&mut q, p + 2, 1); // QCLASS IN
    p += 4;

    let src_port = 49152u16.wrapping_add(id & 0x3FFF);
    if !udp_send(server, src_port, 53, &q[..p]) {
        return None;
    }
    let deadline = hpet::uptime_ns().saturating_add(timeout_ms * 1_000_000);
    let mut buf = [0u8; 600];
    loop {
        let now = hpet::uptime_ns();
        if now >= deadline {
            return None;
        }
        let remaining = (deadline - now) / 1_000_000;
        let Some((_sip, _sport, n)) = udp_recv(src_port, &mut buf, remaining.max(1)) else {
            return None;
        };
        if n < 12 || be16(&buf[0..2]) != id {
            continue;
        }
        let flags = be16(&buf[2..4]);
        if (flags & 0x8000) == 0 {
            continue; // not a response
        }
        if (flags & 0x000F) != 0 {
            return None; // NXDOMAIN / SERVFAIL / REFUSED
        }
        let qd = be16(&buf[4..6]) as usize;
        let an = be16(&buf[6..8]) as usize;
        let mut off = 12usize;
        for _ in 0..qd {
            off = skip_dns_name(&buf[..n], off)?;
            if off + 4 > n {
                return None;
            }
            off += 4;
        }
        for _ in 0..an {
            off = skip_dns_name(&buf[..n], off)?;
            if off + 10 > n {
                return None;
            }
            let rtype = be16(&buf[off..off + 2]);
            let rclass = be16(&buf[off + 2..off + 4]);
            let rdlen = be16(&buf[off + 8..off + 10]) as usize;
            off += 10;
            if off + rdlen > n {
                return None;
            }
            if rtype == 1 && rclass == 1 && rdlen == 4 {
                return Some(be32(&buf[off..off + 4]));
            }
            off += rdlen;
        }
        return None;
    }
}

/// Boot self-test: DHCP lease, ARP for the gateway, ICMP echo to the gateway, and a DNS
/// A-record lookup.
pub fn self_test() -> bool {
    if !present() {
        return false;
    }
    // QEMU's e1000 model holds received packets until 1 s after the last RCTL write
    // (flush_queue_timer), so allow up to 2.5 s for the first exchange (DHCP).
    let dhcp_ok = dhcp_acquire(2500);
    let gw = gateway_ip();
    let arp_ok = arp_resolve(gw, 1500).is_some();
    let icmp_ok = arp_ok && ping(gw, 1500);
    let dns_ip_resolved = dns_resolve("example.com", 3000);
    let dns_ok = dns_ip_resolved.is_some();
    {
        let mut guard = NET.lock();
        if let Some(st) = guard.as_mut() {
            st.arp_ok = arp_ok;
            st.icmp_ok = icmp_ok;
            st.dns_ok = dns_ok;
            st.dns_ip = dns_ip_resolved.unwrap_or(0);
        }
    }
    security_log::record(
        security_log::Severity::Info,
        security_log::EventKind::Boot,
        ((dhcp_ok as u64) << 3) | ((arp_ok as u64) << 2) | ((icmp_ok as u64) << 1) | dns_ok as u64,
        "Network self-test completed (DHCP + ARP + ICMP + DNS)",
    );
    serial::_print_panic(format_args!(
        "[NET] self-test dhcp_ok={} arp_ok={} icmp_ok={} dns_ok={}\n",
        dhcp_ok, arp_ok, icmp_ok, dns_ok
    ));
    dhcp_ok && arp_ok && icmp_ok && dns_ok
}

/// Returns a snapshot of the network stack state.
pub fn status() -> NetStatus {
    let guard = NET.lock();
    match guard.as_ref() {
        Some(st) => NetStatus {
            present: true,
            mac: st.mac,
            link_up: st.link_up,
            ip: st.ip,
            gateway: st.gateway,
            dns: st.dns,
            netmask: st.netmask,
            lease_secs: st.lease_secs,
            dhcp_ok: st.dhcp_ok,
            arp_ok: st.arp_ok,
            icmp_ok: st.icmp_ok,
            dns_ok: st.dns_ok,
            dns_ip: st.dns_ip,
            arp_requests: st.arp_requests,
            arp_replies: st.arp_replies,
            icmp_sent: st.icmp_sent,
            icmp_replies: st.icmp_replies,
            udp_sent: st.udp_sent,
            udp_received: st.udp_received,
            loopback_packets: st.loopback_packets,
            frames_tx: st.frames_tx,
            frames_rx: st.frames_rx,
        },
        None => NetStatus {
            present: false,
            mac: [0; 6],
            link_up: false,
            ip: OUR_IP,
            gateway: GATEWAY_IP,
            dns: DNS_IP,
            netmask: 0xFFFF_FF00,
            lease_secs: 0,
            dhcp_ok: false,
            arp_ok: false,
            icmp_ok: false,
            dns_ok: false,
            dns_ip: 0,
            arp_requests: 0,
            arp_replies: 0,
            icmp_sent: 0,
            icmp_replies: 0,
            udp_sent: 0,
            udp_received: 0,
            loopback_packets: 0,
            frames_tx: 0,
            frames_rx: 0,
        },
    }
}
