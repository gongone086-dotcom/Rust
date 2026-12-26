#![no_std]
#![no_main]

use core::panic::PanicInfo;
use rustos_sdk::{
    dns_resolve, exit, getpid, net_info, udp_recv, udp_send, write, LOOPBACK_ECHO_PORT,
    LOOPBACK_IP,
};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let _ = write(b"NETAPP_START\n");
    let pid = getpid();
    let port = 50000u16 + ((pid as u16) & 0x0FFF);
    let msg = b"NET_UDP_ECHO_TEST";

    // 1. UDP send to the in-kernel loopback echo service (127.0.0.1:7777).
    if udp_send(LOOPBACK_IP, LOOPBACK_ECHO_PORT, msg) != Ok(msg.len()) {
        exit(1);
    }
    // 2. Receive the echoed datagram on our per-process source port.
    let mut buf = [0u8; 64];
    match udp_recv(port, &mut buf) {
        Ok(n) if n == msg.len() && &buf[..n] == &msg[..] => {
            let _ = write(b"NET_UDP_OK\n");
        }
        _ => exit(2),
    }

    // 3. Read the network status snapshot: IP must be 10.0.2.15, DHCP must be up.
    let mut info = [0u8; 32];
    match net_info(&mut info) {
        Ok(32) => {
            let ip = u32::from_be_bytes([info[0], info[1], info[2], info[3]]);
            let present = info[23];
            let dhcp = info[19];
            if ip == 0x0A00_020F && present == 1 && dhcp == 1 {
                let _ = write(b"NET_INFO_OK\n");
            } else {
                exit(3);
            }
        }
        _ => exit(4),
    }

    // 4. DNS lookup (optional: skipped when the host has no upstream resolver).
    match dns_resolve("example.com") {
        Ok(ip) if ip != 0 => {
            let _ = write(b"NET_DNS_OK\n");
        }
        _ => {
            let _ = write(b"NET_DNS_SKIP\n");
        }
    }

    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(255);
}
