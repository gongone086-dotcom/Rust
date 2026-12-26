#![no_std]
#![no_main]

use core::panic::PanicInfo;
use rustos_sdk::{
    exit, tcp_close, tcp_connect, tcp_recv, tcp_send, write, LOOPBACK_IP, LOOPBACK_TCP_LOSSY_PORT,
};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let _ = write(b"TCPRETRANS_START\n");

    // 1. Connect to the lossy loopback echo service (drops the first data segment once).
    let Ok(handle) = tcp_connect(LOOPBACK_IP, LOOPBACK_TCP_LOSSY_PORT) else { exit(1) };

    // 2. Send data; the first transmission is dropped, so only the kernel's retransmission
    //    timer can deliver it. The echo arrives on the retransmitted copy.
    let msg = b"TCP_RETRANS_PAYLOAD";
    if tcp_send(handle, msg) != Ok(msg.len()) {
        exit(2);
    }
    let mut buf = [0u8; 64];
    match tcp_recv(handle, &mut buf) {
        Ok(n) if n == msg.len() && &buf[..n] == &msg[..] => {
            let _ = write(b"TCP_RETRANS_OK\n");
        }
        _ => exit(3),
    }

    if tcp_close(handle).is_err() {
        exit(4);
    }
    let _ = write(b"TCP_RETRANS_CLOSE_OK\n");
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(255);
}
