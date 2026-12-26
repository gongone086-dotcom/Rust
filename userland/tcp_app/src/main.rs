#![no_std]
#![no_main]

use core::panic::PanicInfo;
use rustos_sdk::{
    exit, tcp_close, tcp_connect, tcp_recv, tcp_send, write, LOOPBACK_IP, LOOPBACK_TCP_PORT,
};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let _ = write(b"TCPAPP_START\n");

    // 1. Active open to the loopback TCP echo service (SYN -> SYN-ACK -> ACK).
    let Ok(handle) = tcp_connect(LOOPBACK_IP, LOOPBACK_TCP_PORT) else { exit(1) };

    // 2. Send data and receive the echoed stream back.
    let msg = b"HELLO_TCP_RING3";
    if tcp_send(handle, msg) != Ok(msg.len()) {
        exit(2);
    }
    let mut buf = [0u8; 64];
    match tcp_recv(handle, &mut buf) {
        Ok(n) if n == msg.len() && &buf[..n] == &msg[..] => {
            let _ = write(b"TCP_ECHO_OK\n");
        }
        _ => exit(3),
    }

    // 3. Graceful close (FIN|ACK exchange with the echo service).
    if tcp_close(handle).is_err() {
        exit(4);
    }
    let _ = write(b"TCP_CLOSE_OK\n");
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(255);
}
