#![no_std]
#![no_main]

use core::panic::PanicInfo;
use rustos_sdk::{brk, exit, getpid, print, write, yield_now, USER_HEAP_BASE};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let pid = getpid();
    if pid == 0 {
        exit(1);
    }

    // Exercise the Rust SDK heap API (SYS_BRK) with a write/read-back check.
    if brk(USER_HEAP_BASE + 4096) != Ok(USER_HEAP_BASE + 4096) {
        exit(2);
    }
    unsafe {
        let ptr = USER_HEAP_BASE as *mut u64;
        ptr.write_volatile(0x5255_5354_5F4F_5321); // "RUST_OS!"
        if ptr.read_volatile() != 0x5255_5354_5F4F_5321 {
            exit(3);
        }
    }

    // Greeting built with the SDK (same banner expected by the CI Ring 3 suite).
    let mut line = *b"Hello from REAL Rust Ring3 ELF (PID=0)!\n";
    line[36] = b'0' + ((pid % 10) as u8);
    if write(&line).is_err() {
        exit(4);
    }
    yield_now();
    print("");

    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(255);
}
