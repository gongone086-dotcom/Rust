#![no_std]
#![no_main]

use core::panic::PanicInfo;
use rustos_sdk::{exit, write};

/// Overflows a stack buffer into the compiler-inserted stack canary. Compiled with
/// `-Z stack-protector=strong`, so the epilogue detects the corruption and calls
/// `__stack_chk_fail` (which prints `STACK_CANARY_TRIPPED` and exits with code 134).
#[inline(never)]
fn smash() {
    let mut buf = [0u8; 16];
    unsafe {
        let p = buf.as_mut_ptr();
        for i in 0..64 {
            core::ptr::write_volatile(p.add(i), 0x41);
        }
    }
    core::hint::black_box(&buf);
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let _ = write(b"CANARY_ARMED\n");
    smash();
    // Only reached when the canary check did not fire (test failure).
    let _ = write(b"CANARY_NOT_TRIPPED\n");
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(255);
}
