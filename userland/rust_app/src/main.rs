#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

const SYS_WRITE: u64 = 1;
const SYS_GETPID: u64 = 2;
const SYS_EXIT: u64 = 4;
const SYS_BRK: u64 = 6;

const HEAP_BASE: u64 = 0x4020_0000;

#[inline(always)]
unsafe fn syscall3(num: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") num as i64 => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

fn sys_write(msg: &[u8]) {
    unsafe {
        let _ = syscall3(SYS_WRITE, msg.as_ptr() as u64, msg.len() as u64, 0);
    }
}

fn sys_getpid() -> u64 {
    unsafe { syscall3(SYS_GETPID, 0, 0, 0) as u64 }
}

fn sys_brk(new_end: u64) -> u64 {
    unsafe { syscall3(SYS_BRK, new_end, 0, 0) as u64 }
}

fn sys_exit(code: u64) -> ! {
    unsafe {
        let _ = syscall3(SYS_EXIT, code, 0, 0);
    }
    loop {}
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let pid = sys_getpid();
    if pid == 0 {
        sys_exit(1);
    }

    // Exercise Rust Ring 3 dynamic heap break via SYS_BRK.
    let brk = sys_brk(HEAP_BASE + 4096);
    if brk != HEAP_BASE + 4096 {
        sys_exit(2);
    }
    unsafe {
        let ptr = HEAP_BASE as *mut u64;
        ptr.write_volatile(0x5255_5354_5F4F_5321); // "RUST_OS!"
        if ptr.read_volatile() != 0x5255_5354_5F4F_5321 {
            sys_exit(3);
        }
    }

    // Write greeting containing PID digit directly from Rust!
    let mut line = *b"Hello from REAL Rust Ring3 ELF (PID=0)!\n";
    line[36] = b'0' + ((pid % 10) as u8);
    sys_write(&line);

    sys_exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(255);
}
