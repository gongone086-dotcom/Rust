#![no_std]
#![no_main]

use core::panic::PanicInfo;
use rustos_sdk::{
    clone_thread, detach, exit, spawn, waitpid, write, yield_now, SPAWN_DETACHED,
};

extern "C" fn kstack_thread() -> ! {
    let _ = write(b"KSTACK_THREAD_OK\n");
    exit(7);
}

extern "C" fn detached_thread() -> ! {
    let _ = write(b"DETACH_THREAD_OK\n");
    exit(0);
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let _ = write(b"SPAWNAPP_START\n");

    // 1. Spawn a child process from the initrd and join it with SYS_WAITPID.
    let Ok(child) = spawn("hello", 0) else { exit(1) };
    match waitpid(child) {
        Ok(0) => {
            let _ = write(b"SPAWN_WAIT_OK\n");
        }
        _ => exit(2),
    }

    // 2. Spawn a detached background daemon: no join required.
    if spawn("hello", SPAWN_DETACHED).is_err() {
        exit(3);
    }
    let _ = write(b"SPAWN_DAEMON_OK\n");

    // 3. Clone a thread with a kernel-allocated stack (stack_top = 0) and join it.
    let Ok(tid) = clone_thread(kstack_thread as *const () as usize as u64, 0) else { exit(4) };
    match waitpid(tid) {
        Ok(7) => {
            let _ = write(b"KSTACK_JOIN_OK\n");
        }
        _ => exit(5),
    }

    // 4. Clone another kernel-stack thread and detach it: waitpid must then fail.
    let Ok(tid) = clone_thread(detached_thread as *const () as usize as u64, 0) else { exit(6) };
    if detach(tid).is_err() {
        exit(7);
    }
    for _ in 0..8 {
        yield_now();
    }
    if waitpid(tid).is_ok() {
        exit(8);
    }
    let _ = write(b"DETACH_OK\n");

    let _ = write(b"SPAWNAPP_DONE\n");
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(255);
}
