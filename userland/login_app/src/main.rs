#![no_std]
#![no_main]

use core::panic::PanicInfo;
use rustos_sdk::{exit, getgid, getuid, login, write};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let _ = write(b"LOGINAPP_START\n");
    if getuid() != 0 || getgid() != 0 {
        exit(1);
    }

    // 1. Wrong password is rejected.
    if login("user", "wrong").is_ok() {
        exit(2);
    }
    let _ = write(b"LOGIN_DENY_OK\n");

    // 2. Correct user credentials switch the process to uid/gid 1000.
    match login("user", "user") {
        Ok(uid) if uid == 1000 && getuid() == 1000 && getgid() == 1000 => {
            let _ = write(b"LOGIN_USER_OK\n");
        }
        _ => exit(3),
    }

    // 3. Logging in as root with the right password restores uid/gid 0.
    match login("root", "root") {
        Ok(uid) if uid == 0 && getuid() == 0 && getgid() == 0 => {
            let _ = write(b"LOGIN_ROOT_OK\n");
        }
        _ => exit(4),
    }

    // 4. Unknown accounts are rejected.
    if login("nobody", "x").is_ok() {
        exit(5);
    }
    let _ = write(b"LOGIN_UNKNOWN_OK\n");
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(255);
}
