#![no_std]
#![no_main]

use core::panic::PanicInfo;
use rustos_sdk::{
    exit, fs_chmod, fs_close, fs_open, fs_read, fs_readlink, fs_stat, fs_symlink, fs_write, getgid,
    getuid, setgid, setuid, write, O_RDONLY, O_WRONLY,
};

const OWN_FILE: &str = "/ram/userfile.txt";
const LINK: &str = "/ram/link";

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let _ = write(b"PERMAPP_START\n");

    // 1. Processes start as root (uid 0, gid 0).
    if getuid() != 0 || getgid() != 0 {
        exit(1);
    }
    // 2. Drop to gid 1000 then uid 1000 (root may set both); non-root cannot regain root.
    if setgid(1000).is_err() || getgid() != 1000 {
        exit(2);
    }
    if setuid(1000).is_err() || getuid() != 1000 {
        exit(3);
    }
    if setuid(0).is_ok() || setgid(0).is_ok() {
        exit(19);
    }

    // 3. Create a file owned by uid 1000.
    let Ok(wfd) = fs_open(OWN_FILE, O_WRONLY) else { exit(4) };
    if fs_write(wfd, b"UID1000_DATA") != Ok(12) {
        exit(5);
    }
    let _ = fs_close(wfd);
    let Ok(st) = fs_stat(OWN_FILE) else { exit(6) };
    if st.uid == 1000 && st.gid == 1000 && st.mode == 0o644 && st.size == 12 {
        let _ = write(b"PERM_OWNER_OK\n");
    } else {
        exit(7);
    }

    // 4. Root-owned /ram/motd cannot be opened for writing, but is readable.
    if fs_open("/ram/motd", O_WRONLY).is_ok() {
        exit(8);
    }
    let _ = write(b"PERM_DENY_OK\n");
    let Ok(rfd) = fs_open("/ram/motd", O_RDONLY) else { exit(9) };
    let mut buf = [0u8; 32];
    let n = fs_read(rfd, &mut buf).unwrap_or(0);
    let _ = fs_close(rfd);
    if n > 0 {
        let _ = write(b"PERM_READ_OK\n");
    } else {
        exit(10);
    }

    // 5. Owner may chmod its own file (0600) but not root's file.
    if fs_chmod(OWN_FILE, 0o600).is_err() {
        exit(11);
    }
    let Ok(st) = fs_stat(OWN_FILE) else { exit(12) };
    if st.mode == 0o600 {
        let _ = write(b"PERM_CHMOD_OK\n");
    } else {
        exit(13);
    }
    if fs_chmod("/ram/motd", 0o600).is_ok() {
        exit(14);
    }
    let _ = write(b"PERM_CHMOD_DENY\n");

    // 6. Symlink creation, following on open/read, and readlink.
    if fs_symlink(OWN_FILE, LINK).is_err() {
        exit(15);
    }
    let Ok(lfd) = fs_open(LINK, O_RDONLY) else { exit(16) };
    let mut lbuf = [0u8; 32];
    let n = fs_read(lfd, &mut lbuf).unwrap_or(0);
    let _ = fs_close(lfd);
    if n == 12 && &lbuf[..12] == b"UID1000_DATA" {
        let _ = write(b"PERM_SYMLINK_OK\n");
    } else {
        exit(17);
    }
    let mut tbuf = [0u8; 64];
    let n = fs_readlink(LINK, &mut tbuf).unwrap_or(0);
    if n == OWN_FILE.len() && &tbuf[..n] == OWN_FILE.as_bytes() {
        let _ = write(b"PERM_READLINK_OK\n");
    } else {
        exit(18);
    }

    let _ = write(b"PERMAPP_DONE\n");
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(255);
}
