#![no_std]
#![no_main]

use core::panic::PanicInfo;
use rustos_sdk::{
    exit, fs_close, fs_open, fs_read, fs_size, fs_stat, fs_write, write, O_RDONLY, O_WRONLY,
};

const PATH: &str = "/ram/fsapp.txt";
const PAYLOAD: &[u8] = b"HELLO_FS_RING3";

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let _ = write(b"FSAPP_START\n");

    // 1. Create/truncate the file and write the payload.
    let Ok(wfd) = fs_open(PATH, O_WRONLY) else { exit(1) };
    if fs_write(wfd, PAYLOAD) != Ok(PAYLOAD.len()) {
        exit(2);
    }
    if fs_close(wfd).is_err() {
        exit(3);
    }

    // 2. Size check through the VFS.
    if fs_size(PATH) != Ok(PAYLOAD.len()) {
        exit(4);
    }

    // 2b. VFS dentry cache + synthetic inode: repeated stat returns the same non-zero inode.
    let (Ok(st1), Ok(st2)) = (fs_stat(PATH), fs_stat(PATH)) else { exit(10) };
    if st1.ino != 0 && st1.ino == st2.ino && st1.size == PAYLOAD.len() as u64 && st1.mode == 0o644 {
        let _ = write(b"FS_INO_OK\n");
    } else {
        exit(11);
    }

    // 3. Read back and compare.
    let Ok(rfd) = fs_open(PATH, O_RDONLY) else { exit(5) };
    let mut buf = [0u8; 64];
    match fs_read(rfd, &mut buf) {
        Ok(n) if n == PAYLOAD.len() && &buf[..n] == PAYLOAD => {
            let _ = write(b"FS_READ_OK\n");
        }
        _ => exit(6),
    }
    // 4. A second read must hit EOF (0 bytes).
    match fs_read(rfd, &mut buf) {
        Ok(0) => {
            let _ = write(b"FS_EOF_OK\n");
        }
        _ => exit(7),
    }
    if fs_close(rfd).is_err() {
        exit(8);
    }
    // 5. Closing an already-closed descriptor must fail.
    if fs_close(rfd).is_ok() {
        exit(9);
    }
    let _ = write(b"FSAPP_DONE\n");
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(255);
}
