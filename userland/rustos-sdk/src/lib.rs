//! RustOS Ring 3 SDK: safe wrappers around the kernel syscall ABI.
//!
//! `#![no_std]`, zero dependencies. Link your program as an x86_64 ELF64
//! (`x86_64-rust_os.json` + linker script) and call the functions below.
//!
//! ```ignore
//! #![no_std]
//! #![no_main]
//! use rustos_sdk::{print, exit};
//! #[no_mangle]
//! pub extern "C" fn _start() -> ! {
//!     print("Hello from Ring 3!\n");
//!     exit(0);
//! }
//! ```

#![no_std]

use core::arch::asm;

// ---- Syscall numbers (see docs/SYSCALL-ABI.md) ----
pub const SYS_WRITE: u64 = 1;
pub const SYS_GETPID: u64 = 2;
pub const SYS_YIELD: u64 = 3;
pub const SYS_EXIT: u64 = 4;
pub const SYS_READ: u64 = 5;
pub const SYS_BRK: u64 = 6;
pub const SYS_MMAP: u64 = 7;
pub const SYS_IPC_SEND: u64 = 8;
pub const SYS_IPC_RECV: u64 = 9;
pub const SYS_IPC_CREATE: u64 = 10;
pub const SYS_MUNMAP: u64 = 11;
pub const SYS_CLONE: u64 = 12;
pub const SYS_KILL: u64 = 13;
pub const SYS_FUTEX: u64 = 14;
pub const SYS_WAITPID: u64 = 15;
pub const SYS_SET_TLS: u64 = 16;
pub const SYS_SIGACTION: u64 = 17;
pub const SYS_SIGRETURN: u64 = 18;
pub const SYS_SIGPROCMASK: u64 = 19;
pub const SYS_UDP_SEND: u64 = 20;
pub const SYS_UDP_RECV: u64 = 21;
pub const SYS_DNS_RESOLVE: u64 = 22;
pub const SYS_NET_INFO: u64 = 23;
pub const SYS_FS_OPEN: u64 = 24;
pub const SYS_FS_READ: u64 = 25;
pub const SYS_FS_WRITE: u64 = 26;
pub const SYS_FS_CLOSE: u64 = 27;
pub const SYS_FS_SIZE: u64 = 28;
pub const SYS_TCP_CONNECT: u64 = 29;
pub const SYS_TCP_SEND: u64 = 30;
pub const SYS_TCP_RECV: u64 = 31;
pub const SYS_TCP_CLOSE: u64 = 32;
pub const SYS_GETUID: u64 = 33;
pub const SYS_SETUID: u64 = 34;
pub const SYS_GETGID: u64 = 35;
pub const SYS_SETGID: u64 = 36;
pub const SYS_FS_STAT: u64 = 37;
pub const SYS_FS_CHMOD: u64 = 38;
pub const SYS_FS_SYMLINK: u64 = 39;
pub const SYS_FS_READLINK: u64 = 40;
pub const SYS_LOGIN: u64 = 41;
pub const SYS_SPAWN: u64 = 42;
pub const SYS_DETACH: u64 = 43;

// ---- Spawn flags (v2.40.0) ----
/// Detached daemon: parent does not need to `waitpid`; the child is reaped automatically.
pub const SPAWN_DETACHED: u64 = 1;

// ---- File open flags (v2.32.0) ----
pub const O_RDONLY: u64 = 0;
pub const O_WRONLY: u64 = 1; // create + truncate

// ---- Signal handler sentinels (v2.27.0) ----
pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

// ---- Error codes (negative return values) ----
pub const ERR_INVALID_SYSCALL: i64 = -1;
pub const ERR_INVALID_ADDRESS: i64 = -2;
pub const ERR_INVALID_LENGTH: i64 = -3;
pub const ERR_PERMISSION_DENIED: i64 = -4;
pub const ERR_IO: i64 = -5;
pub const ERR_OUT_OF_MEMORY: i64 = -6;
pub const ERR_AGAIN: i64 = -7;

// ---- mmap protection bits ----
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;

// ---- Futex operations ----
pub const FUTEX_WAIT: u64 = 0;
pub const FUTEX_WAKE: u64 = 1;

// ---- Limits / constants ----
pub const MAX_WRITE_LEN: usize = 256;
pub const MAX_READ_LEN: usize = 256;
pub const MAX_IPC_MSG: usize = 128;
pub const USER_HEAP_BASE: u64 = 0x4020_0000;
pub const USER_HEAP_LIMIT: u64 = 0x4040_0000;
pub const USER_MMAP_BASE: u64 = 0x4050_0000;
pub const USER_MMAP_LIMIT: u64 = 0x4100_0000;

/// Raw 3-argument syscall.
#[inline(always)]
pub unsafe fn syscall3(num: u64, a1: u64, a2: u64, a3: u64) -> i64 {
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

/// Raw 4-argument syscall (4th argument in `r10`).
#[inline(always)]
pub unsafe fn syscall4(num: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") num as i64 => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall1(num: u64, a1: u64) -> i64 {
    unsafe { syscall3(num, a1, 0, 0) }
}

#[inline(always)]
pub unsafe fn syscall2(num: u64, a1: u64, a2: u64) -> i64 {
    unsafe { syscall3(num, a1, a2, 0) }
}

#[inline(always)]
fn result(value: i64) -> Result<u64, i64> {
    if value < 0 {
        Err(value)
    } else {
        Ok(value as u64)
    }
}

/// Writes a byte slice to the kernel serial console (`SYS_WRITE`, max 256 bytes).
pub fn write(bytes: &[u8]) -> Result<usize, i64> {
    let len = bytes.len().min(MAX_WRITE_LEN);
    if len == 0 {
        return Ok(0);
    }
    match result(unsafe { syscall3(SYS_WRITE, bytes.as_ptr() as u64, len as u64, 0) }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Convenience: writes a string, ignoring errors.
pub fn print(s: &str) {
    let _ = write(s.as_bytes());
}

/// Reads up to `buf.len()` bytes of keyboard/serial input (non-blocking, `SYS_READ`).
pub fn read(buf: &mut [u8]) -> Result<usize, i64> {
    let len = buf.len().min(MAX_READ_LEN);
    if len == 0 {
        return Ok(0);
    }
    match result(unsafe { syscall3(SYS_READ, buf.as_mut_ptr() as u64, len as u64, 0) }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Returns the current process/thread ID.
pub fn getpid() -> u64 {
    unsafe { syscall3(SYS_GETPID, 0, 0, 0) as u64 }
}

/// Cooperatively yields the CPU to the scheduler.
pub fn yield_now() {
    let _ = unsafe { syscall3(SYS_YIELD, 0, 0, 0) };
}

/// Terminates the current thread/process with `code`.
pub fn exit(code: i64) -> ! {
    let _ = unsafe { syscall3(SYS_EXIT, code as u64, 0, 0) };
    loop {
        core::hint::spin_loop();
    }
}

/// Adjusts the program break (heap). `end == 0` queries the current break.
pub fn brk(end: u64) -> Result<u64, i64> {
    result(unsafe { syscall3(SYS_BRK, end, 0, 0) })
}

/// Maps anonymous memory with `prot` (`PROT_READ|PROT_WRITE|PROT_EXEC`, W^X enforced).
pub fn mmap(addr_hint: u64, len: usize, prot: u64) -> Result<u64, i64> {
    result(unsafe { syscall3(SYS_MMAP, addr_hint, len as u64, prot) })
}

/// Unmaps previously mapped pages.
pub fn munmap(addr: u64, len: usize) -> Result<usize, i64> {
    match result(unsafe { syscall3(SYS_MUNMAP, addr, len as u64, 0) }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Creates a new private IPC channel owned by this process.
pub fn ipc_create() -> Result<u64, i64> {
    result(unsafe { syscall3(SYS_IPC_CREATE, 0, 0, 0) })
}

/// Sends a message on an IPC channel.
pub fn ipc_send(channel: u64, data: &[u8]) -> Result<usize, i64> {
    let len = data.len().min(MAX_IPC_MSG);
    if len == 0 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe { syscall3(SYS_IPC_SEND, channel, data.as_ptr() as u64, len as u64) }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Receives a message into `buf` (`Ok(None)` when the channel is empty).
pub fn ipc_recv(channel: u64, buf: &mut [u8]) -> Result<Option<usize>, i64> {
    let len = buf.len().min(MAX_IPC_MSG);
    if len == 0 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe { syscall3(SYS_IPC_RECV, channel, buf.as_mut_ptr() as u64, len as u64) }) {
        Ok(0) => Ok(None),
        Ok(n) => Ok(Some(n as usize)),
        Err(e) => Err(e),
    }
}

/// Creates a new thread sharing this address space, starting at `entry` with stack `stack_top`.
pub fn clone_thread(entry: u64, stack_top: u64) -> Result<u64, i64> {
    result(unsafe { syscall3(SYS_CLONE, entry, stack_top, 0) })
}

/// Sends signal `sig` (1..=31) to `pid`.
pub fn kill(pid: u64, sig: u64) -> Result<u64, i64> {
    result(unsafe { syscall3(SYS_KILL, pid, sig, 0) })
}

/// Waits until `pid` terminates and returns its exit code.
pub fn waitpid(pid: u64) -> Result<i64, i64> {
    match result(unsafe { syscall3(SYS_WAITPID, pid, 0, 0) }) {
        Ok(code) => Ok(code as i64),
        Err(e) => Err(e),
    }
}

/// Blocks while the `u32` at `addr` equals `expected`. Returns `Ok(())` once woken (or if the
/// value already changed, i.e. `-EAGAIN`).
pub fn futex_wait(addr: *const u32, expected: u32) -> Result<(), i64> {
    match result(unsafe { syscall3(SYS_FUTEX, addr as u64, FUTEX_WAIT, expected as u64) }) {
        Ok(_) => Ok(()),
        Err(ERR_AGAIN) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Sets this thread's TLS base (`IA32_FS_BASE`), restored on every context switch.
pub fn set_tls(base: u64) -> Result<(), i64> {
    match result(unsafe { syscall3(SYS_SET_TLS, base, 0, 0) }) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Wakes up to `count` waiters blocked on the futex word at `addr`.
pub fn futex_wake(addr: *const u32, count: u32) -> Result<usize, i64> {
    match result(unsafe { syscall3(SYS_FUTEX, addr as u64, FUTEX_WAKE, count as u64) }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Installs a user-space signal handler for `sig` (1..=31): `SIG_DFL`, `SIG_IGN`, or the
/// address of a function that must finish with [`sigreturn`]. Returns the previous handler.
pub fn sigaction(sig: u64, handler: u64) -> Result<u64, i64> {
    match result(unsafe { syscall3(SYS_SIGACTION, sig, handler, 0) }) {
        Ok(old) => Ok(old),
        Err(e) => Err(e),
    }
}

/// Replaces the blocked-signal bitmask and returns the previous mask.
pub fn sigprocmask(mask: u64) -> Result<u64, i64> {
    match result(unsafe { syscall3(SYS_SIGPROCMASK, mask, 0, 0) }) {
        Ok(old) => Ok(old),
        Err(e) => Err(e),
    }
}

/// Restores the context saved in the kernel-built signal frame at the current user stack
/// pointer. Called at the end of a signal handler instead of `ret`.
pub fn sigreturn() -> Result<(), i64> {
    match result(unsafe { syscall3(SYS_SIGRETURN, 0, 0, 0) }) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

// ---- Networking (v2.30.0) ----

/// Loopback IPv4 address (127.0.0.1, network byte order as `u32`).
pub const LOOPBACK_IP: u32 = 0x7F00_0001;
/// UDP echo service port on the loopback address.
pub const LOOPBACK_ECHO_PORT: u16 = 7777;
/// TCP echo service port on the loopback address (v2.33.0).
pub const LOOPBACK_TCP_PORT: u16 = 8080;
/// Loopback TCP echo service that drops the first data segment once (lossy link test).
pub const LOOPBACK_TCP_LOSSY_PORT: u16 = 8081;

/// Sends a UDP datagram from the per-process source port `50000 + PID` to
/// `dst_ip:dst_port` (IPv4 address in network byte order as `u32`).
pub fn udp_send(dst_ip: u32, dst_port: u16, data: &[u8]) -> Result<usize, i64> {
    if data.is_empty() || data.len() > 1472 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall4(
            SYS_UDP_SEND,
            dst_ip as u64,
            dst_port as u64,
            data.as_ptr() as u64,
            data.len() as u64,
        )
    }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Receives one UDP datagram addressed to `port` into `buf` (waits up to ~100 ms,
/// returning `ERR_AGAIN` when nothing arrived).
pub fn udp_recv(port: u16, buf: &mut [u8]) -> Result<usize, i64> {
    if buf.is_empty() || buf.len() > 1472 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall3(SYS_UDP_RECV, port as u64, buf.as_mut_ptr() as u64, buf.len() as u64)
    }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Resolves a DNS A record for `name`; returns the IPv4 address in host byte order
/// (`10.0.2.15` -> `0x0A00_020F`).
pub fn dns_resolve(name: &str) -> Result<u32, i64> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 {
        return Err(ERR_INVALID_LENGTH);
    }
    let mut ip = [0u8; 4];
    match result(unsafe {
        syscall3(
            SYS_DNS_RESOLVE,
            bytes.as_ptr() as u64,
            bytes.len() as u64,
            ip.as_mut_ptr() as u64,
        )
    }) {
        Ok(_) => Ok(u32::from_be_bytes(ip)),
        Err(e) => Err(e),
    }
}

/// Reads a 32-byte network status snapshot (see `docs/SYSCALL-ABI.md`).
pub fn net_info(out: &mut [u8; 32]) -> Result<usize, i64> {
    match result(unsafe { syscall2(SYS_NET_INFO, out.as_mut_ptr() as u64, 32) }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

// ---- VFS file descriptors (v2.32.0) ----

/// Opens a VFS path (`/ram/...`, `/fat/...`, `/ext2/...`) and returns a file descriptor.
/// `O_RDONLY` requires the file to exist; `O_WRONLY` creates or truncates it.
pub fn fs_open(path: &str, flags: u64) -> Result<usize, i64> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 72 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall3(SYS_FS_OPEN, bytes.as_ptr() as u64, bytes.len() as u64, flags)
    }) {
        Ok(fd) => Ok(fd as usize),
        Err(e) => Err(e),
    }
}

/// Reads up to `buf.len()` bytes from `fd`; returns 0 at end-of-file.
pub fn fs_read(fd: usize, buf: &mut [u8]) -> Result<usize, i64> {
    if buf.is_empty() || buf.len() > 4096 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall3(SYS_FS_READ, fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64)
    }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Appends `data` to the open write handle `fd`.
pub fn fs_write(fd: usize, data: &[u8]) -> Result<usize, i64> {
    if data.is_empty() || data.len() > 4096 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall3(SYS_FS_WRITE, fd as u64, data.as_ptr() as u64, data.len() as u64)
    }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Closes file descriptor `fd`.
pub fn fs_close(fd: usize) -> Result<(), i64> {
    match result(unsafe { syscall1(SYS_FS_CLOSE, fd as u64) }) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Returns the size in bytes of the file at `path`.
pub fn fs_size(path: &str) -> Result<usize, i64> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 72 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall2(SYS_FS_SIZE, bytes.as_ptr() as u64, bytes.len() as u64)
    }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

// ---- TCP connections (v2.33.0) ----

/// Active open to `dst_ip:dst_port` (currently supported for 127.0.0.1). Returns a
/// connection handle on success.
pub fn tcp_connect(dst_ip: u32, dst_port: u16) -> Result<usize, i64> {
    match result(unsafe { syscall2(SYS_TCP_CONNECT, dst_ip as u64, dst_port as u64) }) {
        Ok(h) => Ok(h as usize),
        Err(e) => Err(e),
    }
}

/// Sends up to 1400 bytes on an established TCP connection.
pub fn tcp_send(handle: usize, data: &[u8]) -> Result<usize, i64> {
    if data.is_empty() || data.len() > 1400 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall3(SYS_TCP_SEND, handle as u64, data.as_ptr() as u64, data.len() as u64)
    }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Receives up to `buf.len()` bytes from a TCP connection (returns 0 when the peer closed;
/// `ERR_AGAIN` when nothing arrived within ~500 ms, which also covers one RTO retransmit).
pub fn tcp_recv(handle: usize, buf: &mut [u8]) -> Result<usize, i64> {
    if buf.is_empty() || buf.len() > 1024 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall3(SYS_TCP_RECV, handle as u64, buf.as_mut_ptr() as u64, buf.len() as u64)
    }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

/// Sends FIN|ACK and releases the TCP connection.
pub fn tcp_close(handle: usize) -> Result<(), i64> {
    match result(unsafe { syscall1(SYS_TCP_CLOSE, handle as u64) }) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

// ---- Credentials, permissions and symlinks (v2.35.0) ----

/// File metadata returned by [`fs_stat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsStat {
    pub size: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    /// Stable synthetic inode number of the resolved path (v2.42.0).
    pub ino: u64,
}

/// Returns the calling process UID (0 = root).
pub fn getuid() -> u32 {
    unsafe { syscall3(SYS_GETUID, 0, 0, 0) as u32 }
}

/// Sets the calling process UID (root may switch to any UID; other users get `Err`).
pub fn setuid(uid: u32) -> Result<(), i64> {
    match result(unsafe { syscall1(SYS_SETUID, uid as u64) }) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Returns the calling process GID.
pub fn getgid() -> u32 {
    unsafe { syscall3(SYS_GETGID, 0, 0, 0) as u32 }
}

/// Sets the calling process GID (root or a member of the target group).
pub fn setgid(gid: u32) -> Result<(), i64> {
    match result(unsafe { syscall1(SYS_SETGID, gid as u64) }) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Returns metadata for `path` (follows symlinks).
pub fn fs_stat(path: &str) -> Result<FsStat, i64> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 72 {
        return Err(ERR_INVALID_LENGTH);
    }
    let mut raw = [0u8; 32];
    match result(unsafe {
        syscall3(SYS_FS_STAT, bytes.as_ptr() as u64, bytes.len() as u64, raw.as_mut_ptr() as u64)
    }) {
        Ok(_) => Ok(FsStat {
            size: u64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]),
            is_dir: raw[8] != 0,
            is_symlink: raw[9] != 0,
            uid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            gid: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            mode: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            ino: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        }),
        Err(e) => Err(e),
    }
}

/// Changes permission bits (owner or root only; RamFS).
pub fn fs_chmod(path: &str, mode: u32) -> Result<(), i64> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 72 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall3(SYS_FS_CHMOD, bytes.as_ptr() as u64, bytes.len() as u64, mode as u64)
    }) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Creates a symbolic link `link` (RamFS) pointing at `target`.
pub fn fs_symlink(target: &str, link: &str) -> Result<(), i64> {
    let tb = target.as_bytes();
    let lb = link.as_bytes();
    if tb.is_empty() || tb.len() > 64 || lb.is_empty() || lb.len() > 72 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall4(
            SYS_FS_SYMLINK,
            tb.as_ptr() as u64,
            tb.len() as u64,
            lb.as_ptr() as u64,
            lb.len() as u64,
        )
    }) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Reads the target of a symbolic link (does not follow it).
pub fn fs_readlink(path: &str, out: &mut [u8]) -> Result<usize, i64> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 72 || out.is_empty() || out.len() > 64 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall4(
            SYS_FS_READLINK,
            bytes.as_ptr() as u64,
            bytes.len() as u64,
            out.as_mut_ptr() as u64,
            out.len() as u64,
        )
    }) {
        Ok(n) => Ok(n as usize),
        Err(e) => Err(e),
    }
}

// ---- User accounts (v2.36.0) ----

/// Authenticates `name`/`password` against the kernel user account table and switches the
/// calling process's UID/GID to the matched account. Returns the UID on success.
pub fn login(name: &str, password: &str) -> Result<u32, i64> {
    let nb = name.as_bytes();
    let pb = password.as_bytes();
    if nb.is_empty() || nb.len() > 32 || pb.len() > 64 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall4(
            SYS_LOGIN,
            nb.as_ptr() as u64,
            nb.len() as u64,
            pb.as_ptr() as u64,
            pb.len() as u64,
        )
    }) {
        Ok(uid) => Ok(uid as u32),
        Err(e) => Err(e),
    }
}

// ---- Process creation, detached threads and kernel-allocated stacks (v2.40.0) ----

/// Spawns an initrd ELF (`"hello"`, `"fast"`, ...) as a child process that inherits the
/// caller's capabilities and UID/GID. `flags` bit 0 (`SPAWN_DETACHED`) makes the child a
/// background daemon that cannot be joined. Returns the child PID.
pub fn spawn(name: &str, flags: u64) -> Result<u64, i64> {
    let nb = name.as_bytes();
    if nb.is_empty() || nb.len() > 32 {
        return Err(ERR_INVALID_LENGTH);
    }
    match result(unsafe {
        syscall3(SYS_SPAWN, nb.as_ptr() as u64, nb.len() as u64, flags)
    }) {
        Ok(pid) => Ok(pid),
        Err(e) => Err(e),
    }
}

/// Detaches a thread (`tid`, or 0 for the calling thread): it cannot be joined with
/// [`waitpid`] and is reaped automatically when it exits.
pub fn detach(tid: u64) -> Result<(), i64> {
    match result(unsafe { syscall1(SYS_DETACH, tid) }) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

// ---- Stack canaries (v2.44.0) ----

/// Global stack canary guard read by compiler-inserted prologue checks
/// (`-Z stack-protector=strong`).
#[no_mangle]
pub static __stack_chk_guard: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0x5A5A_5A5A_DEAD_BEEF);

/// Called by compiler-inserted epilogue checks when a frame's canary was modified: writes
/// `STACK_CANARY_TRIPPED` to the console and terminates the process with exit code 134
/// (`SIGABRT`-style) using raw syscalls so the handler itself cannot recurse.
#[no_mangle]
pub extern "C" fn __stack_chk_fail() -> ! {
    let msg = b"STACK_CANARY_TRIPPED\n";
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") 1u64 => _,
            in("rdi") msg.as_ptr() as u64,
            in("rsi") msg.len() as u64,
            in("rdx") 0u64,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
        asm!(
            "syscall",
            inlateout("rax") 4u64 => _,
            in("rdi") 134u64,
            in("rsi") 0u64,
            in("rdx") 0u64,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    loop {
        core::hint::spin_loop();
    }
}
