use crate::{fd, ipc, keyboard, memory, net, process, security_log, serial, signal, tcp, users, vfs};
use x86_64::VirtAddr;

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

pub const MAX_WRITE_LEN: usize = 256;
pub const MAX_READ_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum SyscallError {
    InvalidSyscall = -1,
    InvalidAddress = -2,
    InvalidLength = -3,
    PermissionDenied = -4,
    IoError = -5,
    OutOfMemory = -6,
    Again = -7,
}

/// C ABI entry point invoked by both `int 0x80` (`interrupts.rs`) and fast `syscall` (`syscall_msr.rs`).
#[no_mangle]
pub extern "C" fn syscall_dispatch_c(
    number: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> u64 {
    // Capture the user return context published by the syscall entry stub so a pending
    // handled signal (or SYS_SIGRETURN) can rewrite RIP/RSP/RFLAGS/RDI before we return.
    let mut frame = signal::capture_return_frame();
    let result = if number == SYS_SIGRETURN {
        if !process::current_has_cap(number) {
            Err(SyscallError::PermissionDenied)
        } else {
            signal::sigreturn(&mut frame)
                .map(|_| 0u64)
                .map_err(|_| SyscallError::InvalidAddress)
        }
    } else {
        dispatch(number, arg1, arg2, arg3, arg4)
    };
    let value = match result {
        Ok(val) => val,
        Err(err) => err as i64 as u64,
    };
    // Deliver any pending signal with a user handler before returning to Ring 3.
    signal::deliver_pending(&mut frame);
    signal::commit_return_frame(&frame);
    value
}

/// Dispatches a syscall with capability allowlist enforcement, SMAP-safe user copies,
/// and strict `W^X` validation.
pub fn dispatch(
    number: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<u64, SyscallError> {
    if !matches!(
        number,
        SYS_WRITE
            | SYS_GETPID
            | SYS_YIELD
            | SYS_EXIT
            | SYS_READ
            | SYS_BRK
            | SYS_MMAP
            | SYS_IPC_SEND
            | SYS_IPC_RECV
            | SYS_IPC_CREATE
            | SYS_MUNMAP
            | SYS_CLONE
            | SYS_KILL
            | SYS_FUTEX
            | SYS_WAITPID
            | SYS_SET_TLS
            | SYS_SIGACTION
            | SYS_SIGRETURN
            | SYS_SIGPROCMASK
            | SYS_UDP_SEND
            | SYS_UDP_RECV
            | SYS_DNS_RESOLVE
            | SYS_NET_INFO
            | SYS_FS_OPEN
            | SYS_FS_READ
            | SYS_FS_WRITE
            | SYS_FS_CLOSE
            | SYS_FS_SIZE
            | SYS_TCP_CONNECT
            | SYS_TCP_SEND
            | SYS_TCP_RECV
            | SYS_TCP_CLOSE
            | SYS_GETUID
            | SYS_SETUID
            | SYS_GETGID
            | SYS_SETGID
            | SYS_FS_STAT
            | SYS_FS_CHMOD
            | SYS_FS_SYMLINK
            | SYS_FS_READLINK
            | SYS_LOGIN
            | SYS_SPAWN
            | SYS_DETACH
    ) {
        security_log::record(
            security_log::Severity::Warning,
            security_log::EventKind::Syscall,
            number,
            "Unknown syscall rejected",
        );
        return Err(SyscallError::InvalidSyscall);
    }

    if !process::current_has_cap(number) {
        security_log::record(
            security_log::Severity::Warning,
            security_log::EventKind::SecurityViolation,
            number,
            "Syscall denied by process capability allowlist",
        );
        return Err(SyscallError::PermissionDenied);
    }

    match number {
        SYS_WRITE => {
            let len = arg2 as usize;
            if len == 0 || len > MAX_WRITE_LEN {
                security_log::record(
                    security_log::Severity::Warning,
                    security_log::EventKind::SecurityViolation,
                    arg2,
                    "SYS_WRITE rejected: invalid length",
                );
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; MAX_WRITE_LEN];
            if memory::copy_from_user(arg1, &mut kbuf[..len]).is_err() {
                security_log::record(
                    security_log::Severity::Critical,
                    security_log::EventKind::SecurityViolation,
                    arg1,
                    "SYS_WRITE rejected: unmapped/kernel/overflow user pointer",
                );
                return Err(SyscallError::InvalidAddress);
            }
            if let Ok(text) = core::str::from_utf8(&kbuf[..len]) {
                serial::_print_panic(format_args!("[USER] {}", text));
            }
            Ok(len as u64)
        }
        SYS_GETPID => {
            let pid = process::current_pid().map(|p| p.0 as u64).unwrap_or(0);
            Ok(pid)
        }
        SYS_YIELD => {
            process::yield_now();
            Ok(0)
        }
        SYS_EXIT => {
            let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
            if pid == 0 {
                return Err(SyscallError::PermissionDenied);
            }
            let code = arg1 as i64;
            security_log::record(
                security_log::Severity::Info,
                security_log::EventKind::ProcessEvent,
                ((pid as u64) << 32) | (code as u32 as u64),
                "Ring 3 process exited via SYS_EXIT",
            );
            serial::_print_panic(format_args!(
                "[PROC] PID {} exited cleanly (code={})\n",
                pid, code
            ));
            process::exit_current(code)
        }
        SYS_READ => {
            let max_len = (arg2 as usize).min(MAX_READ_LEN);
            if max_len == 0 {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; MAX_READ_LEN];
            let mut count = 0usize;
            while count < max_len {
                // Use the unified input source (PS/2 keyboard + IRQ4 COM1 RX + COM1 poll)
                // so Ring 3 programs receive serial input exactly like the kernel shell.
                if let Some(byte) = keyboard::pop_input_byte() {
                    kbuf[count] = byte;
                    count += 1;
                } else {
                    break;
                }
            }
            if count > 0 && memory::copy_to_user(arg1, &kbuf[..count]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            Ok(count as u64)
        }
        SYS_BRK => process::current_brk(arg1).map_err(|_| SyscallError::OutOfMemory),
        SYS_MMAP => {
            let len = arg2 as usize;
            let prot = arg3;
            // Enforce W^X before touching the process address space so the policy also
            // holds for kernel/bootstrap callers (e.g. self-test) without a user CR3.
            if (prot & memory::PROT_WRITE) != 0 && (prot & memory::PROT_EXEC) != 0 {
                security_log::record(
                    security_log::Severity::Critical,
                    security_log::EventKind::SecurityViolation,
                    prot,
                    "SYS_MMAP denied: W^X violation",
                );
                return Err(SyscallError::PermissionDenied);
            }
            match process::current_mmap(arg1, len, prot) {
                Ok(addr) => Ok(addr),
                Err(msg) if msg.contains("W^X") => {
                    security_log::record(
                        security_log::Severity::Critical,
                        security_log::EventKind::SecurityViolation,
                        prot,
                        "SYS_MMAP denied: W^X violation",
                    );
                    Err(SyscallError::PermissionDenied)
                }
                Err(_) => Err(SyscallError::OutOfMemory),
            }
        }
        SYS_FUTEX => {
            // SYS_FUTEX(addr, op, val): op 0 = WAIT(addr, expected), op 1 = WAKE(addr, count)
            let addr = arg1;
            let op = arg2;
            let val = arg3;
            let mut word = [0u8; 4];
            if memory::copy_from_user(addr, &mut word).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let current = u32::from_le_bytes(word);
            match op {
                0 => {
                    if current != val as u32 {
                        return Err(SyscallError::Again);
                    }
                    if !process::futex_block(addr) {
                        return Err(SyscallError::PermissionDenied);
                    }
                    process::yield_now();
                    Ok(0)
                }
                1 => {
                    let count = (val as usize).min(1024) as u32;
                    Ok(process::futex_wake(addr, count) as u64)
                }
                _ => Err(SyscallError::InvalidLength),
            }
        }
        SYS_SET_TLS => {
            // SYS_SET_TLS(base): set this thread's IA32_FS_BASE (TLS pointer).
            let base = arg1;
            if base != 0
                && (base < memory::USER_SPACE_START || base >= memory::USER_SPACE_END)
            {
                return Err(SyscallError::InvalidAddress);
            }
            if !process::set_current_fs_base(base) {
                return Err(SyscallError::PermissionDenied);
            }
            Ok(0)
        }
        SYS_SIGACTION => {
            // SYS_SIGACTION(sig, handler): 0 = default, 1 = ignore, else user handler address.
            process::set_signal_handler(arg1, arg2)
                .map_err(|_| SyscallError::InvalidAddress)
        }
        SYS_SIGPROCMASK => {
            // SYS_SIGPROCMASK(mask): replace the blocked-signal mask, return the old mask.
            Ok(process::set_current_sig_mask(arg1))
        }
        SYS_SIGRETURN => Err(SyscallError::InvalidSyscall),
        SYS_UDP_SEND => {
            // SYS_UDP_SEND(dst_ip, dst_port, ptr, len): send a UDP datagram from the
            // per-process source port 50000 + PID.
            let dst_ip = arg1 as u32;
            let dst_port = arg2 as u16;
            let len = arg4 as usize;
            if len == 0 || len > 1472 {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = alloc::vec![0u8; len];
            if memory::copy_from_user(arg3, &mut kbuf[..len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
            let src_port = 50000u16.wrapping_add((pid as u16) & 0x0FFF);
            if net::udp_send(dst_ip, src_port, dst_port, &kbuf[..len]) {
                Ok(len as u64)
            } else {
                Err(SyscallError::IoError)
            }
        }
        SYS_UDP_RECV => {
            // SYS_UDP_RECV(port, ptr, max_len): receive one UDP datagram on `port`.
            let port = arg1 as u16;
            let max_len = arg3 as usize;
            if max_len == 0 || max_len > 1472 {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = alloc::vec![0u8; max_len];
            match net::udp_recv(port, &mut kbuf[..max_len], 100) {
                Some((_sip, _sport, n)) => {
                    if memory::copy_to_user(arg2, &kbuf[..n]).is_err() {
                        return Err(SyscallError::InvalidAddress);
                    }
                    Ok(n as u64)
                }
                None => Err(SyscallError::Again),
            }
        }
        SYS_DNS_RESOLVE => {
            // SYS_DNS_RESOLVE(name_ptr, name_len, out_ip_ptr): resolve an A record into
            // a 4-byte network-order IPv4 address.
            let name_len = arg2 as usize;
            if name_len == 0 || name_len > 253 {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; 253];
            if memory::copy_from_user(arg1, &mut kbuf[..name_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let Ok(name) = core::str::from_utf8(&kbuf[..name_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            match net::dns_resolve(name, 3000) {
                Some(ip) => {
                    if memory::copy_to_user(arg3, &ip.to_be_bytes()).is_err() {
                        return Err(SyscallError::InvalidAddress);
                    }
                    Ok(0)
                }
                None => Err(SyscallError::IoError),
            }
        }
        SYS_NET_INFO => {
            // SYS_NET_INFO(out_ptr, out_len): 32-byte network status snapshot:
            // [0..4] ip, [4..8] gw, [8..12] dns, [12..18] mac, [18] link_up,
            // [19] dhcp_ok, [20] arp_ok, [21] icmp_ok, [22] dns_ok, [23] present,
            // [24..28] lease_secs, [28..32] dns_ip (all u32 big-endian).
            if (arg2 as usize) < 32 {
                return Err(SyscallError::InvalidLength);
            }
            let st = net::status();
            let mut info = [0u8; 32];
            info[0..4].copy_from_slice(&st.ip.to_be_bytes());
            info[4..8].copy_from_slice(&st.gateway.to_be_bytes());
            info[8..12].copy_from_slice(&st.dns.to_be_bytes());
            info[12..18].copy_from_slice(&st.mac);
            info[18] = st.link_up as u8;
            info[19] = st.dhcp_ok as u8;
            info[20] = st.arp_ok as u8;
            info[21] = st.icmp_ok as u8;
            info[22] = st.dns_ok as u8;
            info[23] = st.present as u8;
            info[24..28].copy_from_slice(&st.lease_secs.to_be_bytes());
            info[28..32].copy_from_slice(&st.dns_ip.to_be_bytes());
            if memory::copy_to_user(arg1, &info).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            Ok(32)
        }
        SYS_FS_OPEN => {
            // SYS_FS_OPEN(path_ptr, path_len, flags): flags 0 = read-only, 1 = create/truncate
            // for writing. Returns the file descriptor index.
            let path_len = arg2 as usize;
            if path_len == 0 || path_len > fd::MAX_PATH {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; fd::MAX_PATH];
            if memory::copy_from_user(arg1, &mut kbuf[..path_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let Ok(path) = core::str::from_utf8(&kbuf[..path_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
            let uid = process::current_uid();
            let gid = process::current_gid();
            match fd::open(pid, uid, gid, path, arg3) {
                Ok(handle) => Ok(handle as u64),
                Err(e) if e.contains("permission") => Err(SyscallError::PermissionDenied),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_FS_READ => {
            // SYS_FS_READ(fd, buf_ptr, max_len): reads up to max_len bytes (0 = EOF).
            let handle = arg1 as usize;
            let max_len = arg3 as usize;
            if max_len == 0 || max_len > fd::MAX_FILE_SIZE {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = alloc::vec![0u8; max_len];
            let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
            match fd::read(pid, handle, &mut kbuf[..max_len]) {
                Ok(0) => Ok(0),
                Ok(n) => {
                    if memory::copy_to_user(arg2, &kbuf[..n]).is_err() {
                        return Err(SyscallError::InvalidAddress);
                    }
                    Ok(n as u64)
                }
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_FS_WRITE => {
            // SYS_FS_WRITE(fd, buf_ptr, len): appends len bytes to the open file.
            let handle = arg1 as usize;
            let len = arg3 as usize;
            if len == 0 || len > fd::MAX_FILE_SIZE {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = alloc::vec![0u8; len];
            if memory::copy_from_user(arg2, &mut kbuf[..len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
            match fd::write(pid, handle, &kbuf[..len]) {
                Ok(n) => Ok(n as u64),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_FS_CLOSE => {
            // SYS_FS_CLOSE(fd): closes the descriptor.
            let handle = arg1 as usize;
            let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
            match fd::close(pid, handle) {
                Ok(()) => Ok(0),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_FS_SIZE => {
            // SYS_FS_SIZE(path_ptr, path_len): returns the file size in bytes.
            let path_len = arg2 as usize;
            if path_len == 0 || path_len > fd::MAX_PATH {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; fd::MAX_PATH];
            if memory::copy_from_user(arg1, &mut kbuf[..path_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let Ok(path) = core::str::from_utf8(&kbuf[..path_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            match fd::size(path) {
                Ok(size) => Ok(size as u64),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_TCP_CONNECT => {
            // SYS_TCP_CONNECT(dst_ip, dst_port): active open (SYN -> SYN-ACK -> ACK).
            // Returns the connection handle on success.
            let dst_ip = arg1 as u32;
            let dst_port = arg2 as u16;
            if dst_ip == 0 || dst_port == 0 {
                return Err(SyscallError::InvalidLength);
            }
            let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
            match tcp::connect(pid, dst_ip, dst_port, 1000) {
                Some(handle) => Ok(handle as u64),
                None => Err(SyscallError::IoError),
            }
        }
        SYS_TCP_SEND => {
            // SYS_TCP_SEND(handle, ptr, len): queue data on an established connection.
            let handle = arg1 as usize;
            let len = arg3 as usize;
            if len == 0 || len > 1400 {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = alloc::vec![0u8; len];
            if memory::copy_from_user(arg2, &mut kbuf[..len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
            match tcp::send(pid, handle, &kbuf[..len]) {
                Ok(n) => Ok(n as u64),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_TCP_RECV => {
            // SYS_TCP_RECV(handle, ptr, max_len): receive up to max_len bytes (0 = peer closed).
            let handle = arg1 as usize;
            let max_len = arg3 as usize;
            if max_len == 0 || max_len > 1024 {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = alloc::vec![0u8; max_len];
            let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
            // Allow enough time for at least one RTO retransmission (120 ms) plus the reply.
            match tcp::recv(pid, handle, &mut kbuf[..max_len], 500) {
                Ok(0) => Ok(0),
                Ok(n) => {
                    if memory::copy_to_user(arg2, &kbuf[..n]).is_err() {
                        return Err(SyscallError::InvalidAddress);
                    }
                    Ok(n as u64)
                }
                Err(_) => Err(SyscallError::Again),
            }
        }
        SYS_TCP_CLOSE => {
            // SYS_TCP_CLOSE(handle): send FIN|ACK and release the connection.
            let handle = arg1 as usize;
            let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
            match tcp::close(pid, handle) {
                Ok(()) => Ok(0),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_GETUID => Ok(process::current_uid() as u64),
        SYS_SETUID => match process::set_current_uid(arg1 as u32) {
            Ok(()) => Ok(0),
            Err(_) => Err(SyscallError::PermissionDenied),
        },
        SYS_GETGID => Ok(process::current_gid() as u64),
        SYS_SETGID => match process::set_current_gid(arg1 as u32) {
            Ok(()) => Ok(0),
            Err(_) => Err(SyscallError::PermissionDenied),
        },
        SYS_FS_STAT => {
            // SYS_FS_STAT(path_ptr, path_len, out_ptr): 32-byte metadata snapshot:
            // [0..8] size u64 LE, [8] is_dir, [9] is_symlink, [12..16] uid u32 LE,
            // [16..20] gid u32 LE, [20..24] mode u32 LE, [24..32] ino u64 LE (v2.42.0).
            let path_len = arg2 as usize;
            if path_len == 0 || path_len > fd::MAX_PATH {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; fd::MAX_PATH];
            if memory::copy_from_user(arg1, &mut kbuf[..path_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let Ok(path) = core::str::from_utf8(&kbuf[..path_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            match vfs::stat(path) {
                Ok(st) => {
                    let mut out = [0u8; 32];
                    out[0..8].copy_from_slice(&(st.size as u64).to_le_bytes());
                    out[8] = st.is_dir as u8;
                    out[9] = st.is_symlink as u8;
                    out[12..16].copy_from_slice(&st.uid.to_le_bytes());
                    out[16..20].copy_from_slice(&st.gid.to_le_bytes());
                    out[20..24].copy_from_slice(&st.mode.to_le_bytes());
                    out[24..32].copy_from_slice(&st.ino.to_le_bytes());
                    if memory::copy_to_user(arg3, &out).is_err() {
                        return Err(SyscallError::InvalidAddress);
                    }
                    Ok(0)
                }
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_FS_CHMOD => {
            // SYS_FS_CHMOD(path_ptr, path_len, mode): owner or root changes mode bits.
            let path_len = arg2 as usize;
            if path_len == 0 || path_len > fd::MAX_PATH {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; fd::MAX_PATH];
            if memory::copy_from_user(arg1, &mut kbuf[..path_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let Ok(path) = core::str::from_utf8(&kbuf[..path_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            let uid = process::current_uid();
            match fd::chmod(uid, path, arg3 as u32) {
                Ok(()) => Ok(0),
                Err(e) if e.contains("permission") => Err(SyscallError::PermissionDenied),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_FS_SYMLINK => {
            // SYS_FS_SYMLINK(target_ptr, target_len, link_ptr, link_len): create a symlink.
            let target_len = arg2 as usize;
            let link_len = arg4 as usize;
            if target_len == 0 || target_len > 64 || link_len == 0 || link_len > fd::MAX_PATH {
                return Err(SyscallError::InvalidLength);
            }
            let mut tbuf = [0u8; 64];
            if memory::copy_from_user(arg1, &mut tbuf[..target_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let mut lbuf = [0u8; fd::MAX_PATH];
            if memory::copy_from_user(arg3, &mut lbuf[..link_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let Ok(target) = core::str::from_utf8(&tbuf[..target_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            let Ok(link) = core::str::from_utf8(&lbuf[..link_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            let uid = process::current_uid();
            let gid = process::current_gid();
            match vfs::symlink(target, link, uid, gid) {
                Ok(()) => Ok(0),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_FS_READLINK => {
            // SYS_FS_READLINK(path_ptr, path_len, out_ptr, out_len): read a symlink target.
            let path_len = arg2 as usize;
            let out_len = arg4 as usize;
            if path_len == 0 || path_len > fd::MAX_PATH || out_len == 0 || out_len > 64 {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; fd::MAX_PATH];
            if memory::copy_from_user(arg1, &mut kbuf[..path_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let Ok(path) = core::str::from_utf8(&kbuf[..path_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            match vfs::readlink(path) {
                Ok(target) => {
                    let n = target.len().min(out_len);
                    if memory::copy_to_user(arg3, &target[..n]).is_err() {
                        return Err(SyscallError::InvalidAddress);
                    }
                    Ok(n as u64)
                }
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_LOGIN => {
            // SYS_LOGIN(name_ptr, name_len, pass_ptr, pass_len): authenticate against the
            // user account table and switch this process's UID/GID to the matched account.
            let name_len = arg2 as usize;
            let pass_len = arg4 as usize;
            if name_len == 0 || name_len > 32 || pass_len > 64 {
                return Err(SyscallError::InvalidLength);
            }
            let mut nbuf = [0u8; 32];
            if memory::copy_from_user(arg1, &mut nbuf[..name_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let mut pbuf = [0u8; 64];
            if pass_len > 0 && memory::copy_from_user(arg3, &mut pbuf[..pass_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let Ok(name) = core::str::from_utf8(&nbuf[..name_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            let Ok(pass) = core::str::from_utf8(&pbuf[..pass_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            match users::authenticate(name, pass) {
                Some((uid, gid)) => {
                    process::set_current_credentials(uid, gid);
                    security_log::record(
                        security_log::Severity::Info,
                        security_log::EventKind::ProcessEvent,
                        uid as u64,
                        "User login succeeded",
                    );
                    serial::_print_panic(format_args!(
                        "[LOGIN] uid={} ({}) logged in\n",
                        uid, name
                    ));
                    Ok(uid as u64)
                }
                None => {
                    security_log::record(
                        security_log::Severity::Warning,
                        security_log::EventKind::SecurityViolation,
                        0,
                        "User login failed",
                    );
                    Err(SyscallError::PermissionDenied)
                }
            }
        }
        SYS_SPAWN => {
            // SYS_SPAWN(name_ptr, name_len, flags): spawn an initrd ELF as a child process
            // that inherits the caller's capabilities and UID/GID. flags bit 0 = detached
            // daemon (no waitpid needed; reaped automatically). Returns the child PID.
            let name_len = arg2 as usize;
            if name_len == 0 || name_len > 32 {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; 32];
            if memory::copy_from_user(arg1, &mut kbuf[..name_len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let Ok(name) = core::str::from_utf8(&kbuf[..name_len]) else {
                return Err(SyscallError::InvalidAddress);
            };
            let Some((fname, bytes)) = crate::initrd::lookup(name) else {
                return Err(SyscallError::InvalidLength);
            };
            let caps = process::current_caps();
            let uid = process::current_uid();
            let gid = process::current_gid();
            let detached = (arg3 & 1) != 0;
            match process::spawn_user_elf_owned(fname, bytes, caps, true, uid, gid) {
                Ok((pid, _entry, _rsp)) => {
                    if detached {
                        let _ = process::detach(pid);
                    }
                    let parent = process::current_pid().map(|p| p.0).unwrap_or(0);
                    serial::_print_panic(format_args!(
                        "[SPAWN] parent={} spawned '{}' pid={} detached={}\n",
                        parent, name, pid.0, detached
                    ));
                    Ok(pid.0 as u64)
                }
                Err(_) => Err(SyscallError::OutOfMemory),
            }
        }
        SYS_DETACH => {
            // SYS_DETACH(tid): detach a thread (tid 0 = self) so it cannot be joined and is
            // reaped automatically when it exits.
            let tid = arg1 as u32;
            let target = if tid == 0 {
                process::current_pid().map(|p| p.0).unwrap_or(0)
            } else {
                tid
            };
            if target == 0 {
                return Err(SyscallError::InvalidLength);
            }
            match process::detach(process::ProcessId(target)) {
                Ok(()) => Ok(0),
                Err(_) => Err(SyscallError::PermissionDenied),
            }
        }
        SYS_WAITPID => {
            let pid = arg1 as u32;
            if pid == 0 {
                return Err(SyscallError::InvalidLength);
            }
            match process::wait_pid(process::ProcessId(pid)) {
                Ok(code) => Ok(code as u64),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_KILL => {
            // SYS_KILL(pid, sig): send signal `sig` (1..=31) to process `pid`.
            let target = arg1 as u32;
            let sig = arg2;
            if target == 0 || sig == 0 || sig > 31 {
                return Err(SyscallError::InvalidLength);
            }
            let caller = process::current_pid().map(|p| p.0).unwrap_or(0);
            match process::send_signal(process::ProcessId(target), sig) {
                Ok(terminated) => {
                    if terminated && target == caller {
                        // Self-signal with terminate action: switch away immediately.
                        process::exit_current(128 + sig as i64);
                    }
                    Ok(0)
                }
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_CLONE => {
            // SYS_CLONE(entry, stack_top): create a Ring 3 thread sharing this address space.
            // stack_top == 0 lets the kernel allocate a 16 KiB thread stack with guard page.
            let entry = arg1;
            let stack_top = arg2;
            let bad_stack = stack_top != 0
                && (stack_top <= memory::USER_SPACE_START
                    || stack_top > memory::USER_SPACE_END
                    || (stack_top & 0xF) != 0);
            if entry < memory::USER_SPACE_START || entry >= memory::USER_SPACE_END || bad_stack {
                return Err(SyscallError::InvalidAddress);
            }
            // The entry page must be mapped in the caller's address space.
            if memory::translate_addr(VirtAddr::new(entry & !0xFFF)).is_none() {
                return Err(SyscallError::InvalidAddress);
            }
            match process::spawn_thread(entry, stack_top) {
                Ok(pid) => Ok(pid.0 as u64),
                Err(e) => {
                    serial::_print_panic(format_args!("[CLONE] spawn_thread failed: {}\n", e));
                    Err(SyscallError::OutOfMemory)
                }
            }
        }
        SYS_MUNMAP => process::current_munmap(arg1, arg2 as usize)
            .map(|n| n as u64)
            .map_err(|_| SyscallError::InvalidAddress),
        SYS_IPC_CREATE => {
            let owner = process::current_pid().map(|p| p.0).unwrap_or(0);
            ipc::create_channel(owner)
                .map(|id| id as u64)
                .map_err(|_| SyscallError::OutOfMemory)
        }
        SYS_IPC_SEND => {
            let channel_id = arg1 as usize;
            let ptr = arg2;
            let len = arg3 as usize;
            if len == 0 || len > ipc::MAX_MSG_SIZE {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; ipc::MAX_MSG_SIZE];
            if memory::copy_from_user(ptr, &mut kbuf[..len]).is_err() {
                return Err(SyscallError::InvalidAddress);
            }
            let sender = process::current_pid().map(|p| p.0).unwrap_or(0);
            match ipc::send(channel_id, sender, &kbuf[..len]) {
                Ok(n) => Ok(n as u64),
                Err(msg) if msg == "permission denied" => Err(SyscallError::PermissionDenied),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        SYS_IPC_RECV => {
            let channel_id = arg1 as usize;
            let ptr = arg2;
            let max_len = (arg3 as usize).min(ipc::MAX_MSG_SIZE);
            if max_len == 0 {
                return Err(SyscallError::InvalidLength);
            }
            let caller = process::current_pid().map(|p| p.0).unwrap_or(0);
            // Copy directly from the queued message into user memory. The IPC layer only
            // dequeues the message when the full payload fits and `copy_to_user` succeeds,
            // so invalid pointers or small buffers never lose or truncate messages.
            match ipc::recv_with(channel_id, caller, max_len, |msg| {
                memory::copy_to_user(ptr, msg).is_ok()
            }) {
                Ok(None) => Ok(0),
                Ok(Some((_sender, n))) => Ok(n as u64),
                Err(ipc::RecvError::BufferTooSmall) => Err(SyscallError::InvalidLength),
                Err(ipc::RecvError::UserCopyFailed) => Err(SyscallError::InvalidAddress),
                Err(ipc::RecvError::PermissionDenied) => Err(SyscallError::PermissionDenied),
                Err(_) => Err(SyscallError::IoError),
            }
        }
        _ => Err(SyscallError::InvalidSyscall),
    }
}

/// Non-destructive boot self-test verifying pointer validation, overflow safety,
/// W^X mmap rejection, PID query, and unknown syscall rejection.
pub fn self_test() -> (bool, bool, bool, bool, bool) {
    let kernel_ptr_blocked = dispatch(SYS_WRITE, 0xb8000, 8, 0, 0) == Err(SyscallError::InvalidAddress);
    let unmapped_gap_blocked = dispatch(SYS_WRITE, memory::USER_CODE_PAGE + 4096, 8, 0, 0)
        == Err(SyscallError::InvalidAddress);
    let addr_overflow_blocked =
        dispatch(SYS_WRITE, u64::MAX - 4, 16, 0, 0) == Err(SyscallError::InvalidAddress);
    // W^X rejection: PROT_WRITE (2) | PROT_EXEC (4) must be denied.
    let wx_blocked = dispatch(SYS_MMAP, 0, 4096, 6, 0) == Err(SyscallError::PermissionDenied);
    let unknown_blocked = dispatch(999, 0, 0, 0, 0) == Err(SyscallError::InvalidSyscall);

    (
        kernel_ptr_blocked,
        unmapped_gap_blocked,
        addr_overflow_blocked,
        wx_blocked,
        unknown_blocked,
    )
}

/// Self-test proving `SYS_IPC_RECV` never loses or truncates messages when the user pointer
/// is invalid or the receive buffer is too small, exercised through the real dispatcher.
pub fn self_test_ipc_safety() -> bool {
    let payload = b"ipc-safety";
    let send_ptr = memory::USER_CODE_PAGE;
    let Some(phys) = memory::translate_addr(VirtAddr::new(send_ptr)) else {
        return false;
    };
    let dst = (memory::phys_mem_offset() + phys.as_u64()).as_mut_ptr::<u8>();
    unsafe {
        core::ptr::copy_nonoverlapping(payload.as_ptr(), dst, payload.len());
    }

    // Queue one message on the shared channel 0.
    if dispatch(SYS_IPC_SEND, 0, send_ptr, payload.len() as u64, 0) != Ok(payload.len() as u64) {
        return false;
    }

    // 1. Invalid (kernel) destination pointer: rejected, message stays queued.
    let invalid_dst = dispatch(SYS_IPC_RECV, 0, 0xb8000, 64, 0) == Err(SyscallError::InvalidAddress);
    // 2. Too-small user buffer: rejected (no truncation), message stays queued.
    let small_dst =
        dispatch(SYS_IPC_RECV, 0, memory::USER_STACK_PAGE, 4, 0) == Err(SyscallError::InvalidLength);
    // 3. Valid receive delivers the complete payload into user memory.
    let recv_ok =
        dispatch(SYS_IPC_RECV, 0, memory::USER_STACK_PAGE, 64, 0) == Ok(payload.len() as u64);
    let Some(phys) = memory::translate_addr(VirtAddr::new(memory::USER_STACK_PAGE)) else {
        return false;
    };
    let src = (memory::phys_mem_offset() + phys.as_u64()).as_ptr::<u8>();
    let data_ok = unsafe { core::slice::from_raw_parts(src, payload.len()) == payload };
    // 4. Queue is now empty: the next receive reports 0 bytes.
    let empty_ok = dispatch(SYS_IPC_RECV, 0, memory::USER_STACK_PAGE, 64, 0) == Ok(0);

    invalid_dst && small_dst && recv_ok && data_ok && empty_ok
}
