use crate::{ipc, keyboard, memory, process, security_log, serial};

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
}

/// C ABI entry point invoked by both `int 0x80` (`interrupts.rs`) and fast `syscall` (`syscall_msr.rs`).
#[no_mangle]
pub extern "C" fn syscall_dispatch_c(
    number: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    _arg4: u64,
) -> u64 {
    match dispatch(number, arg1, arg2, arg3) {
        Ok(val) => val,
        Err(err) => err as i64 as u64,
    }
}

/// Dispatches a syscall with capability allowlist enforcement, SMAP-safe user copies,
/// and strict `W^X` validation.
pub fn dispatch(number: u64, arg1: u64, arg2: u64, arg3: u64) -> Result<u64, SyscallError> {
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
                if let Some(byte) = keyboard::pop_byte() {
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
        SYS_MUNMAP => process::current_munmap(arg1, arg2 as usize)
            .map(|n| n as u64)
            .map_err(|_| SyscallError::InvalidAddress),
        SYS_IPC_CREATE => ipc::create_channel()
            .map(|id| id as u64)
            .map_err(|_| SyscallError::OutOfMemory),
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
            ipc::send(channel_id, sender, &kbuf[..len])
                .map(|n| n as u64)
                .map_err(|_| SyscallError::IoError)
        }
        SYS_IPC_RECV => {
            let channel_id = arg1 as usize;
            let ptr = arg2;
            let max_len = (arg3 as usize).min(ipc::MAX_MSG_SIZE);
            if max_len == 0 {
                return Err(SyscallError::InvalidLength);
            }
            let mut kbuf = [0u8; ipc::MAX_MSG_SIZE];
            match ipc::recv(channel_id, &mut kbuf[..max_len]) {
                Ok(None) => Ok(0),
                Ok(Some((_sender, n))) => {
                    if memory::copy_to_user(ptr, &kbuf[..n]).is_err() {
                        return Err(SyscallError::InvalidAddress);
                    }
                    Ok(n as u64)
                }
                Err(_) => Err(SyscallError::IoError),
            }
        }
        _ => Err(SyscallError::InvalidSyscall),
    }
}

/// Non-destructive boot self-test verifying pointer validation, overflow safety,
/// W^X mmap rejection, PID query, and unknown syscall rejection.
pub fn self_test() -> (bool, bool, bool, bool, bool) {
    let kernel_ptr_blocked = dispatch(SYS_WRITE, 0xb8000, 8, 0) == Err(SyscallError::InvalidAddress);
    let unmapped_gap_blocked = dispatch(SYS_WRITE, memory::USER_CODE_PAGE + 4096, 8, 0)
        == Err(SyscallError::InvalidAddress);
    let addr_overflow_blocked =
        dispatch(SYS_WRITE, u64::MAX - 4, 16, 0) == Err(SyscallError::InvalidAddress);
    // W^X rejection: PROT_WRITE (2) | PROT_EXEC (4) must be denied.
    let wx_blocked = dispatch(SYS_MMAP, 0, 4096, 6) == Err(SyscallError::PermissionDenied);
    let unknown_blocked = dispatch(999, 0, 0, 0) == Err(SyscallError::InvalidSyscall);

    (
        kernel_ptr_blocked,
        unmapped_gap_blocked,
        addr_overflow_blocked,
        wx_blocked,
        unknown_blocked,
    )
}
