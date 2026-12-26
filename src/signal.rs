//! User-space signal handlers (v2.27.0).
//!
//! ABI:
//! - `SYS_SIGACTION(sig, handler)`: `handler == 0` (SIG_DFL) keeps the default action
//!   (terminate with exit code 128 + sig), `handler == 1` (SIG_IGN) ignores the signal, any
//!   other value is a user-space function address. Returns the previous handler.
//! - `SYS_SIGPROCMASK(mask)`: replaces the blocked-signal bitmask and returns the old mask.
//! - Delivery happens when returning to Ring 3 (syscall exit or timer IRQ): the kernel writes
//!   a 48-byte `SigFrame` below the user stack pointer
//!     `[0] saved RIP, [8] saved RSP, [16] saved RFLAGS, [24] old mask, [32] signal,
//!      [40] saved RDI`
//!   and resumes user code at `handler` with `RDI = signal` and `RSP = frame base` (16-byte
//!   aligned). The delivered signal is added to the blocked mask while the handler runs.
//! - The handler must end with `SYS_SIGRETURN` (no return address is pushed). The kernel reads
//!   the frame back and restores RIP/RSP/RFLAGS/RDI and the previous signal mask.

use crate::{memory, process, security_log, serial};
use core::sync::atomic::{AtomicU64, Ordering};

#[allow(dead_code)]
pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;
/// Size of the user-space signal frame (see module docs for the layout).
pub const SIGFRAME_SIZE: usize = 48;

/// Return-frame slots published by the assembly syscall stubs before calling
/// `syscall_dispatch_c` and applied again after it returns (single CPU, IF=0 at entry/exit).
#[no_mangle]
pub static RET_RIP: AtomicU64 = AtomicU64::new(0);
#[no_mangle]
pub static RET_RSP: AtomicU64 = AtomicU64::new(0);
#[no_mangle]
pub static RET_RFLAGS: AtomicU64 = AtomicU64::new(0);
#[no_mangle]
pub static RET_RDI: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
pub struct UserReturnFrame {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub rdi: u64,
}

pub fn capture_return_frame() -> UserReturnFrame {
    UserReturnFrame {
        rip: RET_RIP.load(Ordering::Relaxed),
        rsp: RET_RSP.load(Ordering::Relaxed),
        rflags: RET_RFLAGS.load(Ordering::Relaxed),
        rdi: RET_RDI.load(Ordering::Relaxed),
    }
}

pub fn commit_return_frame(frame: &UserReturnFrame) {
    RET_RIP.store(frame.rip, Ordering::Relaxed);
    RET_RSP.store(frame.rsp, Ordering::Relaxed);
    RET_RFLAGS.store(frame.rflags, Ordering::Relaxed);
    RET_RDI.store(frame.rdi, Ordering::Relaxed);
}

fn user_range_ok(addr: u64) -> bool {
    (memory::USER_SPACE_START..memory::USER_SPACE_END).contains(&addr)
}

/// Writes the signal frame into the user stack and redirects `frame` to `handler`.
fn build_user_frame(
    frame: &mut UserReturnFrame,
    sig: u64,
    handler: u64,
    old_mask: u64,
) -> bool {
    if !user_range_ok(frame.rsp) || !user_range_ok(handler) {
        return false;
    }
    let Some(base) = frame.rsp.checked_sub(SIGFRAME_SIZE as u64).map(|v| v & !0xF) else {
        return false;
    };
    if !user_range_ok(base) {
        return false;
    }
    let mut buf = [0u8; SIGFRAME_SIZE];
    buf[0..8].copy_from_slice(&frame.rip.to_le_bytes());
    buf[8..16].copy_from_slice(&frame.rsp.to_le_bytes());
    buf[16..24].copy_from_slice(&frame.rflags.to_le_bytes());
    buf[24..32].copy_from_slice(&old_mask.to_le_bytes());
    buf[32..40].copy_from_slice(&sig.to_le_bytes());
    buf[40..48].copy_from_slice(&frame.rdi.to_le_bytes());
    if memory::copy_to_user(base, &buf).is_err() {
        return false;
    }
    frame.rsp = base;
    frame.rip = handler;
    frame.rdi = sig;
    true
}

fn log_delivery(sig: u64, handler: u64, via_irq: bool) {
    let pid = process::current_pid().map(|p| p.0 as u64).unwrap_or(0);
    security_log::record(
        security_log::Severity::Info,
        security_log::EventKind::ProcessEvent,
        (pid << 32) | sig,
        "Signal delivered to user handler",
    );
    serial::_print_panic(format_args!(
        "[SIGNAL] PID {} delivering signal {} to user handler 0x{:x}{}\n",
        pid,
        sig,
        handler,
        if via_irq { " (irq)" } else { "" }
    ));
}

/// Delivers pending handled signals before returning to Ring 3 from a syscall.
/// Returns the number of handlers entered (bounded to 4 per return).
pub fn deliver_pending(frame: &mut UserReturnFrame) -> usize {
    if !process::current_is_user() {
        return 0;
    }
    let mut delivered = 0usize;
    for _ in 0..4 {
        let Some((sig, handler)) = process::peek_deliverable_signal() else {
            break;
        };
        let old_mask = process::current_sig_mask();
        let _ = process::take_signal(sig);
        if !build_user_frame(frame, sig, handler, old_mask) {
            process::rollback_signal(sig, old_mask);
            break;
        }
        log_delivery(sig, handler, false);
        delivered += 1;
    }
    delivered
}

/// Asynchronous delivery from the timer interrupt for an interrupted Ring 3 context.
/// Returns the new `(rip, rsp)` when a handler was entered.
pub fn deliver_from_interrupt(rip: u64, rsp: u64, rflags: u64) -> Option<(u64, u64)> {
    if !process::current_is_user() {
        return None;
    }
    let (sig, handler) = process::peek_deliverable_signal()?;
    let old_mask = process::current_sig_mask();
    let _ = process::take_signal(sig);
    let mut frame = UserReturnFrame {
        rip,
        rsp,
        rflags,
        rdi: 0,
    };
    if !build_user_frame(&mut frame, sig, handler, old_mask) {
        process::rollback_signal(sig, old_mask);
        return None;
    }
    log_delivery(sig, handler, true);
    Some((frame.rip, frame.rsp))
}

/// `SYS_SIGRETURN`: restores the user context saved in the signal frame at the current
/// user stack pointer and the previous signal mask.
pub fn sigreturn(frame: &mut UserReturnFrame) -> Result<(), &'static str> {
    let mut buf = [0u8; SIGFRAME_SIZE];
    if memory::copy_from_user(frame.rsp, &mut buf).is_err() {
        return Err("invalid signal frame pointer");
    }
    let word = |off: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[off..off + 8]);
        u64::from_le_bytes(b)
    };
    let rip = word(0);
    let rsp = word(8);
    let rflags = word(16);
    let old_mask = word(24);
    let old_rdi = word(40);
    if !user_range_ok(rip) || !user_range_ok(rsp) {
        return Err("signal frame restores non-user context");
    }
    frame.rip = rip;
    frame.rsp = rsp;
    // Never let sigreturn enable single-step tracing or disable interrupts in user mode.
    frame.rflags = (rflags & !(1u64 << 8)) | (1u64 << 9);
    frame.rdi = old_rdi;
    process::restore_sig_mask(old_mask);
    security_log::record(
        security_log::Severity::Info,
        security_log::EventKind::ProcessEvent,
        rip,
        "SYS_SIGRETURN restored user context",
    );
    Ok(())
}
