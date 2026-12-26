//! Stack canaries (v2.44.0).
//!
//! The kernel is compiled with `-Z stack-protector=strong`, so rustc emits a canary load in
//! every function prologue and a comparison against `__stack_chk_guard` in the epilogue,
//! calling `__stack_chk_fail` when the saved copy was modified. This module provides the
//! guard symbol (randomized from the CSPRNG at boot), the failure handler, and a probe that
//! verifies the compiler actually placed the guard in a protected stack frame.

use crate::{cpu_security, security_log, serial};
use core::sync::atomic::{AtomicU64, Ordering};

/// Global stack canary read by compiler-inserted prologue checks. It lives in `.data`
/// (interior mutability) so `init()` can randomize it before user code runs.
#[no_mangle]
pub static __stack_chk_guard: AtomicU64 = AtomicU64::new(0x5A5A_5A5A_DEAD_BEEF);

/// Called by compiler-inserted epilogue checks when a frame's canary was modified.
#[no_mangle]
pub extern "C" fn __stack_chk_fail() -> ! {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::SecurityViolation,
        0,
        "Kernel stack canary failure",
    );
    serial::_print_panic(format_args!(
        "[CANARY] kernel stack smashing detected — halting\n"
    ));
    loop {
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

/// Randomizes the canary guard from the CSPRNG (never zero). Returns the new guard.
/// `#[inline(always)]` is required: a separate protected frame would load the old guard in
/// its prologue and compare against the new one in its epilogue, tripping itself.
#[inline(always)]
pub fn init() -> u64 {
    let mut g = cpu_security::random_u64();
    if g == 0 {
        g = 0xA5A5_5A5A_1234_5678;
    }
    __stack_chk_guard.store(g, Ordering::Release);
    g
}

/// Current canary guard value.
pub fn guard() -> u64 {
    __stack_chk_guard.load(Ordering::Acquire)
}

/// Probe: a canary-protected function (local array) whose stack frame must hold the current
/// guard value somewhere above its buffer. Returns true when the guard is found in the frame.
#[inline(never)]
fn canary_probe() -> bool {
    let buf = [0u8; 16];
    let g = guard();
    let base = buf.as_ptr() as *const u64;
    let mut found = false;
    unsafe {
        for i in 0..12 {
            if core::ptr::read_volatile(base.add(i)) == g {
                found = true;
                break;
            }
        }
    }
    core::hint::black_box(&buf);
    found
}

/// Self-test: guard is non-zero and the compiler-inserted canary is present in a frame.
pub fn self_test() -> bool {
    guard() != 0 && canary_probe()
}
