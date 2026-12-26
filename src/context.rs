use core::arch::global_asm;

/// Callee-saved System V AMD64 registers + `RFLAGS` used for kernel context switches.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CpuContext {
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rsp: u64,
    pub rflags: u64,
}

impl CpuContext {
    pub const fn empty() -> Self {
        Self {
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rsp: 0,
            // Bit 1 is architectural 1. Keep IF clear until the target context enables it.
            rflags: 0x002,
        }
    }
}

global_asm!(
    ".global switch_context_raw",
    "switch_context_raw:",
    // rdi = old CpuContext*, rsi = new const CpuContext*
    "mov [rdi + 0x00], rbx",
    "mov [rdi + 0x08], rbp",
    "mov [rdi + 0x10], r12",
    "mov [rdi + 0x18], r13",
    "mov [rdi + 0x20], r14",
    "mov [rdi + 0x28], r15",
    "mov [rdi + 0x30], rsp",
    "pushfq",
    "pop rax",
    "mov [rdi + 0x38], rax",
    "mov rbx, [rsi + 0x00]",
    "mov rbp, [rsi + 0x08]",
    "mov r12, [rsi + 0x10]",
    "mov r13, [rsi + 0x18]",
    "mov r14, [rsi + 0x20]",
    "mov r15, [rsi + 0x28]",
    "mov rsp, [rsi + 0x30]",
    "mov rax, [rsi + 0x38]",
    "push rax",
    "popfq",
    "ret",
    // First-entry trampoline for scheduler-managed Ring 3 processes.
    // Expects RSP to point directly at a prepared 5-qword iretq frame:
    //   [rip, cs, rflags, user_rsp, user_ss]
    // Zeroes all GPRs to prevent leaking kernel pointers/data to Ring 3.
    ".global user_mode_trampoline",
    "user_mode_trampoline:",
    "xor rax, rax",
    "xor rbx, rbx",
    "xor rcx, rcx",
    "xor rdx, rdx",
    "xor rsi, rsi",
    "xor rdi, rdi",
    "xor rbp, rbp",
    "xor r8, r8",
    "xor r9, r9",
    "xor r10, r10",
    "xor r11, r11",
    "xor r12, r12",
    "xor r13, r13",
    "xor r14, r14",
    "xor r15, r15",
    // KPTI-lite: enter user mode with the restricted Ring 3 CR3 (CURRENT_USER_CR3).
    "mov rax, [rip + CURRENT_USER_CR3]",
    "test rax, rax",
    "jz 1f",
    "mov cr3, rax",
    "1:",
    "xor rax, rax",
    "iretq",
);

extern "C" {
    fn switch_context_raw(old: *mut CpuContext, new: *const CpuContext);
    pub fn user_mode_trampoline() -> !;
}

/// Switches CPU execution context (callee-saved registers, `RFLAGS`, stack pointer, and RIP).
///
/// # Safety
/// - `old` and `new` must point to valid, non-overlapping `CpuContext` structs.
/// - No spinlock `Mutex` may be held across this call.
pub unsafe fn switch_context(old: *mut CpuContext, new: *const CpuContext) {
    unsafe {
        switch_context_raw(old, new);
    }
}
