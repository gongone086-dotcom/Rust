use crate::{cpu_security, gdt};
use core::arch::global_asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use x86_64::registers::model_specific::{Efer, EferFlags, LStar, Msr, SFMask, Star};
use x86_64::registers::rflags::RFlags;
use x86_64::VirtAddr;

/// Per-CPU current process kernel stack top used by `syscall_fast_entry`.
/// Updated atomically alongside `TSS.RSP0` on every context switch.
#[no_mangle]
pub static CURRENT_KERNEL_RSP: AtomicU64 = AtomicU64::new(0);

/// Scratch slot for saving the caller's user RSP across stack switch (single-CPU).
#[no_mangle]
pub static SAVED_USER_RSP: AtomicU64 = AtomicU64::new(0);

static MSR_ENABLED: AtomicBool = AtomicBool::new(false);

global_asm!(
    ".global syscall_fast_entry",
    "syscall_fast_entry:",
    // On SYSCALL entry:
    //   rcx = user RIP, r11 = user RFLAGS, rax = syscall number
    //   rdi = arg1, rsi = arg2, rdx = arg3, r10 = arg4
    //   IF/DF/TF/AC are cleared by IA32_FMASK.
    // Per the ABI, every user register except rax (and rcx/r11, clobbered by `syscall`)
    // is preserved across the call, so all of them are saved on the kernel stack.
    "mov [rip + SAVED_USER_RSP], rsp",
    "mov rsp, [rip + CURRENT_KERNEL_RSP]",
    // Saved user RSP is pushed FIRST so it sits deepest and is restored last with `pop rsp`
    // (no user register may be clobbered by the exit path, v2.40.0).
    "push qword ptr [rip + SAVED_USER_RSP]",
    "push r11",
    "push rcx",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "push rdi",
    "push rsi",
    "push rdx",
    "push r8",
    "push r9",
    "push r10",
    // 15 pushes (120 bytes) + 8 bytes pad keep RSP 16-byte aligned before `call`.
    "sub rsp, 8",
    // KPTI-lite: switch from the restricted Ring 3 CR3 to the full kernel CR3.
    "mov r9, [rip + CURRENT_KERNEL_CR3]",
    "test r9, r9",
    "jz 3f",
    "mov cr3, r9",
    "3:",
    // Publish the user return context for signal delivery (r9 is saved on the stack).
    "mov r9, rcx",
    "mov [rip + RET_RIP], r9",
    "mov r9, r11",
    "mov [rip + RET_RFLAGS], r9",
    "mov r9, [rip + SAVED_USER_RSP]",
    "mov [rip + RET_RSP], r9",
    "mov r9, rdi",
    "mov [rip + RET_RDI], r9",
    // Shift args to syscall_dispatch_c(num, arg1, arg2, arg3, arg4):
    //   rdi = rax, rsi = rdi, rdx = rsi, rcx = rdx, r8 = r10
    "mov r8, r10",
    "mov rcx, rdx",
    "mov rdx, rsi",
    "mov rsi, rdi",
    "mov rdi, rax",
    "cld",
    "call syscall_dispatch_c",
    "add rsp, 8",
    // Restore user registers (rdi may be replaced for signal delivery / SYS_SIGRETURN).
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdx",
    "pop rsi",
    "pop rdi",
    "mov rdi, [rip + RET_RDI]",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "pop rcx",
    "mov rcx, [rip + RET_RIP]",
    "pop r11",
    "mov r11, [rip + RET_RFLAGS]",
    // Guard against Intel non-canonical SYSRET RIP vulnerability:
    // canonical user RIP must satisfy bits [63:47] == 0 (r10 is preserved across the check).
    "push r10",
    "mov r10, rcx",
    "shr r10, 47",
    "test r10, r10",
    "pop r10",
    "jnz 2f",
    // Ensure IF=1 and DF=0, AC=0 in user RFLAGS.
    "btr r11, 10",
    "btr r11, 18",
    "bts r11, 9",
    // KPTI-lite: restore the restricted Ring 3 CR3 before returning to user mode.
    "push rax",
    "mov rax, [rip + CURRENT_USER_CR3]",
    "test rax, rax",
    "jz 4f",
    "mov cr3, rax",
    "4:",
    "pop rax",
    // Restore the user RSP directly from the deepest kernel-stack slot (keeps r9 intact).
    "pop rsp",
    "sysretq",
    // Fallback safe path if user supplied non-canonical RCX: terminate via kernel trap.
    "2:",
    "ud2",
);

extern "C" {
    fn syscall_fast_entry();
}

/// Configures `EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, and `IA32_FMASK` for fast `syscall`/`sysret`.
pub fn init() -> bool {
    if !cpu_security::syscall_ext_available() {
        return false;
    }
    let sel = gdt::selectors();

    // x86_64 GDT order in src/gdt.rs:
    //   0x08 kernel_code, 0x10 kernel_data, 0x18 user_data, 0x20 user_code
    // Note: x86_64::Star::write expects (cs_sysret, ss_sysret, cs_syscall, ss_syscall).
    // For AMD/Intel 64-bit SYSRET:
    //   STAR[63:48] = user_data_sel - 8 = 0x10 (so SS = +8 | 3 = 0x1b, CS = +16 | 3 = 0x23)
    //   STAR[47:32] = kernel_code_sel = 0x08 (so CS = 0x08, SS = 0x10)
    // We write IA32_STAR directly to match our exact GDT order cleanly.
    let star_val = ((sel.kernel_code_selector.0 as u64) << 32)
        | (((sel.kernel_data_selector.0 as u64) | 3) << 48);

    // Silence unused import warning cleanly by referencing Star::read in debug assertion only.
    let _ = Star::read;

    unsafe {
        let mut star_msr = Msr::new(0xC000_0081);
        star_msr.write(star_val);
        LStar::write(VirtAddr::new(syscall_fast_entry as *const () as usize as u64));
        // Mask IF, DF, TF, and AC on SYSCALL entry.
        SFMask::write(
            RFlags::INTERRUPT_FLAG
                | RFlags::DIRECTION_FLAG
                | RFlags::TRAP_FLAG
                | RFlags::ALIGNMENT_CHECK,
        );
        Efer::update(|flags| {
            flags.insert(EferFlags::SYSTEM_CALL_EXTENSIONS);
        });
    }

    MSR_ENABLED.store(true, Ordering::Release);
    true
}

pub fn set_kernel_stack(rsp0: u64) {
    CURRENT_KERNEL_RSP.store(rsp0 & !0xFu64, Ordering::Release);
}
