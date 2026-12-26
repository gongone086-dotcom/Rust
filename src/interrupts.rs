use crate::{gdt, hlt_loop, ioapic, keyboard, process, security_log, serial, user_mode, vga_buffer};
use core::arch::global_asm;
use lazy_static::lazy_static;
use pic8259::ChainedPics;
use spin::Mutex;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame, PageFaultErrorCode};
use x86_64::{PrivilegeLevel, VirtAddr};

/// PIC interrupt offsets mapped right after CPU exceptions (0..31).
pub const PIC_1_OFFSET: u8 = 32;
pub const PIC_2_OFFSET: u8 = PIC_1_OFFSET + 8;

pub static PICS: Mutex<ChainedPics> =
    Mutex::new(unsafe { ChainedPics::new(PIC_1_OFFSET, PIC_2_OFFSET) });

// Legacy `int 0x80` syscall gate saving caller registers, clearing DF, aligning RSP to 16 bytes,
// forwarding (rax, rdi, rsi, rdx, r10) to `syscall_dispatch_c`, returning result in `rax`.
global_asm!(
    ".global syscall_entry",
    "syscall_entry:",
    "cld",
    "push rcx",
    "push rdx",
    "push rsi",
    "push rdi",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "sub rsp, 8",
    // KPTI-lite: switch from the restricted Ring 3 CR3 to the full kernel CR3.
    "mov r9, [rip + CURRENT_KERNEL_CR3]",
    "test r9, r9",
    "jz 3f",
    "mov cr3, r9",
    "3:",
    // Publish the user return context for signal delivery (r9 is already saved on the stack).
    // Stack layout: [rsp+40]=saved rdi, [rsp+72]=iret RIP, [rsp+88]=iret RFLAGS, [rsp+96]=iret RSP.
    "mov r9, [rsp + 96]",
    "mov [rip + RET_RSP], r9",
    "mov r9, [rsp + 72]",
    "mov [rip + RET_RIP], r9",
    "mov r9, [rsp + 88]",
    "mov [rip + RET_RFLAGS], r9",
    "mov r9, [rsp + 40]",
    "mov [rip + RET_RDI], r9",
    // Shift args -> (rdi=rax, rsi=rdi, rdx=rsi, rcx=rdx, r8=r10)
    "mov r8, r10",
    "mov rcx, rdx",
    "mov rdx, rsi",
    "mov rsi, rdi",
    "mov rdi, rax",
    "call syscall_dispatch_c",
    "add rsp, 8",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdi",
    "pop rsi",
    "pop rdx",
    "pop rcx",
    // Apply any return-context changes (signal handler entry or SYS_SIGRETURN).
    "push rcx",
    "push r11",
    // After the two pushes: [rsp+16]=iret RIP, [rsp+32]=iret RFLAGS, [rsp+40]=iret RSP.
    "mov rcx, [rip + RET_RIP]",
    "mov [rsp + 16], rcx",
    "mov rcx, [rip + RET_RFLAGS]",
    "mov [rsp + 32], rcx",
    "mov rcx, [rip + RET_RSP]",
    "mov [rsp + 40], rcx",
    "pop r11",
    "pop rcx",
    "mov rdi, [rip + RET_RDI]",
    // KPTI-lite: restore the restricted Ring 3 CR3 before returning to user mode.
    "push rax",
    "mov rax, [rip + CURRENT_USER_CR3]",
    "test rax, rax",
    "jz 4f",
    "mov cr3, rax",
    "4:",
    "pop rax",
    "iretq",
);

extern "C" {
    fn syscall_entry();
}

#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum InterruptIndex {
    Timer = PIC_1_OFFSET,
    Keyboard,
    Serial1 = PIC_1_OFFSET + 4,
    Mouse = PIC_2_OFFSET + 4,
}

impl InterruptIndex {
    fn as_u8(self) -> u8 {
        self as u8
    }

    fn as_usize(self) -> usize {
        usize::from(self.as_u8())
    }
}

lazy_static! {
    static ref IDT: InterruptDescriptorTable = {
        let mut idt = InterruptDescriptorTable::new();

        // CPU exceptions (vectors 0..20)
        idt.divide_error.set_handler_fn(divide_error_handler);
        idt.debug.set_handler_fn(debug_handler);
        idt.breakpoint.set_handler_fn(breakpoint_handler);
        idt.overflow.set_handler_fn(overflow_handler);
        idt.bound_range_exceeded
            .set_handler_fn(bound_range_exceeded_handler);
        idt.invalid_opcode.set_handler_fn(invalid_opcode_handler);
        idt.device_not_available
            .set_handler_fn(device_not_available_handler);
        idt.invalid_tss.set_handler_fn(invalid_tss_handler);
        idt.segment_not_present
            .set_handler_fn(segment_not_present_handler);
        idt.stack_segment_fault
            .set_handler_fn(stack_segment_fault_handler);
        idt.general_protection_fault
            .set_handler_fn(general_protection_fault_handler);
        idt.page_fault.set_handler_fn(page_fault_handler);
        idt.x87_floating_point
            .set_handler_fn(x87_floating_point_handler);
        idt.alignment_check.set_handler_fn(alignment_check_handler);
        idt.simd_floating_point
            .set_handler_fn(simd_floating_point_handler);

        // Separate IST stacks for unrecoverable faults
        unsafe {
            idt.double_fault
                .set_handler_fn(double_fault_handler)
                .set_stack_index(gdt::DOUBLE_FAULT_IST_INDEX);
            idt.non_maskable_interrupt
                .set_handler_fn(nmi_handler)
                .set_stack_index(gdt::NMI_IST_INDEX);
            idt.machine_check
                .set_handler_fn(machine_check_handler)
                .set_stack_index(gdt::MACHINE_CHECK_IST_INDEX);
        }

        // Hardware IRQs
        idt[InterruptIndex::Timer.as_usize()].set_handler_fn(timer_interrupt_handler);
        idt[InterruptIndex::Keyboard.as_usize()].set_handler_fn(keyboard_interrupt_handler);
        idt[InterruptIndex::Serial1.as_usize()].set_handler_fn(serial1_interrupt_handler);
        idt[InterruptIndex::Mouse.as_usize()].set_handler_fn(mouse_interrupt_handler);

        // Local APIC spurious interrupt vector (no EOI required).
        idt[usize::from(ioapic::SPURIOUS_VECTOR)].set_handler_fn(spurious_interrupt_handler);
        // SMP inter-processor interrupt vectors (fixed delivery IPIs from other CPUs).
        idt[usize::from(crate::smp::IPI_VECTOR_RESCHEDULE)]
            .set_handler_fn(ipi_reschedule_handler);
        idt[usize::from(crate::smp::IPI_VECTOR_TLB)].set_handler_fn(ipi_tlb_shootdown_handler);
        // PCI MSI delivery vector (programmed by pci::enable_msi; v2.43.0).
        idt[usize::from(crate::msi::MSI_TEST_VECTOR)].set_handler_fn(msi_interrupt_handler);

        // Legacy Ring 3 syscall gate (int 0x80)
        unsafe {
            idt[usize::from(user_mode::SYSCALL_INT_VECTOR)]
                .set_handler_addr(VirtAddr::new(syscall_entry as *const () as usize as u64))
                .set_privilege_level(PrivilegeLevel::Ring3);
        }

        idt
    };
}

/// Loads IDT, initializes chained 8259 PICs (used until `ioapic::enable_apic_mode()` switches
/// delivery to the Local APIC + I/O APIC), and enables COM1 RX IRQ4.
pub fn init() {
    IDT.load();
    unsafe {
        let mut pics = PICS.lock();
        pics.initialize();
        let [m1, m2] = pics.read_masks();
        // Unmask IRQ0 (timer), IRQ1 (keyboard), IRQ2 (cascade for IRQ12 mouse), IRQ4 (COM1 RX)
        // on the master PIC, and IRQ4 (PS/2 mouse, IRQ12) on the slave PIC.
        pics.write_masks(m1 & !((1 << 0) | (1 << 1) | (1 << 2) | (1 << 4)), m2 & !(1 << 4));
    }
    serial::enable_rx_interrupt();
}

fn emit_fault_safe(title: &str, code: u64, stack_frame: &InterruptStackFrame) {
    x86_64::instructions::interrupts::disable();
    vga_buffer::try_set_color(vga_buffer::Color::LightRed, vga_buffer::Color::Black);
    vga_buffer::_print_panic(format_args!("\n[FAULT] {} (code=0x{:x})\n", title, code));
    serial::_print_panic(format_args!(
        "\n[FAULT] {} (code=0x{:x})\n{:#?}\n",
        title, code, stack_frame
    ));
}

fn handle_ring3_or_halt(title: &'static str, vector: i64, code: u64, stack_frame: &InterruptStackFrame) {
    crate::memory::enter_kernel_cr3();
    let from_user = (stack_frame.code_segment & 0b11) == 3;
    let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
    security_log::record_crash(security_log::CrashInfo {
        kind: title,
        vector: vector as u64,
        error_code: code,
        rip: stack_frame.instruction_pointer.as_u64(),
        cr2: 0,
        cr3: crate::memory::current_cr3_phys().as_u64(),
        pid,
    });
    if from_user {
        vga_buffer::_print_panic(format_args!(
            "\n[ISOLATION] Ring 3 PID {} fault '{}' (code=0x{:x}) — terminated\n",
            pid, title, code
        ));
        serial::_print_panic(format_args!(
            "\n[ISOLATION] Ring 3 PID {} fault '{}' (code=0x{:x}) — kernel alive\n",
            pid, title, code
        ));
        if pid != 0 {
            process::exit_current(128 + vector);
        }
    } else {
        emit_fault_safe(title, code, stack_frame);
    }
    hlt_loop();
}

extern "x86-interrupt" fn divide_error_handler(stack_frame: InterruptStackFrame) {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::Interrupt,
        stack_frame.instruction_pointer.as_u64(),
        "Divide Error (#DE)",
    );
    handle_ring3_or_halt("DIVIDE ERROR (#DE)", 0, 0, &stack_frame);
}

extern "x86-interrupt" fn debug_handler(stack_frame: InterruptStackFrame) {
    security_log::record(
        security_log::Severity::Warning,
        security_log::EventKind::Interrupt,
        stack_frame.instruction_pointer.as_u64(),
        "Debug Exception (#DB)",
    );
    serial::_print_panic(format_args!("[EXCEPTION] DEBUG (#DB)\n{:#?}\n", stack_frame));
}

extern "x86-interrupt" fn breakpoint_handler(stack_frame: InterruptStackFrame) {
    security_log::record(
        security_log::Severity::Warning,
        security_log::EventKind::Interrupt,
        stack_frame.instruction_pointer.as_u64(),
        "Breakpoint (int3) handled",
    );
    vga_buffer::_print_panic(format_args!("[INT3] Breakpoint exception handled cleanly\n"));
    serial::_print_panic(format_args!("[EXCEPTION] BREAKPOINT\n{:#?}\n", stack_frame));
}

extern "x86-interrupt" fn overflow_handler(stack_frame: InterruptStackFrame) {
    security_log::record(
        security_log::Severity::Warning,
        security_log::EventKind::Interrupt,
        stack_frame.instruction_pointer.as_u64(),
        "Overflow Exception (#OF)",
    );
    handle_ring3_or_halt("OVERFLOW (#OF)", 4, 0, &stack_frame);
}

extern "x86-interrupt" fn bound_range_exceeded_handler(stack_frame: InterruptStackFrame) {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::SecurityViolation,
        stack_frame.instruction_pointer.as_u64(),
        "Bound Range Exceeded (#BR)",
    );
    handle_ring3_or_halt("BOUND RANGE EXCEEDED (#BR)", 5, 0, &stack_frame);
}

extern "x86-interrupt" fn invalid_opcode_handler(stack_frame: InterruptStackFrame) {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::SecurityViolation,
        stack_frame.instruction_pointer.as_u64(),
        "Invalid Opcode (#UD)",
    );
    handle_ring3_or_halt("INVALID OPCODE (#UD)", 6, 0, &stack_frame);
}

extern "x86-interrupt" fn device_not_available_handler(stack_frame: InterruptStackFrame) {
    security_log::record(
        security_log::Severity::Warning,
        security_log::EventKind::Interrupt,
        stack_frame.instruction_pointer.as_u64(),
        "Device Not Available (#NM)",
    );
    handle_ring3_or_halt("DEVICE NOT AVAILABLE (#NM)", 7, 0, &stack_frame);
}

extern "x86-interrupt" fn nmi_handler(stack_frame: InterruptStackFrame) {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::Interrupt,
        0,
        "Non-Maskable Interrupt (#NMI)",
    );
    serial::_print_panic(format_args!("[NMI] Non-maskable interrupt\n{:#?}\n", stack_frame));
}

extern "x86-interrupt" fn invalid_tss_handler(stack_frame: InterruptStackFrame, error_code: u64) {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::SecurityViolation,
        error_code,
        "Invalid TSS (#TS)",
    );
    emit_fault_safe("INVALID TSS (#TS)", error_code, &stack_frame);
    hlt_loop();
}

extern "x86-interrupt" fn segment_not_present_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::SecurityViolation,
        error_code,
        "Segment Not Present (#NP)",
    );
    emit_fault_safe("SEGMENT NOT PRESENT (#NP)", error_code, &stack_frame);
    hlt_loop();
}

extern "x86-interrupt" fn stack_segment_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::SecurityViolation,
        error_code,
        "Stack Segment Fault (#SS)",
    );
    handle_ring3_or_halt("STACK SEGMENT FAULT (#SS)", 12, error_code, &stack_frame);
}

extern "x86-interrupt" fn double_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) -> ! {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::SecurityViolation,
        error_code,
        "Double Fault (#DF)",
    );
    emit_fault_safe("DOUBLE FAULT (#DF)", error_code, &stack_frame);
    hlt_loop();
}

extern "x86-interrupt" fn page_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: PageFaultErrorCode,
) {
    use x86_64::registers::control::Cr2;

    crate::memory::enter_kernel_cr3();
    let addr = Cr2::read();
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::SecurityViolation,
        addr.as_u64(),
        "Page Fault (#PF)",
    );
    let pf_present = error_code.contains(PageFaultErrorCode::PROTECTION_VIOLATION);
    let pf_write = error_code.contains(PageFaultErrorCode::CAUSED_BY_WRITE);
    let pf_ifetch = error_code.contains(PageFaultErrorCode::INSTRUCTION_FETCH);
    let pf_user = error_code.contains(PageFaultErrorCode::USER_MODE);
    let from_user = (stack_frame.code_segment & 0b11) == 3;
    security_log::record_crash(security_log::CrashInfo {
        kind: "page_fault",
        vector: 14,
        error_code: error_code.bits(),
        rip: stack_frame.instruction_pointer.as_u64(),
        cr2: addr.as_u64(),
        cr3: crate::memory::current_cr3_phys().as_u64(),
        pid: process::current_pid().map(|p| p.0).unwrap_or(0),
    });

    serial::_print_panic(format_args!(
        "[PF_DETAIL] PF_ADDR=0x{:x} PF_PRESENT={} PF_WRITE={} PF_IFETCH={} PF_USER={}\n",
        addr.as_u64(),
        pf_present,
        pf_write,
        pf_ifetch,
        pf_user
    ));

    #[cfg(feature = "test-ro-fault")]
    {
        let ok = addr.as_u64() == crate::memory::READ_ONLY_TEST_PAGE && pf_present && pf_write;
        crate::qemu::exit_qemu(if ok {
            crate::qemu::QemuExitCode::Success
        } else {
            crate::qemu::QemuExitCode::Failed
        });
    }

    #[cfg(feature = "test-nx-fault")]
    {
        let ok = addr.as_u64() == crate::memory::NX_DATA_PAGE && pf_present && pf_ifetch;
        crate::qemu::exit_qemu(if ok {
            crate::qemu::QemuExitCode::Success
        } else {
            crate::qemu::QemuExitCode::Failed
        });
    }

    #[cfg(feature = "test-smap-fault")]
    {
        // Under SMAP, a supervisor read of a present USER_ACCESSIBLE page without STAC faults
        // with PF_PRESENT=true, PF_USER=false.
        let ok = addr.as_u64() == crate::memory::USER_STACK_PAGE && pf_present && !pf_user;
        serial::_print_panic(format_args!("[SMAP_TEST] verified={}\n", ok));
        crate::qemu::exit_qemu(if ok {
            crate::qemu::QemuExitCode::Success
        } else {
            crate::qemu::QemuExitCode::Failed
        });
    }

    #[cfg(feature = "test-kguard-fault")]
    {
        let guard = crate::memory::KERNEL_STACK_ARENA_BASE
            + crate::memory::KERNEL_STACK_SLOT_STRIDE;
        let ok = addr.as_u64() == guard && !pf_present;
        serial::_print_panic(format_args!("[KGUARD_TEST] verified={}\n", ok));
        crate::qemu::exit_qemu(if ok {
            crate::qemu::QemuExitCode::Success
        } else {
            crate::qemu::QemuExitCode::Failed
        });
    }

    if from_user {
        let pid = process::current_pid().map(|p| p.0).unwrap_or(0);
        vga_buffer::_print_panic(format_args!(
            "\n[ISOLATION] Ring 3 PID {} PAGE FAULT addr={:?} code={:?} — terminated\n",
            pid, addr, error_code
        ));
        serial::_print_panic(format_args!(
            "\n[ISOLATION] Ring 3 PID {} PAGE FAULT addr={:?} code={:?} — kernel alive\n",
            pid, addr, error_code
        ));
        if pid != 0 {
            process::exit_current(128 + 14);
        }
    } else {
        x86_64::instructions::interrupts::disable();
        vga_buffer::try_set_color(vga_buffer::Color::LightRed, vga_buffer::Color::Black);
        vga_buffer::_print_panic(format_args!(
            "\n[SECURITY] PAGE FAULT addr={:?} code={:?}\n",
            addr, error_code
        ));
        serial::_print_panic(format_args!(
            "\n[EXCEPTION] PAGE FAULT\n  Address: {:?}\n  Error Code: {:?}\n{:#?}\n",
            addr, error_code, stack_frame
        ));
    }
    hlt_loop();
}

extern "x86-interrupt" fn general_protection_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::SecurityViolation,
        error_code,
        "General Protection Fault (#GP)",
    );
    handle_ring3_or_halt("GENERAL PROTECTION FAULT (#GP)", 13, error_code, &stack_frame);
}

extern "x86-interrupt" fn x87_floating_point_handler(stack_frame: InterruptStackFrame) {
    security_log::record(
        security_log::Severity::Warning,
        security_log::EventKind::Interrupt,
        stack_frame.instruction_pointer.as_u64(),
        "x87 Floating-Point Exception (#MF)",
    );
    handle_ring3_or_halt("x87 FP EXCEPTION (#MF)", 16, 0, &stack_frame);
}

extern "x86-interrupt" fn alignment_check_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    security_log::record(
        security_log::Severity::Warning,
        security_log::EventKind::SecurityViolation,
        error_code,
        "Alignment Check (#AC)",
    );
    handle_ring3_or_halt("ALIGNMENT CHECK (#AC)", 17, error_code, &stack_frame);
}

extern "x86-interrupt" fn simd_floating_point_handler(stack_frame: InterruptStackFrame) {
    security_log::record(
        security_log::Severity::Warning,
        security_log::EventKind::Interrupt,
        stack_frame.instruction_pointer.as_u64(),
        "SIMD Floating-Point Exception (#XM)",
    );
    handle_ring3_or_halt("SIMD FP EXCEPTION (#XM)", 19, 0, &stack_frame);
}

extern "x86-interrupt" fn machine_check_handler(stack_frame: InterruptStackFrame) -> ! {
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::SecurityViolation,
        0,
        "Machine Check (#MC)",
    );
    emit_fault_safe("MACHINE CHECK (#MC)", 0, &stack_frame);
    hlt_loop();
}

/// Acknowledges the interrupt at the Local APIC (APIC mode) or the 8259 PIC (legacy mode).
#[inline]
fn notify_eoi(index: InterruptIndex) {
    if ioapic::apic_mode() {
        ioapic::eoi();
    } else {
        unsafe {
            PICS.lock()
                .notify_end_of_interrupt(index.as_u8());
        }
    }
}

extern "x86-interrupt" fn spurious_interrupt_handler(_stack_frame: InterruptStackFrame) {
    // Spurious interrupts must not be acknowledged at the Local APIC.
}

extern "x86-interrupt" fn ipi_reschedule_handler(_stack_frame: InterruptStackFrame) {
    crate::smp::handle_ipi(crate::smp::IPI_VECTOR_RESCHEDULE);
}

extern "x86-interrupt" fn ipi_tlb_shootdown_handler(_stack_frame: InterruptStackFrame) {
    crate::smp::handle_ipi(crate::smp::IPI_VECTOR_TLB);
}

extern "x86-interrupt" fn msi_interrupt_handler(_stack_frame: InterruptStackFrame) {
    crate::msi::on_interrupt();
}

extern "x86-interrupt" fn timer_interrupt_handler(mut stack_frame: InterruptStackFrame) {
    crate::memory::enter_kernel_cr3();
    security_log::on_tick();
    // Asynchronous user signal delivery: if the interrupted Ring 3 process has a pending
    // signal with a user handler, redirect its return frame to the handler.
    if (stack_frame.code_segment & 0b11) == 3 {
        if let Some((new_rip, new_rsp)) = crate::signal::deliver_from_interrupt(
            stack_frame.instruction_pointer.as_u64(),
            stack_frame.stack_pointer.as_u64(),
            stack_frame.cpu_flags,
        ) {
            let mut f = unsafe { stack_frame.as_mut() };
            let mut v = f.read();
            v.instruction_pointer = VirtAddr::new(new_rip);
            v.stack_pointer = VirtAddr::new(new_rsp);
            f.write(v);
        }
    }
    // Send EOI before preemptive context switch so future timer IRQs keep firing.
    notify_eoi(InterruptIndex::Timer);
    process::preempt_from_timer();
    if (stack_frame.code_segment & 0b11) == 3 {
        crate::memory::leave_kernel_cr3();
    }
}

extern "x86-interrupt" fn keyboard_interrupt_handler(stack_frame: InterruptStackFrame) {
    use x86_64::instructions::port::Port;

    crate::memory::enter_kernel_cr3();
    let mut port = Port::new(0x60);
    let scancode: u8 = unsafe { port.read() };
    keyboard::on_scancode(scancode);

    notify_eoi(InterruptIndex::Keyboard);
    if (stack_frame.code_segment & 0b11) == 3 {
        crate::memory::leave_kernel_cr3();
    }
}

extern "x86-interrupt" fn serial1_interrupt_handler(stack_frame: InterruptStackFrame) {
    crate::memory::enter_kernel_cr3();
    serial::on_rx_irq();
    notify_eoi(InterruptIndex::Serial1);
    if (stack_frame.code_segment & 0b11) == 3 {
        crate::memory::leave_kernel_cr3();
    }
}

extern "x86-interrupt" fn mouse_interrupt_handler(stack_frame: InterruptStackFrame) {
    crate::memory::enter_kernel_cr3();
    crate::mouse::on_irq();
    notify_eoi(InterruptIndex::Mouse);
    if (stack_frame.code_segment & 0b11) == 3 {
        crate::memory::leave_kernel_cr3();
    }
}
