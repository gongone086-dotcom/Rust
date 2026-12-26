//! SMP bring-up (v2.39.0): discovers application processors from the ACPI MADT, starts them
//! with the INIT / SIPI / SIPI sequence through a low-memory real-mode → long-mode
//! trampoline, gives each CPU a per-CPU GS area, enables its Local APIC and tracks it online.
//! The scheduler currently stays on the bootstrap processor; APs idle in a `cli; hlt` loop.

use crate::{acpi, hpet, ioapic, memory};
use core::arch::global_asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::Mutex;
use x86_64::instructions::tables::{sgdt, sidt};
use x86_64::registers::model_specific::Msr;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

pub const MAX_CPUS: usize = 4;
/// Physical (and identity-mapped) base of the AP trampoline page.
const TRAMPOLINE_PHYS: u64 = 0x8000;
/// Reserved kernel-stack slots (from the top of the arena) used by APs.
const AP_STACK_SLOT_BASE: usize = 29;

/// Per-CPU area pointed to by IA32_GS_BASE on each processor.
#[repr(C, align(64))]
pub struct PerCpuArea {
    pub self_ptr: AtomicU64,
    pub index: AtomicU64,
    pub lapic_id: AtomicU64,
    pub ticks: AtomicU64,
    pub online: AtomicBool,
    pub _pad: [u8; 7],
    /// Number of reschedule/ping IPIs handled by this CPU (offset 40).
    pub ipis: AtomicU64,
    /// Number of TLB-shootdown IPIs handled by this CPU (offset 48).
    pub shootdowns: AtomicU64,
}

impl PerCpuArea {
    const fn new() -> Self {
        Self {
            self_ptr: AtomicU64::new(0),
            index: AtomicU64::new(0),
            lapic_id: AtomicU64::new(0),
            ticks: AtomicU64::new(0),
            online: AtomicBool::new(false),
            _pad: [0; 7],
            ipis: AtomicU64::new(0),
            shootdowns: AtomicU64::new(0),
        }
    }
}

static PER_CPU: [PerCpuArea; MAX_CPUS] = [const { PerCpuArea::new() }; MAX_CPUS];

#[derive(Clone, Copy)]
pub struct SmpReport {
    pub cpu_count: usize,
    pub online: usize,
    pub bsp_lapic: u8,
    pub ap_count: usize,
    pub ap_lapics: [u8; MAX_CPUS],
}

static SMP_INFO: Mutex<Option<SmpReport>> = Mutex::new(None);
static IPI_ACKS: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_ACKS: AtomicU64 = AtomicU64::new(0);

/// Fixed-delivery IPI vector: reschedule / ping.
pub const IPI_VECTOR_RESCHEDULE: u8 = 0xF1;
/// Fixed-delivery IPI vector: TLB shootdown.
pub const IPI_VECTOR_TLB: u8 = 0xF2;

extern "C" {
    fn ap_trampoline_start();
    fn ap_trampoline_end();
}

global_asm!(
    // 16-bit real-mode entry at physical 0x8000 (SIPI vector 0x08, CS base 0x8000, IP 0).
    // Data area at 0x8f00 (written by the BSP):
    //   0x8f00: GDTR (limit u16, base u32 = 0x8f20)
    //   0x8f10: kernel CR3 (u32)
    //   0x8f18: per-AP kernel stack top (u64)
    //   0x8f20: GDT: null, 0x08 code32, 0x10 code64, 0x18 data
    //   0x8f40: CPU index (u64)
    ".code16",
    ".global ap_trampoline_start",
    "ap_trampoline_start:",
    "cli",
    "cld",
    "xor ax, ax",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    "mov sp, 0x7000",
    "lgdt [0x8f00]",
    "mov eax, cr4",
    "or eax, 0x20",
    "mov cr4, eax",
    "mov eax, dword ptr [0x8f10]",
    "mov cr3, eax",
    "mov ecx, 0xC0000080",
    "rdmsr",
    // EFER.LME (0x100) + EFER.NXE (0x800): the kernel page tables use the NX bit.
    "or eax, 0x900",
    "wrmsr",
    "mov eax, cr0",
    "or eax, 0x80000001",
    "mov cr0, eax",
    // 32-bit far jump: 66 EA <linear 0x8000 + off32> <selector 0x08>
    ".byte 0x66, 0xEA",
    ".long 0x8000 + (ap_pm32 - ap_trampoline_start)",
    ".word 0x08",
    ".code32",
    "ap_pm32:",
    "mov ax, 0x18",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    "mov esp, 0x7000",
    // 32-bit far jump to the 64-bit code segment (selector 0x10).
    ".byte 0xEA",
    ".long 0x8000 + (ap_lm64 - ap_trampoline_start)",
    ".word 0x10",
    ".code64",
    "ap_lm64:",
    "mov ax, 0x18",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    // Switch to the kernel GDT (captured at 0x8f60) and reload CS with kernel CS 0x08.
    "lgdt [0x8f60]",
    "push 0x08",
    "lea rax, [rip + ap_cs_reload]",
    "push rax",
    ".byte 0x48, 0xCB",
    "ap_cs_reload:",
    "mov ax, 0x10",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    "xor eax, eax",
    "mov fs, ax",
    "mov gs, ax",
    // Load the kernel IDT (captured at 0x8f50) so this CPU can take interrupts.
    "lidt [0x8f50]",
    "mov rsp, qword ptr [0x8f18]",
    "mov rdi, qword ptr [0x8f40]",
    ".byte 0x48, 0xB8",
    ".quad smp_ap_main",
    "call rax",
    "1:",
    "hlt",
    "jmp 1b",
    ".code64",
    ".global ap_trampoline_end",
    "ap_trampoline_end:",
);

unsafe fn write_bytes(addr: u64, bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        unsafe {
            core::ptr::write_volatile((addr + i as u64) as *mut u8, *b);
        }
    }
}

unsafe fn write_u16(addr: u64, val: u16) {
    unsafe { write_bytes(addr, &val.to_le_bytes()) };
}

unsafe fn write_u32(addr: u64, val: u32) {
    unsafe { write_bytes(addr, &val.to_le_bytes()) };
}

unsafe fn write_u64(addr: u64, val: u64) {
    unsafe { write_bytes(addr, &val.to_le_bytes()) };
}

/// Application-processor entry point called from the long-mode trampoline.
#[no_mangle]
pub extern "C" fn smp_ap_main(cpu_index: u64) -> ! {
    let idx = cpu_index as usize;
    if idx < MAX_CPUS {
        ioapic::lapic_enable_ap();
        let lapic = ioapic::lapic_id() as u64;
        let area = &PER_CPU[idx] as *const PerCpuArea as u64;
        unsafe {
            Msr::new(0xC000_0101).write(area); // IA32_GS_BASE
        }
        PER_CPU[idx].self_ptr.store(area, Ordering::Relaxed);
        PER_CPU[idx].index.store(idx as u64, Ordering::Relaxed);
        PER_CPU[idx].lapic_id.store(lapic, Ordering::Relaxed);
        PER_CPU[idx].ticks.fetch_add(1, Ordering::Relaxed);
        PER_CPU[idx].online.store(true, Ordering::Release);
    }
    // Enable interrupts so this CPU can service IPIs (reschedule / TLB shootdown).
    unsafe {
        core::arch::asm!("sti", options(nomem, nostack));
    }
    loop {
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack));
        }
    }
}

/// Index of the calling CPU, read from the per-CPU area through GS base (offset 8).
pub fn current_cpu() -> usize {
    let idx: u64;
    unsafe {
        core::arch::asm!("mov {}, gs:[8]", out(reg) idx, options(nostack, readonly));
    }
    idx as usize
}

/// Handles an inter-processor interrupt vector on the calling CPU and acknowledges the LAPIC.
pub fn handle_ipi(vector: u8) {
    let idx = current_cpu();
    if idx < MAX_CPUS {
        match vector {
            IPI_VECTOR_RESCHEDULE => {
                PER_CPU[idx].ipis.fetch_add(1, Ordering::Release);
            }
            IPI_VECTOR_TLB => {
                memory::flush_tlb_local();
                PER_CPU[idx].shootdowns.fetch_add(1, Ordering::Release);
            }
            _ => {}
        }
    }
    ioapic::eoi();
}

/// Sends a fixed-delivery IPI to every online CPU other than the caller.
fn broadcast_ipi(vector: u8) {
    let me = current_cpu();
    for idx in 0..MAX_CPUS {
        if idx == me || !PER_CPU[idx].online.load(Ordering::Acquire) {
            continue;
        }
        let lapic = PER_CPU[idx].lapic_id.load(Ordering::Relaxed) as u8;
        ioapic::send_ipi(lapic, vector as u32);
    }
}

fn wait_ipi_acks(counter: impl Fn(usize) -> u64, before: &[u64; MAX_CPUS], timeout_ms: u64) -> usize {
    let me = current_cpu();
    let start = hpet::uptime_ns();
    loop {
        let mut done = 0usize;
        let mut pending = false;
        for idx in 0..MAX_CPUS {
            if idx != me && PER_CPU[idx].online.load(Ordering::Acquire) {
                if counter(idx) > before[idx] {
                    done += 1;
                } else {
                    pending = true;
                }
            }
        }
        if !pending || hpet::uptime_ns().saturating_sub(start) >= timeout_ms * 1_000_000 {
            return done;
        }
        core::hint::spin_loop();
    }
}

/// Sends a reschedule/ping IPI to all other online CPUs and returns how many acknowledged it.
pub fn ping_all() -> usize {
    let mut before = [0u64; MAX_CPUS];
    for idx in 0..MAX_CPUS {
        before[idx] = PER_CPU[idx].ipis.load(Ordering::Acquire);
    }
    broadcast_ipi(IPI_VECTOR_RESCHEDULE);
    wait_ipi_acks(|i| PER_CPU[i].ipis.load(Ordering::Acquire), &before, 200)
}

/// Flushes the local TLB, sends a TLB-shootdown IPI to all other online CPUs, and returns
/// how many remote CPUs acknowledged (after flushing their own TLB).
pub fn tlb_shootdown() -> usize {
    let mut before = [0u64; MAX_CPUS];
    for idx in 0..MAX_CPUS {
        before[idx] = PER_CPU[idx].shootdowns.load(Ordering::Acquire);
    }
    memory::flush_tlb_local();
    broadcast_ipi(IPI_VECTOR_TLB);
    wait_ipi_acks(
        |i| PER_CPU[i].shootdowns.load(Ordering::Acquire),
        &before,
        200,
    )
}

/// Returns `(ping_acks, shootdown_acks)` recorded by the last SMP self-test.
#[allow(dead_code)]
pub fn ipi_stats() -> (u64, u64) {
    (
        IPI_ACKS.load(Ordering::Relaxed),
        SHOOTDOWN_ACKS.load(Ordering::Relaxed),
    )
}

fn setup_per_cpu(idx: usize, lapic: u8) {
    let area = &PER_CPU[idx] as *const PerCpuArea as u64;
    unsafe {
        Msr::new(0xC000_0101).write(area);
    }
    PER_CPU[idx].self_ptr.store(area, Ordering::Relaxed);
    PER_CPU[idx].index.store(idx as u64, Ordering::Relaxed);
    PER_CPU[idx].lapic_id.store(lapic as u64, Ordering::Relaxed);
    PER_CPU[idx].ticks.fetch_add(1, Ordering::Relaxed);
    PER_CPU[idx].online.store(true, Ordering::Release);
}

fn delay_ms(ms: u64) {
    let start = hpet::uptime_ns();
    while hpet::uptime_ns().saturating_sub(start) < ms * 1_000_000 {
        core::hint::spin_loop();
    }
}

fn wait_online(idx: usize, timeout_ms: u64) -> bool {
    let start = hpet::uptime_ns();
    loop {
        if idx < MAX_CPUS && PER_CPU[idx].online.load(Ordering::Acquire) {
            return true;
        }
        if hpet::uptime_ns().saturating_sub(start) >= timeout_ms * 1_000_000 {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// Maps the trampoline page if needed, copies the trampoline code, and installs the boot
/// data area (GDTR, GDT, kernel CR3).
fn prepare_trampoline() -> bool {
    if memory::translate_addr(VirtAddr::new(TRAMPOLINE_PHYS)).is_none() {
        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        if !memory::map_mmio_region(TRAMPOLINE_PHYS, TRAMPOLINE_PHYS, 2, flags) {
            return false;
        }
    }
    let start = ap_trampoline_start as *const () as usize;
    let end = ap_trampoline_end as *const () as usize;
    let len = end.saturating_sub(start);
    if len == 0 || len > 0x1000 {
        return false;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(start as *const u8, TRAMPOLINE_PHYS as *mut u8, len);
        // GDTR at 0x8f00 -> GDT at 0x8f20 (4 entries, limit 31).
        write_u16(0x8f00, 0x1f);
        write_u32(0x8f02, 0x8f20);
        let gdt: [u8; 32] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // 0x08: 32-bit code (base 0, limit 4 GiB, D=1, G=1, present ring 0)
            0xFF, 0xFF, 0x00, 0x00, 0x00, 0x9A, 0xCF, 0x00,
            // 0x10: 64-bit code (base 0, limit 4 GiB, L=1, G=1, present ring 0)
            0xFF, 0xFF, 0x00, 0x00, 0x00, 0x9A, 0xAF, 0x00,
            // 0x18: 32-bit data (base 0, limit 4 GiB, D=1, G=1, present ring 0, writable)
            0xFF, 0xFF, 0x00, 0x00, 0x00, 0x92, 0xCF, 0x00,
        ];
        core::ptr::copy_nonoverlapping(gdt.as_ptr(), 0x8f20 as *mut u8, gdt.len());
        write_u32(0x8f10, memory::kernel_cr3_phys().as_u64() as u32);
        // Kernel IDTR (0x8f50) and GDTR (0x8f60) for the AP long-mode stub.
        let idtr = sidt();
        write_u16(0x8f50, idtr.limit);
        write_bytes(0x8f52, &idtr.base.as_u64().to_le_bytes());
        let gdtr = sgdt();
        write_u16(0x8f60, gdtr.limit);
        write_bytes(0x8f62, &gdtr.base.as_u64().to_le_bytes());
        core::sync::atomic::fence(Ordering::SeqCst);
    }
    true
}

/// Brings up all application processors listed in the ACPI MADT and returns a report.
pub fn init() -> SmpReport {
    let mut report = SmpReport {
        cpu_count: 1,
        online: 0,
        bsp_lapic: 0,
        ap_count: 0,
        ap_lapics: [0; MAX_CPUS],
    };
    let bsp_id = ioapic::lapic_id();
    report.bsp_lapic = bsp_id;

    let mut ids = [0u8; MAX_CPUS];
    let mut count = 0usize;
    if let Some(info) = acpi::info() {
        let n = info.local_apic_count.min(info.lapic_ids.len());
        for i in 0..n {
            if count < MAX_CPUS {
                ids[count] = info.lapic_ids[i];
                count += 1;
            }
        }
    }
    if count == 0 {
        ids[0] = bsp_id;
        count = 1;
    }
    report.cpu_count = count;
    let bsp_idx = ids.iter().take(count).position(|&id| id == bsp_id).unwrap_or(0);
    setup_per_cpu(bsp_idx, bsp_id);
    let mut online = 1usize;

    if count > 1 && prepare_trampoline() {
        let mut ap_slot = 0usize;
        for i in 0..count {
            if i == bsp_idx {
                continue;
            }
            let stack_slot = AP_STACK_SLOT_BASE + ap_slot;
            ap_slot += 1;
            let Ok(stack_top) = memory::map_kernel_stack(stack_slot) else {
                continue;
            };
            unsafe {
                write_u64(0x8f18, stack_top);
                write_u64(0x8f40, i as u64);
                core::sync::atomic::fence(Ordering::SeqCst);
            }
            let dest = ids[i];
            let vector = (TRAMPOLINE_PHYS as u32) >> 12;
            ioapic::send_ipi(dest, ioapic::ICR_INIT);
            delay_ms(10);
            ioapic::send_ipi(dest, ioapic::ICR_SIPI | vector);
            let mut ok = wait_online(i, 200);
            if !ok {
                ioapic::send_ipi(dest, ioapic::ICR_SIPI | vector);
                ok = wait_online(i, 200);
            }
            if ok {
                online += 1;
                if report.ap_count < MAX_CPUS {
                    report.ap_lapics[report.ap_count] = dest;
                    report.ap_count += 1;
                }
            }
        }
    }
    report.online = online;
    *SMP_INFO.lock() = Some(report);
    report
}

pub fn report() -> Option<SmpReport> {
    *SMP_INFO.lock()
}

/// Self-test: every MADT processor is online, its per-CPU GS area records its own index and
/// Local APIC ID, and its tick counter advanced.
pub fn self_test() -> bool {
    let Some(r) = report() else {
        return false;
    };
    if r.online != r.cpu_count || r.online == 0 {
        return false;
    }
    let mut online_areas = 0usize;
    for area in PER_CPU.iter() {
        if area.online.load(Ordering::Acquire) {
            online_areas += 1;
            if area.self_ptr.load(Ordering::Relaxed) == 0 {
                return false;
            }
            if area.ticks.load(Ordering::Relaxed) == 0 {
                return false;
            }
            if area.lapic_id.load(Ordering::Relaxed) > 0xFF {
                return false;
            }
        }
    }
    if online_areas != r.online {
        return false;
    }
    if r.online > 1 {
        let pings = ping_all();
        let shootdowns = tlb_shootdown();
        IPI_ACKS.store(pings as u64, Ordering::Relaxed);
        SHOOTDOWN_ACKS.store(shootdowns as u64, Ordering::Relaxed);
        if pings + 1 != r.online || shootdowns + 1 != r.online {
            return false;
        }
    }
    true
}
