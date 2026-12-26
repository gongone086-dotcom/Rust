//! I/O APIC + Local APIC driver.
//!
//! `init()` maps the MMIO pages described by ACPI MADT and reads back identification state.
//! `enable_apic_mode()` switches interrupt delivery from the legacy 8259 PIC to APIC mode:
//! the Local APIC is enabled, its timer is calibrated against the HPET and programmed as a
//! periodic tick, and the I/O APIC redirection table is reprogrammed to route the keyboard
//! (IRQ1), COM1 (IRQ4) and PS/2 mouse (IRQ12) to this CPU's Local APIC. If calibration fails
//! (no HPET) the kernel simply keeps using the 8259 PIC.

use crate::{acpi, hpet, interrupts, memory};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts as cpu_interrupts;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

const IOAPIC_VA: u64 = 0x4444_F100_0000;
const LAPIC_VA: u64 = 0x4444_F200_0000;

// Local APIC register offsets
const LAPIC_ID: u64 = 0x020;
const LAPIC_TPR: u64 = 0x080;
const LAPIC_EOI: u64 = 0x0B0;
const LAPIC_SVR: u64 = 0x0F0;
const LAPIC_LVT_CMCI: u64 = 0x2F0;
const LAPIC_LVT_TIMER: u64 = 0x320;
const LAPIC_LVT_THERMAL: u64 = 0x330;
const LAPIC_LVT_PCINT: u64 = 0x340;
const LAPIC_LVT_LINT0: u64 = 0x350;
const LAPIC_LVT_LINT1: u64 = 0x360;
const LAPIC_LVT_ERROR: u64 = 0x370;
const LAPIC_TIMER_INIT: u64 = 0x380;
const LAPIC_TIMER_CURRENT: u64 = 0x390;
const LAPIC_TIMER_DIVIDE: u64 = 0x3E0;

const LVT_MASKED: u32 = 1 << 16;
const LVT_PERIODIC: u32 = 1 << 17;
const TIMER_DIVIDE_BY_16: u32 = 0x3;
/// Vector delivered for spurious Local APIC interrupts (no EOI).
pub const SPURIOUS_VECTOR: u8 = 0xFF;
const APIC_SOFTWARE_ENABLE: u32 = 1 << 8;

/// ISA IRQ numbers routed through the I/O APIC.
pub const IRQ_KEYBOARD: u8 = 1;
pub const IRQ_COM1: u8 = 4;
pub const IRQ_MOUSE: u8 = 12;

/// IDT vectors the routed IRQs are delivered on (identical to the legacy PIC offsets).
pub const VECTOR_TIMER: u8 = interrupts::PIC_1_OFFSET;
pub const VECTOR_KEYBOARD: u8 = interrupts::PIC_1_OFFSET + IRQ_KEYBOARD;
pub const VECTOR_COM1: u8 = interrupts::PIC_1_OFFSET + IRQ_COM1;
pub const VECTOR_MOUSE: u8 = interrupts::PIC_2_OFFSET + 4;

/// Bitmask of the IRQ lines the I/O APIC is programmed to deliver.
pub const ROUTED_MASK: u32 =
    (1 << IRQ_KEYBOARD) | (1 << IRQ_COM1) | (1 << IRQ_MOUSE);

#[derive(Clone, Copy)]
pub struct IoApicInfo {
    pub id: u8,
    pub version: u8,
    pub max_redirection: u8,
    pub lapic_id: u8,
    pub lapic_version: u8,
    pub lapic_max_lvt: u8,
    pub redir_masked: u8,
    pub redir_total: u8,
}

static IOAPIC: Mutex<Option<IoApicInfo>> = Mutex::new(None);
static APIC_MODE: AtomicBool = AtomicBool::new(false);
static TIMER_HZ: AtomicU32 = AtomicU32::new(0);
static TIMER_TICKS_PER_MS: AtomicU32 = AtomicU32::new(0);
static TIMER_VECTOR: AtomicU32 = AtomicU32::new(0);
static ROUTED: AtomicU32 = AtomicU32::new(0);

fn ioapic_read(reg: u8) -> u32 {
    unsafe {
        core::ptr::write_volatile(VirtAddr::new(IOAPIC_VA).as_mut_ptr::<u32>(), reg as u32);
        core::ptr::read_volatile(VirtAddr::new(IOAPIC_VA + 0x10).as_ptr::<u32>())
    }
}

fn ioapic_write(reg: u8, value: u32) {
    unsafe {
        core::ptr::write_volatile(VirtAddr::new(IOAPIC_VA).as_mut_ptr::<u32>(), reg as u32);
        core::ptr::write_volatile(VirtAddr::new(IOAPIC_VA + 0x10).as_mut_ptr::<u32>(), value);
    }
}

fn lapic_read(offset: u64) -> u32 {
    unsafe { core::ptr::read_volatile(VirtAddr::new(LAPIC_VA + offset).as_ptr::<u32>()) }
}

fn lapic_write(offset: u64, value: u32) {
    unsafe {
        core::ptr::write_volatile(
            VirtAddr::new(LAPIC_VA + offset).as_mut_ptr::<u32>(),
            value,
        );
    }
}

/// Maps the I/O APIC and Local APIC MMIO pages from ACPI MADT addresses and reads their
/// identification/version/redirection state.
pub fn init() -> bool {
    let Some(a) = acpi::info() else {
        return false;
    };
    if a.io_apic_address == 0 || a.local_apic_address == 0 {
        return false;
    }
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    if !memory::map_mmio_region(IOAPIC_VA, a.io_apic_address as u64, 1, flags) {
        return false;
    }
    if !memory::map_mmio_region(LAPIC_VA, a.local_apic_address, 1, flags) {
        return false;
    }
    let id = ((ioapic_read(0x00) >> 24) & 0x0F) as u8;
    let ver = ioapic_read(0x01);
    let version = (ver & 0xFF) as u8;
    let max_redirection = ((ver >> 16) & 0xFF) as u8;
    if version == 0xFF || !(0x0F..=0x3F).contains(&max_redirection) {
        return false;
    }
    let redir_total = max_redirection + 1;
    let mut redir_masked = 0u8;
    for i in 0..redir_total {
        let lo = ioapic_read(0x10 + i * 2);
        if (lo & (1 << 16)) != 0 {
            redir_masked += 1;
        }
    }
    let lapic_id = (lapic_read(LAPIC_ID) >> 24) as u8;
    let lvt = lapic_read(0x30);
    let lapic_version = (lvt & 0xFF) as u8;
    let lapic_max_lvt = ((lvt >> 16) & 0xFF) as u8;
    if lapic_version == 0xFF {
        return false;
    }
    let info = IoApicInfo {
        id,
        version,
        max_redirection,
        lapic_id,
        lapic_version,
        lapic_max_lvt,
        redir_masked,
        redir_total,
    };
    cpu_interrupts::without_interrupts(|| {
        *IOAPIC.lock() = Some(info);
    });
    true
}

pub fn info() -> Option<IoApicInfo> {
    cpu_interrupts::without_interrupts(|| *IOAPIC.lock())
}

/// True once interrupt delivery has been moved from the 8259 PIC to APIC mode.
pub fn apic_mode() -> bool {
    APIC_MODE.load(Ordering::Acquire)
}

/// Configured LAPIC timer tick rate in Hz (0 when running on the PIC/PIT fallback).
pub fn timer_hz() -> u32 {
    TIMER_HZ.load(Ordering::Relaxed)
}

/// Calibrated LAPIC timer ticks per millisecond (divide-by-16 clock).
pub fn timer_ticks_per_ms() -> u32 {
    TIMER_TICKS_PER_MS.load(Ordering::Relaxed)
}

/// Bitmask of IRQ lines routed through the I/O APIC.
pub fn routed_irqs() -> u32 {
    ROUTED.load(Ordering::Acquire)
}

/// Reads this CPU's Local APIC ID (register 0x20 bits 31:24).
pub fn lapic_id() -> u8 {
    (lapic_read(0x20) >> 24) as u8
}

/// Enables the Local APIC on the calling CPU (TPR = 0, SVR software-enable + spurious 0xFF).
pub fn lapic_enable_ap() {
    lapic_write(0x80, 0);
    lapic_write(0xF0, APIC_SOFTWARE_ENABLE | SPURIOUS_VECTOR as u32);
}

/// True when `vector` is pending in this CPU's Local APIC In-Service/Interrupt-Request
/// register (IRR): set when an interrupt (e.g. an MSI) has been accepted by the LAPIC but not
/// yet delivered to the CPU because interrupts are disabled (v2.43.0).
pub fn lapic_irr_pending(vector: u8) -> bool {
    let reg: u64 = 0x200 + ((vector as u64) / 32) * 0x10;
    let bit = 1u32 << ((vector % 32) as u32);
    (lapic_read(reg) & bit) != 0
}

/// Sends an Inter-Processor Interrupt to `dest_lapic` (xAPIC ICR high/low).
/// Waits for any previous IPI delivery to complete first.
pub fn send_ipi(dest_lapic: u8, icr_low: u32) {
    for _ in 0..1_000_000 {
        if (lapic_read(0x300) & (1 << 12)) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    lapic_write(0x310, (dest_lapic as u32) << 24);
    lapic_write(0x300, icr_low);
}

/// ICR low dword: INIT IPI (delivery mode 101, level asserted).
pub const ICR_INIT: u32 = 0x0000_4500;
/// ICR low dword: Startup IPI (delivery mode 110, level asserted) | vector.
pub const ICR_SIPI: u32 = 0x0000_4600;

/// Snapshot for diagnostics: (apic_mode, timer_hz, ticks_per_ms, routed_mask, timer_vector).
pub fn status() -> (bool, u32, u32, u32, u8) {
    (
        apic_mode(),
        timer_hz(),
        timer_ticks_per_ms(),
        routed_irqs(),
        TIMER_VECTOR.load(Ordering::Relaxed) as u8,
    )
}

/// Acknowledges the in-service interrupt at the Local APIC.
#[inline]
pub fn eoi() {
    lapic_write(LAPIC_EOI, 0);
}

/// Measures the LAPIC timer (divide-by-16) against the HPET over ~10 ms.
/// Returns ticks per millisecond, or 0 if the timer did not advance.
fn calibrate_ticks_per_ms() -> u32 {
    lapic_write(LAPIC_TIMER_DIVIDE, TIMER_DIVIDE_BY_16);
    lapic_write(LAPIC_LVT_TIMER, LVT_MASKED);
    lapic_write(LAPIC_TIMER_INIT, u32::MAX);
    let start_ns = hpet::uptime_ns();
    let mut waited = 0u64;
    for _ in 0..200_000_000u32 {
        waited = hpet::uptime_ns().saturating_sub(start_ns);
        if waited >= 10_000_000 {
            break;
        }
        core::hint::spin_loop();
    }
    let remaining = lapic_read(LAPIC_TIMER_CURRENT);
    lapic_write(LAPIC_TIMER_INIT, 0);
    if waited < 1_000_000 {
        return 0;
    }
    let elapsed_ticks = (u32::MAX - remaining) as u64;
    let per_ms = elapsed_ticks.saturating_mul(1_000_000) / waited;
    if per_ms == 0 || per_ms > 50_000_000 {
        return 0;
    }
    per_ms as u32
}

/// Programs one I/O APIC redirection entry: fixed delivery, physical destination,
/// active-high polarity, edge-triggered, unmasked.
fn route_irq(irq: u8, vector: u8, dest_hi: u32) {
    let reg = 0x10 + irq * 2;
    ioapic_write(reg, vector as u32);
    ioapic_write(reg + 1, dest_hi);
}

/// Switches the system to APIC mode:
/// - masks all 8259 PIC lines,
/// - enables the Local APIC (spurious vector 0xFF, TPR 0),
/// - calibrates and starts the periodic LAPIC timer on `VECTOR_TIMER` at `timer_hz`,
/// - masks every I/O APIC redirection entry and routes IRQ1/IRQ4/IRQ12 to this CPU.
///
/// Returns false (leaving the PIC in charge) if the APIC is not initialized, the HPET is
/// unavailable for calibration, or the timer does not count.
pub fn enable_apic_mode(timer_hz: u32) -> bool {
    if timer_hz == 0 || timer_hz > 1000 {
        return false;
    }
    let Some(info) = info() else {
        return false;
    };
    if hpet::info().is_none() {
        return false;
    }
    cpu_interrupts::without_interrupts(|| {
        // Legacy 8259 delivery is retired: mask every line now that IRQs use the I/O APIC.
        unsafe {
            let mut pics = interrupts::PICS.lock();
            pics.write_masks(0xFF, 0xFF);
        }

        // Bring up the Local APIC. Mask every LVT source except the timer we configure below.
        lapic_write(LAPIC_TPR, 0);
        lapic_write(LAPIC_SVR, APIC_SOFTWARE_ENABLE | SPURIOUS_VECTOR as u32);
        lapic_write(LAPIC_LVT_TIMER, LVT_MASKED);
        lapic_write(LAPIC_LVT_LINT0, LVT_MASKED);
        lapic_write(LAPIC_LVT_LINT1, LVT_MASKED);
        lapic_write(LAPIC_LVT_THERMAL, LVT_MASKED);
        lapic_write(LAPIC_LVT_PCINT, LVT_MASKED);
        lapic_write(LAPIC_LVT_CMCI, LVT_MASKED);
        lapic_write(LAPIC_LVT_ERROR, 0xFE | LVT_MASKED);

        let ticks_per_ms = calibrate_ticks_per_ms();
        if ticks_per_ms == 0 {
            return false;
        }
        let period = ((ticks_per_ms as u64 * 1000) / timer_hz as u64).max(16);
        if period > u32::MAX as u64 {
            return false;
        }
        lapic_write(LAPIC_TIMER_DIVIDE, TIMER_DIVIDE_BY_16);
        lapic_write(LAPIC_LVT_TIMER, VECTOR_TIMER as u32 | LVT_PERIODIC);
        lapic_write(LAPIC_TIMER_INIT, period as u32);

        // Reprogram the I/O APIC: mask everything, then route keyboard/COM1/mouse.
        let dest = (info.lapic_id as u32) << 24;
        for irq in 0..info.redir_total {
            let lo = ioapic_read(0x10 + irq * 2) | LVT_MASKED;
            ioapic_write(0x10 + irq * 2, lo);
        }
        route_irq(IRQ_KEYBOARD, VECTOR_KEYBOARD, dest);
        route_irq(IRQ_COM1, VECTOR_COM1, dest);
        route_irq(IRQ_MOUSE, VECTOR_MOUSE, dest);

        TIMER_TICKS_PER_MS.store(ticks_per_ms, Ordering::Relaxed);
        TIMER_HZ.store(timer_hz, Ordering::Relaxed);
        TIMER_VECTOR.store(VECTOR_TIMER as u32, Ordering::Relaxed);
        ROUTED.store(ROUTED_MASK, Ordering::Release);
        APIC_MODE.store(true, Ordering::Release);
        true
    })
}

/// Self-test: I/O APIC version/max-redirection and Local APIC version read back sanely;
/// when APIC mode is active, verifies the Local APIC is enabled, the timer is periodic on
/// the timer vector and counting, and the keyboard/COM1/mouse redirection entries read back
/// unmasked with the expected vector and destination.
pub fn self_test() -> bool {
    let Some(i) = info() else {
        return false;
    };
    let base_ok = i.version != 0
        && i.max_redirection >= 0x0F
        && i.redir_total == i.max_redirection + 1
        && i.lapic_version != 0;
    if !base_ok {
        return false;
    }
    if !apic_mode() {
        // PIC/PIT fallback path (e.g. no HPET to calibrate against).
        return true;
    }
    let svr = lapic_read(LAPIC_SVR);
    if (svr & APIC_SOFTWARE_ENABLE) == 0 {
        return false;
    }
    let lvt = lapic_read(LAPIC_LVT_TIMER);
    if (lvt & LVT_MASKED) != 0
        || (lvt & LVT_PERIODIC) == 0
        || (lvt & 0xFF) as u8 != VECTOR_TIMER
    {
        return false;
    }
    if timer_hz() == 0 || timer_ticks_per_ms() == 0 {
        return false;
    }
    let first = lapic_read(LAPIC_TIMER_CURRENT);
    if first == 0 {
        return false;
    }
    let mut second = first;
    for _ in 0..1_000_000u32 {
        second = lapic_read(LAPIC_TIMER_CURRENT);
        if second != first {
            break;
        }
        core::hint::spin_loop();
    }
    if second == first {
        return false;
    }
    if routed_irqs() != ROUTED_MASK {
        return false;
    }
    for (irq, vector) in [
        (IRQ_KEYBOARD, VECTOR_KEYBOARD),
        (IRQ_COM1, VECTOR_COM1),
        (IRQ_MOUSE, VECTOR_MOUSE),
    ] {
        let lo = ioapic_read(0x10 + irq * 2);
        let hi = ioapic_read(0x10 + irq * 2 + 1);
        if (lo & LVT_MASKED) != 0 {
            return false;
        }
        if (lo & 0xFF) as u8 != vector {
            return false;
        }
        if ((hi >> 24) & 0xFF) as u8 != i.lapic_id {
            return false;
        }
    }
    true
}
