//! High Precision Event Timer (HPET) driver: maps the HPET MMIO block described by ACPI,
//! enables the main counter, and exposes a nanosecond-resolution monotonic clock.

use crate::{acpi, memory};
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

const HPET_VA: u64 = 0x4444_F000_0000;
const REG_GCAP_ID: u64 = 0x000;
const REG_GCONF: u64 = 0x010;
const REG_GINTR: u64 = 0x020;
const REG_MAIN_COUNTER: u64 = 0x0F0;

#[derive(Clone, Copy)]
pub struct HpetInfo {
    /// Counter clock period in femtoseconds (from GCAP_ID bits 63:32).
    pub period_fs: u64,
    pub timers: u8,
    pub capable_64: bool,
    pub legacy_capable: bool,
    pub vendor: u16,
    pub revision: u8,
}

static HPET: Mutex<Option<HpetInfo>> = Mutex::new(None);

#[inline]
fn rd64(offset: u64) -> u64 {
    unsafe { core::ptr::read_volatile(VirtAddr::new(HPET_VA + offset).as_ptr::<u64>()) }
}

#[inline]
fn wr64(offset: u64, value: u64) {
    unsafe { core::ptr::write_volatile(VirtAddr::new(HPET_VA + offset).as_mut_ptr::<u64>(), value) }
}

/// Maps the HPET MMIO block (if ACPI reported one) and starts the main counter.
pub fn init() -> bool {
    let Some(a) = acpi::info() else {
        return false;
    };
    if !a.has_hpet || a.hpet_address == 0 {
        return false;
    }
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    if !memory::map_mmio_region(HPET_VA, a.hpet_address, 1, flags) {
        return false;
    }
    let cap = rd64(REG_GCAP_ID);
    let period_fs = cap >> 32;
    if period_fs == 0 || period_fs > 100_000_000 {
        return false; // sanity: between 1 fs and 100 ns per tick
    }
    let info = HpetInfo {
        period_fs,
        timers: (((cap >> 8) & 0x1F) + 1) as u8,
        capable_64: (cap & (1 << 13)) != 0,
        legacy_capable: (cap & (1 << 15)) != 0,
        vendor: ((cap >> 16) & 0xFFFF) as u16,
        revision: (cap & 0xF) as u8,
    };
    // Enable the main counter, legacy replacement off, interrupts disabled.
    wr64(REG_GCONF, 1);
    wr64(REG_GINTR, u64::MAX);
    interrupts::without_interrupts(|| {
        *HPET.lock() = Some(info);
    });
    true
}

pub fn info() -> Option<HpetInfo> {
    interrupts::without_interrupts(|| *HPET.lock())
}

/// Reads the 64-bit main counter (returns 0 if the HPET is not initialized).
pub fn counter() -> u64 {
    interrupts::without_interrupts(|| {
        if HPET.lock().is_some() {
            rd64(REG_MAIN_COUNTER)
        } else {
            0
        }
    })
}

/// HPET counter frequency in Hz.
pub fn frequency_hz() -> u64 {
    match info() {
        Some(i) if i.period_fs != 0 => 1_000_000_000_000_000u64 / i.period_fs,
        _ => 0,
    }
}

/// Monotonic uptime in nanoseconds since the main counter was started.
pub fn uptime_ns() -> u64 {
    match info() {
        Some(i) if i.period_fs != 0 => {
            let ticks = counter() as u128;
            ((ticks * i.period_fs as u128) / 1_000_000) as u64
        }
        _ => 0,
    }
}

/// Self-test: HPET initialized with a sane period and the main counter advances.
pub fn self_test() -> bool {
    let Some(i) = info() else {
        return false;
    };
    if i.period_fs == 0 || i.timers == 0 {
        return false;
    }
    let first = counter();
    let mut second = first;
    for _ in 0..50_000_000u32 {
        second = counter();
        if second != first {
            break;
        }
        core::hint::spin_loop();
    }
    let delta = second.wrapping_sub(first);
    delta > 0 && delta < 1_000_000_000
}
