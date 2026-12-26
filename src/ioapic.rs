//! I/O APIC and Local APIC discovery/readback. The addresses come from the ACPI MADT table;
//! this module maps the MMIO pages and reads the identification/version/redirection state
//! without (yet) reprogramming the interrupt routing away from the legacy 8259 PIC.

use crate::{acpi, memory};
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

const IOAPIC_VA: u64 = 0x4444_F100_0000;
const LAPIC_VA: u64 = 0x4444_F200_0000;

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

fn ioapic_read(reg: u8) -> u32 {
    unsafe {
        core::ptr::write_volatile(VirtAddr::new(IOAPIC_VA).as_mut_ptr::<u32>(), reg as u32);
        core::ptr::read_volatile(VirtAddr::new(IOAPIC_VA + 0x10).as_ptr::<u32>())
    }
}

fn lapic_read(offset: u64) -> u32 {
    unsafe { core::ptr::read_volatile(VirtAddr::new(LAPIC_VA + offset).as_ptr::<u32>()) }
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
    let lapic_id = (lapic_read(0x20) >> 24) as u8;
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
    interrupts::without_interrupts(|| {
        *IOAPIC.lock() = Some(info);
    });
    true
}

pub fn info() -> Option<IoApicInfo> {
    interrupts::without_interrupts(|| *IOAPIC.lock())
}

/// Self-test: I/O APIC version/max-redirection and Local APIC version read back sanely.
pub fn self_test() -> bool {
    match info() {
        Some(i) => {
            i.version != 0
                && i.max_redirection >= 0x0F
                && i.redir_total == i.max_redirection + 1
                && i.lapic_version != 0
        }
        None => false,
    }
}
