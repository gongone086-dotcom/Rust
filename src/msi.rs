//! PCI MSI (Message Signaled Interrupts) support (v2.43.0).
//!
//! `pci::enable_msi()` programs a device's MSI capability with the Local APIC message
//! address (`0xFEE0_0000 | (lapic_id << 12)`) and a fixed-delivery vector. The self-test
//! looks for the QEMU e1000e NIC (`8086:10D3`, which exposes MSI/MSI-X), maps its BAR0,
//! enables MSI with vector [`MSI_TEST_VECTOR`], raises a link-status interrupt through the
//! e1000-compatible `IMS`/`ICS` registers and verifies that the CPU received the interrupt
//! on the programmed vector, then masks the device and disables MSI again.

use crate::{hpet, ioapic, memory, pci};
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

/// IDT vector used for the MSI delivery self-test.
pub const MSI_TEST_VECTOR: u8 = 0x50;

const MSI_TEST_MMIO_VA: u64 = 0x4444_F300_0000;
const MSI_TEST_MMIO_PAGES: usize = 32; // 128 KiB BAR0

// e1000/e1000e-compatible legacy interrupt registers.
const REG_ICR: u64 = 0x00C0;
const REG_ICS: u64 = 0x00C8;
const REG_IMS: u64 = 0x00D0;
const REG_IMC: u64 = 0x00D8;

static MSI_COUNT: AtomicU64 = AtomicU64::new(0);
static TEST_MMIO_BASE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
pub struct MsiReport {
    pub present: bool,
    pub msi: bool,
    pub msix: bool,
    pub addr64: bool,
    pub vector: u8,
    pub delivered: u64,
    pub ok: bool,
}

static REPORT: Mutex<Option<MsiReport>> = Mutex::new(None);

fn mmio_read(offset: u64) -> u32 {
    let base = TEST_MMIO_BASE.load(Ordering::Relaxed);
    if base == 0 {
        return 0;
    }
    unsafe { core::ptr::read_volatile(VirtAddr::new(base + offset).as_ptr::<u32>()) }
}

fn mmio_write(offset: u64, value: u32) {
    let base = TEST_MMIO_BASE.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    unsafe {
        core::ptr::write_volatile(VirtAddr::new(base + offset).as_mut_ptr::<u32>(), value);
    }
}

/// Called from the IDT handler for [`MSI_TEST_VECTOR`]: counts the interrupt and sends the
/// Local APIC EOI (MSI interrupts are acknowledged through the LAPIC, not the I/O APIC).
pub fn on_interrupt() {
    MSI_COUNT.fetch_add(1, Ordering::Release);
    ioapic::eoi();
}

/// Number of MSI interrupts received so far.
pub fn count() -> u64 {
    MSI_COUNT.load(Ordering::Acquire)
}

/// Snapshot of the last MSI self-test.
pub fn report() -> Option<MsiReport> {
    *REPORT.lock()
}

fn store_report(r: MsiReport) -> bool {
    *REPORT.lock() = Some(r);
    r.ok
}

/// Finds the QEMU e1000e NIC (Intel 82574L, `8086:10D3`), which exposes MSI and MSI-X.
fn find_msi_device() -> Option<pci::PciDevice> {
    let mut found: Option<pci::PciDevice> = None;
    pci::scan(|dev| {
        if found.is_none() && dev.vendor_id == 0x8086 && dev.device_id == 0x10D3 {
            let (msi, _, _) = pci::msi_info(dev.bus, dev.device, dev.function);
            if msi {
                found = Some(dev);
            }
        }
    });
    found
}

/// Enables MSI on the e1000e NIC, triggers one interrupt through `ICS`, and verifies that the
/// programmed vector fired. Skipped (reported ok) when no MSI-capable e1000e is present.
pub fn self_test() -> bool {
    let Some(dev) = find_msi_device() else {
        return store_report(MsiReport {
            present: false,
            msi: false,
            msix: false,
            addr64: false,
            vector: MSI_TEST_VECTOR,
            delivered: 0,
            ok: true,
        });
    };
    let (msi, msix, addr64) = pci::msi_info(dev.bus, dev.device, dev.function);
    if !msi {
        return store_report(MsiReport {
            present: true,
            msi: false,
            msix,
            addr64,
            vector: MSI_TEST_VECTOR,
            delivered: 0,
            ok: true,
        });
    }
    let Some(bar) = pci::read_bar(dev.bus, dev.device, dev.function, 0) else {
        return false;
    };
    if bar.is_io || bar.address == 0 {
        return false;
    }
    pci::enable_memory_space(dev.bus, dev.device, dev.function);
    pci::enable_bus_master(dev.bus, dev.device, dev.function);
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    if !memory::map_mmio_region(MSI_TEST_MMIO_VA, bar.address, MSI_TEST_MMIO_PAGES, flags) {
        return false;
    }
    TEST_MMIO_BASE.store(MSI_TEST_MMIO_VA, Ordering::Release);

    let lapic = ioapic::lapic_id();
    if !pci::enable_msi(dev.bus, dev.device, dev.function, MSI_TEST_VECTOR, lapic) {
        TEST_MMIO_BASE.store(0, Ordering::Release);
        return false;
    }
    let before = count();
    // Unmask all causes, clear any stale cause, then raise a link-status interrupt.
    mmio_write(REG_IMC, 0xFFFF_FFFF);
    let _ = mmio_read(REG_ICR);
    mmio_write(REG_IMS, 0xFFFF_FFFF);
    mmio_write(REG_ICS, 1 << 2);
    let start = hpet::uptime_ns();
    // If interrupts are disabled (early boot self-tests) the LAPIC still accepts the MSI and
    // latches it in IRR; if they are enabled the IDT handler runs and increments the counter.
    let mut accepted = false;
    while hpet::uptime_ns().saturating_sub(start) < 100_000_000 {
        if count() > before {
            accepted = true;
            break;
        }
        if ioapic::lapic_irr_pending(MSI_TEST_VECTOR) {
            accepted = true;
            break;
        }
        core::hint::spin_loop();
    }
    let delivered = if accepted {
        count().saturating_sub(before).max(1)
    } else {
        0
    };
    let _ = pci::disable_msi(dev.bus, dev.device, dev.function);
    mmio_write(REG_IMC, 0xFFFF_FFFF);
    let _ = mmio_read(REG_ICR);
    TEST_MMIO_BASE.store(0, Ordering::Release);
    store_report(MsiReport {
        present: true,
        msi: true,
        msix,
        addr64,
        vector: MSI_TEST_VECTOR,
        delivered,
        ok: delivered >= 1,
    })
}
